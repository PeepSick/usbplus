/**
 * The lock manager (phase 3): atomic grants, leases, fencing, conflicts.
 *
 * Design rules that make the plan gate testable:
 *
 *   - **Atomic acquisition.** `acquire()` is a fully synchronous section: it
 *     reads the projected state, expires due leases, checks compatibility and
 *     appends `lock.granted` before it returns. Node runs one JavaScript turn at
 *     a time, so two simultaneous HTTP requests cannot both win; exactly one
 *     grant is appended and the loser gets a conflict record.
 *   - **Lazy expiry, no reaper.** There is no background sweep that races a
 *     request. Every lock operation first calls `expireDue(now)`, which appends
 *     `lock.expired` for leases whose `expires_at <= now`; reads that report
 *     locks call it too. A lease therefore releases at the first observation
 *     after its deadline, never earlier and never twice (the reducer ignores a
 *     second transition).
 *   - **Fencing.** A grant's `fence` is `max(fence of every earlier grant on
 *     that resource) + 1`. Renewal keeps the fence; after expiry the old
 *     `lock_id` is no longer live, so a stale holder's renew is refused with
 *     `lease_expired`, and the next grant carries a strictly larger fence.
 *   - **Conflicts are records.** A refusal appends `conflict.opened` with the
 *     requester, the holders, the resource, the requested mode and a timestamp.
 *     The operator resolves it; the manager never guesses a resolution.
 */
import type { LockMode, TrustLevel } from "../protocol/enums.js";
import { MeshError } from "../protocol/errors.js";
import { newConflictId, newLockId, nowIso } from "../protocol/ids.js";
import type { AuditAppendInput } from "../audit/chain.js";
import type { AppendEventInput, ConflictRecord, MeshEvent, MeshState, ResourceLockRecord } from "../store/types.js";
import type { WorkspaceManager } from "../workspace/manager.js";
import { WorkspaceConfinementError } from "../workspace/confinement.js";
import {
  DEFAULT_LEASE_MS,
  isHeldStatus,
  isLeaseActive,
  leaseSeconds,
  modeCompatible,
  normalizeLeaseMs,
  trustAllowsMode,
} from "./locks.js";
import type { ParsedResource } from "./resource-id.js";

export type ConflictResolutionInput = "deny" | "revoke_holder" | "queue";

export interface AcquireInput {
  agentId: string;
  trustLevel: TrustLevel;
  resource: ParsedResource;
  mode: LockMode;
  leaseMs?: number;
  reason?: string;
  taskId?: string | null;
}

export interface RenewInput {
  agentId: string;
  resourceId: string;
  lockId?: string;
  leaseMs?: number;
  /** A holder may present the fence it believes it owns; a stale value is refused. */
  fence?: number;
}

export interface ReleaseInput {
  agentId: string;
  resourceId: string;
  lockId?: string;
  reason?: string;
}

export interface ResourceManagerOptions {
  state: () => MeshState;
  append: (input: AppendEventInput) => MeshEvent;
  audit: (input: AuditAppendInput) => void;
  workspace: WorkspaceManager;
  now?: () => number;
  /** Store + push a CONFLICT protocol message to the holder (the daemon wires this). */
  emitConflict?: (conflict: ConflictRecord) => void;
  /**
   * Phase 7.3: a federated workspace reserves WRITE/EXCLUSIVE resources for
   * the designated coordination authority. Rejecting the local-only path is
   * what prevents a local lock from bypassing a cross-node grant.
   */
  coordinationGuard?: (input: { resourceId: string; mode: LockMode; agentId: string }) => { allowed: boolean; detail?: string };
}

/** A refusal caused by a live incompatible holder; carries the recorded conflict. */
export class ResourceConflictError extends Error {
  readonly conflict: ConflictRecord;
  readonly holders: ConflictRecord["holders"];

  constructor(conflict: ConflictRecord) {
    super(`resource ${conflict.resource_id} is held by ${conflict.holders.map((holder) => holder.agent_id).join(", ")}`);
    this.name = "ResourceConflictError";
    this.conflict = conflict;
    this.holders = conflict.holders;
  }
}

export interface ResourceView {
  resource_id: string;
  resource_type: ParsedResource["resource_type"];
  locator: string;
  registered_by: string;
  created_at: string;
  last_seen_at: string;
  locks: Array<{
    lock_id: string;
    owner_agent_id: string;
    lock_mode: LockMode;
    fence: number;
    acquired_at: string;
    expires_at: string;
    lease_duration_ms: number;
    lock_reason: string;
  }>;
}

export class ResourceManager {
  private readonly options: ResourceManagerOptions;

  constructor(options: ResourceManagerOptions) {
    this.options = options;
  }

  private now(): number {
    return (this.options.now ?? Date.now)();
  }

  private state(): MeshState {
    return this.options.state();
  }

  private append(input: AppendEventInput): MeshEvent {
    return this.options.append(input);
  }

  /** Lock operations audit through the same chain, after the event is durable. */
  private audit(input: AuditAppendInput): void {
    try {
      this.options.audit(input);
    } catch {
      // Auditing a mutation must not undo it; the event log is already durable.
    }
  }

  // --- expiry ---------------------------------------------------------------

  /**
   * Expire every due lease. Returns the leases that transitioned, so the caller
   * can report them. Idempotent: a lease already expired by an earlier call is
   * no longer held and is not appended again.
   */
  expireDue(nowMs = this.now()): ResourceLockRecord[] {
    const state = this.state();
    const expired: ResourceLockRecord[] = [];
    for (const lock of Object.values(state.locks)) {
      if (!isHeldStatus(lock.status)) continue;
      const expiresAt = Date.parse(lock.expires_at);
      if (!Number.isFinite(expiresAt) || expiresAt > nowMs) continue;
      this.append({
        type: "lock.expired",
        actor: "usb-mesh:daemon",
        entity_id: lock.lock_id,
        payload: {
          lock_id: lock.lock_id,
          resource_id: lock.resource_id,
          owner_agent_id: lock.owner_agent_id,
          expired_at: nowIso(nowMs),
          expires_at: lock.expires_at,
          released_at: nowIso(nowMs),
          release_reason: "EXPIRED",
          fence: lock.fence,
        },
      });
      this.audit({
        actor: "usb-mesh:daemon",
        action: "lock.expired",
        entity_type: "resource_lock",
        entity_id: lock.lock_id,
        detail: { resource_id: lock.resource_id, owner_agent_id: lock.owner_agent_id, fence: lock.fence },
      });
      expired.push(lock);
    }
    return expired;
  }

  // --- acquisition ----------------------------------------------------------

  acquire(input: AcquireInput): ResourceLockRecord {
    const now = this.now();
    this.expireDue(now);

    if (this.options.coordinationGuard) {
      const verdict = this.options.coordinationGuard({
        resourceId: input.resource.resource_id,
        mode: input.mode,
        agentId: input.agentId,
      });
      if (!verdict.allowed) {
        this.audit({
          actor: input.agentId,
          action: "lock.denied",
          entity_type: "resource",
          entity_id: input.resource.resource_id,
          detail: { reason: verdict.detail ?? "federation_lock_authority_required", lock_mode: input.mode },
        });
        throw new MeshError("unauthorized", verdict.detail ?? "federation_lock_authority_required", 403);
      }
    }

    if (!trustAllowsMode(input.trustLevel, input.mode)) {
      this.audit({
        actor: input.agentId,
        action: "lock.denied",
        entity_type: "resource",
        entity_id: input.resource.resource_id,
        detail: { reason: "trust_level_insufficient", lock_mode: input.mode, trust_level: input.trustLevel },
      });
      throw new MeshError("unauthorized", "trust_level_insufficient", 403);
    }

    // FILE/DIRECTORY/WORKTREE locators must bind to the requesting agent's own
    // workspace; a traversal or an absolute path is refused before any grant.
    if (
      input.resource.resource_type === "FILE"
      || input.resource.resource_type === "DIRECTORY"
      || input.resource.resource_type === "WORKTREE"
    ) {
      try {
        this.options.workspace.resolveAgentPath(input.agentId, input.resource.locator);
      } catch (error) {
        if (error instanceof WorkspaceConfinementError) {
          throw new MeshError("invalid_envelope", `resource_path_${error.code}`);
        }
        throw error;
      }
    }

    const leaseMs = normalizeLeaseMs(input.leaseMs, DEFAULT_LEASE_MS);
    const state = this.state();
    this.ensureResource(state, input.resource, input.agentId, input.taskId, now);

    const holders = this.activeLocks(state, input.resource.resource_id, now);
    if (holders.length > 0 && holders.some((lock) => !modeCompatible(input.mode, lock.lock_mode))) {
      const conflict = this.openConflict(input, holders, now);
      throw new ResourceConflictError(conflict);
    }

    const fence = this.nextFence(state, input.resource.resource_id);
    const lock: ResourceLockRecord = {
      lock_id: newLockId(),
      resource_id: input.resource.resource_id,
      resource_type: input.resource.resource_type,
      owner_agent_id: input.agentId,
      task_id: input.taskId ?? null,
      lock_mode: input.mode,
      fence,
      acquired_at: nowIso(now),
      expires_at: nowIso(now + leaseMs),
      lease_duration_ms: leaseMs,
      lock_reason: normalizeReason(input.reason),
      status: "GRANTED",
      renewed_at: null,
      released_at: null,
      release_reason: null,
    };
    this.append({
      type: "lock.granted",
      actor: input.agentId,
      entity_id: lock.lock_id,
      payload: {
        ...lock,
        lease_duration: leaseSeconds(leaseMs),
        resource_id: lock.resource_id,
      },
    });
    this.audit({
      actor: input.agentId,
      action: "lock.granted",
      entity_type: "resource_lock",
      entity_id: lock.lock_id,
      detail: {
        resource_id: lock.resource_id,
        lock_mode: lock.lock_mode,
        fence: lock.fence,
        expires_at: lock.expires_at,
      },
    });
    return lock;
  }

  private ensureResource(
    state: MeshState,
    resource: ParsedResource,
    actor: string,
    taskId: string | null | undefined,
    nowMs: number,
  ): void {
    if (state.resources[resource.resource_id]) return;
    this.append({
      type: "resource.registered",
      actor,
      entity_id: resource.resource_id,
      payload: {
        resource_id: resource.resource_id,
        resource_type: resource.resource_type,
        locator: resource.locator,
        canonical_key: resource.canonical_key,
        registered_by: actor,
        task_id: taskId ?? null,
        metadata: {},
        created_at: nowIso(nowMs),
        last_seen_at: nowIso(nowMs),
      },
    });
    this.audit({
      actor,
      action: "resource.registered",
      entity_type: "resource",
      entity_id: resource.resource_id,
      detail: { resource_type: resource.resource_type },
    });
  }

  /**
   * Fence monotonicity: look at every grant ever recorded for the resource,
   * including released and expired ones, so a re-grant after expiry always
   * carries a larger token.
   */
  private nextFence(state: MeshState, resourceId: string): number {
    let max = 0;
    for (const lock of Object.values(state.locks)) {
      if (lock.resource_id !== resourceId) continue;
      if (lock.fence > max) max = lock.fence;
    }
    return max + 1;
  }

  private activeLocks(state: MeshState, resourceId: string, nowMs: number): ResourceLockRecord[] {
    return Object.values(state.locks).filter(
      (lock) => lock.resource_id === resourceId && isLeaseActive(lock, nowMs),
    );
  }

  private openConflict(
    input: AcquireInput,
    holders: ResourceLockRecord[],
    nowMs: number,
  ): ConflictRecord {
    const conflict: ConflictRecord = {
      conflict_id: newConflictId(),
      resource_id: input.resource.resource_id,
      resource_type: input.resource.resource_type,
      requester_agent_id: input.agentId,
      requested_mode: input.mode,
      holders: holders.map((holder) => ({
        agent_id: holder.owner_agent_id,
        lock_id: holder.lock_id,
        lock_mode: holder.lock_mode,
        expires_at: holder.expires_at,
      })),
      conflict_kind: "LOCK",
      status: "OPEN",
      resolution: null,
      created_at: nowIso(nowMs),
      resolved_at: null,
      resolved_by: null,
    };
    this.append({
      type: "conflict.opened",
      actor: input.agentId,
      entity_id: conflict.conflict_id,
      payload: {
        conflict_id: conflict.conflict_id,
        resource_id: conflict.resource_id,
        resource_type: conflict.resource_type,
        requester_agent_id: conflict.requester_agent_id,
        requested_mode: conflict.requested_mode,
        holders: conflict.holders,
        conflict_kind: conflict.conflict_kind,
        resolution: "REFUSED",
        created_at: conflict.created_at,
      },
    });
    this.audit({
      actor: input.agentId,
      action: "conflict.opened",
      entity_type: "resource_conflict",
      entity_id: conflict.conflict_id,
      detail: {
        resource_id: conflict.resource_id,
        requested_mode: conflict.requested_mode,
        holders: conflict.holders.map((holder) => holder.agent_id),
      },
    });
    try {
      this.options.emitConflict?.(conflict);
    } catch {
      // A stored conflict is the record of truth; the push is best effort.
    }
    return conflict;
  }

  // --- renewal and release --------------------------------------------------

  renew(input: RenewInput): ResourceLockRecord {
    const now = this.now();
    this.expireDue(now);
    const state = this.state();
    const lock = this.findHeldByOwner(state, input.resourceId, input.agentId, input.lockId, now);
    if (!lock) {
      // Distinguish "your lease already expired" (the stale-holder case) from
      // "you never held anything", but both are `lease_expired`.
      const stale = input.lockId !== undefined ? state.locks[input.lockId] : undefined;
      const detail = stale !== undefined && stale.owner_agent_id === input.agentId
        ? "stale_holder"
        : "no_holder";
      throw new MeshError("lease_expired", detail, 409);
    }
    if (input.fence !== undefined && input.fence !== lock.fence) {
      throw new MeshError("lease_expired", "fence_stale", 409);
    }
    const leaseMs = normalizeLeaseMs(input.leaseMs, lock.lease_duration_ms);
    const renewedAt = nowIso(now);
    this.append({
      type: "lock.renewed",
      actor: input.agentId,
      entity_id: lock.lock_id,
      payload: {
        lock_id: lock.lock_id,
        resource_id: lock.resource_id,
        owner_agent_id: lock.owner_agent_id,
        expires_at: nowIso(now + leaseMs),
        renewed_at: renewedAt,
        lease_duration_ms: leaseMs,
        lease_duration: leaseSeconds(leaseMs),
        fence: lock.fence,
      },
    });
    this.audit({
      actor: input.agentId,
      action: "lock.renewed",
      entity_type: "resource_lock",
      entity_id: lock.lock_id,
      detail: { resource_id: lock.resource_id, expires_at: nowIso(now + leaseMs), fence: lock.fence },
    });
    return {
      ...lock,
      status: "RENEWED",
      expires_at: nowIso(now + leaseMs),
      renewed_at: renewedAt,
      lease_duration_ms: leaseMs,
    };
  }

  release(input: ReleaseInput): ResourceLockRecord {
    const now = this.now();
    this.expireDue(now);
    const state = this.state();
    const lock = this.findHeldByOwner(state, input.resourceId, input.agentId, input.lockId, now);
    if (!lock) throw new MeshError("lease_expired", "no_holder", 409);
    const releasedAt = nowIso(now);
    this.append({
      type: "lock.released",
      actor: input.agentId,
      entity_id: lock.lock_id,
      payload: {
        lock_id: lock.lock_id,
        resource_id: lock.resource_id,
        owner_agent_id: lock.owner_agent_id,
        released_at: releasedAt,
        release_reason: "RELEASED",
        reason: normalizeReason(input.reason),
        fence: lock.fence,
      },
    });
    this.audit({
      actor: input.agentId,
      action: "lock.released",
      entity_type: "resource_lock",
      entity_id: lock.lock_id,
      detail: { resource_id: lock.resource_id, fence: lock.fence },
    });
    return {
      ...lock,
      status: "RELEASED",
      released_at: releasedAt,
      release_reason: "RELEASED",
    };
  }

  private findHeldByOwner(
    state: MeshState,
    resourceId: string,
    agentId: string,
    lockId: string | undefined,
    nowMs: number,
  ): ResourceLockRecord | undefined {
    return Object.values(state.locks).find((lock) => (
      lock.resource_id === resourceId
      && lock.owner_agent_id === agentId
      && (lockId === undefined || lock.lock_id === lockId)
      && isLeaseActive(lock, nowMs)
    ));
  }

  // --- operator actions -----------------------------------------------------

  /** Operator force-unlock: revoke every live lease on the resource. */
  forceUnlock(input: { resourceId: string; actor: string; reason?: string }): ResourceLockRecord[] {
    const now = this.now();
    this.expireDue(now);
    const state = this.state();
    const held = this.activeLocks(state, input.resourceId, now);
    const revoked: ResourceLockRecord[] = [];
    for (const lock of held) {
      const releasedAt = nowIso(now);
      this.append({
        type: "lock.revoked",
        actor: input.actor,
        entity_id: lock.lock_id,
        payload: {
          lock_id: lock.lock_id,
          resource_id: lock.resource_id,
          owner_agent_id: lock.owner_agent_id,
          released_at: releasedAt,
          release_reason: "REVOKED",
          reason: normalizeReason(input.reason),
          fence: lock.fence,
        },
      });
      this.audit({
        actor: input.actor,
        action: "lock.revoked",
        entity_type: "resource_lock",
        entity_id: lock.lock_id,
        detail: { resource_id: lock.resource_id, reason: "operator_force_unlock" },
      });
      revoked.push({
        ...lock,
        status: "REVOKED",
        released_at: releasedAt,
        release_reason: "REVOKED",
      });
    }
    this.audit({
      actor: input.actor,
      action: "resource.force_unlock",
      entity_type: "resource",
      entity_id: input.resourceId,
      detail: { revoked: revoked.length },
    });
    return revoked;
  }

  resolveConflict(input: {
    conflictId: string;
    resolution: ConflictResolutionInput;
    actor: string;
    note?: string;
  }): ConflictRecord {
    const now = this.now();
    const state = this.state();
    const conflict = state.conflicts[input.conflictId];
    if (!conflict) throw new MeshError("conflict", "unknown_conflict", 409);
    if (conflict.status === "RESOLVED" || conflict.status === "DENIED") {
      throw new MeshError("conflict", "conflict_already_resolved", 409);
    }
    if (input.resolution === "revoke_holder") {
      for (const holder of conflict.holders) {
        const lock = state.locks[holder.lock_id];
        if (!lock || !isLeaseActive(lock, now)) continue;
        const releasedAt = nowIso(now);
        this.append({
          type: "lock.revoked",
          actor: input.actor,
          entity_id: lock.lock_id,
          payload: {
            lock_id: lock.lock_id,
            resource_id: lock.resource_id,
            owner_agent_id: lock.owner_agent_id,
            released_at: releasedAt,
            release_reason: "REVOKED",
            reason: "conflict_revoked",
            fence: lock.fence,
          },
        });
        this.audit({
          actor: input.actor,
          action: "lock.revoked",
          entity_type: "resource_lock",
          entity_id: lock.lock_id,
          detail: { resource_id: lock.resource_id, conflict_id: conflict.conflict_id },
        });
      }
    }
    const status = input.resolution === "deny" ? "DENIED" : input.resolution === "queue" ? "QUEUED" : "RESOLVED";
    const resolution = input.resolution === "deny"
      ? "DENY"
      : input.resolution === "queue"
        ? "QUEUE"
        : "REVOKE_HOLDER";
    const resolvedAt = nowIso(now);
    this.append({
      type: "conflict.resolved",
      actor: input.actor,
      entity_id: conflict.conflict_id,
      payload: {
        conflict_id: conflict.conflict_id,
        resource_id: conflict.resource_id,
        resolution,
        status,
        resolved_at: resolvedAt,
        resolved_by: input.actor,
        note: normalizeReason(input.note),
      },
    });
    this.audit({
      actor: input.actor,
      action: "conflict.resolved",
      entity_type: "resource_conflict",
      entity_id: conflict.conflict_id,
      detail: { resolution, status, resource_id: conflict.resource_id },
    });
    return {
      ...conflict,
      status,
      resolution,
      resolved_at: resolvedAt,
      resolved_by: input.actor,
    };
  }

  // --- reads ----------------------------------------------------------------

  listResources(): ResourceView[] {
    const now = this.now();
    this.expireDue(now);
    const state = this.state();
    return Object.values(state.resources)
      .map((resource) => ({
        resource_id: resource.resource_id,
        resource_type: resource.resource_type,
        locator: resource.locator,
        registered_by: resource.registered_by,
        created_at: resource.created_at,
        last_seen_at: resource.last_seen_at,
        locks: this.activeLocks(state, resource.resource_id, now).map((lock) => ({
          lock_id: lock.lock_id,
          owner_agent_id: lock.owner_agent_id,
          lock_mode: lock.lock_mode,
          fence: lock.fence,
          acquired_at: lock.acquired_at,
          expires_at: lock.expires_at,
          lease_duration_ms: lock.lease_duration_ms,
          lock_reason: lock.lock_reason,
        })),
      }))
      .sort((a, b) => (a.resource_id < b.resource_id ? -1 : a.resource_id > b.resource_id ? 1 : 0));
  }

  listConflicts(): ConflictRecord[] {
    const now = this.now();
    this.expireDue(now);
    return Object.values(this.state().conflicts)
      .slice()
      .sort((a, b) => (a.created_at < b.created_at ? -1 : a.created_at > b.created_at ? 1 : 0));
  }

  listLocks(): ResourceLockRecord[] {
    return Object.values(this.state().locks);
  }
}

function normalizeReason(input: unknown): string {
  if (typeof input !== "string") return "";
  return input.slice(0, 200);
}
