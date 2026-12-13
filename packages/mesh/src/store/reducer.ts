/**
 * Deterministic event reducer.
 *
 * The event log is the source of truth (D7); everything the daemon reports is
 * this projection. The reducer is pure: replaying the same events in the same
 * order always yields the same state, which is what makes restart-to-identical-
 * snapshot a testable property rather than a claim.
 *
 * Phase 2 adds the communication surface: channel kinds, per-message delivery
 * state, acknowledgements, retries, dead letters and conversation records. The
 * delivery state only moves forward (schema.md §4), so a late replay cannot
 * un-ack an acknowledged message.
 */
import { STORE_SCHEMA_VERSION } from "../protocol/constants.js";
import type { Envelope } from "../protocol/envelope.js";
import type { LockMode, LockStatus, PresenceState, ResourceType, TrustLevel } from "../protocol/enums.js";
import type { AckStatus, ChannelKind, ConversationKind } from "../protocol/messages.js";
import { scopeKeyFor } from "../protocol/messages.js";
import { encodeCursor } from "../protocol/cursor.js";
import type {
  AgentRecord,
  AgentWorkspaceRecord,
  ChannelRecord,
  ConflictRecord,
  ConflictResolution,
  ConflictStatus,
  DeadLetterRecord,
  MessageAckRecord,
  MessageRecord,
  MeshEvent,
  MeshState,
  ResourceLockRecord,
  ResourceRecord,
  SessionRecord,
  SnapshotEntities,
  TransferRecord,
} from "./types.js";

export function emptyState(workspaceId: string): MeshState {
  return {
    store_schema_version: STORE_SCHEMA_VERSION,
    workspace_id: workspaceId,
    seq: 0,
    cursor: encodeCursor(0),
    agents: {},
    sessions: {},
    presence: {},
    messages: {},
    channels: {},
    deadletters: {},
    workspaces: {},
    resources: {},
    locks: {},
    conflicts: {},
    transfers: {},
    scope_seqs: {},
    counts: {
      events: 0,
      agents: 0,
      sessions_active: 0,
      messages: 0,
      channels: 0,
      deadletters: 0,
      workspaces: 0,
      resources: 0,
      locks_active: 0,
      conflicts_open: 0,
      transfers: 0,
    },
  };
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asStringOrNull(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function asBoolean(value: unknown, fallback = false): boolean {
  return typeof value === "boolean" ? value : fallback;
}

function asChannelKind(value: unknown): ChannelKind {
  return value === "TEAM" || value === "TASK" || value === "BROADCAST" || value === "SUPERVISOR"
    ? value
    : "DIRECT";
}

function asAckStatus(value: unknown): AckStatus {
  return value === "ACCEPTED" || value === "REJECTED" ? value : "RECEIVED";
}

function asEnvelope(value: unknown): Envelope | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return value as Envelope;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function ttlForKind(kind: ConversationKind): number {
  switch (kind) {
    case "TASK_CHANNEL":
      return 90;
    case "DIRECT_THREAD":
      return 30;
    case "TEAM_CHANNEL":
    default:
      return 30;
  }
}

export function applyEvent(state: MeshState, event: MeshEvent): void {
  const payload = event.payload;
  switch (event.type) {
    case "agent.registered": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      if (!agentId) break;
      const presence = (asString(payload.presence_state, "DISCONNECTED") as PresenceState);
      const record: AgentRecord = {
        agent_id: agentId,
        display_name: asString(payload.display_name, agentId),
        fingerprint: asString(payload.fingerprint),
        key_id: asString(payload.key_id),
        public_key: asString(payload.public_key),
        trust_level: (asString(payload.trust_level, "UNTRUSTED") as TrustLevel),
        adapter_id: asStringOrNull(payload.adapter_id),
        adapter_manifest_hash: asStringOrNull(payload.adapter_manifest_hash),
        presence_state: presence,
        last_heartbeat_at: asStringOrNull(payload.last_heartbeat_at),
        capabilities: Array.isArray(payload.capabilities) ? payload.capabilities : [],
        created_at: asString(payload.created_at, event.ts),
        updated_at: event.ts,
      };
      state.agents[agentId] = record;
      state.presence[agentId] = presence;
      break;
    }
    case "agent.updated": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const agent = state.agents[agentId];
      if (!agent) break;
      if (typeof payload.adapter_id === "string" || payload.adapter_id === null) {
        agent.adapter_id = payload.adapter_id;
      }
      if (typeof payload.adapter_manifest_hash === "string" || payload.adapter_manifest_hash === null) {
        agent.adapter_manifest_hash = payload.adapter_manifest_hash;
      }
      agent.updated_at = event.ts;
      break;
    }
    case "session.opened": {
      const sessionId = asString(payload.session_id, event.entity_id ?? "");
      if (!sessionId) break;
      const record: SessionRecord = {
        session_id: sessionId,
        agent_id: asString(payload.agent_id),
        transport: (asString(payload.transport, "HTTP") as SessionRecord["transport"]),
        issued_at: asString(payload.issued_at, event.ts),
        expires_at: asString(payload.expires_at, event.ts),
        closed_at: null,
        close_reason: null,
      };
      state.sessions[sessionId] = record;
      break;
    }
    case "session.closed": {
      const sessionId = asString(payload.session_id, event.entity_id ?? "");
      const session = state.sessions[sessionId];
      if (!session) break;
      session.closed_at = asString(payload.closed_at, event.ts);
      session.close_reason = asStringOrNull(payload.close_reason);
      break;
    }
    case "presence.changed": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const to = asString(payload.to) as PresenceState;
      if (!agentId || !to) break;
      state.presence[agentId] = to;
      const agent = state.agents[agentId];
      if (agent) {
        agent.presence_state = to;
        agent.updated_at = event.ts;
      }
      break;
    }
    case "heartbeat.recorded": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const agent = state.agents[agentId];
      if (!agent) break;
      agent.last_heartbeat_at = asString(payload.at, event.ts);
      agent.updated_at = event.ts;
      break;
    }
    case "channel.created": {
      const channelId = asString(payload.channel_id, event.entity_id ?? "");
      if (!channelId) break;
      const kind = asString(payload.kind, "TEAM_CHANNEL") as ConversationKind;
      const record: ChannelRecord = {
        channel_id: channelId,
        kind,
        title: asStringOrNull(payload.title),
        task_id: asStringOrNull(payload.task_id),
        members: Array.isArray(payload.members)
          ? payload.members.filter((member): member is string => typeof member === "string")
          : [],
        created_by: asString(payload.created_by, event.actor),
        created_at: asString(payload.created_at, event.ts),
        archived_at: null,
        retention_days: asNumber(payload.retention_days, ttlForKind(kind)),
      };
      state.channels[channelId] = record;
      break;
    }
    case "message.stored": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      if (!messageId) break;
      const envelope = asEnvelope(payload.envelope);
      const channelKind = asChannelKind(payload.channel_kind);
      const channelId = asStringOrNull(payload.channel_id);
      const taskId = asStringOrNull(payload.task_id);
      const scopeKey = asString(
        payload.scope_key,
        scopeKeyFor(channelKind, {
          channel_id: channelId,
          task_id: taskId,
          sender_agent_id: asString(payload.sender_agent_id),
          recipient_agent_id: asString(payload.recipient_agent_id),
        }),
      );
      const scopeSeq = asNumber(payload.scope_seq);
      const record: MessageRecord = {
        message_id: messageId,
        message_type: asString(payload.message_type),
        sender_agent_id: asString(payload.sender_agent_id),
        recipient_agent_id: asString(payload.recipient_agent_id),
        timestamp: asString(payload.timestamp, event.ts),
        received_at: asString(payload.received_at, event.ts),
        delivery_status: "PENDING",
        log_seq: event.seq,
        channel_kind: channelKind,
        channel_id: channelId,
        task_id: taskId,
        scope_seq: scopeSeq,
        scope_key: scopeKey,
        acknowledgement_required: asBoolean(payload.acknowledgement_required),
        attempts: asNumber(payload.attempts),
        next_attempt_at: asStringOrNull(payload.next_attempt_at),
        expiry: asStringOrNull(payload.expiry),
        delivered_at: null,
        dead_lettered_at: null,
        last_error: null,
        acks: {},
        envelope,
      };
      state.messages[messageId] = record;
      if (scopeSeq > 0) {
        state.scope_seqs[scopeKey] = Math.max(state.scope_seqs[scopeKey] ?? 0, scopeSeq);
      }
      break;
    }
    case "message.delivered": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      const record = state.messages[messageId];
      if (!record) break;
      if (record.delivery_status === "PENDING") {
        record.delivery_status = "DELIVERED";
      }
      record.attempts = Math.max(record.attempts, asNumber(payload.attempts, record.attempts));
      record.delivered_at = asStringOrNull(payload.delivered_at) ?? record.delivered_at;
      if (payload.next_attempt_at !== undefined) {
        record.next_attempt_at = asStringOrNull(payload.next_attempt_at);
      }
      break;
    }
    case "message.retry_scheduled": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      const record = state.messages[messageId];
      if (!record) break;
      if (record.delivery_status === "PENDING" || record.delivery_status === "DELIVERED") {
        record.delivery_status = "PENDING";
        record.attempts = asNumber(payload.attempts, record.attempts + 1);
        record.next_attempt_at = asStringOrNull(payload.next_attempt_at);
        record.last_error = asStringOrNull(payload.last_error);
      }
      break;
    }
    case "message.acked": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      const record = state.messages[messageId];
      if (!record) break;
      const by = asString(payload.acked_by);
      if (!by) break;
      const ack: MessageAckRecord = {
        status: asAckStatus(payload.ack_status),
        code: asStringOrNull(payload.code),
        note: asStringOrNull(payload.note),
        acked_at: asString(payload.acked_at, event.ts),
      };
      record.acks[by] = ack;
      record.delivery_status = "ACKED";
      record.next_attempt_at = null;
      record.last_error = null;
      break;
    }
    case "message.dead_lettered": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      const record = state.messages[messageId];
      if (!record) break;
      record.delivery_status = "DEAD_LETTERED";
      record.dead_lettered_at = asString(payload.dead_lettered_at, event.ts);
      record.attempts = Math.max(record.attempts, asNumber(payload.attempts, record.attempts));
      record.next_attempt_at = null;
      record.last_error = asStringOrNull(payload.reason) ?? record.last_error;
      const deadLetter: DeadLetterRecord = {
        message_id: messageId,
        recipient_agent_id: record.recipient_agent_id,
        sender_agent_id: record.sender_agent_id,
        channel_kind: record.channel_kind,
        attempts: record.attempts,
        reason: asString(payload.reason, "max_attempts"),
        dead_lettered_at: record.dead_lettered_at,
        log_seq: record.log_seq,
        envelope: record.envelope,
      };
      state.deadletters[messageId] = deadLetter;
      break;
    }
    case "message.expired": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      const record = state.messages[messageId];
      if (!record) break;
      if (record.delivery_status === "ACKED" || record.delivery_status === "DEAD_LETTERED") break;
      record.delivery_status = "EXPIRED";
      record.next_attempt_at = null;
      break;
    }
    // --- phase 3: workspaces, resources, locks, conflicts, transfers --------
    case "workspace.registered": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      if (!agentId) break;
      const record: AgentWorkspaceRecord = {
        agent_id: agentId,
        path: asString(payload.path),
        shared_path: asString(payload.shared_path),
        created_at: asString(payload.created_at, event.ts),
      };
      state.workspaces[agentId] = record;
      break;
    }
    case "agent.trust_changed": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const agent = state.agents[agentId];
      if (!agent) break;
      agent.trust_level = asString(payload.trust_level, agent.trust_level) as TrustLevel;
      agent.updated_at = event.ts;
      break;
    }
    case "resource.registered": {
      const resourceId = asString(payload.resource_id, event.entity_id ?? "");
      if (!resourceId) break;
      const record: ResourceRecord = {
        resource_id: resourceId,
        resource_type: asString(payload.resource_type) as ResourceType,
        locator: asString(payload.locator),
        canonical_key: asString(payload.canonical_key, resourceId),
        registered_by: asString(payload.registered_by, event.actor),
        task_id: asStringOrNull(payload.task_id),
        metadata: isPlainRecord(payload.metadata) ? payload.metadata : {},
        created_at: asString(payload.created_at, event.ts),
        last_seen_at: asString(payload.last_seen_at, event.ts),
        deleted_at: null,
      };
      state.resources[resourceId] = record;
      break;
    }
    case "lock.granted": {
      const lockId = asString(payload.lock_id, event.entity_id ?? "");
      if (!lockId) break;
      const record: ResourceLockRecord = {
        lock_id: lockId,
        resource_id: asString(payload.resource_id),
        resource_type: asString(payload.resource_type) as ResourceType,
        owner_agent_id: asString(payload.owner_agent_id),
        task_id: asStringOrNull(payload.task_id),
        lock_mode: asString(payload.lock_mode) as LockMode,
        fence: asNumber(payload.fence, 1),
        acquired_at: asString(payload.acquired_at, event.ts),
        expires_at: asString(payload.expires_at, event.ts),
        lease_duration_ms: asNumber(payload.lease_duration_ms, 120_000),
        lock_reason: asString(payload.lock_reason),
        status: "GRANTED",
        renewed_at: null,
        released_at: null,
        release_reason: null,
      };
      state.locks[lockId] = record;
      break;
    }
    case "lock.renewed": {
      const lockId = asString(payload.lock_id, event.entity_id ?? "");
      const record = state.locks[lockId];
      if (!record) break;
      if (record.status !== "GRANTED" && record.status !== "RENEWED") break;
      record.status = "RENEWED";
      record.expires_at = asString(payload.expires_at, record.expires_at);
      record.renewed_at = asString(payload.renewed_at, event.ts);
      record.lease_duration_ms = asNumber(payload.lease_duration_ms, record.lease_duration_ms);
      record.fence = asNumber(payload.fence, record.fence);
      break;
    }
    case "lock.released":
    case "lock.expired":
    case "lock.revoked": {
      const lockId = asString(payload.lock_id, event.entity_id ?? "");
      const record = state.locks[lockId];
      if (!record) break;
      if (record.status !== "GRANTED" && record.status !== "RENEWED") break;
      const nextStatus: LockStatus = event.type === "lock.released"
        ? "RELEASED"
        : event.type === "lock.expired"
          ? "EXPIRED"
          : "REVOKED";
      record.status = nextStatus;
      record.released_at = asString(payload.released_at, event.ts);
      record.release_reason = asStringOrNull(payload.release_reason)
        ?? (nextStatus === "EXPIRED" ? "EXPIRED" : nextStatus === "REVOKED" ? "REVOKED" : null);
      break;
    }
    case "conflict.opened": {
      const conflictId = asString(payload.conflict_id, event.entity_id ?? "");
      if (!conflictId) break;
      const record: ConflictRecord = {
        conflict_id: conflictId,
        resource_id: asString(payload.resource_id),
        resource_type: asString(payload.resource_type) as ResourceType,
        requester_agent_id: asString(payload.requester_agent_id),
        requested_mode: asString(payload.requested_mode) as LockMode,
        holders: Array.isArray(payload.holders)
          ? payload.holders.filter(isPlainRecord).map((holder) => ({
            agent_id: asString(holder.agent_id),
            lock_id: asString(holder.lock_id),
            lock_mode: asString(holder.lock_mode) as LockMode,
            expires_at: asString(holder.expires_at),
          }))
          : [],
        conflict_kind: "LOCK",
        status: "OPEN",
        resolution: null,
        created_at: asString(payload.created_at, event.ts),
        resolved_at: null,
        resolved_by: null,
      };
      state.conflicts[conflictId] = record;
      break;
    }
    case "conflict.resolved": {
      const conflictId = asString(payload.conflict_id, event.entity_id ?? "");
      const record = state.conflicts[conflictId];
      if (!record) break;
      const status = asString(payload.status, "RESOLVED") as ConflictStatus;
      record.status = status;
      record.resolution = asString(payload.resolution) as ConflictResolution;
      record.resolved_at = asString(payload.resolved_at, event.ts);
      record.resolved_by = asString(payload.resolved_by, event.actor);
      break;
    }
    case "transfer.created": {
      const transferId = asString(payload.transfer_id, event.entity_id ?? "");
      if (!transferId) break;
      const status = payload.status === "ACCEPTED" ? "ACCEPTED" : "CREATED";
      const record: TransferRecord = {
        schema: "usb-mesh-transfer/v1",
        transfer_id: transferId,
        manifest_id: asString(payload.manifest_id, transferId),
        message_id: asString(payload.message_id, transferId),
        workspace_id: asString(payload.workspace_id, event.workspace_id),
        sender_agent_id: asString(payload.sender_agent_id),
        recipient_agent_ids: Array.isArray(payload.recipient_agent_ids)
          ? payload.recipient_agent_ids.filter((value): value is string => typeof value === "string")
          : [],
        recipient_agent_id: asString(payload.recipient_agent_id),
        original_name: asString(payload.original_name),
        size: asNumber(payload.size),
        sha256: asString(payload.sha256),
        created_at: asString(payload.created_at, event.ts),
        status,
        relative_path: asString(payload.relative_path),
        manifest_relative_path: asString(payload.manifest_relative_path),
        accepted_at: asStringOrNull(payload.accepted_at),
        accepted_by: asStringOrNull(payload.accepted_by),
      };
      state.transfers[transferId] = record;
      break;
    }
    case "transfer.accepted": {
      const transferId = asString(payload.transfer_id, event.entity_id ?? "");
      const record = state.transfers[transferId];
      if (!record) break;
      if (record.status !== "CREATED") break;
      record.status = "ACCEPTED";
      record.accepted_at = asString(payload.accepted_at, event.ts);
      record.accepted_by = asString(payload.accepted_by);
      break;
    }
    default:
      // Unknown event types are additive: the reducer ignores what it does not
      // understand but the log remains authoritative. Unknown *wire* types are
      // refused by the protocol validator, which is a different surface.
      break;
  }
  state.seq = event.seq;
  state.cursor = encodeCursor(event.seq);
}

export function reduceEvents(workspaceId: string, events: readonly MeshEvent[], upToSeq?: number): MeshState {
  const state = emptyState(workspaceId);
  for (const event of events) {
    if (upToSeq !== undefined && event.seq > upToSeq) break;
    applyEvent(state, event);
  }
  state.counts = {
    events: state.seq,
    agents: Object.keys(state.agents).length,
    sessions_active: Object.values(state.sessions).filter((session) => session.closed_at === null).length,
    messages: Object.keys(state.messages).length,
    channels: Object.keys(state.channels).length,
    deadletters: Object.keys(state.deadletters).length,
    workspaces: Object.keys(state.workspaces).length,
    resources: Object.keys(state.resources).length,
    locks_active: Object.values(state.locks).filter(
      (lock) => lock.status === "GRANTED" || lock.status === "RENEWED",
    ).length,
    conflicts_open: Object.values(state.conflicts).filter(
      (conflict) => conflict.status === "OPEN" || conflict.status === "QUEUED",
    ).length,
    transfers: Object.keys(state.transfers).length,
  };
  return state;
}

export function snapshotEntities(state: MeshState): SnapshotEntities {
  return {
    agents: state.agents,
    sessions: state.sessions,
    presence: state.presence,
    messages: state.messages,
    channels: state.channels,
    deadletters: state.deadletters,
    workspaces: state.workspaces,
    resources: state.resources,
    locks: state.locks,
    conflicts: state.conflicts,
    transfers: state.transfers,
    scope_seqs: state.scope_seqs,
    counts: state.counts,
  };
}
