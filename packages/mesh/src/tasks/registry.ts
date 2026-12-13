/**
 * The phase-4 task registry: assignment, ownership, the dependency DAG, the
 * handoff packet and the recorded partial-completion policy.
 *
 * Design rules that make the phase-4 gate testable:
 *
 *   - **One assignee, one owner.** `assigned_agent` is the single owner. A
 *     second assignment or claim is refused (`task_already_assigned`); only the
 *     owner may move a task's status; only the operator may create, assign,
 *     cancel or reassign. Authority comes from the authenticated session, never
 *     from a body field.
 *   - **The dependency graph is a DAG.** Self-edges and any edge that would
 *     close a cycle are refused with `conflict`/`dependency_cycle`, checked in
 *     the same synchronous section as the append (Node runs one turn at a time,
 *     so no interleaving can slip an edge past the check).
 *   - **Dependency readiness is event-driven.** A task created with unsatisfied
 *     dependencies is `BLOCKED`/`dependencies_unmet`; when the last dependency
 *     completes, the registry appends the unblock itself, in the same operation
 *     that recorded the completion. No poller is required for correctness.
 *   - **False completion is refused.** `COMPLETED` requires the current owner,
 *     status `IN_PROGRESS` and a non-empty result.
 *   - **A lost owner blocks; it never reassigns.** `applyAgentLost` records
 *     `on_agent_lost: BLOCKED` and moves the task to `BLOCKED`. Reassignment is
 *     an operator action or a completed handoff, both audited.
 *   - **Handoff is a transfer of ownership only.** The eight-part packet must be
 *     complete before `OFFERED`, only the owner may offer, only the named
 *     receiver may accept, acceptance moves ownership and writes an audit entry,
 *     and no trust level, permission or resource lease travels with it.
 */
import type { AuditAppendInput } from "../audit/chain.js";
import type { Priority } from "../protocol/enums.js";
import { MeshError } from "../protocol/errors.js";
import { ID_PATTERNS, newHandoffId, newTaskId, nowIso } from "../protocol/ids.js";
import type {
  AppendEventInput,
  HandoffPacket,
  HandoffRecord,
  MeshEvent,
  MeshState,
  TaskArtifact,
  TaskRecord,
  TaskResult,
} from "../store/types.js";
import { normalizeHandoffPacket, handoffPacketHash } from "./handoff.js";
import {
  DEFAULT_PROJECT_ID,
  TASK_ON_AGENT_LOST_POLICY,
  isTaskOperatorMove,
  isTaskOwnerMove,
  isTaskTerminal,
  isTaskTransitionAllowed,
} from "./types.js";

export const DEFAULT_HANDOFF_TTL_MS = 60_000;

export interface TaskRegistryOptions {
  state: () => MeshState;
  append: (input: AppendEventInput) => MeshEvent;
  audit: (input: AuditAppendInput) => void;
  now?: () => number;
  handoffTtlMs?: number;
}

export interface CreateTaskInput {
  actor: string;
  title: string;
  description?: string | null;
  projectId?: string;
  taskId?: string;
  priority?: Priority;
  dependencies?: string[];
  requiredCapabilities?: string[];
  resources?: string[];
  /** Operator convenience: assign in the same request (still a separate audit entry). */
  assignTo?: string | null;
}

export interface AddDependencyInput {
  taskId: string;
  dependsOnTaskId: string;
  actor: string;
}

export interface AssignTaskInput {
  taskId: string;
  agentId: string;
  actor: string;
  /** Operator-only: replace an existing owner (protocol.md §6.2 forbids self-reassignment). */
  reassign?: boolean;
}

export interface ClaimTaskInput {
  taskId: string;
  agentId: string;
}

export type TaskActorRole = "AGENT" | "OPERATOR" | "DAEMON";

export interface TransitionTaskInput {
  taskId: string;
  to: TaskRecord["status"];
  actor: string;
  role: TaskActorRole;
  result?: TaskResult | null;
  artifacts?: TaskArtifact[];
  reason?: string | null;
}

export interface OfferHandoffInput {
  taskId: string;
  fromAgentId: string;
  toAgentId: string;
  packet: unknown;
  reason?: string | null;
}

export interface RespondHandoffInput {
  taskId: string;
  agentId: string;
  phase: "ACCEPTED" | "DECLINED";
  handoffId?: string;
  reason?: string | null;
}

export interface TaskFilter {
  status?: string;
  assignedAgent?: string;
  projectId?: string;
  dependency?: string;
}

const MAX_TITLE_CHARS = 200;
const MAX_DESCRIPTION_CHARS = 2000;
const MAX_REASON_CHARS = 200;
const MAX_LIST_ITEMS = 32;

function dedupe(values: readonly string[]): string[] {
  return [...new Set(values)];
}

function trimList(values: unknown, field: string): string[] {
  if (values === undefined || values === null) return [];
  if (!Array.isArray(values)) throw new MeshError("invalid_envelope", `${field}_invalid`);
  if (values.length > MAX_LIST_ITEMS) throw new MeshError("invalid_envelope", `${field}_too_long`);
  const out: string[] = [];
  for (const value of values) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new MeshError("invalid_envelope", `${field}_invalid`);
    }
    out.push(value.trim());
  }
  return dedupe(out);
}

function normalizeReason(value: unknown, field = "reason"): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new MeshError("invalid_envelope", `${field}_invalid`);
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  return trimmed.slice(0, MAX_REASON_CHARS);
}

function asResult(value: unknown): TaskResult | null {
  if (value === undefined || value === null) return null;
  if (typeof value === "string") {
    const summary = value.trim();
    return summary.length === 0 ? null : { summary: summary.slice(0, 2000), detail: null };
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new MeshError("invalid_envelope", "result_invalid");
  }
  const record = value as Record<string, unknown>;
  if (typeof record.summary !== "string" || record.summary.trim().length === 0) {
    throw new MeshError("invalid_envelope", "result_summary_required");
  }
  return {
    summary: record.summary.trim().slice(0, 2000),
    detail: typeof record.detail === "string" ? record.detail.slice(0, 4000) : null,
  };
}

function asArtifacts(value: unknown): TaskArtifact[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new MeshError("invalid_envelope", "artifacts_invalid");
  const out: TaskArtifact[] = [];
  for (const item of value) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new MeshError("invalid_envelope", "artifacts_invalid");
    }
    const record = item as Record<string, unknown>;
    if (typeof record.kind !== "string" || typeof record.locator !== "string") {
      throw new MeshError("invalid_envelope", "artifacts_invalid");
    }
    out.push({
      kind: record.kind,
      locator: record.locator,
      sha256: typeof record.sha256 === "string" ? record.sha256 : null,
    });
  }
  return out;
}

export class TaskRegistry {
  private readonly options: TaskRegistryOptions;

  constructor(options: TaskRegistryOptions) {
    this.options = options;
  }

  private now(): number {
    return this.options.now ? this.options.now() : Date.now();
  }

  private state(): MeshState {
    return this.options.state();
  }

  private readTask(taskId: string): TaskRecord {
    const task = this.state().tasks[taskId];
    if (!task) throw new MeshError("not_member", "unknown_task");
    return task;
  }

  private dependenciesSatisfied(task: TaskRecord): boolean {
    const state = this.state();
    return task.dependencies.every((id) => state.tasks[id]?.status === "COMPLETED");
  }

  /**
   * Refuse an edge that would close a cycle. Walks forward from each
   * prospective dependency and fails if the walk reaches `taskId` itself.
   */
  private assertAcyclic(taskId: string, dependencies: readonly string[]): void {
    const state = this.state();
    const stack = [...dependencies];
    const seen = new Set<string>();
    while (stack.length > 0) {
      const current = stack.pop() as string;
      if (current === taskId) throw new MeshError("conflict", "dependency_cycle");
      if (seen.has(current)) continue;
      seen.add(current);
      const dependency = state.tasks[current];
      if (dependency) for (const next of dependency.dependencies) stack.push(next);
    }
  }

  private validateDependencies(taskId: string, dependencies: readonly string[]): string[] {
    const state = this.state();
    const unique = dedupe(dependencies);
    for (const id of unique) {
      if (id === taskId) throw new MeshError("conflict", "dependency_cycle");
      if (!state.tasks[id]) throw new MeshError("invalid_envelope", "unknown_dependency");
    }
    this.assertAcyclic(taskId, unique);
    return unique;
  }

  // --- creation and reads ---------------------------------------------------

  create(input: CreateTaskInput): TaskRecord {
    const now = this.now();
    const state = this.state();
    const title = typeof input.title === "string" ? input.title.trim() : "";
    if (title.length === 0) throw new MeshError("invalid_envelope", "task_title_required");
    if (title.length > MAX_TITLE_CHARS) throw new MeshError("invalid_envelope", "task_title_too_long");
    if (input.description !== undefined && input.description !== null && typeof input.description !== "string") {
      throw new MeshError("invalid_envelope", "task_description_invalid");
    }
    const description = typeof input.description === "string"
      ? input.description.slice(0, MAX_DESCRIPTION_CHARS)
      : null;
    const taskId = input.taskId ?? newTaskId();
    if (!ID_PATTERNS.task_.test(taskId)) throw new MeshError("invalid_envelope", "task_id_invalid");
    if (state.tasks[taskId]) throw new MeshError("conflict", "task_exists");
    const projectId = input.projectId ?? DEFAULT_PROJECT_ID;
    if (typeof projectId !== "string" || !ID_PATTERNS.prj_.test(projectId)) {
      throw new MeshError("invalid_envelope", "project_id_invalid");
    }
    const dependencies = this.validateDependencies(taskId, input.dependencies ?? []);
    const requiredCapabilities = trimList(input.requiredCapabilities, "required_capabilities");
    const resources = trimList(input.resources, "resources");
    const priority: Priority = input.priority ?? "NORMAL";
    if (!["LOW", "NORMAL", "HIGH", "CRITICAL"].includes(priority)) {
      throw new MeshError("invalid_envelope", "task_priority_invalid");
    }
    // Validate the assignee before the task exists: a create that cannot be
    // assigned must not leave a half-configured task behind.
    if (input.assignTo !== undefined && input.assignTo !== null && !state.agents[input.assignTo]) {
      throw new MeshError("not_member", "unknown_agent");
    }

    const createdAt = nowIso(now);
    const event = this.options.append({
      type: "task.created",
      actor: input.actor,
      entity_id: taskId,
      scope: { task_id: taskId },
      payload: {
        task_id: taskId,
        project_id: projectId,
        workspace_id: state.workspace_id,
        title,
        description,
        assigned_agent: null,
        priority,
        status: "CREATED",
        dependencies,
        required_capabilities: requiredCapabilities,
        resources,
        created_by: input.actor,
        created_at: createdAt,
        started_at: null,
        completed_at: null,
        result: null,
        artifacts: [],
        blocking_reason: null,
        on_agent_lost: TASK_ON_AGENT_LOST_POLICY,
        version: 1,
        updated_at: createdAt,
      },
    });
    this.audit({
      actor: input.actor,
      action: "task.created",
      entity_type: "task",
      entity_id: taskId,
      detail: {
        project_id: projectId,
        priority,
        dependencies,
        event_seq: event.seq,
      },
    });

    const created = this.readTask(taskId);
    const ready = dependencies.length === 0
      || dependencies.every((id) => this.state().tasks[id]?.status === "COMPLETED");
    this.appendTransition(created, ready ? "QUEUED" : "BLOCKED", {
      actor: input.actor,
      role: "DAEMON",
      blockingReason: ready ? null : "dependencies_unmet",
      reason: ready ? "dependencies_satisfied" : "dependencies_unmet",
    });
    if (input.assignTo) {
      this.assign({ taskId, agentId: input.assignTo, actor: input.actor });
    }
    return this.readTask(taskId);
  }

  get(taskId: string): TaskRecord {
    this.expireHandoffs();
    return this.readTask(taskId);
  }

  list(filter: TaskFilter = {}): TaskRecord[] {
    this.expireHandoffs();
    let tasks = Object.values(this.state().tasks);
    if (filter.status !== undefined) {
      const statuses = new Set(filter.status.split(",").map((value) => value.trim()).filter(Boolean));
      tasks = tasks.filter((task) => statuses.has(task.status));
    }
    if (filter.assignedAgent !== undefined) {
      tasks = tasks.filter((task) => task.assigned_agent === filter.assignedAgent);
    }
    if (filter.projectId !== undefined) {
      tasks = tasks.filter((task) => task.project_id === filter.projectId);
    }
    if (filter.dependency !== undefined) {
      tasks = tasks.filter((task) => task.dependencies.includes(filter.dependency as string));
    }
    return tasks.sort((left, right) => (left.created_at < right.created_at
      ? -1
      : left.created_at > right.created_at
        ? 1
        : left.task_id < right.task_id
          ? -1
          : 1));
  }

  /** Tasks whose dependency on `taskId` no longer blocks them (event-driven unblock). */
  private unblockDependents(taskId: string, actor: string): TaskRecord[] {
    const state = this.state();
    const unblocked: TaskRecord[] = [];
    for (const candidate of Object.values(state.tasks)) {
      if (candidate.status !== "BLOCKED") continue;
      if (candidate.blocking_reason !== "dependencies_unmet") continue;
      if (!candidate.dependencies.includes(taskId)) continue;
      if (!this.dependenciesSatisfied(candidate)) continue;
      unblocked.push(this.appendTransition(candidate, "QUEUED", {
        actor,
        role: "DAEMON",
        blockingReason: null,
        reason: "dependencies_satisfied",
      }));
    }
    return unblocked;
  }

  // --- dependencies ---------------------------------------------------------

  addDependency(input: AddDependencyInput): TaskRecord {
    const task = this.readTask(input.taskId);
    if (isTaskTerminal(task.status)) throw new MeshError("conflict", "task_terminal");
    if (task.status !== "CREATED" && task.status !== "QUEUED" && task.status !== "BLOCKED") {
      throw new MeshError("conflict", "dependency_locked");
    }
    const dependsOn = input.dependsOnTaskId;
    if (dependsOn === task.task_id) throw new MeshError("conflict", "dependency_cycle");
    if (!this.state().tasks[dependsOn]) throw new MeshError("invalid_envelope", "unknown_dependency");
    if (task.dependencies.includes(dependsOn)) throw new MeshError("conflict", "dependency_exists");
    const dependencies = this.validateDependencies(task.task_id, [...task.dependencies, dependsOn]);
    const at = nowIso(this.now());
    this.options.append({
      type: "task.dependency_added",
      actor: input.actor,
      entity_id: task.task_id,
      scope: { task_id: task.task_id },
      payload: {
        task_id: task.task_id,
        depends_on_task_id: dependsOn,
        dependencies,
        version: task.version + 1,
        at,
      },
    });
    this.audit({
      actor: input.actor,
      action: "task.dependency_added",
      entity_type: "task",
      entity_id: task.task_id,
      detail: { depends_on_task_id: dependsOn, dependencies },
    });
    const updated = this.readTask(task.task_id);
    if (updated.status === "QUEUED" && !this.dependenciesSatisfied(updated)) {
      return this.appendTransition(updated, "BLOCKED", {
        actor: input.actor,
        role: "DAEMON",
        blockingReason: "dependencies_unmet",
        reason: "dependency_added",
      });
    }
    if (updated.status === "BLOCKED" && this.dependenciesSatisfied(updated)) {
      return this.appendTransition(updated, "QUEUED", {
        actor: input.actor,
        role: "DAEMON",
        blockingReason: null,
        reason: "dependencies_satisfied",
      });
    }
    return updated;
  }

  // --- assignment, claims and transitions -----------------------------------

  assign(input: AssignTaskInput): TaskRecord {
    const state = this.state();
    const task = this.readTask(input.taskId);
    if (!state.agents[input.agentId]) throw new MeshError("not_member", "unknown_agent");
    if (isTaskTerminal(task.status)) throw new MeshError("conflict", "task_terminal");
    if (!this.dependenciesSatisfied(task)) throw new MeshError("conflict", "dependency_unmet");
    this.assertAcyclic(task.task_id, task.dependencies);
    if (task.assigned_agent !== null && input.reassign !== true) {
      throw new MeshError("conflict", "task_already_assigned");
    }
    if (input.reassign === true) {
      if (task.status !== "QUEUED" && task.status !== "ASSIGNED" && task.status !== "BLOCKED") {
        throw new MeshError("conflict", "task_not_reassignable");
      }
    } else if (task.status !== "QUEUED") {
      throw new MeshError("conflict", "task_not_queued");
    }
    const at = nowIso(this.now());
    const previous = task.assigned_agent;
    this.options.append({
      type: "task.assigned",
      actor: input.actor,
      entity_id: task.task_id,
      scope: { task_id: task.task_id },
      payload: {
        task_id: task.task_id,
        assigned_agent: input.agentId,
        previous_assigned_agent: previous,
        status: "ASSIGNED",
        reassigned: previous !== null,
        version: task.version + 1,
        at,
      },
    });
    this.audit({
      actor: input.actor,
      action: previous === null ? "task.assigned" : "task.reassigned",
      entity_type: "task",
      entity_id: task.task_id,
      detail: { assigned_agent: input.agentId, previous_assigned_agent: previous },
    });
    return this.readTask(task.task_id);
  }

  claim(input: ClaimTaskInput): TaskRecord {
    const state = this.state();
    const task = this.readTask(input.taskId);
    if (!state.agents[input.agentId]) throw new MeshError("not_member", "unknown_agent");
    if (isTaskTerminal(task.status)) throw new MeshError("conflict", "task_terminal");
    if (task.assigned_agent !== null) throw new MeshError("conflict", "task_already_assigned");
    if (!this.dependenciesSatisfied(task)) throw new MeshError("conflict", "dependency_unmet");
    if (task.status !== "QUEUED") throw new MeshError("conflict", "task_not_ready");
    const at = nowIso(this.now());
    this.options.append({
      type: "task.assigned",
      actor: input.agentId,
      entity_id: task.task_id,
      scope: { task_id: task.task_id },
      payload: {
        task_id: task.task_id,
        assigned_agent: input.agentId,
        previous_assigned_agent: null,
        status: "ASSIGNED",
        claimed: true,
        version: task.version + 1,
        at,
      },
    });
    this.audit({
      actor: input.agentId,
      action: "task.claimed",
      entity_type: "task",
      entity_id: task.task_id,
      detail: { assigned_agent: input.agentId },
    });
    return this.readTask(task.task_id);
  }

  /**
   * One transition, checked against both the state machine and the actor's
   * authority. `role` is decided by the daemon from the authenticated session.
   */
  transition(input: TransitionTaskInput): TaskRecord {
    const task = this.readTask(input.taskId);
    if (isTaskTerminal(task.status)) throw new MeshError("conflict", "task_terminal");
    const result = asResult(input.result);
    const artifacts = asArtifacts(input.artifacts);
    const reason = normalizeReason(input.reason);
    const target = input.to;

    if (input.role === "AGENT") {
      if (task.assigned_agent !== input.actor) {
        throw new MeshError("not_member", "not_assignee");
      }
      if (!isTaskOwnerMove(target)) {
        throw new MeshError("unauthorized", "status_owner_only");
      }
      if (target === "COMPLETED") {
        if (task.status !== "IN_PROGRESS") throw new MeshError("conflict", "false_completion");
        if (result === null) throw new MeshError("invalid_envelope", "result_required");
      }
      if (target === "FAILED" && reason === null) {
        throw new MeshError("invalid_envelope", "failure_reason_required");
      }
      if (target === "REVIEW" && task.status !== "IN_PROGRESS") {
        throw new MeshError("conflict", "invalid_transition");
      }
      if (target === "IN_PROGRESS" && task.status !== "ASSIGNED"
        && task.status !== "BLOCKED" && task.status !== "REVIEW") {
        throw new MeshError("conflict", "invalid_transition");
      }
      if (target === "BLOCKED" && task.status !== "IN_PROGRESS") {
        throw new MeshError("conflict", "invalid_transition");
      }
    } else if (input.role === "OPERATOR") {
      if (!isTaskOperatorMove(target)) {
        throw new MeshError("unauthorized", "operator_transition_not_allowed");
      }
      if (target === "COMPLETED") {
        if (task.status !== "REVIEW") throw new MeshError("conflict", "review_required");
        if (result === null) throw new MeshError("invalid_envelope", "result_required");
      }
      if (target === "FAILED" && reason === null) {
        throw new MeshError("invalid_envelope", "failure_reason_required");
      }
      if (target === "COMPLETED" && task.assigned_agent === null) {
        throw new MeshError("conflict", "task_unassigned");
      }
    }

    if (!isTaskTransitionAllowed(task.status, target)) {
      throw new MeshError("conflict", "invalid_transition");
    }

    const updated = this.appendTransition(task, target, {
      actor: input.actor,
      role: input.role,
      result,
      artifacts,
      reason,
      blockingReason: target === "BLOCKED" ? reason ?? "blocked_by_assignee" : null,
    });
    if (target === "COMPLETED") this.unblockDependents(task.task_id, input.actor);
    return updated;
  }

  /** Operator cancel: any non-terminal task, audited, closes an open handoff offer. */
  cancel(input: { taskId: string; actor: string; reason?: string | null }): TaskRecord {
    const reason = normalizeReason(input.reason) ?? "operator_cancel";
    const open = this.pendingHandoff(input.taskId);
    if (open !== null) {
      this.expireHandoffRecord(open, "task_cancelled");
    }
    return this.transition({
      taskId: input.taskId,
      to: "CANCELLED",
      actor: input.actor,
      role: "OPERATOR",
      reason,
    });
  }

  private appendTransition(
    task: TaskRecord,
    to: TaskRecord["status"],
    input: {
      actor: string;
      role: TaskActorRole;
      reason?: string | null;
      blockingReason?: string | null;
      result?: TaskResult | null;
      artifacts?: TaskArtifact[];
      agentLost?: boolean;
    },
  ): TaskRecord {
    if (!isTaskTransitionAllowed(task.status, to)) {
      throw new MeshError("conflict", "invalid_transition");
    }
    const now = this.now();
    const at = nowIso(now);
    const startedAt = to === "IN_PROGRESS" && task.started_at === null ? at : task.started_at;
    const completedAt = to === "COMPLETED" ? at : task.completed_at;
    const version = task.version + 1;
    this.options.append({
      type: "task.transitioned",
      actor: input.actor,
      entity_id: task.task_id,
      scope: { task_id: task.task_id },
      payload: {
        task_id: task.task_id,
        from: task.status,
        to,
        status: to,
        version,
        at,
        started_at: startedAt,
        completed_at: completedAt,
        result: input.result ?? null,
        artifacts: input.artifacts ?? [],
        blocking_reason: input.blockingReason ?? null,
        reason: input.reason ?? null,
        agent_lost: input.agentLost === true,
        on_agent_lost: TASK_ON_AGENT_LOST_POLICY,
      },
    });
    this.audit({
      actor: input.actor,
      action: transitionAuditAction(to),
      entity_type: "task",
      entity_id: task.task_id,
      detail: {
        from: task.status,
        to,
        blocking_reason: input.blockingReason ?? null,
        reason: input.reason ?? null,
        actor_role: input.role,
      },
    });
    if (input.agentLost === true) {
      this.audit({
        actor: input.actor,
        action: "task.agent_lost",
        entity_type: "task",
        entity_id: task.task_id,
        detail: {
          policy: TASK_ON_AGENT_LOST_POLICY,
          previous_assignee: task.assigned_agent,
          reason: input.reason ?? null,
        },
      });
    }
    return this.readTask(task.task_id);
  }

  /**
   * Partial-completion policy: an owner that disappears mid-task blocks the
   * task. The assignee field is deliberately left untouched — a lost owner is
   * never silently replaced.
   */
  applyAgentLost(agentId: string, reason = "presence_lost"): TaskRecord[] {
    const blocked: TaskRecord[] = [];
    for (const task of Object.values(this.state().tasks)) {
      if (task.assigned_agent !== agentId) continue;
      if (task.status !== "IN_PROGRESS" && task.status !== "REVIEW") continue;
      blocked.push(this.appendTransition(task, "BLOCKED", {
        actor: "usb-mesh:daemon",
        role: "DAEMON",
        blockingReason: "agent_lost",
        reason,
        agentLost: true,
      }));
    }
    return blocked;
  }

  // --- handoff --------------------------------------------------------------

  pendingHandoff(taskId: string): HandoffRecord | null {
    this.expireHandoffs();
    const open = Object.values(this.state().handoffs).filter(
      (handoff) => handoff.task_id === taskId && handoff.phase === "OFFERED",
    );
    return open.length === 0 ? null : open[0];
  }

  handoffsFor(taskId: string): HandoffRecord[] {
    this.expireHandoffs();
    return Object.values(this.state().handoffs)
      .filter((handoff) => handoff.task_id === taskId)
      .sort((left, right) => (left.created_at < right.created_at ? -1 : 1));
  }

  expireHandoffs(nowMs?: number): HandoffRecord[] {
    const now = nowMs ?? this.now();
    const expired: HandoffRecord[] = [];
    for (const handoff of Object.values(this.state().handoffs)) {
      if (handoff.phase !== "OFFERED") continue;
      if (Date.parse(handoff.expires_at) > now) continue;
      expired.push(this.expireHandoffRecord(handoff, "handoff_expired"));
    }
    return expired;
  }

  private expireHandoffRecord(handoff: HandoffRecord, reason: string): HandoffRecord {
    const respondedAt = nowIso(this.now());
    this.options.append({
      type: "task.handoff_responded",
      actor: "usb-mesh:daemon",
      entity_id: handoff.handoff_id,
      scope: { task_id: handoff.task_id },
      payload: {
        handoff_id: handoff.handoff_id,
        task_id: handoff.task_id,
        phase: "EXPIRED",
        responded_at: respondedAt,
        reason,
      },
    });
    this.audit({
      actor: "usb-mesh:daemon",
      action: "task.handoff_expired",
      entity_type: "handoff",
      entity_id: handoff.handoff_id,
      detail: { task_id: handoff.task_id, reason },
    });
    return this.state().handoffs[handoff.handoff_id] ?? handoff;
  }

  offerHandoff(input: OfferHandoffInput): HandoffRecord {
    const state = this.state();
    const task = this.readTask(input.taskId);
    if (isTaskTerminal(task.status)) throw new MeshError("conflict", "task_terminal");
    if (task.assigned_agent === null) throw new MeshError("conflict", "task_unassigned");
    if (task.assigned_agent !== input.fromAgentId) {
      throw new MeshError("not_member", "not_assignee");
    }
    if (task.status === "QUEUED" || task.status === "CREATED") {
      throw new MeshError("conflict", "task_not_assigned");
    }
    if (!state.agents[input.toAgentId]) throw new MeshError("not_member", "unknown_agent");
    if (input.toAgentId === input.fromAgentId) throw new MeshError("invalid_envelope", "handoff_to_self");
    const packet = normalizeHandoffPacket(input.packet);
    this.expireHandoffs();
    const open = Object.values(this.state().handoffs).find(
      (handoff) => handoff.task_id === task.task_id && handoff.phase === "OFFERED",
    );
    if (open) throw new MeshError("conflict", "handoff_already_open");
    const handoffId = newHandoffId();
    const now = this.now();
    const createdAt = nowIso(now);
    const ttl = this.options.handoffTtlMs ?? DEFAULT_HANDOFF_TTL_MS;
    const expiresAt = nowIso(now + ttl);
    const reason = normalizeReason(input.reason);
    this.options.append({
      type: "task.handoff_offered",
      actor: input.fromAgentId,
      entity_id: handoffId,
      scope: { task_id: task.task_id },
      payload: {
        handoff_id: handoffId,
        task_id: task.task_id,
        from_agent_id: input.fromAgentId,
        to_agent_id: input.toAgentId,
        phase: "OFFERED",
        packet,
        reason,
        created_at: createdAt,
        expires_at: expiresAt,
      },
    });
    this.audit({
      actor: input.fromAgentId,
      action: "task.handoff_offered",
      entity_type: "handoff",
      entity_id: handoffId,
      detail: {
        task_id: task.task_id,
        to_agent_id: input.toAgentId,
        packet_hash: handoffPacketHash(packet),
      },
    });
    return this.state().handoffs[handoffId];
  }

  respondHandoff(input: RespondHandoffInput): { task: TaskRecord; handoff: HandoffRecord } {
    this.expireHandoffs();
    const task = this.readTask(input.taskId);
    let handoff: HandoffRecord | null = null;
    if (input.handoffId !== undefined) {
      const candidate = this.state().handoffs[input.handoffId];
      if (!candidate || candidate.task_id !== task.task_id) {
        throw new MeshError("not_member", "unknown_handoff");
      }
      handoff = candidate;
    } else {
      handoff = Object.values(this.state().handoffs).find(
        (candidate) => candidate.task_id === task.task_id && candidate.phase === "OFFERED",
      ) ?? null;
    }
    if (!handoff) throw new MeshError("not_member", "unknown_handoff");
    if (handoff.phase === "EXPIRED") throw new MeshError("conflict", "handoff_expired");
    if (handoff.phase !== "OFFERED") throw new MeshError("conflict", "handoff_already_answered");
    if (handoff.to_agent_id !== input.agentId) {
      throw new MeshError("not_member", "not_handoff_target");
    }
    const respondedAt = nowIso(this.now());
    const packetHash = handoffPacketHash(handoff.packet);
    this.options.append({
      type: "task.handoff_responded",
      actor: input.agentId,
      entity_id: handoff.handoff_id,
      scope: { task_id: task.task_id },
      payload: {
        handoff_id: handoff.handoff_id,
        task_id: task.task_id,
        phase: input.phase,
        responded_at: respondedAt,
        new_assignee: input.phase === "ACCEPTED" ? input.agentId : null,
        previous_assignee: handoff.from_agent_id,
        final_packet_hash: input.phase === "ACCEPTED" ? packetHash : null,
        version: task.version + 1,
        reason: normalizeReason(input.reason),
      },
    });
    this.audit({
      actor: input.agentId,
      action: input.phase === "ACCEPTED" ? "task.handoff_accepted" : "task.handoff_declined",
      entity_type: "handoff",
      entity_id: handoff.handoff_id,
      detail: {
        task_id: task.task_id,
        from_agent_id: handoff.from_agent_id,
        to_agent_id: handoff.to_agent_id,
        packet_hash: input.phase === "ACCEPTED" ? packetHash : null,
        ownership_transferred: input.phase === "ACCEPTED",
      },
    });
    return {
      task: this.readTask(task.task_id),
      handoff: this.state().handoffs[handoff.handoff_id],
    };
  }

  private audit(input: AuditAppendInput): void {
    this.options.audit(input);
  }
}

function transitionAuditAction(to: TaskRecord["status"]): string {
  switch (to) {
    case "IN_PROGRESS":
      return "task.started";
    case "BLOCKED":
      return "task.blocked";
    case "REVIEW":
      return "task.review_requested";
    case "COMPLETED":
      return "task.completed";
    case "FAILED":
      return "task.failed";
    case "CANCELLED":
      return "task.cancelled";
    case "QUEUED":
      return "task.queued";
    default:
      return "task.transitioned";
  }
}
