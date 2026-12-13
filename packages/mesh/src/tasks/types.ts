/**
 * Phase-4 task registry vocabulary and state machine (protocol.md §6.2,
 * schema.md §3.11/§3.12).
 *
 * The PRD task states are frozen wire values. Two phase-4 decisions that this
 * module makes explicit rather than implicit:
 *
 *   1. **Dependency readiness is `BLOCKED`, not `QUEUED`.** `protocol.md` §6.2
 *      says an unsatisfied dependency keeps a task `QUEUED`; the phase-4
 *      deliverable requires a dependency-blocked task to be visibly `BLOCKED`
 *      with a recorded reason and to become *ready* (back to `QUEUED`) when the
 *      dependencies complete. The stricter, observable form is implemented here
 *      and the deviation is recorded in `protocol.md` §15.2.
 *   2. **`on_agent_lost` is a recorded policy, not a heuristic.** A lost owner
 *      moves the task to `BLOCKED`; nothing is ever silently reassigned.
 */
import type { TaskStatus } from "../protocol/enums.js";

/** Allowed transitions; terminal states have no outgoing edge. */
export const TASK_TRANSITIONS: Record<TaskStatus, readonly TaskStatus[]> = {
  CREATED: ["QUEUED", "BLOCKED", "ASSIGNED", "CANCELLED"],
  QUEUED: ["ASSIGNED", "BLOCKED", "CANCELLED"],
  ASSIGNED: ["IN_PROGRESS", "BLOCKED", "FAILED", "CANCELLED"],
  IN_PROGRESS: ["BLOCKED", "REVIEW", "COMPLETED", "FAILED", "CANCELLED"],
  BLOCKED: ["QUEUED", "IN_PROGRESS", "FAILED", "CANCELLED"],
  REVIEW: ["IN_PROGRESS", "COMPLETED", "FAILED", "CANCELLED"],
  COMPLETED: [],
  FAILED: [],
  CANCELLED: [],
} as const;

export const TASK_TERMINAL_STATES: readonly TaskStatus[] = ["COMPLETED", "FAILED", "CANCELLED"];

/** Moves only the current assignee may make (protocol.md §6.2). */
export const TASK_OWNER_MOVES: readonly TaskStatus[] = [
  "IN_PROGRESS",
  "BLOCKED",
  "REVIEW",
  "COMPLETED",
  "FAILED",
];

/** Moves only the operator may make (cancel, and review sign-off). */
export const TASK_OPERATOR_MOVES: readonly TaskStatus[] = ["CANCELLED", "COMPLETED", "FAILED"];

/** The recorded partial-completion policy (deliverable A). */
export const TASK_ON_AGENT_LOST_POLICY = "BLOCKED" as const;

/**
 * Phase 4 has no project registry yet (`projects` is a schema.md entity with no
 * surface in v1's phase 4). Tasks default to one reserved project id so the
 * required `project_id` field is never null and grouping stays stable; an
 * operator may pass an explicit `project_id`.
 */
export const DEFAULT_PROJECT_ID = "prj_00000000000000000000000000";

export function isTaskTransitionAllowed(from: TaskStatus, to: TaskStatus): boolean {
  return TASK_TRANSITIONS[from].includes(to);
}

export function isTaskTerminal(status: TaskStatus): boolean {
  return TASK_TERMINAL_STATES.includes(status);
}

export function isTaskOwnerMove(to: TaskStatus): boolean {
  return TASK_OWNER_MOVES.includes(to);
}

export function isTaskOperatorMove(to: TaskStatus): boolean {
  return TASK_OPERATOR_MOVES.includes(to);
}
