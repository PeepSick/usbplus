/**
 * Frozen wire enums (protocol.md §4, schema.md §1).
 *
 * These values are the PRD spellings and are wire values. They may not be
 * renamed inside v1; adding a value requires a protocol version bump.
 */

export const PRESENCE_STATES = [
  "ONLINE",
  "IDLE",
  "WORKING",
  "WAITING",
  "BLOCKED",
  "DISCONNECTED",
  "ERROR",
  "STOPPED",
] as const;
export type PresenceState = (typeof PRESENCE_STATES)[number];

export const TASK_STATUSES = [
  "CREATED",
  "QUEUED",
  "ASSIGNED",
  "IN_PROGRESS",
  "BLOCKED",
  "REVIEW",
  "COMPLETED",
  "FAILED",
  "CANCELLED",
] as const;
export type TaskStatus = (typeof TASK_STATUSES)[number];

export const LOCK_MODES = ["SHARED", "EXCLUSIVE", "READ", "WRITE"] as const;
export type LockMode = (typeof LOCK_MODES)[number];

export const LOCK_STATUSES = [
  "REQUESTED",
  "GRANTED",
  "RENEWED",
  "QUEUED",
  "DENIED",
  "RELEASED",
  "EXPIRED",
  "REVOKED",
] as const;
export type LockStatus = (typeof LOCK_STATUSES)[number];

export const RESOURCE_TYPES = [
  "FILE",
  "DIRECTORY",
  "PORT",
  "PROCESS",
  "DATABASE",
  "GIT_BRANCH",
  "WORKTREE",
  "TEST_ENVIRONMENT",
  "BUILD_ENVIRONMENT",
  "CUSTOM_RESOURCE",
] as const;
export type ResourceType = (typeof RESOURCE_TYPES)[number];

export const TRUST_LEVELS = ["TRUSTED", "VERIFIED", "RESTRICTED", "UNTRUSTED"] as const;
export type TrustLevel = (typeof TRUST_LEVELS)[number];

export const CAPABILITY_STATUSES = ["SUPPORTED", "DEGRADED", "UNSUPPORTED"] as const;
export type CapabilityStatus = (typeof CAPABILITY_STATUSES)[number];

export const PRIORITIES = ["LOW", "NORMAL", "HIGH", "CRITICAL"] as const;
export type Priority = (typeof PRIORITIES)[number];

export const DELIVERY_STATUSES = [
  "PENDING",
  "DELIVERED",
  "ACKED",
  "EXPIRED",
  "DEAD_LETTERED",
] as const;
export type DeliveryStatus = (typeof DELIVERY_STATUSES)[number];

export const PRESENCE_ACTIONS = ["REGISTER", "HEARTBEAT", "UPDATE", "LEAVE"] as const;
export type PresenceAction = (typeof PRESENCE_ACTIONS)[number];

const trustOrder: Record<TrustLevel, number> = {
  TRUSTED: 3,
  VERIFIED: 2,
  RESTRICTED: 1,
  UNTRUSTED: 0,
};

/** True when `level` is at least `minimum` in the TRUSTED > VERIFIED > RESTRICTED > UNTRUSTED order. */
export function trustAtLeast(level: TrustLevel, minimum: TrustLevel): boolean {
  return trustOrder[level] >= trustOrder[minimum];
}
