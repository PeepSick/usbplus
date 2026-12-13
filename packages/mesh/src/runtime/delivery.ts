/**
 * Delivery layer (protocol.md §7, design-brief D7).
 *
 * The runtime owns delivery state. This module holds the policy and the pure
 * predicates the daemon applies; it deliberately owns no socket and no timer so
 * the rules can be tested without a daemon.
 *
 * Guarantees implemented in phase 2:
 *  - at-least-once delivery, never "exactly once";
 *  - `message_id` is the idempotency key (the store dedupes on it);
 *  - ordering only inside one ordering scope (workspace+channel or task);
 *  - acknowledgement with retry/backoff and dead-lettering after N attempts;
 *  - expiry is decided by the daemon's clock, never by the client's claim.
 */
import type { ChannelRecord, MessageRecord } from "../store/types.js";
import { isTerminalDeliveryStatus } from "../protocol/messages.js";
import { HeartbeatScheduler } from "./heartbeat.js";

/** Protocol default: attempt 2 at 10 s, 3 at 30 s, 4 at 90 s, 5 at 5 min, 6 at 15 min. */
export const DEFAULT_RETRY_DELAYS_MS: readonly number[] = [10_000, 30_000, 90_000, 300_000, 900_000];
export const DEFAULT_MAX_ATTEMPTS = 6;
export const DEFAULT_SWEEP_MS = 1_000;

export interface DeliveryPolicy {
  /** Total attempts before the message is dead-lettered (protocol default 6). */
  maxAttempts: number;
  /** Delay before attempt N+1; the last entry is reused when the list is short. */
  retryDelaysMs: readonly number[];
  /** How often the daemon scans for due retries and expired messages. */
  sweepMs: number;
}

export function resolveDeliveryPolicy(partial: Partial<DeliveryPolicy> = {}): DeliveryPolicy {
  const maxAttempts = Math.max(1, Math.floor(partial.maxAttempts ?? DEFAULT_MAX_ATTEMPTS));
  const supplied = Array.isArray(partial.retryDelaysMs) && partial.retryDelaysMs.length > 0
    ? partial.retryDelaysMs
    : DEFAULT_RETRY_DELAYS_MS;
  const retryDelaysMs = supplied
    .filter((delay) => typeof delay === "number" && Number.isFinite(delay) && delay >= 0)
    .map((delay) => Math.floor(delay));
  return {
    maxAttempts,
    retryDelaysMs: retryDelaysMs.length > 0 ? retryDelaysMs : DEFAULT_RETRY_DELAYS_MS,
    sweepMs: Math.max(10, Math.floor(partial.sweepMs ?? DEFAULT_SWEEP_MS)),
  };
}

/** Delay before the next attempt after `attempts` attempts have been made. */
export function retryDelayMs(policy: DeliveryPolicy, attempts: number): number {
  const index = Math.max(0, Math.min(policy.retryDelaysMs.length - 1, attempts - 1));
  return policy.retryDelaysMs[index];
}

/** When the next attempt is due for a message that has just been attempted. */
export function nextAttemptAtIso(policy: DeliveryPolicy, attempts: number, nowMs: number): string {
  return new Date(nowMs + retryDelayMs(policy, attempts)).toISOString();
}

export function deliveryScheduler(policy: DeliveryPolicy, tick: () => void): HeartbeatScheduler {
  return new HeartbeatScheduler(policy.sweepMs, tick);
}

/**
 * Visible in history for this agent: own direct threads, own channels, task,
 * broadcast and supervisor scopes they participate in. A different agent never
 * sees a direct thread it is not part of (phase-2 recipient isolation).
 */
export function isVisibleTo(
  record: Pick<MessageRecord, "channel_kind" | "channel_id" | "sender_agent_id" | "recipient_agent_id" | "delivery_status" | "acks">,
  agentId: string,
  channels: Record<string, ChannelRecord>,
): boolean {
  switch (record.channel_kind) {
    case "DIRECT":
      return record.sender_agent_id === agentId || record.recipient_agent_id === agentId;
    case "TEAM": {
      const channel = record.channel_id === null ? undefined : channels[record.channel_id];
      return channel !== undefined && channel.members.includes(agentId);
    }
    case "TASK":
      // Task channels are workspace scopes until the task registry lands in
      // phase 4; the ordering scope is already per task.
      return true;
    case "BROADCAST":
      return true;
    case "SUPERVISOR":
      return record.sender_agent_id === agentId
        || record.recipient_agent_id === agentId
        || record.recipient_agent_id === "supervisor";
    default:
      return false;
  }
}

/**
 * Addressed to this agent's inbox. Own messages are excluded (a sender does not
 * receive its own direct message), and the `supervisor` sentinel is the operator
 * inbox, not an agent inbox.
 */
export function isInboxItem(
  record: Pick<MessageRecord, "channel_kind" | "channel_id" | "sender_agent_id" | "recipient_agent_id" | "delivery_status" | "acks">,
  agentId: string,
  channels: Record<string, ChannelRecord>,
): boolean {
  if (record.sender_agent_id === agentId) return false;
  switch (record.channel_kind) {
    case "DIRECT":
      return record.recipient_agent_id === agentId;
    case "TEAM": {
      const channel = record.channel_id === null ? undefined : channels[record.channel_id];
      return channel !== undefined && channel.members.includes(agentId);
    }
    case "TASK":
      return true;
    case "BROADCAST":
      return true;
    case "SUPERVISOR":
      return record.recipient_agent_id === agentId;
    default:
      return false;
  }
}

/** Awaiting acknowledgement (inbox, not history): PENDING or DELIVERED. */
export function isAwaitingAck(record: MessageRecord): boolean {
  return !isTerminalDeliveryStatus(record.delivery_status)
    && (record.delivery_status === "PENDING" || record.delivery_status === "DELIVERED");
}

/**
 * The protocol acknowledgement may only come from a participant of the target
 * scope (protocol.md §12): the direct recipient, a member of the TEAM channel,
 * or a participant of the workspace/task/supervisor scope.
 */
export function canAcknowledge(
  record: Pick<MessageRecord, "channel_kind" | "channel_id" | "sender_agent_id" | "recipient_agent_id">,
  agentId: string,
  channels: Record<string, ChannelRecord>,
): boolean {
  // A sender never acknowledges its own message; an acknowledgement is the
  // recipient's statement.
  if (record.sender_agent_id === agentId) return false;
  switch (record.channel_kind) {
    case "DIRECT":
      return record.recipient_agent_id === agentId;
    case "TEAM": {
      const channel = record.channel_id === null ? undefined : channels[record.channel_id];
      return channel !== undefined && channel.members.includes(agentId);
    }
    case "TASK":
    case "BROADCAST":
    case "SUPERVISOR":
      return true;
    default:
      return false;
  }
}

/** How many messages this agent still has to acknowledge. */
export function pendingCount(
  messages: MessageRecord[],
  agentId: string,
  channels: Record<string, ChannelRecord>,
): number {
  return messages.filter(
    (record) => isAwaitingAck(record) && isInboxItem(record, agentId, channels),
  ).length;
}
