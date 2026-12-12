/**
 * Communication modes, delivery states and acknowledgement payloads
 * (protocol.md §5, §7; schema.md §3.6–3.7).
 *
 * Phase 2 owns direct messaging first. The mode is derived from the
 * `recipient_agent_id` form exactly as protocol.md §5 specifies, so no second
 * target field is introduced and the fourteen-field envelope core is untouched.
 * These helpers are pure: the daemon, the client and the suites all classify a
 * recipient the same way.
 */
import { DAEMON_AGENT_ID, LIMITS, OPERATOR_AGENT_ID } from "./constants.js";
import type { Envelope } from "./envelope.js";
import { AGENT_ID_RE, ID_PATTERNS } from "./ids.js";

/** Channel kinds (protocol.md §5). DIRECT is the phase-2 priority. */
export const CHANNEL_KINDS = ["DIRECT", "TEAM", "TASK", "BROADCAST", "SUPERVISOR"] as const;
export type ChannelKind = (typeof CHANNEL_KINDS)[number];

/** Protocol acknowledgement statuses (protocol.md §4.2). */
export const ACK_STATUSES = ["RECEIVED", "ACCEPTED", "REJECTED"] as const;
export type AckStatus = (typeof ACK_STATUSES)[number];

/** `ACKNOWLEDGEMENT` payload (protocol.md §4.2), the wire form of an ack. */
export interface AcknowledgementPayload {
  /** The `msg_` id being acknowledged. */
  acknowledges: string;
  status: AckStatus;
  code?: string;
  note?: string;
}

/** Conversation kinds (schema.md §3.7). */
export const CONVERSATION_KINDS = ["TEAM_CHANNEL", "TASK_CHANNEL", "DIRECT_THREAD"] as const;
export type ConversationKind = (typeof CONVERSATION_KINDS)[number];

/** Message types that require an ACKNOWLEDGEMENT even without the flag (protocol.md §7). */
export const ACK_REQUIRED_MESSAGE_TYPES: ReadonlySet<string> = new Set([
  "TASK_ASSIGNED",
  "TASK_STARTED",
  "TASK_COMPLETED",
  "TASK_FAILED",
  "HANDOFF",
  "DECISION",
  "LOCK",
]);

/** Default TTLs by type, in milliseconds (protocol.md §7). */
const DEFAULT_TTL_MS: Record<string, number> = {
  PRESENCE: 60_000,
  MESSAGE: 3_600_000,
  REQUEST: 3_600_000,
  QUESTION: 3_600_000,
  RESPONSE: 3_600_000,
  ACKNOWLEDGEMENT: 3_600_000,
  REPORT: 4 * 3_600_000,
  RESOURCE_REQUEST: 300_000,
  RESOURCE_GRANTED: 300_000,
  RESOURCE_RELEASED: 300_000,
  LOCK: 300_000,
  UNLOCK: 300_000,
  CONFLICT: 300_000,
  TASK_ASSIGNED: 86_400_000,
  TASK_STARTED: 86_400_000,
  TASK_COMPLETED: 86_400_000,
  TASK_FAILED: 86_400_000,
  HANDOFF: 60_000,
  DECISION: 7 * 86_400_000,
  ALERT: 3_600_000,
  CANCEL: 86_400_000,
};

export interface RecipientClassification {
  kind: ChannelKind;
  /** TEAM channel id (`ch_...`), null for every other mode. */
  channel_id: string | null;
  /** TASK channel id (`task_...`), null for every other mode. */
  task_id: string | null;
  /** BROADCAST workspace id (`ws_...`), null for every other mode. */
  workspace_id: string | null;
  /** Daemon/operator sentinels are addressed but never delivered to an inbox. */
  reserved: boolean;
}

const TEAM_RECIPIENT_RE = /^team:(ch_[0-9A-HJKMNP-TV-Z]{26})$/;
const TASK_RECIPIENT_RE = /^task:(task_[0-9A-HJKMNP-TV-Z]{26})$/;
const BROADCAST_RECIPIENT_RE = /^workspace:(ws_[0-9A-HJKMNP-TV-Z]{26})$/;

/**
 * Classify a validated `recipient_agent_id`. Returns null for a form the
 * envelope validator should already have refused; callers treat null as
 * `invalid_envelope` rather than guessing a mode.
 */
export function classifyRecipient(recipient: string): RecipientClassification | null {
  const direct = AGENT_ID_RE.test(recipient) || ID_PATTERNS.agt_.test(recipient);
  if (direct) {
    return {
      kind: "DIRECT",
      channel_id: null,
      task_id: null,
      workspace_id: null,
      reserved: recipient === DAEMON_AGENT_ID || recipient === OPERATOR_AGENT_ID,
    };
  }
  const team = TEAM_RECIPIENT_RE.exec(recipient);
  if (team) {
    return { kind: "TEAM", channel_id: team[1], task_id: null, workspace_id: null, reserved: false };
  }
  const task = TASK_RECIPIENT_RE.exec(recipient);
  if (task) {
    return { kind: "TASK", channel_id: null, task_id: task[1], workspace_id: null, reserved: false };
  }
  const broadcast = BROADCAST_RECIPIENT_RE.exec(recipient);
  if (broadcast) {
    return {
      kind: "BROADCAST",
      channel_id: null,
      task_id: null,
      workspace_id: broadcast[1],
      reserved: false,
    };
  }
  if (recipient === "supervisor") {
    return { kind: "SUPERVISOR", channel_id: null, task_id: null, workspace_id: null, reserved: false };
  }
  return null;
}

/**
 * The ordering scope key. Ordering is guaranteed only inside one
 * `(workspace_id, channel_id)` or one `task_id` (protocol.md §7); a direct
 * message has neither, so its scope is the two-party thread. No global order is
 * implied anywhere.
 */
export function scopeKeyFor(
  kind: ChannelKind,
  input: {
    channel_id?: string | null;
    task_id?: string | null;
    sender_agent_id?: string;
    recipient_agent_id?: string;
  },
): string {
  switch (kind) {
    case "TEAM":
      return `channel:${input.channel_id ?? "unknown"}`;
    case "TASK":
      return `task:${input.task_id ?? "unknown"}`;
    case "BROADCAST":
      return "broadcast";
    case "SUPERVISOR":
      return "supervisor";
    case "DIRECT": {
      const pair = [input.sender_agent_id ?? "", input.recipient_agent_id ?? ""].sort();
      return `direct:${pair[0]}|${pair[1]}`;
    }
    default:
      return "unknown";
  }
}

/** Scope key from a stored envelope/record shape. */
export function scopeKeyOf(envelope: Pick<Envelope, "recipient_agent_id" | "channel_id" | "task_id" | "sender_agent_id">): string {
  const classification = classifyRecipient(envelope.recipient_agent_id);
  const kind: ChannelKind = classification?.kind ?? "DIRECT";
  return scopeKeyFor(kind, envelope);
}

/**
 * `true` when the message must be acknowledged: either the sender asked, or the
 * type is in the frozen ack-required set. The stored flag is this effective
 * value, never the raw request, so retry logic reads one field.
 */
export function effectiveAckRequired(messageType: string, requested?: boolean | null): boolean {
  return requested === true || ACK_REQUIRED_MESSAGE_TYPES.has(messageType);
}

/** RFC 3339 (millisecond, Z) expiry for a message that carried none. */
export function defaultExpiryIso(messageType: string, receivedAtMs: number): string {
  const ttl = DEFAULT_TTL_MS[messageType] ?? 3_600_000;
  return new Date(receivedAtMs + ttl).toISOString();
}

export function isAckStatus(value: unknown): value is AckStatus {
  return typeof value === "string" && (ACK_STATUSES as readonly string[]).includes(value);
}

export function isChannelKind(value: unknown): value is ChannelKind {
  return typeof value === "string" && (CHANNEL_KINDS as readonly string[]).includes(value);
}

export function isTerminalDeliveryStatus(status: string): boolean {
  return status === "ACKED" || status === "EXPIRED" || status === "DEAD_LETTERED";
}

/** Broadcast rate limit (protocol.md §12), sourced from the shared limits table. */
export const BROADCAST_LIMIT_PER_MINUTE = LIMITS.broadcast_per_minute;
