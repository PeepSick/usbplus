/**
 * Client-side projection of `usb-mesh-state/v1` for the Messenger screen.
 *
 * Everything here is derived from fields the daemon actually recorded. There is
 * no fixture, no placeholder agent and no synthesized message: a message row is
 * an envelope the log stored, and an agent label is either its registered
 * `display_name`/`adapter_id` or an explicit "unknown agent" plus a fingerprint
 * prefix. Nothing invents a name, a channel that the record does not name, or a
 * count the snapshot did not carry.
 */

export const STATE_SCHEMA = "usb-mesh-state/v1";

export interface MeshAgentRecord {
  agent_id?: string;
  display_name?: string;
  fingerprint?: string;
  adapter_id?: string | null;
  trust_level?: string;
  presence_state?: string;
  last_heartbeat_at?: string | null;
}

export interface MeshAckRecord {
  status: string | null;
  acked_at: string | null;
}

export interface MeshMessageRecord {
  message_id: string;
  message_type: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  timestamp: string;
  received_at?: string;
  delivery_status?: string;
  log_seq?: number;
  channel_kind?: string;
  channel_id?: string | null;
  task_id?: string | null;
  acknowledgement_required?: boolean;
  /** Present only when the stored record carries the envelope body. */
  text: string | null;
  signed: boolean;
  acks: Record<string, MeshAckRecord>;
}

export interface MeshCounts {
  events: number | null;
  agents: number | null;
  sessions_active: number | null;
  messages: number | null;
}

export interface MeshStateSnapshot {
  workspace_id: string;
  cursor: string;
  seq: number;
  agents: Record<string, MeshAgentRecord>;
  messages: Record<string, MeshMessageRecord>;
  counts: MeshCounts;
}

export type AgentTone = "agent" | "human" | "system" | "unknown";

export interface AgentLabel {
  id: string;
  label: string;
  /** Short, middle-truncated identifier safe to render in dense rows. */
  short: string;
  adapter: string | null;
  tone: AgentTone;
  known: boolean;
}

export type ChannelKind =
  | "DIRECT"
  | "TEAM"
  | "TASK"
  | "SUPERVISOR"
  | "BROADCAST"
  | "OTHER";

export const CHANNEL_ORDER: readonly ChannelKind[] = [
  "DIRECT",
  "TEAM",
  "TASK",
  "SUPERVISOR",
  "BROADCAST",
  "OTHER",
];

export interface Conversation {
  key: string;
  kind: ChannelKind;
  title: string;
  messages: MeshMessageRecord[];
  latestAt: string;
  count: number;
}

// Agent ids are RFC 4648 base32 (A-Z2-7) over the key fingerprint — not the
// Crockford alphabet used by `ws_`/`msg_` ULIDs (protocol/ids.ts).
const AGENT_ID_RE = /^usb-mesh:(?:daemon|operator|[A-Z2-7]{52})$/;
const AGENT_ALIAS_RE = /^agt_[0-9A-HJKMNP-TV-Z]{26}$/;
const RESERVED_AGENTS = new Set(["usb-mesh:daemon", "usb-mesh:operator", "supervisor"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function asCount(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.trunc(value)
    : null;
}

/** Parse the state payload defensively; a shape we do not read is `null`, never guessed. */
export function parseMeshState(value: unknown): MeshStateSnapshot | null {
  if (!isRecord(value) || value.schema !== STATE_SCHEMA) return null;
  const workspaceId = asString(value.workspace_id);
  const cursor = asString(value.cursor);
  if (workspaceId === null || cursor === null) return null;

  const rawAgents = isRecord(value.agents) ? value.agents : null;
  const rawMessages = isRecord(value.messages) ? value.messages : null;
  if (rawAgents === null || rawMessages === null) return null;

  const agents: Record<string, MeshAgentRecord> = {};
  for (const [id, record] of Object.entries(rawAgents)) {
    if (!isRecord(record)) continue;
    agents[id] = {
      agent_id: asString(record.agent_id) ?? id,
      display_name: asString(record.display_name) ?? undefined,
      fingerprint: asString(record.fingerprint) ?? undefined,
      adapter_id: asString(record.adapter_id),
      trust_level: asString(record.trust_level) ?? undefined,
      presence_state: asString(record.presence_state) ?? undefined,
      last_heartbeat_at: asString(record.last_heartbeat_at),
    };
  }

  const messages: Record<string, MeshMessageRecord> = {};
  for (const [id, record] of Object.entries(rawMessages)) {
    if (!isRecord(record)) continue;
    const messageId = asString(record.message_id) ?? id;
    const messageType = asString(record.message_type);
    const sender = asString(record.sender_agent_id);
    const recipient = asString(record.recipient_agent_id);
    const timestamp = asString(record.timestamp);
    if (messageType === null || sender === null || recipient === null || timestamp === null) {
      continue;
    }

    const envelope = isRecord(record.envelope) ? record.envelope : null;
    const payload = envelope !== null && isRecord(envelope.payload) ? envelope.payload : null;
    const text = payload !== null && typeof payload.text === "string" ? payload.text : null;

    const acks: Record<string, MeshAckRecord> = {};
    if (isRecord(record.acks)) {
      for (const [agent, ack] of Object.entries(record.acks)) {
        if (!isRecord(ack)) continue;
        acks[agent] = {
          status: asString(ack.status),
          acked_at: asString(ack.acked_at),
        };
      }
    }

    messages[messageId] = {
      message_id: messageId,
      message_type: messageType,
      sender_agent_id: sender,
      recipient_agent_id: recipient,
      timestamp,
      received_at: asString(record.received_at) ?? undefined,
      delivery_status: asString(record.delivery_status) ?? undefined,
      log_seq: typeof record.log_seq === "number" ? record.log_seq : undefined,
      channel_kind: asString(record.channel_kind) ?? undefined,
      channel_id: asString(record.channel_id),
      task_id: asString(record.task_id),
      acknowledgement_required: record.acknowledgement_required === true,
      text,
      signed: envelope !== null && isRecord(envelope.signature),
      acks,
    };
  }

  const countsRaw = isRecord(value.counts) ? value.counts : {};
  return {
    workspace_id: workspaceId,
    cursor,
    seq: typeof value.seq === "number" && Number.isFinite(value.seq) ? value.seq : 0,
    agents,
    messages,
    counts: {
      events: asCount(countsRaw.events),
      agents: asCount(countsRaw.agents),
      sessions_active: asCount(countsRaw.sessions_active),
      messages: asCount(countsRaw.messages),
    },
  };
}

/** `usb-mesh:<base32>` → `usb-mesh:abcdefgh…`; other ids are only trimmed. */
export function shortId(id: string): string {
  if (id.startsWith("usb-mesh:")) {
    const suffix = id.slice("usb-mesh:".length);
    return `usb-mesh:${suffix.slice(0, 8)}…`;
  }
  return id.length > 22 ? `${id.slice(0, 22)}…` : id;
}

/**
 * A display label grounded in the workspace keyring. Registered agents use the
 * `display_name` they registered; unknown ids render as "Unknown agent" with
 * their id prefix, and no plausible name is ever fabricated for them.
 */
export function agentLabel(id: string, agents: Record<string, MeshAgentRecord>): AgentLabel {
  if (id === "usb-mesh:daemon") {
    return {
      id,
      label: "Daemon",
      short: "usb-mesh:daemon",
      adapter: null,
      tone: "system",
      known: true,
    };
  }
  if (id === "usb-mesh:operator") {
    return {
      id,
      label: "Operator",
      short: "operator",
      adapter: null,
      tone: "human",
      known: true,
    };
  }
  if (id === "supervisor") {
    return {
      id,
      label: "Supervisor",
      short: "supervisor",
      adapter: null,
      tone: "human",
      known: true,
    };
  }

  const record = agents[id];
  const adapter = record?.adapter_id ?? null;
  if (record) {
    const displayName = record.display_name?.trim();
    const fingerprintPrefix = record.fingerprint?.slice(0, 12);
    return {
      id,
      label: displayName && displayName.length > 0 ? displayName : "Unnamed agent",
      short: fingerprintPrefix ? `${fingerprintPrefix}…` : shortId(id),
      adapter,
      tone: "agent",
      known: true,
    };
  }

  const suffix = id.startsWith("usb-mesh:") ? id.slice("usb-mesh:".length) : id;
  return {
    id,
    label: "Unknown agent",
    short: `${suffix.slice(0, 8)}…`,
    adapter,
    tone: "unknown",
    known: false,
  };
}

function sortValue(message: MeshMessageRecord): number {
  if (typeof message.log_seq === "number") return message.log_seq;
  const received = message.received_at ? Date.parse(message.received_at) : Number.NaN;
  if (Number.isFinite(received)) return received;
  const sent = Date.parse(message.timestamp);
  return Number.isFinite(sent) ? sent : 0;
}

/**
 * Resolve the conversation a stored envelope belongs to. Only fields the record
 * carries are used: an explicit `channel_id`, an addressed `task_id`, a
 * reserved supervisor endpoint, a workspace broadcast recipient, or a concrete
 * agent pair (DIRECT). A record that names none of them stays in OTHER.
 */
function channelFor(
  message: MeshMessageRecord,
  agents: Record<string, MeshAgentRecord>,
): { key: string; kind: ChannelKind; title: string } {
  const sender = message.sender_agent_id;
  const recipient = message.recipient_agent_id;

  if (message.channel_kind === "TEAM") {
    const channelId = message.channel_id ?? (recipient.startsWith("team:") ? recipient.slice(5) : null);
    return {
      key: channelId ? `team:${channelId}` : `team:${recipient}`,
      kind: "TEAM",
      title: channelId ? `Team channel ${shortId(channelId)}` : "Team channel",
    };
  }
  if (message.channel_id) {
    return {
      key: `team:${message.channel_id}`,
      kind: "TEAM",
      title: `Team channel ${shortId(message.channel_id)}`,
    };
  }
  if (message.channel_kind === "TASK") {
    const taskId = message.task_id ?? (recipient.startsWith("task:") ? recipient.slice(5) : null);
    return {
      key: taskId ? `task:${taskId}` : `task:${recipient}`,
      kind: "TASK",
      title: taskId ? `Task ${shortId(taskId)}` : "Task channel",
    };
  }
  if (message.channel_kind === "SUPERVISOR") {
    return { key: "supervisor", kind: "SUPERVISOR", title: "Supervisor" };
  }
  if (message.channel_kind === "BROADCAST") {
    return {
      key: `broadcast:${recipient}`,
      kind: "BROADCAST",
      title: recipient.startsWith("workspace:")
        ? `Workspace broadcast ${shortId(recipient.slice("workspace:".length))}`
        : "Workspace broadcast",
    };
  }
  if (
    (AGENT_ID_RE.test(sender) || AGENT_ALIAS_RE.test(sender)) &&
    (AGENT_ID_RE.test(recipient) || AGENT_ALIAS_RE.test(recipient)) &&
    !RESERVED_AGENTS.has(sender) &&
    !RESERVED_AGENTS.has(recipient)
  ) {
    const [left, right] = [sender, recipient].sort();
    return {
      key: `direct:${left}|${right}`,
      kind: "DIRECT",
      title: `${agentLabel(left, agents).label} ↔ ${agentLabel(right, agents).label}`,
    };
  }
  if (recipient.startsWith("team:")) {
    return {
      key: recipient,
      kind: "TEAM",
      title: `Team channel ${shortId(recipient.slice(5))}`,
    };
  }
  if (message.task_id || recipient.startsWith("task:")) {
    const taskId = message.task_id ?? recipient.slice(5);
    return { key: `task:${taskId}`, kind: "TASK", title: `Task ${shortId(taskId)}` };
  }
  if (
    recipient === "supervisor" ||
    sender === "supervisor" ||
    sender === "usb-mesh:operator" ||
    recipient === "usb-mesh:operator"
  ) {
    return { key: "supervisor", kind: "SUPERVISOR", title: "Supervisor" };
  }
  if (recipient.startsWith("workspace:")) {
    return {
      key: recipient,
      kind: "BROADCAST",
      title: `Workspace broadcast ${shortId(recipient.slice("workspace:".length))}`,
    };
  }
  return {
    key: `other:${sender}→${recipient}`,
    kind: "OTHER",
    title: `${agentLabel(sender, agents).label} → ${agentLabel(recipient, agents).label}`,
  };
}

/** Newest-first conversations: DIRECT first, then by kind, then by latest envelope. */
export function buildConversations(
  messages: Record<string, MeshMessageRecord>,
  agents: Record<string, MeshAgentRecord>,
): Conversation[] {
  const groups = new Map<string, Conversation>();
  for (const message of Object.values(messages)) {
    const channel = channelFor(message, agents);
    const existing = groups.get(channel.key);
    if (existing) {
      existing.messages.push(message);
      existing.count += 1;
      continue;
    }
    groups.set(channel.key, {
      key: channel.key,
      kind: channel.kind,
      title: channel.title,
      messages: [message],
      latestAt: message.received_at ?? message.timestamp,
      count: 1,
    });
  }

  for (const group of groups.values()) {
    group.messages.sort((a, b) => sortValue(b) - sortValue(a));
    const newest = group.messages[0];
    group.latestAt = newest.received_at ?? newest.timestamp;
  }

  return [...groups.values()].sort((a, b) => {
    const kindDelta = CHANNEL_ORDER.indexOf(a.kind) - CHANNEL_ORDER.indexOf(b.kind);
    if (kindDelta !== 0) return kindDelta;
    const timeDelta = Date.parse(b.latestAt) - Date.parse(a.latestAt);
    if (Number.isFinite(timeDelta) && timeDelta !== 0) return timeDelta;
    return a.title.localeCompare(b.title);
  });
}

/** Number of message ids present in `next` that `base` did not hold. */
export function countNewMessages(base: MeshStateSnapshot, next: MeshStateSnapshot): number {
  let count = 0;
  for (const id of Object.keys(next.messages)) {
    if (!(id in base.messages)) count += 1;
  }
  return count;
}

export type MessageGroup =
  | "messaging"
  | "tasks"
  | "resources"
  | "decisions"
  | "alerts"
  | "presence"
  | "other";

const MESSAGE_GROUP_BY_TYPE: Record<string, MessageGroup> = {
  PRESENCE: "presence",
  MESSAGE: "messaging",
  REQUEST: "messaging",
  QUESTION: "messaging",
  RESPONSE: "messaging",
  ACKNOWLEDGEMENT: "messaging",
  REPORT: "messaging",
  RESOURCE_REQUEST: "resources",
  RESOURCE_GRANTED: "resources",
  RESOURCE_RELEASED: "resources",
  LOCK: "resources",
  UNLOCK: "resources",
  CONFLICT: "resources",
  TASK_ASSIGNED: "tasks",
  TASK_STARTED: "tasks",
  TASK_COMPLETED: "tasks",
  TASK_FAILED: "tasks",
  HANDOFF: "tasks",
  DECISION: "decisions",
  ALERT: "alerts",
  CANCEL: "alerts",
};

export function messageGroup(messageType: string): MessageGroup {
  return MESSAGE_GROUP_BY_TYPE[messageType] ?? "other";
}

export interface AckSummary {
  total: number;
  statuses: string[];
  required: boolean;
  latestAt: string | null;
}

/**
 * What the record itself says about acknowledgements. `acks` is keyed by
 * recipient agent id in the runtime store; an untouched set is empty and the
 * screen must not claim an acknowledgement that was never recorded.
 */
export function ackSummary(message: MeshMessageRecord): AckSummary {
  const entries = Object.values(message.acks);
  const statuses = entries
    .map((ack) => ack.status)
    .filter((status): status is string => status !== null);
  const timestamps = entries
    .map((ack) => ack.acked_at)
    .filter((value): value is string => value !== null);
  timestamps.sort();
  return {
    total: entries.length,
    statuses: [...new Set(statuses)],
    required: message.acknowledgement_required === true,
    latestAt: timestamps.length > 0 ? timestamps[timestamps.length - 1] : null,
  };
}

/** Local `HH:mm:ss`, the runtime feed's timestamp format (ui.md §3.3). */
export function formatClock(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return "unknown";
  const date = typeof value === "number" ? new Date(value) : new Date(value);
  if (Number.isNaN(date.getTime())) return "unknown";
  try {
    return date.toLocaleTimeString(undefined, {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "unknown";
  }
}

export function formatRelative(ms: number | null, now: number): string {
  if (ms === null) return "unknown";
  const delta = Math.max(0, Math.round((now - ms) / 1000));
  if (delta < 1) return "just now";
  if (delta < 60) return `${delta}s ago`;
  const minutes = Math.floor(delta / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ago`;
}

export function formatCount(value: number | null): string {
  return value === null ? "unknown" : String(value);
}
