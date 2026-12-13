/**
 * Client-side projection of `usb-mesh-state/v1` for the Command Center screens.
 *
 * Every value here comes from a field the daemon actually recorded. There is no
 * fixture, no placeholder agent, no synthesized event and no default count: an
 * unknown value is `null` and renders as "unknown" (ui.md §5). The module is
 * pure so both the server-rendered first paint and the browser can use it, and
 * so the offline test suite can exercise the projections without a browser.
 */

export const STATE_SCHEMA = "usb-mesh-state/v1";

export const TRUST_ORDER = ["UNTRUSTED", "RESTRICTED", "VERIFIED", "TRUSTED"] as const;
export type TrustLevel = (typeof TRUST_ORDER)[number];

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

export const RESOURCE_KINDS = [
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

const PRESENCE_ORDER = [
  "ONLINE",
  "WORKING",
  "WAITING",
  "IDLE",
  "BLOCKED",
  "ERROR",
  "DISCONNECTED",
  "STOPPED",
] as const;

export type MeshProblemState = "offline" | "empty" | "authority_missing" | "error";

export interface MeshProblem {
  state: MeshProblemState;
  error: string;
  message: string;
  request_id: string;
}

export interface MeshCounts {
  events: number | null;
  agents: number | null;
  sessions_active: number | null;
  messages: number | null;
  resources: number | null;
  locks_active: number | null;
  conflicts_open: number | null;
  tasks: number | null;
  tasks_open: number | null;
  decisions: number | null;
  councils: number | null;
  transfers: number | null;
  deadletters: number | null;
}

export interface MeshCapability {
  name: string;
  status: "SUPPORTED" | "DEGRADED" | "UNSUPPORTED" | string;
  reason: string | null;
}

export interface MeshAgentRecord {
  agent_id: string;
  display_name: string | null;
  fingerprint: string | null;
  key_id: string | null;
  adapter_id: string | null;
  trust_level: TrustLevel | null;
  presence_state: string | null;
  last_heartbeat_at: string | null;
  capabilities: MeshCapability[];
}

export interface MeshMessageRecord {
  message_id: string;
  message_type: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  timestamp: string;
  received_at: string | null;
  log_seq: number | null;
  channel_kind: string | null;
  channel_id: string | null;
  task_id: string | null;
  delivery_status: string | null;
  acknowledgement_required: boolean;
  text: string | null;
}

export interface MeshResourceRecord {
  resource_id: string;
  resource_type: string | null;
  locator: string | null;
  registered_by: string | null;
  task_id: string | null;
  created_at: string | null;
  last_seen_at: string | null;
}

export interface MeshLockRecord {
  lock_id: string;
  resource_id: string;
  resource_type: string | null;
  owner_agent_id: string;
  task_id: string | null;
  lock_mode: string | null;
  lock_reason: string | null;
  fence: number | null;
  acquired_at: string | null;
  renewed_at: string | null;
  expires_at: string | null;
  lease_duration_ms: number | null;
  status: string | null;
  released_at: string | null;
  release_reason: string | null;
}

export interface MeshConflictHolder {
  agent_id: string;
  lock_id: string;
  lock_mode: string | null;
  expires_at: string | null;
}

export interface MeshConflictRecord {
  conflict_id: string;
  resource_id: string;
  resource_type: string | null;
  requester_agent_id: string;
  requested_mode: string | null;
  holders: MeshConflictHolder[];
  conflict_kind: string | null;
  status: string | null;
  resolution: string | null;
  created_at: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
}

export interface MeshTaskRecord {
  task_id: string;
  title: string;
  description: string | null;
  status: string;
  assigned_agent: string | null;
  priority: string | null;
  dependencies: string[];
  required_capabilities: string[];
  resources: string[];
  created_by: string | null;
  created_at: string | null;
  updated_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  blocking_reason: string | null;
  on_agent_lost: string | null;
  agent_lost: boolean;
  version: number | null;
  result: { summary: string | null; detail: string | null } | null;
}

export interface MeshDecisionVote {
  agent_id: string;
  vote: string;
  statement: string | null;
  voted_at: string | null;
  version: number | null;
}

export interface MeshDecisionObjection {
  agent_id: string;
  statement: string;
  at: string | null;
  version: number | null;
  inherited: boolean;
}

export interface MeshDecisionVersion {
  decision_id: string;
  version: number;
  title: string;
  statement: string;
  proposal: string | null;
  owner: string | null;
  status: string;
  council_id: string | null;
  task_id: string | null;
  created_by: string | null;
  created_at: string | null;
  updated_at: string | null;
  supersedes: string | null;
  superseded_by: string | null;
  passed: boolean;
  quorum: number | null;
  threshold: string | null;
  member_count: number | null;
  votes: MeshDecisionVote[];
  acks: string[];
  objections: MeshDecisionObjection[];
  minority_opinions: MeshDecisionObjection[];
  authority: {
    record_only: boolean;
    grants_trust: boolean;
    grants_resources: boolean;
    overrides_operator: boolean;
    executes_action: boolean;
  } | null;
}

export interface MeshCouncilRecord {
  council_id: string;
  name: string;
  members: string[];
  threshold: string | null;
  quorum: number | null;
  created_by: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface MeshTransferRecord {
  transfer_id: string;
  sender_agent_id: string | null;
  recipient_agent_ids: string[];
  original_name: string | null;
  size_bytes: number | null;
  created_at: string | null;
  accepted_at: string | null;
  accepted_by: string | null;
}

export interface MeshDaemonInfo {
  status: "online";
  version: string;
  bind: string;
  pid: number;
  started_at: string;
  uptime_ms: number;
  workspace_id: string;
}

export interface MeshAuditSummary {
  ok: boolean;
  entries: number;
  last_hash: string;
}

export interface MeshSnapshot {
  workspace_id: string;
  cursor: string;
  seq: number | null;
  agents: Record<string, MeshAgentRecord>;
  messages: Record<string, MeshMessageRecord>;
  resources: Record<string, MeshResourceRecord>;
  locks: Record<string, MeshLockRecord>;
  conflicts: Record<string, MeshConflictRecord>;
  tasks: Record<string, MeshTaskRecord>;
  decisions: Record<string, MeshDecisionVersion[]>;
  councils: Record<string, MeshCouncilRecord>;
  transfers: Record<string, MeshTransferRecord>;
  counts: MeshCounts;
  daemon: MeshDaemonInfo | null;
  audit: MeshAuditSummary | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function asCount(value: unknown): number | null {
  const n = asNumber(value);
  return n !== null && n >= 0 ? Math.trunc(n) : null;
}

function asBoolean(value: unknown): boolean {
  return value === true;
}

function parseCapabilities(value: unknown): MeshCapability[] {
  if (!Array.isArray(value)) return [];
  const capabilities: MeshCapability[] = [];
  for (const raw of value) {
    if (!isRecord(raw)) continue;
    const name = asString(raw.name);
    if (name === null) continue;
    capabilities.push({
      name,
      status: asString(raw.status) ?? "UNSUPPORTED",
      reason: asString(raw.reason),
    });
  }
  return capabilities;
}

function parseAgents(value: unknown): Record<string, MeshAgentRecord> {
  const out: Record<string, MeshAgentRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    const trust = asString(raw.trust_level);
    out[id] = {
      agent_id: asString(raw.agent_id) ?? id,
      display_name: asString(raw.display_name),
      fingerprint: asString(raw.fingerprint),
      key_id: asString(raw.key_id),
      adapter_id: asString(raw.adapter_id),
      trust_level:
        trust !== null && (TRUST_ORDER as readonly string[]).includes(trust)
          ? (trust as TrustLevel)
          : null,
      presence_state: asString(raw.presence_state),
      last_heartbeat_at: asString(raw.last_heartbeat_at),
      capabilities: parseCapabilities(raw.capabilities),
    };
  }
  return out;
}

function parseMessages(value: unknown): Record<string, MeshMessageRecord> {
  const out: Record<string, MeshMessageRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    const messageType = asString(raw.message_type);
    const sender = asString(raw.sender_agent_id);
    const recipient = asString(raw.recipient_agent_id);
    const timestamp = asString(raw.timestamp);
    if (messageType === null || sender === null || recipient === null || timestamp === null) {
      continue;
    }
    const envelope = isRecord(raw.envelope) ? raw.envelope : null;
    const payload = envelope !== null && isRecord(envelope.payload) ? envelope.payload : null;
    out[asString(raw.message_id) ?? id] = {
      message_id: asString(raw.message_id) ?? id,
      message_type: messageType,
      sender_agent_id: sender,
      recipient_agent_id: recipient,
      timestamp,
      received_at: asString(raw.received_at),
      log_seq: asNumber(raw.log_seq),
      channel_kind: asString(raw.channel_kind),
      channel_id: asString(raw.channel_id),
      task_id: asString(raw.task_id),
      delivery_status: asString(raw.delivery_status),
      acknowledgement_required: asBoolean(raw.acknowledgement_required),
      text: payload !== null && typeof payload.text === "string" ? payload.text : null,
    };
  }
  return out;
}

function parseResources(value: unknown): Record<string, MeshResourceRecord> {
  const out: Record<string, MeshResourceRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    out[id] = {
      resource_id: asString(raw.resource_id) ?? id,
      resource_type: asString(raw.resource_type),
      locator: asString(raw.locator),
      registered_by: asString(raw.registered_by),
      task_id: asString(raw.task_id),
      created_at: asString(raw.created_at),
      last_seen_at: asString(raw.last_seen_at),
    };
  }
  return out;
}

function parseLocks(value: unknown): Record<string, MeshLockRecord> {
  const out: Record<string, MeshLockRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    const resourceId = asString(raw.resource_id);
    const owner = asString(raw.owner_agent_id);
    if (resourceId === null || owner === null) continue;
    out[id] = {
      lock_id: asString(raw.lock_id) ?? id,
      resource_id: resourceId,
      resource_type: asString(raw.resource_type),
      owner_agent_id: owner,
      task_id: asString(raw.task_id),
      lock_mode: asString(raw.lock_mode),
      lock_reason: asString(raw.lock_reason),
      fence: asNumber(raw.fence),
      acquired_at: asString(raw.acquired_at),
      renewed_at: asString(raw.renewed_at),
      expires_at: asString(raw.expires_at),
      lease_duration_ms: asNumber(raw.lease_duration_ms),
      status: asString(raw.status),
      released_at: asString(raw.released_at),
      release_reason: asString(raw.release_reason),
    };
  }
  return out;
}

function parseConflictHolders(value: unknown): MeshConflictHolder[] {
  if (!Array.isArray(value)) return [];
  const holders: MeshConflictHolder[] = [];
  for (const raw of value) {
    if (!isRecord(raw)) continue;
    const agentId = asString(raw.agent_id);
    const lockId = asString(raw.lock_id);
    if (agentId === null || lockId === null) continue;
    holders.push({
      agent_id: agentId,
      lock_id: lockId,
      lock_mode: asString(raw.lock_mode),
      expires_at: asString(raw.expires_at),
    });
  }
  return holders;
}

function parseConflicts(value: unknown): Record<string, MeshConflictRecord> {
  const out: Record<string, MeshConflictRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    const resourceId = asString(raw.resource_id);
    const requester = asString(raw.requester_agent_id);
    if (resourceId === null || requester === null) continue;
    out[id] = {
      conflict_id: asString(raw.conflict_id) ?? id,
      resource_id: resourceId,
      resource_type: asString(raw.resource_type),
      requester_agent_id: requester,
      requested_mode: asString(raw.requested_mode),
      holders: parseConflictHolders(raw.holders),
      conflict_kind: asString(raw.conflict_kind),
      status: asString(raw.status),
      resolution: asString(raw.resolution),
      created_at: asString(raw.created_at),
      resolved_at: asString(raw.resolved_at),
      resolved_by: asString(raw.resolved_by),
    };
  }
  return out;
}

function parseResult(value: unknown): MeshTaskRecord["result"] {
  if (!isRecord(value)) return null;
  return {
    summary: asString(value.summary),
    detail: asString(value.detail),
  };
}

function parseTasks(value: unknown): Record<string, MeshTaskRecord> {
  const out: Record<string, MeshTaskRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    const status = asString(raw.status);
    if (status === null) continue;
    out[id] = {
      task_id: asString(raw.task_id) ?? id,
      title: asString(raw.title) ?? "",
      description: asString(raw.description),
      status,
      assigned_agent: asString(raw.assigned_agent),
      priority: asString(raw.priority),
      dependencies: Array.isArray(raw.dependencies)
        ? raw.dependencies.filter((entry): entry is string => typeof entry === "string")
        : [],
      required_capabilities: Array.isArray(raw.required_capabilities)
        ? raw.required_capabilities.filter((entry): entry is string => typeof entry === "string")
        : [],
      resources: Array.isArray(raw.resources)
        ? raw.resources.filter((entry): entry is string => typeof entry === "string")
        : [],
      created_by: asString(raw.created_by),
      created_at: asString(raw.created_at),
      updated_at: asString(raw.updated_at),
      started_at: asString(raw.started_at),
      completed_at: asString(raw.completed_at),
      blocking_reason: asString(raw.blocking_reason),
      on_agent_lost: asString(raw.on_agent_lost),
      agent_lost: asBoolean(raw.agent_lost),
      version: asNumber(raw.version),
      result: parseResult(raw.result),
    };
  }
  return out;
}

function parseVotes(value: unknown): MeshDecisionVote[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((raw) => {
    if (!isRecord(raw)) return [];
    const agentId = asString(raw.agent_id);
    const vote = asString(raw.vote);
    if (agentId === null || vote === null) return [];
    return [{
      agent_id: agentId,
      vote,
      statement: asString(raw.statement),
      voted_at: asString(raw.voted_at),
      version: asNumber(raw.version),
    }];
  });
}

function parseObjections(value: unknown): MeshDecisionObjection[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((raw) => {
    if (!isRecord(raw)) return [];
    const agentId = asString(raw.agent_id);
    const statement = asString(raw.statement);
    if (agentId === null || statement === null) return [];
    return [{
      agent_id: agentId,
      statement,
      at: asString(raw.at),
      version: asNumber(raw.version),
      inherited: asBoolean(raw.inherited),
    }];
  });
}

function parseAuthority(value: unknown): MeshDecisionVersion["authority"] {
  if (!isRecord(value)) return null;
  return {
    record_only: asBoolean(value.record_only),
    grants_trust: asBoolean(value.grants_trust),
    grants_resources: asBoolean(value.grants_resources),
    overrides_operator: asBoolean(value.overrides_operator),
    executes_action: asBoolean(value.executes_action),
  };
}

function parseDecisionVersion(raw: unknown): MeshDecisionVersion | null {
  if (!isRecord(raw)) return null;
  const decisionId = asString(raw.decision_id);
  const version = asNumber(raw.version);
  const status = asString(raw.status);
  if (decisionId === null || version === null || status === null) return null;
  return {
    decision_id: decisionId,
    version,
    title: asString(raw.title) ?? "",
    statement: asString(raw.statement) ?? "",
    proposal: asString(raw.proposal),
    owner: asString(raw.owner),
    status,
    council_id: asString(raw.council_id),
    task_id: asString(raw.task_id),
    created_by: asString(raw.created_by),
    created_at: asString(raw.created_at),
    updated_at: asString(raw.updated_at),
    supersedes: asString(raw.supersedes),
    superseded_by: asString(raw.superseded_by),
    passed: asBoolean(raw.passed),
    quorum: asNumber(raw.quorum),
    threshold: asString(raw.threshold),
    member_count: asNumber(raw.member_count),
    votes: parseVotes(raw.votes),
    acks: Array.isArray(raw.acks) ? raw.acks.filter((entry): entry is string => typeof entry === "string") : [],
    objections: parseObjections(raw.objections),
    minority_opinions: parseObjections(raw.minority_opinions),
    authority: parseAuthority(raw.authority),
  };
}

function parseDecisions(value: unknown): Record<string, MeshDecisionVersion[]> {
  const out: Record<string, MeshDecisionVersion[]> = {};
  if (!isRecord(value)) return out;
  for (const [id, history] of Object.entries(value)) {
    if (!Array.isArray(history)) continue;
    const versions = history.flatMap((raw) => {
      const parsed = parseDecisionVersion(raw);
      return parsed === null ? [] : [parsed];
    });
    if (versions.length > 0) {
      versions.sort((a, b) => a.version - b.version);
      out[id] = versions;
    }
  }
  return out;
}

function parseCouncils(value: unknown): Record<string, MeshCouncilRecord> {
  const out: Record<string, MeshCouncilRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    out[id] = {
      council_id: asString(raw.council_id) ?? id,
      name: asString(raw.name) ?? "",
      members: Array.isArray(raw.members)
        ? raw.members.filter((entry): entry is string => typeof entry === "string")
        : [],
      threshold: asString(raw.threshold),
      quorum: asNumber(raw.quorum),
      created_by: asString(raw.created_by),
      created_at: asString(raw.created_at),
      updated_at: asString(raw.updated_at),
    };
  }
  return out;
}

function parseTransfers(value: unknown): Record<string, MeshTransferRecord> {
  const out: Record<string, MeshTransferRecord> = {};
  if (!isRecord(value)) return out;
  for (const [id, raw] of Object.entries(value)) {
    if (!isRecord(raw)) continue;
    out[id] = {
      transfer_id: asString(raw.transfer_id) ?? id,
      sender_agent_id: asString(raw.sender_agent_id),
      recipient_agent_ids: Array.isArray(raw.recipient_agent_ids)
        ? raw.recipient_agent_ids.filter((entry): entry is string => typeof entry === "string")
        : [],
      original_name: asString(raw.original_name),
      size_bytes: asNumber(raw.size_bytes),
      created_at: asString(raw.created_at),
      accepted_at: asString(raw.accepted_at),
      accepted_by: asString(raw.accepted_by),
    };
  }
  return out;
}

const COUNT_KEYS = [
  "events",
  "agents",
  "sessions_active",
  "messages",
  "resources",
  "locks_active",
  "conflicts_open",
  "tasks",
  "tasks_open",
  "decisions",
  "councils",
  "transfers",
  "deadletters",
] as const;

function parseCounts(value: unknown): MeshCounts {
  const raw = isRecord(value) ? value : {};
  const counts = {} as MeshCounts;
  for (const key of COUNT_KEYS) counts[key] = asCount(raw[key]);
  return counts;
}

function parseDaemon(value: unknown): MeshDaemonInfo | null {
  if (!isRecord(value)) return null;
  if (value.status !== "online") return null;
  const version = asString(value.version);
  const bind = asString(value.bind);
  if (version === null || bind === null) return null;
  return {
    status: "online",
    version,
    bind,
    pid: asNumber(value.pid) ?? 0,
    started_at: asString(value.started_at) ?? "",
    uptime_ms: asCount(value.uptime_ms) ?? 0,
    workspace_id: asString(value.workspace_id) ?? "",
  };
}

function parseAudit(value: unknown): MeshAuditSummary | null {
  if (!isRecord(value)) return null;
  if (typeof value.ok !== "boolean") return null;
  return {
    ok: value.ok,
    entries: asCount(value.entries) ?? 0,
    last_hash: asString(value.last_hash) ?? "",
  };
}

/** Parse the extended state payload defensively; a shape we do not read is `null`. */
export function parseMeshState(value: unknown): MeshSnapshot | null {
  if (!isRecord(value) || value.schema !== STATE_SCHEMA) return null;
  const workspaceId = asString(value.workspace_id);
  const cursor = asString(value.cursor);
  if (workspaceId === null || cursor === null) return null;
  if (!isRecord(value.agents) || !isRecord(value.messages)) return null;
  return {
    workspace_id: workspaceId,
    cursor,
    seq: asNumber(value.seq),
    agents: parseAgents(value.agents),
    messages: parseMessages(value.messages),
    resources: parseResources(value.resources),
    locks: parseLocks(value.locks),
    conflicts: parseConflicts(value.conflicts),
    tasks: parseTasks(value.tasks),
    decisions: parseDecisions(value.decisions),
    councils: parseCouncils(value.councils),
    transfers: parseTransfers(value.transfers),
    counts: parseCounts(value.counts),
    daemon: parseDaemon(value.daemon),
    audit: parseAudit(value.audit),
  };
}

/** `usb-mesh:<base32>` → short form; other ids are only trimmed. */
export function shortId(id: string): string {
  if (id.startsWith("usb-mesh:")) {
    const suffix = id.slice("usb-mesh:".length);
    return `usb-mesh:${suffix.slice(0, 8)}…`;
  }
  return id.length > 26 ? `${id.slice(0, 26)}…` : id;
}

export type AgentTone = "agent" | "human" | "system" | "unknown";

export interface AgentLabel {
  id: string;
  label: string;
  short: string;
  adapter: string | null;
  tone: AgentTone;
  known: boolean;
}

export function agentLabel(
  id: string,
  agents: Record<string, MeshAgentRecord>,
): AgentLabel {
  if (id === "usb-mesh:daemon") {
    return { id, label: "Daemon", short: "usb-mesh:daemon", adapter: null, tone: "system", known: true };
  }
  if (id === "usb-mesh:operator") {
    return { id, label: "Operator", short: "operator", adapter: null, tone: "human", known: true };
  }
  if (id === "supervisor") {
    return { id, label: "Supervisor", short: "supervisor", adapter: null, tone: "human", known: true };
  }
  const record = agents[id];
  if (record) {
    return {
      id,
      label: record.display_name ?? "Unnamed agent",
      short: record.fingerprint ? `${record.fingerprint.slice(0, 12)}…` : shortId(id),
      adapter: record.adapter_id,
      tone: "agent",
      known: true,
    };
  }
  const suffix = id.startsWith("usb-mesh:") ? id.slice("usb-mesh:".length) : id;
  return {
    id,
    label: "Unknown agent",
    short: `${suffix.slice(0, 8)}…`,
    adapter: null,
    tone: "unknown",
    known: false,
  };
}

export function formatClock(value: string | null | undefined): string {
  if (!value) return "unknown";
  const date = new Date(value);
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

export function formatRelative(value: string | number | null | undefined, now: number): string {
  if (value === null || value === undefined) return "unknown";
  const ms = typeof value === "number" ? value : Date.parse(value);
  if (!Number.isFinite(ms)) return "unknown";
  const delta = Math.max(0, Math.round((now - ms) / 1000));
  if (delta < 1) return "just now";
  if (delta < 60) return `${delta}s ago`;
  const minutes = Math.floor(delta / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function formatDuration(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return "unknown";
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}

export function formatCount(value: number | null): string {
  return value === null ? "unknown" : String(value);
}

export function formatBytes(value: number | null): string {
  if (value === null) return "unknown";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

export function trustAtLeast(level: TrustLevel | null, minimum: TrustLevel): boolean {
  if (level === null) return false;
  return TRUST_ORDER.indexOf(level) >= TRUST_ORDER.indexOf(minimum);
}

export function isPresenceOnline(presence: string | null): boolean {
  return presence === "ONLINE" || presence === "WORKING" || presence === "WAITING";
}

export function presenceRank(presence: string | null): number {
  const index = PRESENCE_ORDER.indexOf((presence ?? "") as (typeof PRESENCE_ORDER)[number]);
  return index === -1 ? PRESENCE_ORDER.length : index;
}

export function sortedAgents(agents: Record<string, MeshAgentRecord>): MeshAgentRecord[] {
  return Object.values(agents).sort((a, b) => {
    const rank = presenceRank(a.presence_state) - presenceRank(b.presence_state);
    if (rank !== 0) return rank;
    const nameA = a.display_name ?? a.agent_id;
    const nameB = b.display_name ?? b.agent_id;
    return nameA.localeCompare(nameB);
  });
}

/** Active locks only: RELEASED, EXPIRED, REVOKED, DENIED are history. */
export function activeLocks(
  locks: Record<string, MeshLockRecord>,
  now: number,
): MeshLockRecord[] {
  return Object.values(locks).filter((lock) => {
    if (lock.status !== "GRANTED" && lock.status !== "RENEWED" && lock.status !== "REQUESTED") {
      return false;
    }
    if (lock.expires_at !== null) {
      const expires = Date.parse(lock.expires_at);
      if (Number.isFinite(expires) && expires <= now) return false;
    }
    return true;
  });
}

export function openConflicts(
  conflicts: Record<string, MeshConflictRecord>,
): MeshConflictRecord[] {
  return Object.values(conflicts)
    .filter((conflict) => conflict.status === "OPEN" || conflict.status === "QUEUED")
    .sort((a, b) => (Date.parse(b.created_at ?? "") || 0) - (Date.parse(a.created_at ?? "") || 0));
}

export type ResourceStatus = "free" | "held" | "expiring" | "conflicted";

export interface ResourceRow {
  resource: MeshResourceRecord;
  locks: MeshLockRecord[];
  conflicts: MeshConflictRecord[];
  status: ResourceStatus;
  holder: string | null;
  mode: string | null;
  expiresAt: string | null;
}

const EXPIRING_MS = 60_000;

export function resourceRows(snapshot: MeshSnapshot, now: number): ResourceRow[] {
  const locks = activeLocks(snapshot.locks, now);
  const conflicts = openConflicts(snapshot.conflicts);
  return Object.values(snapshot.resources)
    .map((resource) => {
      const resourceLocks = locks.filter((lock) => lock.resource_id === resource.resource_id);
      const resourceConflicts = conflicts.filter(
        (conflict) => conflict.resource_id === resource.resource_id,
      );
      const primary = resourceLocks.find((lock) => lock.lock_mode === "EXCLUSIVE") ?? resourceLocks[0];
      const expires = primary?.expires_at ? Date.parse(primary.expires_at) : null;
      const expiring =
        expires !== null && Number.isFinite(expires) && expires - now <= EXPIRING_MS;
      const status: ResourceStatus =
        resourceConflicts.length > 0
          ? "conflicted"
          : resourceLocks.length === 0
            ? "free"
            : expiring
              ? "expiring"
              : "held";
      return {
        resource,
        locks: resourceLocks,
        conflicts: resourceConflicts,
        status,
        holder: primary?.owner_agent_id ?? null,
        mode: primary?.lock_mode ?? null,
        expiresAt: primary?.expires_at ?? null,
      };
    })
    .sort((a, b) => {
      if (a.status !== b.status) {
        const order: ResourceStatus[] = ["conflicted", "expiring", "held", "free"];
        return order.indexOf(a.status) - order.indexOf(b.status);
      }
      return a.resource.resource_id.localeCompare(b.resource.resource_id);
    });
}

export function tasksByStatus(tasks: Record<string, MeshTaskRecord>): Record<TaskStatus, MeshTaskRecord[]> {
  const grouped = {} as Record<TaskStatus, MeshTaskRecord[]>;
  for (const status of TASK_STATUSES) grouped[status] = [];
  for (const task of Object.values(tasks)) {
    const status = (TASK_STATUSES as readonly string[]).includes(task.status)
      ? (task.status as TaskStatus)
      : "CREATED";
    grouped[status].push(task);
  }
  for (const status of TASK_STATUSES) {
    grouped[status].sort((a, b) => {
      const rank = (task: MeshTaskRecord): number =>
        task.priority === "CRITICAL" ? 0 : task.priority === "HIGH" ? 1 : task.priority === "LOW" ? 3 : 2;
      const delta = rank(a) - rank(b);
      if (delta !== 0) return delta;
      return (Date.parse(b.created_at ?? "") || 0) - (Date.parse(a.created_at ?? "") || 0);
    });
  }
  return grouped;
}

export function blockingTasks(task: MeshTaskRecord, tasks: Record<string, MeshTaskRecord>): MeshTaskRecord[] {
  return task.dependencies
    .map((id) => tasks[id])
    .filter((dependency): dependency is MeshTaskRecord => dependency !== undefined)
    .filter((dependency) => dependency.status !== "COMPLETED");
}

export interface DecisionRow {
  decision_id: string;
  latest: MeshDecisionVersion;
  history: MeshDecisionVersion[];
}

export function decisionRows(snapshot: MeshSnapshot): DecisionRow[] {
  return Object.entries(snapshot.decisions)
    .flatMap(([decisionId, history]) => {
      const latest = history[history.length - 1];
      if (!latest) return [];
      return [{ decision_id: decisionId, latest, history: [...history].reverse() }];
    })
    .sort((a, b) => (Date.parse(b.latest.updated_at ?? "") || 0) - (Date.parse(a.latest.updated_at ?? "") || 0));
}

export interface ActivityRow {
  key: string;
  at: string;
  messageType: string;
  family: string;
  actor: string;
  target: string;
  summary: string;
  severity: "normal" | "alert" | "conflict" | "failure";
  logSeq: number | null;
}

const MESSAGE_FAMILY: Record<string, string> = {
  PRESENCE: "presence",
  MESSAGE: "message",
  REQUEST: "message",
  QUESTION: "message",
  RESPONSE: "message",
  ACKNOWLEDGEMENT: "message",
  REPORT: "message",
  RESOURCE_REQUEST: "lock",
  RESOURCE_GRANTED: "lock",
  RESOURCE_RELEASED: "lock",
  LOCK: "lock",
  UNLOCK: "lock",
  TASK_ASSIGNED: "task",
  TASK_STARTED: "task",
  TASK_COMPLETED: "task",
  TASK_FAILED: "task",
  HANDOFF: "task",
  DECISION: "decision",
  CONFLICT: "alert",
  ALERT: "alert",
  CANCEL: "alert",
};

export function messageFamily(messageType: string): string {
  return MESSAGE_FAMILY[messageType] ?? "message";
}

function severityFor(messageType: string): ActivityRow["severity"] {
  if (messageType === "CONFLICT") return "conflict";
  if (messageType === "ALERT" || messageType === "CANCEL") return "alert";
  if (messageType === "TASK_FAILED") return "failure";
  return "normal";
}

export function activityRows(snapshot: MeshSnapshot, limit = 500): ActivityRow[] {
  const rows = Object.values(snapshot.messages).map((message) => ({
    key: message.message_id,
    at: message.received_at ?? message.timestamp,
    messageType: message.message_type,
    family: messageFamily(message.message_type),
    actor: message.sender_agent_id,
    target: message.recipient_agent_id,
    summary: message.text ?? message.message_type,
    severity: severityFor(message.message_type),
    logSeq: message.log_seq,
    channel: message.channel_kind,
    taskId: message.task_id,
  }));
  rows.sort((a, b) => {
    const seqA = a.logSeq ?? -1;
    const seqB = b.logSeq ?? -1;
    if (seqA !== seqB) return seqB - seqA;
    return (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0);
  });
  return rows.slice(0, limit);
}

/** The chain head as `#<12 hex>`, or "unknown" when the daemon did not answer. */
export function auditHead(audit: MeshAuditSummary | null): string {
  if (audit === null || audit.last_hash.length === 0) return "unknown";
  const hex = audit.last_hash.replace(/^sha256:/, "");
  return `sha256:${hex.slice(0, 12)}…`;
}
