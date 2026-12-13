/**
 * `MeshStore` is the only persistence seam the runtime sees (design-brief D2).
 * The default implementation is `FileStore`; a future `PostgresStore` is a
 * constructor argument, not a refactor — so no module outside `store/` may know a
 * filesystem path.
 */
import type { Envelope } from "../protocol/envelope.js";
import type {
  DeliveryStatus,
  LockMode,
  LockStatus,
  PresenceState,
  ResourceType,
  TrustLevel,
} from "../protocol/enums.js";
import type { AckStatus, ChannelKind, ConversationKind } from "../protocol/messages.js";
import type { TransferManifest } from "../workspace/transfer.js";

export interface AgentRecord {
  agent_id: string;
  display_name: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  trust_level: TrustLevel;
  adapter_id: string | null;
  adapter_manifest_hash: string | null;
  presence_state: PresenceState;
  last_heartbeat_at: string | null;
  capabilities: unknown[];
  created_at: string;
  updated_at: string;
}

export interface SessionRecord {
  session_id: string;
  agent_id: string;
  transport: "WS" | "HTTP" | "MCP";
  issued_at: string;
  expires_at: string;
  closed_at: string | null;
  close_reason: string | null;
}

/** One agent's protocol acknowledgement of one message (protocol.md §7). */
export interface MessageAckRecord {
  status: AckStatus;
  code: string | null;
  note: string | null;
  acked_at: string;
}

export interface MessageRecord {
  message_id: string;
  message_type: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  timestamp: string;
  received_at: string;
  delivery_status: DeliveryStatus;
  log_seq: number;
  /** Channel kind derived from the recipient form (protocol.md §5). */
  channel_kind: ChannelKind;
  channel_id: string | null;
  task_id: string | null;
  /** Daemon-assigned monotonic sequence inside one ordering scope. */
  scope_seq: number;
  scope_key: string;
  acknowledgement_required: boolean;
  /** Delivery attempts made so far (the first read is attempt 1). */
  attempts: number;
  next_attempt_at: string | null;
  expiry: string | null;
  delivered_at: string | null;
  dead_lettered_at: string | null;
  last_error: string | null;
  acks: Record<string, MessageAckRecord>;
  /** The immutable signed envelope, kept for inbox/history replay. */
  envelope: Envelope | null;
}

export interface ChannelRecord {
  channel_id: string;
  kind: ConversationKind;
  title: string | null;
  task_id: string | null;
  members: string[];
  created_by: string;
  created_at: string;
  archived_at: string | null;
  retention_days: number;
}

export interface DeadLetterRecord {
  message_id: string;
  recipient_agent_id: string;
  sender_agent_id: string;
  channel_kind: ChannelKind;
  attempts: number;
  reason: string;
  dead_lettered_at: string;
  log_seq: number;
  envelope: Envelope | null;
}

/** One agent's private workspace registration (phase 3). */
export interface AgentWorkspaceRecord {
  agent_id: string;
  /** Absolute path of `~/.usb-mesh/<ws>/agents/<agent-dir>/`. */
  path: string;
  /** Absolute path of the workspace-wide `shared/` directory. */
  shared_path: string;
  created_at: string;
}

/** A registered resource (schema.md §3.9). The id is the canonical `<kind>:<value>` form. */
export interface ResourceRecord {
  resource_id: string;
  resource_type: ResourceType;
  locator: string;
  canonical_key: string;
  registered_by: string;
  task_id: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  last_seen_at: string;
  deleted_at: string | null;
}

/** A lease (schema.md §3.10) plus the phase-3 fencing token. */
export interface ResourceLockRecord {
  lock_id: string;
  resource_id: string;
  resource_type: ResourceType;
  owner_agent_id: string;
  task_id: string | null;
  lock_mode: LockMode;
  /** Monotonically increasing per resource; a stale holder can never act on a newer lease. */
  fence: number;
  acquired_at: string;
  expires_at: string;
  lease_duration_ms: number;
  lock_reason: string;
  status: LockStatus;
  renewed_at: string | null;
  released_at: string | null;
  release_reason: string | null;
}

export type ConflictStatus = "OPEN" | "QUEUED" | "RESOLVED" | "DENIED";
export type ConflictResolution = "DENY" | "REVOKE_HOLDER" | "QUEUE";

export interface ConflictHolder {
  agent_id: string;
  lock_id: string;
  lock_mode: LockMode;
  expires_at: string;
}

/** A refused lock request, kept as a record the operator can resolve (phase 3). */
export interface ConflictRecord {
  conflict_id: string;
  resource_id: string;
  resource_type: ResourceType;
  requester_agent_id: string;
  requested_mode: LockMode;
  holders: ConflictHolder[];
  conflict_kind: "LOCK" | "DEPENDENCY" | "SCHEDULE";
  status: ConflictStatus;
  resolution: ConflictResolution | null;
  created_at: string;
  resolved_at: string | null;
  resolved_by: string | null;
}

/** A managed transfer, one record per recipient copy (schema.md phase-3 appendix). */
export interface TransferRecord extends TransferManifest {
  transfer_id: string;
  /** Path of the copy, relative to the recipient's workspace root. */
  relative_path: string;
  manifest_relative_path: string;
  accepted_at: string | null;
  accepted_by: string | null;
}

export interface MeshState {
  store_schema_version: 1;
  workspace_id: string;
  seq: number;
  cursor: string;
  agents: Record<string, AgentRecord>;
  sessions: Record<string, SessionRecord>;
  presence: Record<string, PresenceState>;
  messages: Record<string, MessageRecord>;
  channels: Record<string, ChannelRecord>;
  deadletters: Record<string, DeadLetterRecord>;
  /** Phase 3: resource coordination, all derived from the event log. */
  workspaces: Record<string, AgentWorkspaceRecord>;
  resources: Record<string, ResourceRecord>;
  locks: Record<string, ResourceLockRecord>;
  conflicts: Record<string, ConflictRecord>;
  transfers: Record<string, TransferRecord>;
  /** Last assigned scope sequence per ordering scope. */
  scope_seqs: Record<string, number>;
  counts: {
    events: number;
    agents: number;
    sessions_active: number;
    messages: number;
    channels: number;
    deadletters: number;
    workspaces: number;
    resources: number;
    locks_active: number;
    conflicts_open: number;
    transfers: number;
  };
}

export interface EventScope {
  channel_id?: string | null;
  task_id?: string | null;
}

export interface MeshEvent {
  v: 1;
  seq: number;
  id: string;
  ts: string;
  workspace_id: string;
  type: string;
  actor: string;
  entity_id: string | null;
  scope: EventScope;
  payload: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

export interface AppendEventInput {
  type: string;
  actor: string;
  entity_id?: string | null;
  scope?: EventScope;
  payload?: Record<string, unknown>;
  /** Caller-supplied event id; used for idempotent append (dedupe by event id). */
  id?: string;
  /** Caller-supplied timestamp; the daemon normally lets the store stamp it. */
  ts?: string;
}

export interface SnapshotEntities {
  agents: Record<string, AgentRecord>;
  sessions: Record<string, SessionRecord>;
  presence: Record<string, PresenceState>;
  messages: Record<string, MessageRecord>;
  channels: Record<string, ChannelRecord>;
  deadletters: Record<string, DeadLetterRecord>;
  workspaces: Record<string, AgentWorkspaceRecord>;
  resources: Record<string, ResourceRecord>;
  locks: Record<string, ResourceLockRecord>;
  conflicts: Record<string, ConflictRecord>;
  transfers: Record<string, TransferRecord>;
  scope_seqs: Record<string, number>;
  counts: MeshState["counts"];
}

export interface FileSnapshot {
  store_schema_version: 1;
  workspace_id: string;
  snapshot_seq: number;
  cursor: string;
  created_at: string;
  entities: SnapshotEntities;
  checksum_sha256: string;
}

export interface ReplayPage {
  items: MeshEvent[];
  cursor: string;
  has_more: boolean;
}

export interface ChainVerification {
  ok: boolean;
  events: number;
  broken_at?: number;
  reason?: string;
}

export interface MeshStore {
  readonly workspaceId: string;
  append(input: AppendEventInput): MeshEvent;
  lastSeq(): number;
  readAfter(seq: number, limit?: number): MeshEvent[];
  replay(cursor: string, limit?: number): ReplayPage;
  state(upToSeq?: number): MeshState;
  verifyChain(): ChainVerification;
  writeSnapshot(): FileSnapshot;
  latestSnapshot(): FileSnapshot | null;
  close(): void;
}

export { MeshEvent as MeshEventRecord };
