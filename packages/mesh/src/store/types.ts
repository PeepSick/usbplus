/**
 * `MeshStore` is the only persistence seam the runtime sees (design-brief D2).
 * The default implementation is `FileStore`; a future `PostgresStore` is a
 * constructor argument, not a refactor — so no module outside `store/` may know a
 * filesystem path.
 */
import type { DeliveryStatus, PresenceState, TrustLevel } from "../protocol/enums.js";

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

export interface MessageRecord {
  message_id: string;
  message_type: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  timestamp: string;
  received_at: string;
  delivery_status: DeliveryStatus;
  log_seq: number;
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
  counts: {
    events: number;
    agents: number;
    sessions_active: number;
    messages: number;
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
