/**
 * `usb-mesh-federation/v1` node-side protocol constants, message types and
 * stable error codes (phase 7.1).
 *
 * 7.1 covers node identity, relay transport, operator pairing, revocation and
 * health. 7.2 adds signed batches, receipts, E2E content types and the
 * replication frames below. Cross-node locks/tasks (7.3) remain absent: no
 * lock/task federation frames exist here.
 *
 * The relay package keeps its own copy of the wire strings because it is a
 * separate self-hosted package; the 7.1/7.2 checks assert both copies stay
 * identical.
 */
import type { FederationNodeState } from "./state.js";

export const FEDERATION_PROTOCOL_VERSION = "usb-mesh-federation/v1";
export const FEDERATION_RELAY_PROTOCOL_VERSION = "usb-mesh-relay/v1";
export const FEDERATION_STATE_SCHEMA = "usb-mesh-federation-state/v1";
export const FEDERATION_NODE_KEY_SCHEMA = "usb-mesh-federation-node-key/v1";
export const FEDERATION_NODE_KEY_SCHEMA_V2 = "usb-mesh-federation-node-key/v2";
export const FEDERATION_NODE_ID_PREFIX = "usb-mesh-node:";
export const FEDERATION_RELAY_ID_PREFIX = "usb-mesh-relay:";
export const FEDERATION_PAIRING_TOKEN_SCHEMA = "usb-mesh-federation-pairing-token/v1";
export const FEDERATION_OPERATOR_KEY_SCHEMA = "usb-mesh-federation-operator-key/v1";
export const FEDERATION_OPERATOR_ID_PREFIX = "usb-mesh-operator:";
export const FEDERATION_BATCH_SCHEMA = "usb-mesh-federation-batch/v1";
export const FEDERATION_RECEIPT_SCHEMA = "usb-mesh-federation-receipt/v1";
export const FEDERATION_RELAY_RECEIPT_SCHEMA = "usb-mesh-relay-receipt/v1";
export const FEDERATION_E2E_SCHEMA = "usb-mesh-federation-e2e/v1";
export const FEDERATION_E2E_KEY_SCHEMA = "usb-mesh-federation-e2e-key/v1";

/** Phase 7.3 — signed coordination authority frames (locks + tasks). */
export const FEDERATION_COORDINATION_REQUEST_SCHEMA = "usb-mesh-coordination-request/v1";
export const FEDERATION_COORDINATION_RESPONSE_SCHEMA = "usb-mesh-coordination-response/v1";
export const FEDERATION_COORDINATION_E2E_SCHEMA = "usb-mesh-coordination-e2e/v1";
export const FEDERATION_COORDINATION_AUTHORITY_SCHEMA = "usb-mesh-coordination-authority/v1";
export const FEDERATION_COORDINATION_LEDGER_SCHEMA = "usb-mesh-coordination-ledger/v1";
export const FEDERATION_COORDINATION_CACHE_SCHEMA = "usb-mesh-coordination-cache/v1";
export const FEDERATION_COORDINATION_GRANT_SCHEMA = "usb-mesh-coordination-lock-grant/v1";
export const FEDERATION_COORDINATION_OPERATOR_SCOPE_SCHEMA = "usb-mesh-coordination-operator-scope/v1";
export const FEDERATION_COORDINATION_CHECKPOINT_SCHEMA = "usb-mesh-coordination-checkpoint/v1";
export const FEDERATION_COORDINATION_ENFORCEMENT_REGISTRY_SCHEMA = "usb-mesh-coordination-enforcement/v1";
export const FEDERATION_NODE_KEY_ROTATION_SCHEMA = "usb-mesh-federation-key-rotation/v1";
export const FEDERATION_NODE_KEY_ROTATION_SCOPE_SCHEMA = "usb-mesh-federation-key-rotation-scope/v1";
export const FEDERATION_NODE_KEY_ROTATION_MAX_CHAIN = 64;
export const FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS = 24 * 60 * 60_000;
export const FEDERATION_COORDINATION_REQUEST_ID_RE = /^cr_[0-9A-HJKMNP-TV-Z]{26}$/;
export const FEDERATION_COORDINATION_TASK_ID_RE = /^task_[0-9A-HJKMNP-TV-Z]{26}$/;
export const FEDERATION_COORDINATION_ATTEMPT_ID_RE = /^att_[0-9A-HJKMNP-TV-Z]{26}$/;
export const FEDERATION_COORDINATION_LOCK_ID_RE = /^lck_[0-9A-HJKMNP-TV-Z]{26}$/;
/** A request is accepted only inside this freshness window at the authority. */
export const FEDERATION_COORDINATION_REQUEST_MAX_AGE_MS = 5 * 60_000;
export const FEDERATION_COORDINATION_REQUEST_MAX_TTL_MS = 2 * 60_000;
export const FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_AGE_MS = 5 * 60_000;
export const FEDERATION_COORDINATION_OPERATOR_SCOPE_MAX_TTL_MS = 10 * 60_000;
/** Bounded in-memory/persisted authority request windows. */
export const FEDERATION_COORDINATION_MAX_SEEN_REQUESTS = 512;
export const FEDERATION_COORDINATION_MAX_REQUEST_SEQ_LAG = 10_000;

/** Bounded batch envelope (protocol §3): at most 256 events and 1 MiB. */
export const FEDERATION_BATCH_MAX_EVENTS = 256;
export const FEDERATION_BATCH_MAX_BYTES = 1024 * 1024;
/** Receiver-side bounds: replay window, gap window, held batches, seen event ids. */
export const FEDERATION_BATCH_REPLAY_WINDOW_MS = 24 * 60 * 60_000;
export const FEDERATION_BATCH_MAX_GAP = 64;
export const FEDERATION_BATCH_MAX_HELD = 32;
export const FEDERATION_BATCH_MAX_SEEN_EVENTS = 4096;
export const FEDERATION_BATCH_MAX_SEEN_BATCHES = 64;
export const FEDERATION_BATCH_RATE_PER_MINUTE = 120;
/** Outbound local-first queue bound. */
export const FEDERATION_OUTBOUND_MAX_BATCHES = 128;
export const FEDERATION_BATCH_ID_RE = /^fb_[0-9A-HJKMNP-TV-Z]{26}$/;

export const FEDERATION_NODE_ID_RE = /^usb-mesh-node:[A-Z2-7]{52}$/;
export const FEDERATION_RELAY_ID_RE = /^usb-mesh-relay:[A-Z2-7]{52}$/;
export const FEDERATION_OPERATOR_ID_RE = /^usb-mesh-operator:[A-Z2-7]{52}$/;
export const FEDERATION_WORKSPACE_RE = /^ws_[0-9A-HJKMNP-TV-Z]{26}$/;
export const FEDERATION_TOKEN_HASH_RE = /^[a-f0-9]{64}$/;

/** Pairing tokens are short-lived and single use; 10 minutes is the hard cap. */
export const FEDERATION_PAIRING_TTL_MS = 10 * 60_000;
export const FEDERATION_PAIRING_MIN_TTL_MS = 1_000;

/** Tolerance for `issued_at`/`expires_at` clock comparisons. */
export const FEDERATION_CLOCK_SKEW_MS = 120_000;

/** A relay revocation snapshot older than this is not fresh enough to authorize. */
export const FEDERATION_FRESHNESS_MAX_AGE_MS = 5 * 60_000;

/**
 * Operator-signed revocation scope. The signature covers the *authorization*
 * statement only (workspace + target + action + generation + freshness + nonce),
 * so a node key can never turn itself into an operator by re-signing a frame.
 */
export const FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS = 5 * 60_000;
export const FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS = 10 * 60_000;

export type FederationErrorCode =
  | "federation_not_initialized"
  | "federation_already_initialized"
  | "federation_node_key_permissions"
  | "federation_node_key_invalid"
  | "federation_relay_unpinned"
  | "federation_relay_unavailable"
  | "federation_relay_key_mismatch"
  | "federation_relay_signature_invalid"
  | "federation_challenge_replayed"
  | "federation_challenge_invalid"
  | "federation_handshake_timeout"
  | "federation_version_unsupported"
  | "federation_replay"
  | "federation_signature_invalid"
  | "federation_workspace_mismatch"
  | "federation_not_paired"
  | "federation_revoked"
  | "federation_revocation_unverified"
  | "federation_pairing_token_invalid"
  | "federation_pairing_token_expired"
  | "federation_pairing_token_used"
  | "federation_pairing_token_unknown"
  | "federation_pairing_binding_mismatch"
  | "federation_pairing_denied"
  | "federation_pairing_timeout"
  | "federation_rate_limited"
  | "federation_invalid_message"
  | "federation_peer_unavailable"
  | "federation_operator_required"
  | "federation_operator_signature_required"
  | "federation_operator_signature_invalid"
  | "federation_operator_scope_invalid"
  | "federation_operator_not_authorized"
  | "federation_operator_nonce_replayed"
  | "federation_revocation_stale"
  | "federation_distrusted"
  | "federation_batch_too_large"
  | "federation_chain_mismatch"
  | "federation_sequence_gap"
  | "federation_decrypt_failed"
  | "federation_receipt_invalid"
  | "federation_e2e_key_untrusted"
  | "federation_nonce_reused"
  | "federation_coordination_e2e_required"
  | "federation_coordination_e2e_unavailable"
  | "federation_coordination_e2e_key_mismatch"
  | "federation_queue_full"
  | "federation_storage_limit"
  | "federation_resync_required"
  | "federation_authority_unconfigured"
  | "federation_authority_unavailable"
  | "federation_authority_rollback"
  | "federation_authority_epoch_mismatch"
  | "federation_authority_bootstrap_required"
  | "federation_authority_checkpoint_invalid"
  | "federation_authority_checkpoint_rollback"
  | "federation_enforcement_registry_invalid"
  | "federation_enforcement_unavailable"
  | "federation_state_corrupt"
  | "federation_qualification_not_passed"
  | "federation_lock_authority_required"
  | "federation_lock_conflict"
  | "federation_lock_denied"
  | "federation_lock_expired"
  | "federation_lock_not_held"
  | "federation_lock_revoked"
  | "federation_fence_stale"
  | "federation_lease_revoked"
  | "federation_request_replay"
  | "federation_request_invalid"
  | "federation_request_expired"
  | "federation_task_not_found"
  | "federation_task_invalid_transition"
  | "federation_task_stale_attempt"
  | "federation_task_already_assigned"
  | "federation_task_version_conflict"
  | "federation_task_claim_expired"
  | "federation_task_reconciliation_required"
  | "federation_task_fence_stale"
  | "federation_permission_required"
  | "federation_fence_unenforceable"
  | "federation_key_rotation_invalid"
  | "federation_key_rotation_stale"
  | "federation_key_rotation_fork"
  | "federation_key_chain_invalid"
  | "federation_key_retired"
  | "federation_key_unknown";

export class FederationError extends Error {
  readonly code: FederationErrorCode;
  readonly detail: string | undefined;

  constructor(code: FederationErrorCode, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "FederationError";
    this.code = code;
    this.detail = detail;
  }
}

export function federationErrorCode(error: unknown): FederationErrorCode | "federation_unknown_error" {
  return error instanceof FederationError ? error.code : "federation_unknown_error";
}

/* ------------------------------------------------------------------ */
/* Wire messages (node <-> relay). Every message is UTF-8 JSON.        */
/* ------------------------------------------------------------------ */

interface BaseMessage {
  type: string;
  protocol_version: string;
}

/** Relay -> node: a fresh, relay-signed handshake nonce. */
export interface RelayChallengeMessage extends BaseMessage {
  type: "relay.challenge";
  relay_id: string;
  relay_public_key: string;
  nonce: string;
  issued_at: string;
  signature: string;
}

/** Node -> relay: node key proof bound to the relay nonce. */
export interface NodeHelloMessage extends BaseMessage {
  type: "node.hello";
  node_id: string;
  public_key: string;
  workspace_id: string | null;
  nonce: string;
  relay_nonce: string;
  issued_at: string;
  capabilities: string[];
  signature: string;
}

export interface RelayRevocationSnapshot {
  relay_id: string;
  generation: number;
  digest: string;
  issued_at: string;
  /** Relay signature over `{type, protocol_version, relay_id, generation, digest, issued_at}`. */
  signature: string;
}

/** Relay -> node: session established plus the signed revocation freshness. */
export interface RelayReadyMessage extends BaseMessage {
  type: "relay.ready";
  relay_id: string;
  session_id: string;
  issued_at: string;
  revocation: RelayRevocationSnapshot | null;
  signature: string;
}

export interface RelayErrorMessage extends BaseMessage {
  type: "relay.error";
  code: string;
  detail?: string;
  retry_after_ms?: number;
}

export interface RelayHealthResponse extends BaseMessage {
  type: "relay.health";
  /** Liveness only: no node/workspace ids, counts, keys or dependency versions. */
  ok: boolean;
  status: "ok" | "degraded";
}

export interface OperatorScope {
  workspace_id: string;
  target_node_id: string;
  action: "revoke";
  generation: number;
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface OperatorSignature {
  alg: "Ed25519";
  operator_id: string;
  operator_public_key: string;
  /** Ed25519 over `operatorScopePayload(scope)`. */
  value: string;
}

/**
 * Stable-node-id key rotation (7.4 A). The node id is derived from the genesis
 * key and does not change; each rotation authorizes a successor Ed25519 signing
 * key in a monotonic, hash-linked, dual-signed and operator-authorized chain.
 */
export interface NodeKeyRotationScope {
  schema: typeof FEDERATION_NODE_KEY_ROTATION_SCOPE_SCHEMA;
  workspace_id: string;
  target_node_id: string;
  action: "rotate";
  generation: number;
  old_key_id: string;
  new_key_id: string;
  not_before: string;
  not_after: string;
  issued_at: string;
  expires_at: string;
  nonce: string;
}

/** Authorized signing keys for one stable node id at a point in time. */
export interface FederationKeyring {
  node_id: string;
  keys: Array<{ key_id: string; public_key: string }>;
}

export interface NodeKeyRotation {
  schema: typeof FEDERATION_NODE_KEY_ROTATION_SCHEMA;
  workspace_id: string;
  node_id: string;
  generation: number;
  old_key_id: string;
  old_public_key: string;
  new_key_id: string;
  new_public_key: string;
  previous_record_hash: string | null;
  not_before: string;
  not_after: string;
  reason: string;
  operator_scope: NodeKeyRotationScope;
  operator_signature: OperatorSignature;
  old_key_signature: string;
  new_key_signature: string;
}

export interface PairRequestBody {
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  token_hash: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  requester_public_key: string;
  /** The requester operator authorizes this pairing (distinct from the node key). */
  operator_id: string;
  operator_public_key: string;
  operator_signature: string;
  /** Node-held X25519 key for coordination payload/result E2E (public half only). */
  requester_e2e_public_key?: string;
  requester_e2e_key_id?: string;
  /** Present when the requester has rotated its stable-id signing key. */
  requester_genesis_public_key?: string;
  requester_key_generation?: number;
  requester_rotation_chain?: NodeKeyRotation[];
}

export interface PairRequestMessage extends BaseMessage, PairRequestBody {
  type: "pair.request";
  signature: string;
}

export interface PairApproveBody {
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  token_hash: string;
  request_nonce: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  approver_public_key: string;
  /** The target operator approves this pairing (distinct from the node key). */
  operator_id: string;
  operator_public_key: string;
  operator_signature: string;
  /** Node-held X25519 key for coordination payload/result E2E (public half only). */
  approver_e2e_public_key?: string;
  approver_e2e_key_id?: string;
  /** Present when the target has rotated its stable-id signing key. */
  approver_genesis_public_key?: string;
  approver_key_generation?: number;
  approver_rotation_chain?: NodeKeyRotation[];
}

export interface PairApproveMessage extends BaseMessage, PairApproveBody {
  type: "pair.approve";
  signature: string;
}

export interface PairDenyMessage extends BaseMessage {
  type: "pair.deny";
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  token_hash: string;
  reason: string;
  issued_at: string;
  signature: string;
}

/** Relay -> sender: the frame was handed to at least one live target session. */
export interface PairForwardedMessage extends BaseMessage {
  type: "pair.forwarded";
  for_type: "pair.request" | "pair.approve";
  token_hash: string;
  request_nonce: string;
}

export interface SignedRevocation {
  schema: "usb-mesh-federation-revocation/v1";
  workspace_id: string;
  revoked_node_id: string;
  by_node_id: string;
  by_public_key: string;
  reason: string;
  revoked_at: string;
  generation: number;
  /** Operator authorization for this *global* revocation (never a node key). */
  operator_scope: OperatorScope;
  operator_signature: OperatorSignature;
}

export interface FederationRevokeMessage extends BaseMessage {
  type: "federation.revoke";
  revocation: SignedRevocation;
  signature: string;
}

export interface FederationUnpairMessage extends BaseMessage {
  type: "federation.unpair";
  workspace_id: string;
  by_node_id: string;
  by_public_key: string;
  target_node_id: string;
  issued_at: string;
  reason: string;
  signature: string;
}

export interface RelayRevocationMessage extends BaseMessage {
  type: "relay.revocation";
  relay_id: string;
  revocation: RelayRevocationSnapshot;
  signature: string;
}

export interface FederationKeyRotateMessage extends BaseMessage {
  type: "key.rotate";
  node_id: string;
  workspace_id: string;
  genesis_public_key: string;
  key_generation: number;
  rotation_chain: NodeKeyRotation[];
}

export interface RelayRevokeAckMessage extends BaseMessage {
  type: "federation.revoke_ack";
  revoked_node_id: string;
  generation: number;
  revocation: RelayRevocationSnapshot;
}

export interface FederationUnpairAckMessage extends BaseMessage {
  type: "federation.unpair_ack";
  target_node_id: string;
}

/* ------------------------------------------------------------------ */
/* Phase 7.2 — batches, receipts, resync and E2E content (additive)    */
/* ------------------------------------------------------------------ */

export interface FederationBatchSignature {
  alg: "Ed25519";
  key_id: string;
  value: string;
}

/** One replicated event. `content` is an optional E2E envelope, never plaintext. */
export interface FederationBatchEvent {
  event_id: string;
  event: Record<string, unknown>;
  content?: Record<string, unknown> | null;
}

/**
 * Signed batch envelope. The signed canonical payload is every field except
 * `signature`; `recipients` is the routing metadata the relay is allowed to see.
 */
export interface FederationBatch {
  schema: typeof FEDERATION_BATCH_SCHEMA;
  batch_id: string;
  workspace_id: string;
  origin_node_id: string;
  origin_seq: number;
  prev_batch_hash: string;
  created_at: string;
  protocol_version: string;
  recipients: string[];
  events: FederationBatchEvent[];
  receipt_for: string | null;
  signature: FederationBatchSignature;
}

/** Destination receipt: the destination DUPLICABLY applied the batch. */
export interface FederationDestinationReceipt {
  schema: typeof FEDERATION_RECEIPT_SCHEMA;
  kind: "destination";
  receipt_for: string;
  batch_id: string;
  workspace_id: string;
  origin_node_id: string;
  origin_seq: number;
  applied_seq: number;
  recipient_node_id: string;
  protocol_version: string;
  created_at: string;
  signature: FederationBatchSignature;
}

/**
 * Relay receipt: the relay accepted/stored/forwarded the batch. It is NOT
 * delivery, NOT persistence by the destination and never a destination receipt.
 */
export interface FederationRelayReceipt {
  schema: typeof FEDERATION_RELAY_RECEIPT_SCHEMA;
  kind: "relay";
  relay_id: string;
  batch_id: string;
  workspace_id: string;
  origin_node_id: string;
  origin_seq: number;
  status: "accepted" | "stored" | "forwarded";
  recipients: Array<{ node_id: string; state: "forwarded" | "queued" }>;
  protocol_version: string;
  issued_at: string;
  signature: FederationBatchSignature;
}

export interface FederationBatchMessage extends BaseMessage {
  type: "batch";
  batch: FederationBatch;
}

export interface FederationRelayReceiptMessage extends BaseMessage {
  type: "relay.receipt";
  receipt: FederationRelayReceipt;
}

export interface FederationDestinationReceiptMessage extends BaseMessage {
  type: "federation.receipt";
  target_node_id: string;
  receipt: FederationDestinationReceipt;
}

export interface FederationResyncMessage extends BaseMessage {
  type: "federation.resync";
  workspace_id: string;
  target_node_id: string;
  origin_node_id: string;
  from_node_id: string;
  last_seq: number;
  last_batch_hash: string;
  requested_from_seq: number;
  issued_at: string;
  signature: string;
}

/* ------------------------------------------------------------------ */
/* Phase 7.3 — coordination authority (additive)                       */
/* ------------------------------------------------------------------ */

export type CoordinationAction =
  | "lock.acquire"
  | "lock.renew"
  | "lock.release"
  | "lock.inspect"
  | "lock.revoke"
  | "task.create"
  | "task.assign"
  | "task.claim"
  | "task.acknowledge"
  | "task.progress"
  | "task.renew"
  | "task.complete"
  | "task.fail"
  | "task.cancel"
  | "task.handoff"
  | "task.reconcile"
  | "task.inspect"
  | "coordination.sync";

export interface CoordinationSignature {
  alg: "Ed25519";
  key_id: string;
  value: string;
}

/**
 * Payload/result confidentiality envelope for a signed coordination frame. The
 * outer coordination metadata and this envelope are both covered by the node
 * signature; the envelope is additionally bound to the outer metadata through
 * its AEAD associated data. The relay sees only this envelope and routing
 * metadata, never the protected coordination plaintext.
 */
export interface CoordinationE2eEnvelope {
  schema: typeof FEDERATION_COORDINATION_E2E_SCHEMA;
  kind: "request" | "response";
  content_alg: "AES-256-GCM";
  sender_key_id: string;
  sender_public_key: string;
  recipient_key_id: string;
  recipient_public_key: string;
  salt: string;
  nonce: string;
  wrapped_key: string;
  tag: string;
  payload_nonce: string;
  ciphertext: string;
  payload_tag: string;
}

/**
 * A node-authenticated coordination request. `request_seq` is a durable,
 * monotonic per-requester sequence; the authority rejects a replayed sequence
 * and returns the cached response for an exact duplicate request id. The
 * request signature covers every field except `signature`.
 *
 * For wire coordination the sensitive payload is carried in `payload_e2e` and
 * `payload` is an empty object. Both are signed. A signed plaintext request is
 * only accepted by the low-level local authority API; the relay-facing handler
 * requires `payload_e2e`.
 */
export interface CoordinationRequest {
  schema: typeof FEDERATION_COORDINATION_REQUEST_SCHEMA;
  request_id: string;
  request_seq: number;
  workspace_id: string;
  authority_node_id: string;
  requester_node_id: string;
  action: CoordinationAction;
  payload: Record<string, unknown>;
  /** Present on wire coordination requests; protected payload. */
  payload_e2e?: CoordinationE2eEnvelope;
  issued_at: string;
  expires_at: string;
  protocol_version: string;
  signature: CoordinationSignature;
}

export interface CoordinationResponse {
  schema: typeof FEDERATION_COORDINATION_RESPONSE_SCHEMA;
  request_id: string;
  request_seq: number;
  workspace_id: string;
  authority_node_id: string;
  requester_node_id: string;
  action: CoordinationAction;
  ok: boolean;
  result: Record<string, unknown> | null;
  error: { code: string; detail: string } | null;
  /** Present on wire coordination responses; protected result and/or error. */
  result_e2e?: CoordinationE2eEnvelope;
  /** Durable authority incarnation. A lower value than a client has seen is a rollback. */
  authority_epoch: number;
  issued_at: string;
  protocol_version: string;
  signature: CoordinationSignature;
}

export interface CoordinationRequestMessage extends BaseMessage {
  type: "coordination.request";
  request: CoordinationRequest;
}

export interface CoordinationResponseMessage extends BaseMessage {
  type: "coordination.response";
  response: CoordinationResponse;
}

/**
 * Operator authorization for destructive coordination actions. It is distinct
 * from the node key that signs the request: cancellation, reconciliation and
 * force-unlock require the operator key to be pinned for the workspace.
 */
export interface CoordinationOperatorScope {
  schema: typeof FEDERATION_COORDINATION_OPERATOR_SCOPE_SCHEMA;
  workspace_id: string;
  authority_node_id: string;
  action: "coordination.lock_revoke" | "coordination.task_cancel" | "coordination.task_reconcile";
  target_id: string;
  request_id: string;
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface CoordinationOperatorAuthorization {
  scope: CoordinationOperatorScope;
  operator_id: string;
  operator_public_key: string;
  signature: string;
}

/** Caller's request for an enforced (resource-adapter-backed) lock. */
export interface CoordinationEnforcementRequest {
  mode: "enforced";
  adapter_id: string;
  contract_version: string;
  canonical_identity: string;
}

/** One operator-registered resource/adapter binding. */
export interface CoordinationEnforcementRegistryEntry {
  canonical_resource_id: string;
  adapter_id: string;
  contract_version: string;
  canonical_identity: string;
}

/**
 * Operator-signed enforcement registry. The authority labels a grant
 * `enforced` only when this registry names the canonical resource and the
 * caller's adapter/contract/identity request matches it. The relay never
 * supplies it; the adapter must still enforce the fence at mutation time.
 */
export interface CoordinationEnforcementRegistry {
  schema: typeof FEDERATION_COORDINATION_ENFORCEMENT_REGISTRY_SCHEMA;
  workspace_id: string;
  authority_node_id: string;
  entries: CoordinationEnforcementRegistryEntry[];
  issued_at: string;
  nonce: string;
  operator_id: string;
  operator_public_key: string;
  signature: string;
}

/** Operator-signed authority designation (one explicit authority per workspace). */
export interface CoordinationAuthorityDesignation {
  schema: typeof FEDERATION_COORDINATION_AUTHORITY_SCHEMA;
  workspace_id: string;
  authority_node_id: string;
  authority_public_key: string;
  /** Durable authority epoch; rollback below a pinned epoch is refused. */
  epoch: number;
  generation: number;
  issued_at: string;
  expires_at: string;
  nonce: string;
  operator_id: string;
  operator_public_key: string;
  signature: string;
  /** Present when the stable authority node has rotated its signing key. */
  /** Node-held X25519 key for coordination payload/result E2E (public half only). */
  authority_e2e_public_key?: string;
  authority_e2e_key_id?: string;
  authority_genesis_public_key?: string;
  authority_key_generation?: number;
  authority_rotation_chain?: NodeKeyRotation[];
  /** Explicit operator-signed epoch transition metadata for a rotated authority. */
  previous_epoch?: number;
  previous_authority_node_id?: string;
  previous_authority_public_key?: string;
}

export type RelayToNodeMessage =
  | RelayChallengeMessage
  | RelayReadyMessage
  | RelayErrorMessage
  | RelayHealthResponse
  | RelayRevocationMessage
  | PairRequestMessage
  | PairApproveMessage
  | PairDenyMessage
  | PairForwardedMessage
  | FederationRevokeMessage
  | FederationUnpairMessage
  | RelayRevokeAckMessage
  | FederationUnpairAckMessage
  | FederationBatchMessage
  | FederationRelayReceiptMessage
  | FederationDestinationReceiptMessage
  | FederationResyncMessage
  | FederationKeyRotateMessage
  | CoordinationRequestMessage
  | CoordinationResponseMessage
  | { type: "pong"; protocol_version: string; issued_at: string };

/** The payload a relay signs when it issues a challenge. */
export function relayChallengePayload(message: Omit<RelayChallengeMessage, "type" | "signature">): Record<string, unknown> {
  return {
    type: "relay.challenge",
    protocol_version: message.protocol_version,
    relay_id: message.relay_id,
    relay_public_key: message.relay_public_key,
    nonce: message.nonce,
    issued_at: message.issued_at,
  };
}

/** The payload a relay signs in `relay.ready` / `relay.revocation`. */
export function relayReadyPayload(message: Omit<RelayReadyMessage, "type" | "signature">): Record<string, unknown> {
  return {
    type: "relay.ready",
    protocol_version: message.protocol_version,
    relay_id: message.relay_id,
    session_id: message.session_id,
    issued_at: message.issued_at,
    revocation: message.revocation,
  };
}

export function relayRevocationPayload(message: Omit<RelayRevocationMessage, "type" | "signature">): Record<string, unknown> {
  return {
    type: "relay.revocation",
    protocol_version: message.protocol_version,
    relay_id: message.relay_id,
    revocation: message.revocation,
  };
}

/** The payload an operator key signs for a revocation scope. */
export function operatorScopePayload(scope: OperatorScope): Record<string, unknown> {
  return {
    type: "federation.operator_scope",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    scope,
  };
}

/** Status shape shared by `usb mesh federation status` and the daemon runtime. */
export interface FederationPeerStatus {
  node_id: string;
  workspace_id: string;
  state: "PAIRED" | "REVOKED";
  paired_at: string;
  updated_at: string;
  remote: boolean;
}

export interface FederationStatus {
  initialized: boolean;
  node_id: string | null;
  fingerprint: string | null;
  state: FederationNodeState | "UNINITIALIZED";
  workspace_id: string | null;
  relay_url: string | null;
  relay_fingerprint: string | null;
  relay_public_key_known: boolean;
  peers: FederationPeerStatus[];
  pending_pairings: number;
  revocation_generation: number;
  /** Highest operator-signed revocation generation observed (rollback high-water). */
  revocation_high_water: number;
  revocations: Array<{ node_id: string; by_node_id: string; reason: string; revoked_at: string; generation: number }>;
  /** Local-only distrusts: no frame is broadcast and the peer's membership is untouched. */
  distrusts: Array<{ node_id: string; reason: string; created_at: string }>;
  operator_id: string | null;
  operator_key_file: string | null;
  /** Operator public keys pinned from signed pairing records (never private keys). */
  operator_keys: Array<{ operator_id: string; workspace_id: string; source_node_id: string }>;
  revocation_freshness: {
    verified: boolean;
    code: FederationErrorCode | null;
    generation: number | null;
    issued_at: string | null;
    digest: string | null;
  };
  last_refusal: { code: string; detail: string; at: string; message_type: string } | null;
  key_file: string | null;
  state_dir: string | null;
  federation_enabled: boolean;
  runtime: FederationRuntimeSnapshot | null;
}

export interface FederationRuntimeSnapshot {
  schema: "usb-mesh-federation-runtime/v1";
  pid: number;
  node_id: string;
  relay_url: string | null;
  connected: boolean;
  started_at: string;
  updated_at: string;
  reconnect_attempts: number;
  last_error: string | null;
  session_id: string | null;
  tls_version: string | null;
}
