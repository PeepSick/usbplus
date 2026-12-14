/**
 * `usb-mesh-federation/v1` node-side protocol constants, message types and
 * stable error codes (phase 7.1).
 *
 * Scope of 7.1: node identity, relay transport, operator pairing, revocation and
 * health. Batch replication (7.2), E2E DIRECT content (7.2/7.4) and cross-node
 * locks/tasks (7.3) are deliberately absent: no `events` field exists here.
 *
 * The relay package keeps its own copy of the wire strings because it is a
 * separate self-hosted package; `scripts/check-federation-7.1.mjs` asserts both
 * copies stay identical.
 */
import type { FederationNodeState } from "./state.js";

export const FEDERATION_PROTOCOL_VERSION = "usb-mesh-federation/v1";
export const FEDERATION_RELAY_PROTOCOL_VERSION = "usb-mesh-relay/v1";
export const FEDERATION_STATE_SCHEMA = "usb-mesh-federation-state/v1";
export const FEDERATION_NODE_KEY_SCHEMA = "usb-mesh-federation-node-key/v1";
export const FEDERATION_NODE_ID_PREFIX = "usb-mesh-node:";
export const FEDERATION_RELAY_ID_PREFIX = "usb-mesh-relay:";
export const FEDERATION_PAIRING_TOKEN_SCHEMA = "usb-mesh-federation-pairing-token/v1";

export const FEDERATION_NODE_ID_RE = /^usb-mesh-node:[A-Z2-7]{52}$/;
export const FEDERATION_RELAY_ID_RE = /^usb-mesh-relay:[A-Z2-7]{52}$/;
export const FEDERATION_WORKSPACE_RE = /^ws_[0-9A-HJKMNP-TV-Z]{26}$/;
export const FEDERATION_TOKEN_HASH_RE = /^[a-f0-9]{64}$/;

/** Pairing tokens are short-lived and single use; 10 minutes is the hard cap. */
export const FEDERATION_PAIRING_TTL_MS = 10 * 60_000;
export const FEDERATION_PAIRING_MIN_TTL_MS = 1_000;

/** Tolerance for `issued_at`/`expires_at` clock comparisons. */
export const FEDERATION_CLOCK_SKEW_MS = 120_000;

/** A relay revocation snapshot older than this is not fresh enough to authorize. */
export const FEDERATION_FRESHNESS_MAX_AGE_MS = 5 * 60_000;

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
  | "federation_operator_required";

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
  status: "ok" | "degraded";
  relay_id: string;
  uptime_s: number;
  nodes: number;
  connections: number;
  revoked_nodes: number;
  revocation_generation: number;
  pairing_ttl_ms: number;
  store_and_forward: "off";
  tls_version: string | null;
  limits: {
    max_connections: number;
    max_frame_bytes: number;
    max_messages_per_minute: number;
    idle_timeout_ms: number;
  };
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
  revocations: Array<{ node_id: string; by_node_id: string; reason: string; revoked_at: string; generation: number }>;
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
