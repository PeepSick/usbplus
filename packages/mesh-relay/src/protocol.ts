/**
 * `usb-mesh-relay/v1` wire constants and signing helpers (phase 7.1).
 *
 * This package is standalone and depends only on `ws` + `node:*`; the wire
 * strings are duplicated from `packages/mesh/src/federation/protocol.ts` and
 * the 7.1 test asserts both copies match. The relay signs only:
 *   - its handshake challenge (proof it holds the relay key),
 *   - the readiness frame,
 *   - revocation freshness snapshots (a liveness statement, not authorization).
 * It never signs a membership, pairing or batch statement.
 */
import crypto from "node:crypto";
import { canonicalJson } from "./canonical.js";

export const RELAY_PROTOCOL_VERSION = "usb-mesh-relay/v1";
export const FEDERATION_PROTOCOL_VERSION = "usb-mesh-federation/v1";
export const RELAY_STATE_SCHEMA = "usb-mesh-relay-state/v1";
export const RELAY_KEY_SCHEMA = "usb-mesh-relay-key/v1";
export const RELAY_ID_PREFIX = "usb-mesh-relay:";
export const OPERATOR_ID_PREFIX = "usb-mesh-operator:";
export const RELAY_BATCH_SCHEMA = "usb-mesh-federation-batch/v1";
export const RELAY_RECEIPT_SCHEMA = "usb-mesh-relay-receipt/v1";
/** Phase 7.3 coordination frames: the relay routes them, it never signs them. */
export const RELAY_COORDINATION_REQUEST_SCHEMA = "usb-mesh-coordination-request/v1";
export const RELAY_COORDINATION_RESPONSE_SCHEMA = "usb-mesh-coordination-response/v1";

export const RELAY_ID_RE = /^usb-mesh-relay:[A-Z2-7]{52}$/;
export const NODE_ID_RE = /^usb-mesh-node:[A-Z2-7]{52}$/;
export const OPERATOR_ID_RE = /^usb-mesh-operator:[A-Z2-7]{52}$/;
export const WORKSPACE_RE = /^ws_[0-9A-HJKMNP-TV-Z]{26}$/;
export const TOKEN_HASH_RE = /^[a-f0-9]{64}$/;

export const OPERATOR_SCOPE_MAX_AGE_MS = 5 * 60_000;
export const OPERATOR_SCOPE_MAX_TTL_MS = 10 * 60_000;

/** Operator authorization carried inside `federation.revoke.revocation`. */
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
  value: string;
}

/** The payload an operator key signs for a revocation scope. */
export function operatorScopePayload(scope: OperatorScope): Record<string, unknown> {
  return {
    type: "federation.operator_scope",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    scope,
  };
}

export interface PairingOperatorBinding {
  role: "request" | "approve";
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  token_hash: string;
  nonce: string;
  expires_at: string;
  operator_id: string;
  operator_public_key: string;
  request_nonce?: string;
}

/** The payload an operator key signs to authorize a pairing leg. */
export function pairingOperatorPayload(binding: PairingOperatorBinding): Record<string, unknown> {
  const base = {
    type: "federation.pair_operator",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    role: binding.role,
    workspace_id: binding.workspace_id,
    requester_node_id: binding.requester_node_id,
    target_node_id: binding.target_node_id,
    token_hash: binding.token_hash,
    nonce: binding.nonce,
    expires_at: binding.expires_at,
    operator_id: binding.operator_id,
    operator_public_key: binding.operator_public_key,
  };
  return binding.request_nonce ? { ...base, request_nonce: binding.request_nonce } : base;
}

export const DEFAULT_PAIRING_TTL_MS = 10 * 60_000;
/** A batch envelope can be up to 1 MiB; the relay frame limit allows the wrapper. */
export const DEFAULT_MAX_FRAME_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_CONNECTIONS = 64;
export const DEFAULT_MAX_MESSAGES_PER_MINUTE = 240;
export const DEFAULT_IDLE_TIMEOUT_MS = 90_000;
export const DEFAULT_QUEUE_LIMIT = 64;
export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000;
export const CLOCK_SKEW_MS = 120_000;
export const DEFAULT_BATCH_TTL_MS = 24 * 60 * 60_000;
export const DEFAULT_MAX_QUEUE_BATCHES = 512;
export const DEFAULT_MAX_QUEUE_BATCHES_PER_ORIGIN = 64;
export const DEFAULT_MAX_QUEUE_BYTES = 32 * 1024 * 1024;

export interface RelayRevocationSnapshot {
  relay_id: string;
  generation: number;
  digest: string;
  issued_at: string;
  signature: string;
}

export function relayChallengePayload(input: {
  relay_id: string;
  relay_public_key: string;
  nonce: string;
  issued_at: string;
}): Record<string, unknown> {
  return {
    type: "relay.challenge",
    protocol_version: RELAY_PROTOCOL_VERSION,
    relay_id: input.relay_id,
    relay_public_key: input.relay_public_key,
    nonce: input.nonce,
    issued_at: input.issued_at,
  };
}

export function relayReadyPayload(input: {
  relay_id: string;
  session_id: string;
  issued_at: string;
  revocation: RelayRevocationSnapshot | null;
}): Record<string, unknown> {
  return {
    type: "relay.ready",
    protocol_version: RELAY_PROTOCOL_VERSION,
    relay_id: input.relay_id,
    session_id: input.session_id,
    issued_at: input.issued_at,
    revocation: input.revocation,
  };
}

export function relaySnapshotPayload(input: {
  relay_id: string;
  generation: number;
  digest: string;
  issued_at: string;
}): Record<string, unknown> {
  return {
    type: "relay.revocation_snapshot",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    relay_id: input.relay_id,
    generation: input.generation,
    digest: input.digest,
    issued_at: input.issued_at,
  };
}

/** SHA-256 over the sorted revoked node ids; part of the signed snapshot. */
export function revocationDigest(nodeIds: Iterable<string>): string {
  const sorted = [...new Set(nodeIds)].sort();
  return crypto.createHash("sha256").update(sorted.join("\n"), "utf8").digest("hex");
}

export function signPayload(payload: unknown, privateKey: crypto.KeyObject): string {
  return crypto.sign(null, Buffer.from(canonicalJson(payload), "utf8"), privateKey).toString("base64url");
}

export function verifyPayload(payload: unknown, signature: string, publicKey: crypto.KeyObject): boolean {
  try {
    return crypto.verify(null, Buffer.from(canonicalJson(payload), "utf8"), publicKey, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

export interface RelayLogEntry {
  ts: string;
  event: string;
  [key: string]: unknown;
}

export interface RelayLimits {
  maxFrameBytes: number;
  maxConnections: number;
  maxMessagesPerMinute: number;
  idleTimeoutMs: number;
  queueLimit: number;
  pairingTtlMs: number;
  handshakeTimeoutMs: number;
  /** Store-and-forward bounds (phase 7.2): total/per-origin batches, bytes, TTL. */
  maxQueueBatches: number;
  maxQueueBatchesPerOrigin: number;
  maxQueueBytes: number;
  batchTtlMs: number;
}

export const DEFAULT_LIMITS: RelayLimits = {
  maxFrameBytes: DEFAULT_MAX_FRAME_BYTES,
  maxConnections: DEFAULT_MAX_CONNECTIONS,
  maxMessagesPerMinute: DEFAULT_MAX_MESSAGES_PER_MINUTE,
  idleTimeoutMs: DEFAULT_IDLE_TIMEOUT_MS,
  queueLimit: DEFAULT_QUEUE_LIMIT,
  pairingTtlMs: DEFAULT_PAIRING_TTL_MS,
  handshakeTimeoutMs: DEFAULT_HANDSHAKE_TIMEOUT_MS,
  maxQueueBatches: DEFAULT_MAX_QUEUE_BATCHES,
  maxQueueBatchesPerOrigin: DEFAULT_MAX_QUEUE_BATCHES_PER_ORIGIN,
  maxQueueBytes: DEFAULT_MAX_QUEUE_BYTES,
  batchTtlMs: DEFAULT_BATCH_TTL_MS,
};

/**
 * Relay receipt: proves only that the relay accepted/stored/forwarded a batch.
 * It is never a destination/delivery receipt and the relay never signs that a
 * peer applied anything.
 */
export interface RelayReceipt {
  schema: typeof RELAY_RECEIPT_SCHEMA;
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
  signature: { alg: "Ed25519"; key_id: string; value: string };
}

/** The payload the relay signs for a relay receipt. */
export function relayReceiptPayload(receipt: Omit<RelayReceipt, "signature"> | RelayReceipt): Record<string, unknown> {
  return {
    schema: receipt.schema,
    kind: receipt.kind,
    relay_id: receipt.relay_id,
    batch_id: receipt.batch_id,
    workspace_id: receipt.workspace_id,
    origin_node_id: receipt.origin_node_id,
    origin_seq: receipt.origin_seq,
    status: receipt.status,
    recipients: receipt.recipients,
    protocol_version: receipt.protocol_version,
    issued_at: receipt.issued_at,
  };
}
