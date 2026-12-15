/**
 * Phase 7.2 — signed federation batches, origin chains and receipts.
 *
 * A batch is the only cross-node delivery unit. It is signed (Ed25519) over a
 * canonical (JCS/RFC 8785) encoding of every field except `signature`:
 * `{batch_id, workspace_id, origin_node_id, origin_seq, prev_batch_hash,
 * created_at, protocol_version, recipients, events[], receipt_for}`.
 * `origin_seq` is strictly increasing per origin and `prev_batch_hash` chains
 * batches (`sha256` of the canonical prior signed batch). The genesis
 * `prev_batch_hash` is 64 zero hex digits.
 *
 * Receipts are deliberately two different types:
 *   - the relay receipt proves only that the relay accepted/stored/forwarded;
 *   - the destination receipt proves the destination durably applied the batch.
 * A relay receipt is never accepted where a destination receipt is required.
 */
import {
  FederationError,
  FEDERATION_BATCH_MAX_BYTES,
  FEDERATION_BATCH_MAX_EVENTS,
  FEDERATION_BATCH_REPLAY_WINDOW_MS,
  FEDERATION_BATCH_SCHEMA,
  FEDERATION_BATCH_ID_RE,
  FEDERATION_CLOCK_SKEW_MS,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_RECEIPT_SCHEMA,
  FEDERATION_RELAY_RECEIPT_SCHEMA,
  FEDERATION_WORKSPACE_RE,
  type FederationBatch,
  type FederationBatchEvent,
  type FederationBatchSignature,
  type FederationDestinationReceipt,
  type FederationErrorCode,
  type FederationKeyring,
  type FederationRelayReceipt,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { nodeIdFromPublicKeyB64, relayIdFromPublicKeyB64, signNodePayload, verifyNodePayload, type NodeIdentity } from "./identity.js";
import { sha256Hex } from "../store/fsutil.js";
import { ulid } from "../protocol/ids.js";

export const FEDERATION_BATCH_GENESIS_HASH = `sha256:${"0".repeat(64)}`;
export const FEDERATION_BATCH_HASH_RE = /^sha256:[a-f0-9]{64}$/;

export interface BatchVerifyResult {
  ok: boolean;
  code: FederationErrorCode | null;
  detail: string;
  hash: string | null;
}

export interface BatchEnvelopeLimits {
  maxEvents?: number;
  maxBytes?: number;
  replayWindowMs?: number;
  now?: number;
  /** Verify signature against this Ed25519 public key (the paired origin). */
  originPublicKey?: string;
  /** Authorized origin keys from a verified stable-id rotation chain. */
  originKeyring?: FederationKeyring;
  /** Require this origin node id (and that the key derives to it). */
  expectedOriginNodeId?: string;
  expectedWorkspaceId?: string;
  /** If set, this node id must be listed in `recipients`. */
  expectedRecipientNodeId?: string;
}

function fail(code: FederationErrorCode, detail: string, hash: string | null = null): BatchVerifyResult {
  return { ok: false, code, detail, hash };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The canonical payload an origin signs. `signature` is excluded. */
export function batchSigningPayload(batch: Omit<FederationBatch, "signature"> | FederationBatch): Record<string, unknown> {
  return {
    batch_id: batch.batch_id,
    workspace_id: batch.workspace_id,
    origin_node_id: batch.origin_node_id,
    origin_seq: batch.origin_seq,
    prev_batch_hash: batch.prev_batch_hash,
    created_at: batch.created_at,
    protocol_version: batch.protocol_version,
    recipients: batch.recipients,
    events: batch.events,
    receipt_for: batch.receipt_for,
  };
}

/** `sha256` of the canonical full signed batch — what the next batch chains on. */
export function federationBatchHash(batch: FederationBatch): string {
  return `sha256:${sha256Hex(canonicalJson(batch))}`;
}

export function federationBatchSigningBytes(batch: FederationBatch | Omit<FederationBatch, "signature">): Buffer {
  return Buffer.from(canonicalJson(batchSigningPayload(batch)), "utf8");
}

/** Structural limits independent of the signer. */
export function validateBatchShape(
  batch: unknown,
  options: BatchEnvelopeLimits = {},
): { ok: true; value: FederationBatch } | { ok: false; code: FederationErrorCode; detail: string } {
  if (!isRecord(batch)) return { ok: false, code: "federation_invalid_message", detail: "batch is not an object" };
  if (batch.schema !== FEDERATION_BATCH_SCHEMA) {
    return { ok: false, code: "federation_version_unsupported", detail: "batch schema mismatch" };
  }
  if (batch.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return { ok: false, code: "federation_version_unsupported", detail: `batch protocol ${String(batch.protocol_version)} is not supported` };
  }
  if (typeof batch.batch_id !== "string" || !FEDERATION_BATCH_ID_RE.test(batch.batch_id)) {
    return { ok: false, code: "federation_invalid_message", detail: "batch_id is malformed" };
  }
  if (typeof batch.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(batch.workspace_id)) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "batch workspace is malformed" };
  }
  if (typeof batch.origin_node_id !== "string" || !/^usb-mesh-node:[A-Z2-7]{52}$/.test(batch.origin_node_id)) {
    return { ok: false, code: "federation_invalid_message", detail: "batch origin_node_id is malformed" };
  }
  if (!Number.isInteger(batch.origin_seq) || (batch.origin_seq as number) < 1) {
    return { ok: false, code: "federation_invalid_message", detail: "origin_seq must be a positive integer" };
  }
  if (typeof batch.prev_batch_hash !== "string" || !FEDERATION_BATCH_HASH_RE.test(batch.prev_batch_hash)) {
    return { ok: false, code: "federation_invalid_message", detail: "prev_batch_hash is malformed" };
  }
  const createdAt = typeof batch.created_at === "string" ? Date.parse(batch.created_at) : NaN;
  if (!Number.isFinite(createdAt)) {
    return { ok: false, code: "federation_invalid_message", detail: "created_at is malformed" };
  }
  if (batch.receipt_for !== null && (typeof batch.receipt_for !== "string" || !FEDERATION_BATCH_ID_RE.test(batch.receipt_for))) {
    return { ok: false, code: "federation_invalid_message", detail: "receipt_for is malformed" };
  }
  if (!Array.isArray(batch.recipients) || batch.recipients.length === 0) {
    return { ok: false, code: "federation_invalid_message", detail: "recipients must be a non-empty array" };
  }
  const seenRecipients = new Set<string>();
  for (const recipient of batch.recipients) {
    if (typeof recipient !== "string" || !/^usb-mesh-node:[A-Z2-7]{52}$/.test(recipient) || recipient === batch.origin_node_id) {
      return { ok: false, code: "federation_invalid_message", detail: "recipient is malformed" };
    }
    if (seenRecipients.has(recipient)) {
      return { ok: false, code: "federation_invalid_message", detail: "duplicate recipient" };
    }
    seenRecipients.add(recipient);
  }
  if (!Array.isArray(batch.events)) {
    return { ok: false, code: "federation_invalid_message", detail: "events must be an array" };
  }
  const maxEvents = options.maxEvents ?? FEDERATION_BATCH_MAX_EVENTS;
  if (batch.events.length > maxEvents) {
    return { ok: false, code: "federation_batch_too_large", detail: `batch has ${batch.events.length} events; max ${maxEvents}` };
  }
  const seenEvents = new Set<string>();
  for (const item of batch.events) {
    if (!isRecord(item) || typeof item.event_id !== "string" || item.event_id.length === 0 || item.event_id.length > 128) {
      return { ok: false, code: "federation_invalid_message", detail: "event_id is missing or malformed" };
    }
    if (!isRecord(item.event)) {
      return { ok: false, code: "federation_invalid_message", detail: "event is not an object" };
    }
    if (typeof item.event.id === "string" && item.event.id !== item.event_id) {
      return { ok: false, code: "federation_invalid_message", detail: "event_id does not match event.id" };
    }
    if (seenEvents.has(item.event_id)) {
      return { ok: false, code: "federation_invalid_message", detail: "duplicate event_id inside one batch" };
    }
    seenEvents.add(item.event_id);
    if (item.content !== undefined && item.content !== null && !isRecord(item.content)) {
      return { ok: false, code: "federation_invalid_message", detail: "content must be an E2E envelope object" };
    }
  }
  const signature = batch.signature;
  if (!isRecord(signature) || signature.alg !== "Ed25519"
    || typeof signature.key_id !== "string" || signature.key_id.length === 0
    || typeof signature.value !== "string" || signature.value.length === 0) {
    return { ok: false, code: "federation_signature_invalid", detail: "signature is missing or malformed" };
  }
  const maxBytes = options.maxBytes ?? FEDERATION_BATCH_MAX_BYTES;
  const bytes = Buffer.byteLength(canonicalJson(batch), "utf8");
  if (bytes > maxBytes) {
    return { ok: false, code: "federation_batch_too_large", detail: `batch is ${bytes} bytes; max ${maxBytes}` };
  }
  const now = options.now ?? Date.now();
  const replayWindowMs = options.replayWindowMs ?? FEDERATION_BATCH_REPLAY_WINDOW_MS;
  if (now - createdAt > replayWindowMs || createdAt - now > FEDERATION_CLOCK_SKEW_MS) {
    return { ok: false, code: "federation_replay", detail: "batch created_at is outside the replay window" };
  }
  if (options.expectedOriginNodeId && batch.origin_node_id !== options.expectedOriginNodeId) {
    return { ok: false, code: "federation_not_paired", detail: "batch origin is not the expected peer" };
  }
  if (options.expectedWorkspaceId && batch.workspace_id !== options.expectedWorkspaceId) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "batch workspace differs from the local workspace" };
  }
  if (options.expectedRecipientNodeId && !(batch.recipients as string[]).includes(options.expectedRecipientNodeId)) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "this node is not a listed recipient of the batch" };
  }
  return { ok: true, value: batch as unknown as FederationBatch };
}

/** Full verification: shape, key/id binding and Ed25519 signature. */
export function verifyFederationBatch(batch: unknown, options: BatchEnvelopeLimits = {}): BatchVerifyResult {
  const shape = validateBatchShape(batch, options);
  if (!shape.ok) return fail(shape.code, shape.detail);
  const value = shape.value;
  const hash = federationBatchHash(value);
  if (options.originKeyring) {
    if (options.originKeyring.node_id !== value.origin_node_id) {
      return fail("federation_not_paired", "origin keyring is for a different stable node id", hash);
    }
    if (options.originKeyring.keys.length === 0) {
      return fail("federation_key_unknown", "no authorized origin key is available at this time", hash);
    }
    const key = options.originKeyring.keys.find((entry) => entry.key_id === value.signature.key_id);
    if (!key) {
      return fail("federation_key_retired", "batch signature key is unknown or retired", hash);
    }
    if (!verifyNodePayload(batchSigningPayload(value), value.signature.value, key.public_key)) {
      return fail("federation_signature_invalid", "batch signature is invalid", hash);
    }
    return { ok: true, code: null, detail: "batch verified", hash };
  }
  if (!options.originPublicKey) {
    return fail("federation_not_paired", "no origin public key is pinned for the batch", hash);
  }
  let derived: { node_id: string; key_id: string };
  try {
    derived = nodeIdFromPublicKeyB64(options.originPublicKey);
  } catch {
    return fail("federation_signature_invalid", "origin public key is invalid", hash);
  }
  if (derived.node_id !== value.origin_node_id) {
    return fail("federation_not_paired", "origin public key does not derive to origin_node_id", hash);
  }
  if (value.signature.key_id !== derived.key_id) {
    return fail("federation_signature_invalid", "signature key_id does not match the origin key", hash);
  }
  if (!verifyNodePayload(batchSigningPayload(value), value.signature.value, options.originPublicKey)) {
    return fail("federation_signature_invalid", "batch signature is invalid", hash);
  }
  return { ok: true, code: null, detail: "batch verified", hash };
}

export interface CreateBatchOptions {
  identity: NodeIdentity;
  workspaceId: string;
  originSeq: number;
  prevBatchHash: string;
  recipients: string[];
  events: FederationBatchEvent[];
  receiptFor?: string | null;
  batchId?: string;
  now?: number;
}

export function createFederationBatch(options: CreateBatchOptions): FederationBatch {
  const identity = options.identity;
  if (options.events.length > FEDERATION_BATCH_MAX_EVENTS) {
    throw new FederationError("federation_batch_too_large", "too many events in one batch");
  }
  if (options.recipients.length === 0) {
    throw new FederationError("federation_invalid_message", "a batch needs at least one recipient");
  }
  const unsigned: Omit<FederationBatch, "signature"> = {
    schema: FEDERATION_BATCH_SCHEMA,
    batch_id: options.batchId ?? `fb_${ulid(options.now ?? Date.now())}`,
    workspace_id: options.workspaceId,
    origin_node_id: identity.node_id,
    origin_seq: options.originSeq,
    prev_batch_hash: options.prevBatchHash,
    created_at: new Date(options.now ?? Date.now()).toISOString(),
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    recipients: [...options.recipients],
    events: options.events,
    receipt_for: options.receiptFor ?? null,
  };
  const signature: FederationBatchSignature = {
    alg: "Ed25519",
    key_id: identity.key_id,
    value: signNodePayload(batchSigningPayload(unsigned), identity),
  };
  const batch: FederationBatch = { ...unsigned, signature };
  const shape = validateBatchShape(batch, { now: options.now, maxBytes: Number.MAX_SAFE_INTEGER });
  if (!shape.ok) throw new FederationError(shape.code, shape.detail);
  if (Buffer.byteLength(canonicalJson(batch), "utf8") > FEDERATION_BATCH_MAX_BYTES) {
    throw new FederationError("federation_batch_too_large", "batch exceeds 1 MiB");
  }
  return batch;
}

/* ------------------------------------------------------------------ */
/* Receipts                                                            */
/* ------------------------------------------------------------------ */

export function destinationReceiptSigningPayload(
  receipt: Omit<FederationDestinationReceipt, "signature"> | FederationDestinationReceipt,
): Record<string, unknown> {
  return {
    schema: receipt.schema,
    kind: receipt.kind,
    receipt_for: receipt.receipt_for,
    batch_id: receipt.batch_id,
    workspace_id: receipt.workspace_id,
    origin_node_id: receipt.origin_node_id,
    origin_seq: receipt.origin_seq,
    applied_seq: receipt.applied_seq,
    recipient_node_id: receipt.recipient_node_id,
    protocol_version: receipt.protocol_version,
    created_at: receipt.created_at,
  };
}

export function createDestinationReceipt(options: {
  identity: NodeIdentity;
  batch: FederationBatch;
  appliedSeq: number;
  now?: number;
}): FederationDestinationReceipt {
  const unsigned: Omit<FederationDestinationReceipt, "signature"> = {
    schema: FEDERATION_RECEIPT_SCHEMA,
    kind: "destination",
    receipt_for: options.batch.batch_id,
    batch_id: options.batch.batch_id,
    workspace_id: options.batch.workspace_id,
    origin_node_id: options.batch.origin_node_id,
    origin_seq: options.batch.origin_seq,
    applied_seq: options.appliedSeq,
    recipient_node_id: options.identity.node_id,
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    created_at: new Date(options.now ?? Date.now()).toISOString(),
  };
  return {
    ...unsigned,
    signature: {
      alg: "Ed25519",
      key_id: options.identity.key_id,
      value: signNodePayload(destinationReceiptSigningPayload(unsigned), options.identity),
    },
  };
}

export function verifyDestinationReceipt(
  receipt: unknown,
  options: {
    recipientPublicKey?: string;
    recipientKeyring?: FederationKeyring;
    expected?: {
      batchId?: string;
      originNodeId?: string;
      originSeq?: number;
      workspaceId?: string;
      recipientNodeId?: string;
      appliedSeq?: number;
    };
    now?: number;
    maxAgeMs?: number;
  },
): BatchVerifyResult {
  if (!isRecord(receipt)) return fail("federation_receipt_invalid", "receipt is not an object");
  if (receipt.schema !== FEDERATION_RECEIPT_SCHEMA || receipt.kind !== "destination") {
    return fail("federation_receipt_invalid", "not a destination receipt");
  }
  if (receipt.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return fail("federation_version_unsupported", "receipt protocol version is not supported");
  }
  if (typeof receipt.batch_id !== "string" || receipt.receipt_for !== receipt.batch_id) {
    return fail("federation_receipt_invalid", "receipt batch id is missing or mismatched");
  }
  if (!Number.isInteger(receipt.origin_seq) || (receipt.origin_seq as number) < 1
    || !Number.isInteger(receipt.applied_seq) || (receipt.applied_seq as number) < 0) {
    return fail("federation_receipt_invalid", "receipt sequence is invalid");
  }
  if (receipt.origin_seq !== receipt.applied_seq) {
    // The destination cursor is the origin sequence it has durably reached.
    return fail("federation_receipt_invalid", "receipt applied_seq does not match origin_seq");
  }
  const signature = receipt.signature;
  if (!isRecord(signature) || signature.alg !== "Ed25519"
    || typeof signature.key_id !== "string" || typeof signature.value !== "string") {
    return fail("federation_receipt_invalid", "receipt signature is malformed");
  }
  let signingPublicKey: string;
  if (options.recipientKeyring) {
    if (options.recipientKeyring.node_id !== receipt.recipient_node_id) {
      return fail("federation_receipt_invalid", "receipt keyring is for a different stable node id");
    }
    const key = options.recipientKeyring.keys.find((entry) => entry.key_id === signature.key_id);
    if (!key) {
      return fail("federation_key_retired", "receipt signature key is unknown or retired");
    }
    signingPublicKey = key.public_key;
  } else {
    if (!options.recipientPublicKey) {
      return fail("federation_not_paired", "no destination public key is pinned for the receipt");
    }
    let derived: { node_id: string; key_id: string };
    try {
      derived = nodeIdFromPublicKeyB64(options.recipientPublicKey);
    } catch {
      return fail("federation_receipt_invalid", "receipt signer public key is invalid");
    }
    if (derived.node_id !== receipt.recipient_node_id || signature.key_id !== derived.key_id) {
      return fail("federation_receipt_invalid", "receipt signer key does not match recipient_node_id");
    }
    signingPublicKey = options.recipientPublicKey;
  }
  const now = options.now ?? Date.now();
  const createdAt = Date.parse(String(receipt.created_at));
  if (!Number.isFinite(createdAt) || now - createdAt > (options.maxAgeMs ?? FEDERATION_BATCH_REPLAY_WINDOW_MS)
    || createdAt - now > FEDERATION_CLOCK_SKEW_MS) {
    return fail("federation_receipt_invalid", "receipt is outside the freshness window");
  }
  const expected = options.expected ?? {};
  if (expected.batchId !== undefined && receipt.batch_id !== expected.batchId) {
    return fail("federation_receipt_invalid", "receipt batch id does not match the sent batch");
  }
  if (expected.originNodeId !== undefined && receipt.origin_node_id !== expected.originNodeId) {
    return fail("federation_receipt_invalid", "receipt origin does not match");
  }
  if (expected.originSeq !== undefined && receipt.origin_seq !== expected.originSeq) {
    return fail("federation_receipt_invalid", "receipt origin_seq does not match");
  }
  if (expected.workspaceId !== undefined && receipt.workspace_id !== expected.workspaceId) {
    return fail("federation_receipt_invalid", "receipt workspace does not match");
  }
  if (expected.recipientNodeId !== undefined && receipt.recipient_node_id !== expected.recipientNodeId) {
    return fail("federation_receipt_invalid", "receipt recipient does not match");
  }
  if (expected.appliedSeq !== undefined && receipt.applied_seq !== expected.appliedSeq) {
    return fail("federation_receipt_invalid", "receipt applied_seq does not match");
  }
  if (!verifyNodePayload(destinationReceiptSigningPayload(receipt as unknown as FederationDestinationReceipt), signature.value, signingPublicKey)) {
    return fail("federation_receipt_invalid", "receipt signature is invalid");
  }
  return { ok: true, code: null, detail: "destination receipt verified", hash: null };
}

export function relayReceiptSigningPayload(
  receipt: Omit<FederationRelayReceipt, "signature"> | FederationRelayReceipt,
): Record<string, unknown> {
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

export function verifyRelayReceipt(
  receipt: unknown,
  options: { relayPublicKey: string; expectedRelayId?: string; expectedBatchId?: string },
): BatchVerifyResult {
  if (!isRecord(receipt)) return fail("federation_receipt_invalid", "receipt is not an object");
  if (receipt.schema !== FEDERATION_RELAY_RECEIPT_SCHEMA || receipt.kind !== "relay") {
    return fail("federation_receipt_invalid", "not a relay receipt");
  }
  const status = receipt.status;
  if (status !== "accepted" && status !== "stored" && status !== "forwarded") {
    return fail("federation_receipt_invalid", "relay receipt status is invalid");
  }
  if (!Array.isArray(receipt.recipients)) {
    return fail("federation_receipt_invalid", "relay receipt recipients are missing");
  }
  for (const entry of receipt.recipients) {
    if (!isRecord(entry) || typeof entry.node_id !== "string" || (entry.state !== "forwarded" && entry.state !== "queued")) {
      return fail("federation_receipt_invalid", "relay receipt recipient state is invalid");
    }
  }
  const signature = receipt.signature;
  if (!isRecord(signature) || signature.alg !== "Ed25519" || typeof signature.value !== "string") {
    return fail("federation_receipt_invalid", "relay receipt signature is malformed");
  }
  const relayId = receipt.relay_id;
  if (typeof relayId !== "string" || !/^usb-mesh-relay:[A-Z2-7]{52}$/.test(relayId)) {
    return fail("federation_receipt_invalid", "relay receipt relay_id is invalid");
  }
  if (options.expectedRelayId !== undefined && relayId !== options.expectedRelayId) {
    return fail("federation_receipt_invalid", "relay receipt comes from another relay");
  }
  if (options.expectedBatchId !== undefined && receipt.batch_id !== options.expectedBatchId) {
    return fail("federation_receipt_invalid", "relay receipt batch id does not match");
  }
  let derivedRelayId: string;
  try {
    derivedRelayId = relayIdFromPublicKeyB64(options.relayPublicKey).relay_id;
  } catch {
    return fail("federation_receipt_invalid", "relay public key is invalid");
  }
  if (derivedRelayId !== relayId) {
    return fail("federation_receipt_invalid", "relay receipt relay_id does not derive from the relay key");
  }
  if (!verifyNodePayload(relayReceiptSigningPayload(receipt as unknown as FederationRelayReceipt), signature.value, options.relayPublicKey)) {
    return fail("federation_receipt_invalid", "relay receipt signature is invalid");
  }
  return { ok: true, code: null, detail: "relay receipt verified (acceptance only, not delivery)", hash: null };
}

/** True only for a destination receipt; a relay receipt is never delivery. */
export function isDestinationReceipt(value: unknown): value is FederationDestinationReceipt {
  return isRecord(value) && value.schema === FEDERATION_RECEIPT_SCHEMA && value.kind === "destination";
}

/** True only for a relay receipt; relay receipts are not delivery proof. */
export function isRelayReceipt(value: unknown): value is FederationRelayReceipt {
  return isRecord(value) && value.schema === FEDERATION_RELAY_RECEIPT_SCHEMA && value.kind === "relay";
}
