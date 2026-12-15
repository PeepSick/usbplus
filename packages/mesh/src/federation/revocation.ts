/**
 * Operator revocation and unpairing (key-lifecycle.md §5, state-machines.md §1).
 *
 * Revocation is a **local operator action**: the record is signed with the local
 * node key and persisted in the local revocation set before any network I/O.
 * Broadcasting is best effort; if the relay is unreachable the local set still
 * refuses the revoked node. Receiving nodes refuse a revoked node immediately
 * even when the relay keeps forwarding, and a retired key id stays in the set so
 * replayed messages from it stay rejected.
 *
 * Revocation freshness uses a relay-signed generation snapshot. The relay is not
 * trusted for authorization, only for transport liveness: if a node cannot
 * verify that snapshot (missing, stale, tampered, rolled back or signed by the
 * wrong relay), peer authorization fails closed.
 */
import {
  FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_WORKSPACE_RE,
  type FederationErrorCode,
  type FederationKeyring,
  type FederationRevokeMessage,
  type FederationUnpairMessage,
  type OperatorScope,
  type RelayRevocationSnapshot,
  type SignedRevocation,
} from "./protocol.js";
import {
  nodeIdFromPublicKeyB64,
  relayIdFromPublicKeyB64,
  signNodePayload,
  verifyNodeProof,
  verifyNodePayload,
  type NodeIdentity,
} from "./identity.js";
import {
  createOperatorScope,
  operatorIdFromPublicKeyB64,
  signOperatorPayload,
  signOperatorScope,
  verifyOperatorPayload,
  verifyOperatorScope,
  type OperatorIdentity,
} from "./operator.js";
import {
  isRevoked,
  localHighWater,
  markPeerRevoked,
  type FederationDistrustRecord,
  type FederationRevocationRecord,
  type FederationStateFile,
  type StoredRelayRevocation,
} from "./state.js";

export const REVOCATION_SCHEMA = "usb-mesh-federation-revocation/v1";
export const DISTRUST_SCHEMA = "usb-mesh-federation-distrust/v1";

export function revocationPayload(revocation: SignedRevocation): Record<string, unknown> {
  return {
    type: "federation.revoke",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    revocation,
  };
}

export function createRevocation(options: {
  identity: NodeIdentity;
  operator: OperatorIdentity;
  targetNodeId: string;
  workspaceId: string;
  reason: string;
  generation: number;
  now?: number;
  scopeTtlMs?: number;
  scopeNonce?: string;
}): FederationRevocationRecord {
  const now = options.now ?? Date.now();
  if (options.operator.operator_id === options.identity.node_id) {
    throw new Error("operator identity must be distinct from the node identity");
  }
  const scope = createOperatorScope({
    workspaceId: options.workspaceId,
    targetNodeId: options.targetNodeId,
    action: "revoke",
    generation: options.generation,
    now,
    ttlMs: options.scopeTtlMs,
    nonce: options.scopeNonce,
  });
  const unsigned: SignedRevocation = {
    schema: REVOCATION_SCHEMA,
    workspace_id: options.workspaceId,
    revoked_node_id: options.targetNodeId,
    by_node_id: options.identity.node_id,
    by_public_key: options.identity.public_key,
    reason: options.reason.slice(0, 500),
    revoked_at: new Date(now).toISOString(),
    generation: options.generation,
    operator_scope: scope,
    operator_signature: signOperatorScope(options.operator, scope),
  };
  return {
    node_id: options.targetNodeId,
    workspace_id: unsigned.workspace_id,
    by_node_id: unsigned.by_node_id,
    by_public_key: unsigned.by_public_key,
    reason: unsigned.reason,
    revoked_at: unsigned.revoked_at,
    generation: unsigned.generation,
    operator_scope: unsigned.operator_scope,
    operator_signature: unsigned.operator_signature,
    signature: {
      alg: "Ed25519",
      key_id: options.identity.key_id,
      value: signNodePayload(revocationPayload(unsigned), options.identity),
    },
  };
}

export function revocationRecordToSigned(record: FederationRevocationRecord): SignedRevocation {
  return {
    schema: REVOCATION_SCHEMA,
    workspace_id: record.workspace_id,
    revoked_node_id: record.node_id,
    by_node_id: record.by_node_id,
    by_public_key: record.by_public_key,
    reason: record.reason,
    revoked_at: record.revoked_at,
    generation: record.generation,
    operator_scope: record.operator_scope,
    operator_signature: record.operator_signature,
  };
}

export function verifyRevocationRecord(options: {
  revocation: FederationRevocationRecord;
  now?: number;
  maxAgeMs?: number;
  /** Reject an operator-signed revocation at/below the local high-water mark. */
  minGeneration?: number;
  /** Pinned-operator decision; when omitted the caller must check the result. */
  isOperatorAuthorized?: (operatorPublicKey: string, workspaceId: string) => boolean;
  /** Authorized signer keys from a verified stable-id rotation chain. */
  signerKeyring?: FederationKeyring | null;
}): { ok: true; operator_id: string; operator_public_key: string } | { ok: false; code: FederationErrorCode; detail: string } {
  const record = options.revocation;
  const now = options.now ?? Date.now();
  const maxAgeMs = options.maxAgeMs ?? 24 * 60 * 60_000;
  if (!record || typeof record !== "object") {
    return { ok: false, code: "federation_invalid_message", detail: "revocation is not an object" };
  }
  if (record.signature?.alg !== "Ed25519") {
    return { ok: false, code: "federation_signature_invalid", detail: "revocation signature alg is invalid" };
  }
  if (record.node_id === record.by_node_id) {
    return { ok: false, code: "federation_pairing_binding_mismatch", detail: "a node cannot revoke itself as a peer" };
  }
  if (!FEDERATION_WORKSPACE_RE.test(record.workspace_id ?? "")) {
    return { ok: false, code: "federation_workspace_mismatch", detail: "revocation workspace is invalid" };
  }
  const revokedAt = Date.parse(record.revoked_at);
  if (!Number.isFinite(revokedAt)) return { ok: false, code: "federation_invalid_message", detail: "revocation timestamp is invalid" };
  if (now - revokedAt > maxAgeMs) return { ok: false, code: "federation_revocation_unverified", detail: "revocation is too old" };
  if (revokedAt - now > 120_000) return { ok: false, code: "federation_invalid_message", detail: "revocation timestamp is in the future" };
  let signingKey = record.by_public_key;
  if (options.signerKeyring) {
    if (options.signerKeyring.node_id !== record.by_node_id) {
      return { ok: false, code: "federation_signature_invalid", detail: "revocation keyring is for another node" };
    }
    const key = options.signerKeyring.keys.find((entry) => entry.public_key === record.by_public_key);
    if (!key) {
      return { ok: false, code: "federation_key_retired", detail: "revocation signer key is unknown or retired" };
    }
    signingKey = key.public_key;
  } else {
    let derived: { node_id: string };
    try {
      derived = nodeIdFromPublicKeyB64(record.by_public_key);
    } catch {
      return { ok: false, code: "federation_node_key_invalid", detail: "revocation signer key is invalid" };
    }
    if (derived.node_id !== record.by_node_id) {
      return { ok: false, code: "federation_not_paired", detail: "revocation signer key does not match by_node_id" };
    }
  }
  if (!verifyNodePayload(revocationPayload(revocationRecordToSigned(record)), record.signature.value, signingKey)) {
    return { ok: false, code: "federation_signature_invalid", detail: "revocation signature is invalid" };
  }
  // A node key is necessary but never sufficient: the *operator* key must
  // authorize the workspace/target/action/generation within a freshness window.
  const operator = verifyOperatorScope({
    scope: record.operator_scope,
    signature: record.operator_signature,
    expected: { workspaceId: record.workspace_id, targetNodeId: record.node_id, action: "revoke" },
    now,
    maxAgeMs: FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS,
    minGeneration: options.minGeneration,
  });
  if (!operator.ok) return { ok: false, code: operator.code, detail: operator.detail };
  if (operator.operator_id === record.by_node_id) {
    return { ok: false, code: "federation_operator_not_authorized", detail: "operator id cannot be a node id" };
  }
  if (options.isOperatorAuthorized && !options.isOperatorAuthorized(operator.operator_public_key, record.workspace_id)) {
    return {
      ok: false,
      code: "federation_operator_not_authorized",
      detail: "operator key is not pinned for this workspace",
    };
  }
  return { ok: true, operator_id: operator.operator_id, operator_public_key: operator.operator_public_key };
}

/**
 * Apply a verified revocation locally. Idempotent; never removes an existing
 * revocation and never lowers the local generation.
 */
export function applyRevocation(
  state: FederationStateFile,
  record: FederationRevocationRecord,
  options: { now?: number } = {},
): { applied: boolean; self: boolean } {
  const already = isRevoked(state, record.node_id);
  if (!already) {
    state.revocations.push(record);
    state.revocation_generation = Math.max(state.revocation_generation, record.generation);
  }
  state.revocation_high_water = Math.max(state.revocation_high_water, record.generation);
  const self = record.node_id === state.node_id;
  if (self) {
    state.state = "REVOKED";
    return { applied: !already, self: true };
  }
  markPeerRevoked(state, record.node_id, options.now);
  return { applied: !already, self: false };
}

/** Highest generation already known locally (used to reject rollback). */
export function localRevocationGeneration(state: FederationStateFile): number {
  let generation = state.revocation_generation;
  for (const entry of state.revocations) generation = Math.max(generation, entry.generation);
  return Math.max(generation, localHighWater(state));
}

/** The payload the relay signs for a freshness snapshot. */
export function relaySnapshotPayload(snapshot: { relay_id: string; generation: number; digest: string; issued_at: string }): Record<string, unknown> {
  return {
    type: "relay.revocation_snapshot",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    relay_id: snapshot.relay_id,
    generation: snapshot.generation,
    digest: snapshot.digest,
    issued_at: snapshot.issued_at,
  };
}

export function verifyRelaySnapshotSignature(
  snapshot: { relay_id: string; generation: number; digest: string; issued_at: string; signature: string },
  relayPublicKey: string,
): boolean {
  let derived: { relay_id: string };
  try {
    derived = relayIdFromPublicKeyB64(relayPublicKey);
  } catch {
    return false;
  }
  if (derived.relay_id !== snapshot.relay_id) return false;
  return verifyNodePayload(relaySnapshotPayload(snapshot), snapshot.signature, relayPublicKey);
}

/**
 * Verify a stored relay snapshot. The relay key is the one pinned at init and
 * proven in the handshake; a snapshot signed by any other key is not fresh.
 */
export function verifyStoredRelaySnapshot(
  snapshot: StoredRelayRevocation,
  relayPublicKey: string | null,
): boolean {
  if (!relayPublicKey) return false;
  return verifyRelaySnapshotSignature(snapshot, relayPublicKey);
}

export function relaySnapshotFromStored(snapshot: StoredRelayRevocation): RelayRevocationSnapshot {
  return {
    relay_id: snapshot.relay_id,
    generation: snapshot.generation,
    digest: snapshot.digest,
    issued_at: snapshot.issued_at,
    signature: snapshot.signature,
  };
}

/* ------------------------------------------------------------------ */
/* Local distrust (never broadcast)                                    */
/* ------------------------------------------------------------------ */

export function distrustPayload(record: Omit<FederationDistrustRecord, "signature">): Record<string, unknown> {
  return {
    type: "federation.distrust",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    schema: DISTRUST_SCHEMA,
    workspace_id: record.workspace_id,
    target_node_id: record.node_id,
    reason: record.reason,
    created_at: record.created_at,
    operator_id: record.by_operator_id,
    operator_public_key: record.operator_public_key,
  };
}

/**
 * `federation distrust <node>`: local operator decision. The record is signed by
 * the local operator key and persisted, but **never sent anywhere**. It stops
 * local authorization/receiving from that peer and does not touch the peer's
 * federation membership or the relay registry.
 */
export function createDistrustRecord(options: {
  operator: OperatorIdentity;
  targetNodeId: string;
  workspaceId: string;
  reason: string;
  now?: number;
}): FederationDistrustRecord {
  const now = options.now ?? Date.now();
  const unsigned: Omit<FederationDistrustRecord, "signature"> = {
    node_id: options.targetNodeId,
    workspace_id: options.workspaceId,
    reason: options.reason.slice(0, 500),
    created_at: new Date(now).toISOString(),
    by_operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
  };
  return {
    ...unsigned,
    signature: signOperatorPayload(distrustPayload(unsigned), options.operator),
  };
}

export function verifyDistrustRecord(record: FederationDistrustRecord): boolean {
  if (record.by_operator_id !== operatorIdFromPublicKeyB64(record.operator_public_key).operator_id) {
    return false;
  }
  return verifyOperatorPayload(
    distrustPayload({
      node_id: record.node_id,
      workspace_id: record.workspace_id,
      reason: record.reason,
      created_at: record.created_at,
      by_operator_id: record.by_operator_id,
      operator_public_key: record.operator_public_key,
    }),
    record.signature,
    record.operator_public_key,
  );
}


/* ------------------------------------------------------------------ */
/* Unpair (membership removal, not revocation)                         */
/* ------------------------------------------------------------------ */

export function unpairPayload(message: Omit<FederationUnpairMessage, "type" | "signature">): Record<string, unknown> {
  return {
    type: "federation.unpair",
    protocol_version: message.protocol_version,
    workspace_id: message.workspace_id,
    by_node_id: message.by_node_id,
    by_public_key: message.by_public_key,
    target_node_id: message.target_node_id,
    issued_at: message.issued_at,
    reason: message.reason,
  };
}

export function createUnpairMessage(options: {
  identity: NodeIdentity;
  targetNodeId: string;
  workspaceId: string;
  reason: string;
  now?: number;
}): FederationUnpairMessage {
  const unsigned = {
    type: "federation.unpair" as const,
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    workspace_id: options.workspaceId,
    by_node_id: options.identity.node_id,
    by_public_key: options.identity.public_key,
    target_node_id: options.targetNodeId,
    issued_at: new Date(options.now ?? Date.now()).toISOString(),
    reason: options.reason.slice(0, 500),
  };
  return { ...unsigned, signature: signNodePayload(unpairPayload(unsigned), options.identity) };
}

export function verifyUnpairMessage(
  message: unknown,
  options: { now?: number; expectedTargetNodeId?: string } = {},
): { ok: true; value: { workspace_id: string; by_node_id: string; target_node_id: string; issued_at: string; reason: string } } | { ok: false; code: FederationErrorCode; detail: string } {
  if (typeof message !== "object" || message === null) {
    return { ok: false, code: "federation_invalid_message", detail: "unpair is not an object" };
  }
  const record = message as Record<string, unknown>;
  if (record.type !== "federation.unpair") return { ok: false, code: "federation_invalid_message", detail: "not a federation.unpair" };
  if (record.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return { ok: false, code: "federation_version_unsupported", detail: "unpair protocol version unsupported" };
  }
  for (const field of ["workspace_id", "by_node_id", "by_public_key", "target_node_id", "issued_at", "reason", "signature"] as const) {
    if (typeof record[field] !== "string") return { ok: false, code: "federation_invalid_message", detail: `unpair.${field} is required` };
  }
  const issuedAt = Date.parse(record.issued_at as string);
  if (!Number.isFinite(issuedAt)) return { ok: false, code: "federation_invalid_message", detail: "unpair timestamp is invalid" };
  const now = options.now ?? Date.now();
  if (Math.abs(now - issuedAt) > 120_000) return { ok: false, code: "federation_replay", detail: "unpair timestamp is outside the clock window" };
  if (options.expectedTargetNodeId && record.target_node_id !== options.expectedTargetNodeId) {
    return { ok: false, code: "federation_pairing_binding_mismatch", detail: "unpair target mismatch" };
  }
  const proof = verifyNodeProof({
    payload: unpairPayload({ ...(record as unknown as FederationUnpairMessage) }),
    signature: record.signature as string,
    publicKeyB64: record.by_public_key as string,
    nodeId: record.by_node_id as string,
  });
  if (!proof.ok) return { ok: false, code: proof.code, detail: "unpair signature is invalid" };
  return {
    ok: true,
    value: {
      workspace_id: record.workspace_id as string,
      by_node_id: record.by_node_id as string,
      target_node_id: record.target_node_id as string,
      issued_at: record.issued_at as string,
      reason: record.reason as string,
    },
  };
}


