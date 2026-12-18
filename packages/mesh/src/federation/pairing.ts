/**
 * Operator-controlled pairing (protocol.md §2, state-machines.md §2).
 *
 * A pairing code is a 160-bit random value shown **once** by
 * `usb mesh federation pair`. Only its hash is persisted, and the hash is bound
 * to the workspace and to *both* node ids:
 *
 *   token_hash = sha256(normalized_code | workspace_id | requester | target)
 *
 * So a leaked code cannot be replayed in another workspace or against another
 * node pair, and the relay (which only ever sees the hash and the two node ids)
 * cannot mint, redirect or approve a pairing. Approval requires a local operator
 * action on both nodes: `pair` on the initiating node and `approve` on the
 * target node. Pairing grants workspace membership only — no trust level, no
 * resources and no approvals are transferred.
 */
import crypto from "node:crypto";
import {
  FederationError,
  FEDERATION_CLOCK_SKEW_MS,
  FEDERATION_NODE_ID_RE,
  FEDERATION_OPERATOR_ID_RE,
  FEDERATION_PAIRING_MIN_TTL_MS,
  FEDERATION_PAIRING_TTL_MS,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_TOKEN_HASH_RE,
  FEDERATION_WORKSPACE_RE,
  type FederationErrorCode,
  type NodeKeyRotation,
  type PairApproveMessage,
  type PairRequestBody,
  type PairRequestMessage,
} from "./protocol.js";
import { encodeBase32 } from "../protocol/ids.js";
import { signNodePayload, verifyNodeProof, verifyNodePayload, nodeIdFromPublicKeyB64 } from "./identity.js";
import { verifyNodeKeyRotationChain } from "./key-rotation.js";
import type { NodeIdentity } from "./identity.js";
import { e2eKeyIdFromPublicKeyB64 } from "./e2e.js";
import {
  operatorIdFromPublicKeyB64,
  signOperatorPayload,
  verifyOperatorPayload,
  type OperatorIdentity,
} from "./operator.js";

const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export interface PairingBinding {
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
}

export interface PairingToken {
  code: string;
  token_hash: string;
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  created_at: string;
  expires_at: string;
}

/** Uppercase and drop separators so a code read aloud still normalizes. */
export function normalizePairingCode(code: string): string {
  return code.trim().toUpperCase().replace(/[^A-Z2-7]/g, "");
}

export function generatePairingCode(): string {
  return encodeBase32(crypto.randomBytes(20));
}

export function derivePairingTokenHash(code: string, binding: PairingBinding): string {
  const normalized = normalizePairingCode(code);
  if (normalized.length < 16) {
    throw new FederationError("federation_pairing_token_invalid", "pairing code is too short");
  }
  return crypto
    .createHash("sha256")
    .update(`${normalized}|${binding.workspace_id}|${binding.requester_node_id}|${binding.target_node_id}`, "utf8")
    .digest("hex");
}

export function createPairingToken(options: {
  binding: PairingBinding;
  ttlMs?: number;
  now?: number;
}): PairingToken {
  const now = options.now ?? Date.now();
  const ttlMs = Math.max(FEDERATION_PAIRING_MIN_TTL_MS, Math.min(options.ttlMs ?? FEDERATION_PAIRING_TTL_MS, FEDERATION_PAIRING_TTL_MS));
  assertBinding(options.binding);
  const code = generatePairingCode();
  return {
    code,
    token_hash: derivePairingTokenHash(code, options.binding),
    workspace_id: options.binding.workspace_id,
    requester_node_id: options.binding.requester_node_id,
    target_node_id: options.binding.target_node_id,
    created_at: new Date(now).toISOString(),
    expires_at: new Date(now + ttlMs).toISOString(),
  };
}

export function assertBinding(binding: PairingBinding): void {
  if (!FEDERATION_WORKSPACE_RE.test(binding.workspace_id)) {
    throw new FederationError("federation_workspace_mismatch", "pairing workspace id is not ws_<ULID>");
  }
  if (!FEDERATION_NODE_ID_RE.test(binding.requester_node_id) || !FEDERATION_NODE_ID_RE.test(binding.target_node_id)) {
    throw new FederationError("federation_not_paired", "pairing needs two valid usb-mesh-node ids");
  }
  if (binding.requester_node_id === binding.target_node_id) {
    throw new FederationError("federation_pairing_binding_mismatch", "a node cannot pair with itself");
  }
}

/* ------------------------------------------------------------------ */
/* Operator authorization inside the pairing exchange                  */
/* ------------------------------------------------------------------ */

/**
 * Pairing is membership-affecting, so both node keys *and* both operator keys
 * sign it. The operator signature proves a human/operator approved the pairing;
 * the relay learns the operator public key from this signed record (pinned per
 * workspace) instead of trusting an arbitrary self-declared key later.
 */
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

export function signPairingOperator(binding: PairingOperatorBinding, operator: OperatorIdentity): string {
  return signOperatorPayload(pairingOperatorPayload(binding), operator);
}

export function verifyPairingOperator(options: {
  binding: PairingOperatorBinding;
  signature: string;
}): { ok: true; operator_id: string; operator_public_key: string } | { ok: false; code: FederationErrorCode; detail: string } {
  const binding = options.binding;
  if (!FEDERATION_OPERATOR_ID_RE.test(binding.operator_id ?? "")) {
    return { ok: false, code: "federation_operator_signature_invalid", detail: "pairing operator id is invalid" };
  }
  let derived: { operator_id: string };
  try {
    derived = operatorIdFromPublicKeyB64(binding.operator_public_key);
  } catch {
    return { ok: false, code: "federation_operator_signature_invalid", detail: "pairing operator key is invalid" };
  }
  if (derived.operator_id !== binding.operator_id) {
    return { ok: false, code: "federation_operator_signature_invalid", detail: "pairing operator id does not derive from its key" };
  }
  if (!verifyOperatorPayload(pairingOperatorPayload(binding), options.signature, binding.operator_public_key)) {
    return { ok: false, code: "federation_operator_signature_invalid", detail: "pairing operator signature is invalid" };
  }
  return { ok: true, operator_id: binding.operator_id, operator_public_key: binding.operator_public_key };
}

/* ------------------------------------------------------------------ */
/* Signed pairing request / approval                                   */
/* ------------------------------------------------------------------ */

export function pairingRequestPayload(body: PairRequestBody): Record<string, unknown> {
  return {
    type: "pair.request",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    ...body,
  };
}

export function createPairingRequest(options: {
  identity: NodeIdentity;
  operator: OperatorIdentity;
  workspaceId: string;
  targetNodeId: string;
  tokenHash: string;
  expiresAt: string;
  now?: number;
  nonce?: string;
  e2ePublicKey?: string;
  e2eKeyId?: string;
}): PairRequestMessage {
  const now = options.now ?? Date.now();
  const nonce = options.nonce ?? crypto.randomBytes(24).toString("base64url");
  if ((options.e2ePublicKey === undefined) !== (options.e2eKeyId === undefined)) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "pair.request E2E public key and key id must be paired");
  }
  if (options.e2ePublicKey !== undefined
    && e2eKeyIdFromPublicKeyB64(options.e2ePublicKey) !== options.e2eKeyId) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "pair.request E2E key id does not derive from its public key");
  }
  const operatorFields = {
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
  };
  const body: PairRequestBody = {
    workspace_id: options.workspaceId,
    requester_node_id: options.identity.node_id,
    target_node_id: options.targetNodeId,
    token_hash: options.tokenHash,
    nonce,
    issued_at: new Date(now).toISOString(),
    expires_at: options.expiresAt,
    requester_public_key: options.identity.public_key,
    ...(options.e2ePublicKey !== undefined ? {
      requester_e2e_public_key: options.e2ePublicKey,
      requester_e2e_key_id: options.e2eKeyId,
    } : {}),
    ...(options.identity.key_generation > 0 || options.identity.rotation_chain.length > 0 ? {
      requester_genesis_public_key: options.identity.genesis_public_key,
      requester_key_generation: options.identity.key_generation,
      requester_rotation_chain: options.identity.rotation_chain,
    } : {}),
    ...operatorFields,
    operator_signature: signPairingOperator({
      role: "request",
      workspace_id: options.workspaceId,
      requester_node_id: options.identity.node_id,
      target_node_id: options.targetNodeId,
      token_hash: options.tokenHash,
      nonce,
      expires_at: options.expiresAt,
      ...operatorFields,
    }, options.operator),
  };
  return {
    type: "pair.request",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    ...body,
    signature: signNodePayload(pairingRequestPayload(body), options.identity),
  };
}

export interface VerifiedPairingRequest {
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  token_hash: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  requester_public_key: string;
  requester_e2e_public_key?: string;
  requester_e2e_key_id?: string;
  operator_id: string;
  operator_public_key: string;
  operator_signature: string;
  requester_genesis_public_key?: string;
  requester_key_generation?: number;
  requester_rotation_chain?: NodeKeyRotation[];
}

export function verifyPairingRequest(
  message: unknown,
  options: { now?: number; skewMs?: number },
): { ok: true; value: VerifiedPairingRequest } | { ok: false; code: FederationErrorCode; detail: string } {
  const now = options.now ?? Date.now();
  const skew = options.skewMs ?? FEDERATION_CLOCK_SKEW_MS;
  const fail = (code: FederationErrorCode, detail: string) => ({ ok: false as const, code, detail });
  if (typeof message !== "object" || message === null || Array.isArray(message)) {
    return fail("federation_invalid_message", "pair.request is not an object");
  }
  const record = message as Record<string, unknown>;
  if (record.type !== "pair.request") return fail("federation_invalid_message", "not a pair.request");
  if (record.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return fail("federation_version_unsupported", "pair.request protocol version unsupported");
  }
  for (const field of [
    "workspace_id", "requester_node_id", "target_node_id", "token_hash", "nonce",
    "issued_at", "expires_at", "requester_public_key", "signature",
    "operator_id", "operator_public_key", "operator_signature",
  ] as const) {
    if (typeof record[field] !== "string" || (record[field] as string).length === 0) {
      return fail("federation_invalid_message", `pair.request.${field} is required`);
    }
  }
  const hasRotation = record.requester_rotation_chain !== undefined
    || record.requester_genesis_public_key !== undefined
    || record.requester_key_generation !== undefined;
  const hasE2e = record.requester_e2e_public_key !== undefined || record.requester_e2e_key_id !== undefined;
  if (hasE2e) {
    if (typeof record.requester_e2e_public_key !== "string" || typeof record.requester_e2e_key_id !== "string") {
      return fail("federation_coordination_e2e_key_mismatch", "pair.request E2E key fields are incomplete");
    }
    try {
      if (e2eKeyIdFromPublicKeyB64(record.requester_e2e_public_key) !== record.requester_e2e_key_id) {
        return fail("federation_coordination_e2e_key_mismatch", "pair.request E2E key id does not derive from its public key");
      }
    } catch {
      return fail("federation_coordination_e2e_key_mismatch", "pair.request E2E public key is invalid");
    }
  }
  const body: PairRequestBody = {
    workspace_id: record.workspace_id as string,
    requester_node_id: record.requester_node_id as string,
    target_node_id: record.target_node_id as string,
    token_hash: record.token_hash as string,
    nonce: record.nonce as string,
    issued_at: record.issued_at as string,
    expires_at: record.expires_at as string,
    requester_public_key: record.requester_public_key as string,
    ...(hasE2e ? {
      requester_e2e_public_key: record.requester_e2e_public_key as string,
      requester_e2e_key_id: record.requester_e2e_key_id as string,
    } : {}),
    operator_id: record.operator_id as string,
    operator_public_key: record.operator_public_key as string,
    operator_signature: record.operator_signature as string,
    ...(hasRotation ? {
      requester_genesis_public_key: record.requester_genesis_public_key as string,
      requester_key_generation: record.requester_key_generation as number,
      requester_rotation_chain: record.requester_rotation_chain as NodeKeyRotation[],
    } : {}),
  };
  if (!FEDERATION_WORKSPACE_RE.test(body.workspace_id)) return fail("federation_workspace_mismatch", "pair.request workspace is invalid");
  if (!FEDERATION_NODE_ID_RE.test(body.requester_node_id) || !FEDERATION_NODE_ID_RE.test(body.target_node_id)) {
    return fail("federation_not_paired", "pair.request node ids are invalid");
  }
  if (body.requester_node_id === body.target_node_id) {
    return fail("federation_pairing_binding_mismatch", "pair.request pairs a node with itself");
  }
  if (!FEDERATION_TOKEN_HASH_RE.test(body.token_hash)) return fail("federation_pairing_token_invalid", "token hash is invalid");
  if (!NONCE_RE.test(body.nonce)) return fail("federation_invalid_message", "pair.request nonce is invalid");
  if (!RFC3339_RE.test(body.issued_at) || !RFC3339_RE.test(body.expires_at)) {
    return fail("federation_invalid_message", "pair.request timestamps are invalid");
  }
  const issuedAt = Date.parse(body.issued_at);
  const expiresAt = Date.parse(body.expires_at);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt)) return fail("federation_invalid_message", "pair.request timestamps are unparseable");
  if (issuedAt - now > skew || now - issuedAt > skew) return fail("federation_replay", "pair.request issued_at is outside the clock window");
  if (expiresAt <= now) return fail("federation_pairing_token_expired", "pairing request expired");
  if (expiresAt - issuedAt > FEDERATION_PAIRING_TTL_MS + skew) {
    return fail("federation_pairing_token_invalid", "pairing request TTL exceeds the 10 minute cap");
  }
  if (hasRotation) {
    const generation = body.requester_key_generation;
    const chain = body.requester_rotation_chain;
    if (typeof body.requester_genesis_public_key !== "string" || !Number.isSafeInteger(generation)
      || (generation as number) < 0 || !Array.isArray(chain) || chain.length !== generation) {
      return fail("federation_key_rotation_invalid", "pair.request rotation fields are missing or inconsistent");
    }
    const verified = verifyNodeKeyRotationChain(chain, {
      genesisPublicKey: body.requester_genesis_public_key,
      expectedNodeId: body.requester_node_id,
      expectedWorkspaceId: body.workspace_id,
      isOperatorAuthorized: (operatorPublicKey) => operatorPublicKey === body.operator_public_key,
    });
    if (!verified.ok) {
      return fail(verified.code ?? "federation_key_rotation_invalid", verified.detail);
    }
    if (verified.current_public_key !== body.requester_public_key
      || verified.generation !== generation) {
      return fail("federation_key_rotation_invalid", "pair.request public key is not the verified rotation head");
    }
    if (!verifyNodePayload(pairingRequestPayload(body), record.signature as string, body.requester_public_key)) {
      return fail("federation_signature_invalid", "pair.request signature is invalid");
    }
  } else {
    const proof = verifyNodeProof({
      payload: pairingRequestPayload(body),
      signature: record.signature as string,
      publicKeyB64: body.requester_public_key,
      nodeId: body.requester_node_id,
    });
    if (!proof.ok) return fail(proof.code, "pair.request signature is invalid");
  }
  const operator = verifyPairingOperator({
    binding: {
      role: "request",
      workspace_id: body.workspace_id,
      requester_node_id: body.requester_node_id,
      target_node_id: body.target_node_id,
      token_hash: body.token_hash,
      nonce: body.nonce,
      expires_at: body.expires_at,
      operator_id: body.operator_id,
      operator_public_key: body.operator_public_key,
    },
    signature: body.operator_signature,
  });
  if (!operator.ok) return fail(operator.code, operator.detail);
  return { ok: true, value: body };
}

export function pairingApprovePayload(body: VerifiedPairingApproval): Record<string, unknown> {
  return {
    type: "pair.approve",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    ...body,
  };
}

export function createPairingApproval(options: {
  identity: NodeIdentity;
  operator: OperatorIdentity;
  request: VerifiedPairingRequest;
  now?: number;
  nonce?: string;
  e2ePublicKey?: string;
  e2eKeyId?: string;
}): PairApproveMessage {
  const now = options.now ?? Date.now();
  if ((options.e2ePublicKey === undefined) !== (options.e2eKeyId === undefined)) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "pair.approve E2E public key and key id must be paired");
  }
  if (options.e2ePublicKey !== undefined
    && e2eKeyIdFromPublicKeyB64(options.e2ePublicKey) !== options.e2eKeyId) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "pair.approve E2E key id does not derive from its public key");
  }
  if (options.identity.node_id !== options.request.target_node_id) {
    throw new FederationError("federation_pairing_binding_mismatch", "only the target node can approve this request");
  }
  const nonce = options.nonce ?? crypto.randomBytes(24).toString("base64url");
  const operatorFields = {
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
  };
  const body: VerifiedPairingApproval = {
    workspace_id: options.request.workspace_id,
    requester_node_id: options.request.requester_node_id,
    target_node_id: options.request.target_node_id,
    token_hash: options.request.token_hash,
    request_nonce: options.request.nonce,
    nonce,
    issued_at: new Date(now).toISOString(),
    expires_at: options.request.expires_at,
    approver_public_key: options.identity.public_key,
    ...(options.e2ePublicKey !== undefined ? {
      approver_e2e_public_key: options.e2ePublicKey,
      approver_e2e_key_id: options.e2eKeyId,
    } : {}),
    ...(options.identity.key_generation > 0 || options.identity.rotation_chain.length > 0 ? {
      approver_genesis_public_key: options.identity.genesis_public_key,
      approver_key_generation: options.identity.key_generation,
      approver_rotation_chain: options.identity.rotation_chain,
    } : {}),
    ...operatorFields,
    operator_signature: signPairingOperator({
      role: "approve",
      workspace_id: options.request.workspace_id,
      requester_node_id: options.request.requester_node_id,
      target_node_id: options.request.target_node_id,
      token_hash: options.request.token_hash,
      nonce,
      expires_at: options.request.expires_at,
      request_nonce: options.request.nonce,
      ...operatorFields,
    }, options.operator),
  };
  return {
    type: "pair.approve",
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    ...body,
    signature: signNodePayload(pairingApprovePayload(body), options.identity),
  };
}

export interface VerifiedPairingApproval {
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  token_hash: string;
  request_nonce: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  approver_public_key: string;
  approver_e2e_public_key?: string;
  approver_e2e_key_id?: string;
  operator_id: string;
  operator_public_key: string;
  operator_signature: string;
  approver_genesis_public_key?: string;
  approver_key_generation?: number;
  approver_rotation_chain?: NodeKeyRotation[];
}

export function verifyPairingApproval(
  message: unknown,
  options: {
    now?: number;
    skewMs?: number;
    expectedRequesterNodeId?: string;
    expectedTargetNodeId?: string;
    expectedTokenHash?: string;
    expectedRequestNonce?: string;
  },
): { ok: true; value: VerifiedPairingApproval } | { ok: false; code: import("./protocol.js").FederationErrorCode; detail: string } {
  const now = options.now ?? Date.now();
  const skew = options.skewMs ?? FEDERATION_CLOCK_SKEW_MS;
  const fail = (code: import("./protocol.js").FederationErrorCode, detail: string) => ({ ok: false as const, code, detail });
  if (typeof message !== "object" || message === null || Array.isArray(message)) {
    return fail("federation_invalid_message", "pair.approve is not an object");
  }
  const record = message as Record<string, unknown>;
  if (record.type !== "pair.approve") return fail("federation_invalid_message", "not a pair.approve");
  if (record.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    return fail("federation_version_unsupported", "pair.approve protocol version unsupported");
  }
  for (const field of [
    "workspace_id", "requester_node_id", "target_node_id", "token_hash", "request_nonce",
    "nonce", "issued_at", "expires_at", "approver_public_key", "signature",
    "operator_id", "operator_public_key", "operator_signature",
  ] as const) {
    if (typeof record[field] !== "string" || (record[field] as string).length === 0) {
      return fail("federation_invalid_message", `pair.approve.${field} is required`);
    }
  }
  const hasRotation = record.approver_rotation_chain !== undefined
    || record.approver_genesis_public_key !== undefined
    || record.approver_key_generation !== undefined;
  const hasE2e = record.approver_e2e_public_key !== undefined || record.approver_e2e_key_id !== undefined;
  if (hasE2e) {
    if (typeof record.approver_e2e_public_key !== "string" || typeof record.approver_e2e_key_id !== "string") {
      return fail("federation_coordination_e2e_key_mismatch", "pair.approve E2E key fields are incomplete");
    }
    try {
      if (e2eKeyIdFromPublicKeyB64(record.approver_e2e_public_key) !== record.approver_e2e_key_id) {
        return fail("federation_coordination_e2e_key_mismatch", "pair.approve E2E key id does not derive from its public key");
      }
    } catch {
      return fail("federation_coordination_e2e_key_mismatch", "pair.approve E2E public key is invalid");
    }
  }
  const body: VerifiedPairingApproval = {
    workspace_id: record.workspace_id as string,
    requester_node_id: record.requester_node_id as string,
    target_node_id: record.target_node_id as string,
    token_hash: record.token_hash as string,
    nonce: record.nonce as string,
    issued_at: record.issued_at as string,
    expires_at: record.expires_at as string,
    request_nonce: record.request_nonce as string,
    approver_public_key: record.approver_public_key as string,
    ...(hasE2e ? {
      approver_e2e_public_key: record.approver_e2e_public_key as string,
      approver_e2e_key_id: record.approver_e2e_key_id as string,
    } : {}),
    operator_id: record.operator_id as string,
    operator_public_key: record.operator_public_key as string,
    operator_signature: record.operator_signature as string,
    ...(hasRotation ? {
      approver_genesis_public_key: record.approver_genesis_public_key as string,
      approver_key_generation: record.approver_key_generation as number,
      approver_rotation_chain: record.approver_rotation_chain as NodeKeyRotation[],
    } : {}),
  };
  if (!FEDERATION_WORKSPACE_RE.test(body.workspace_id)) return fail("federation_workspace_mismatch", "pair.approve workspace is invalid");
  if (!FEDERATION_NODE_ID_RE.test(body.requester_node_id) || !FEDERATION_NODE_ID_RE.test(body.target_node_id)) {
    return fail("federation_not_paired", "pair.approve node ids are invalid");
  }
  if (body.requester_node_id === body.target_node_id) {
    return fail("federation_pairing_binding_mismatch", "pair.approve pairs a node with itself");
  }
  if (!FEDERATION_TOKEN_HASH_RE.test(body.token_hash)) return fail("federation_pairing_token_invalid", "token hash is invalid");
  if (!NONCE_RE.test(body.request_nonce) || !NONCE_RE.test(body.nonce)) {
    return fail("federation_invalid_message", "pair.approve nonce is invalid");
  }
  if (!RFC3339_RE.test(body.issued_at) || !RFC3339_RE.test(body.expires_at)) {
    return fail("federation_invalid_message", "pair.approve timestamps are invalid");
  }
  const issuedAt = Date.parse(body.issued_at);
  const expiresAt = Date.parse(body.expires_at);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt)) return fail("federation_invalid_message", "pair.approve timestamps are unparseable");
  if (issuedAt - now > skew || now - issuedAt > skew) return fail("federation_replay", "pair.approve issued_at is outside the clock window");
  if (expiresAt <= now) return fail("federation_pairing_token_expired", "pairing approval arrived after token expiry");
  if (expiresAt - issuedAt > FEDERATION_PAIRING_TTL_MS + skew) {
    return fail("federation_pairing_token_invalid", "pairing approval TTL exceeds the 10 minute cap");
  }
  if (options.expectedRequesterNodeId && body.requester_node_id !== options.expectedRequesterNodeId) {
    return fail("federation_pairing_binding_mismatch", "approval requester does not match the local node");
  }
  if (options.expectedTargetNodeId && body.target_node_id !== options.expectedTargetNodeId) {
    return fail("federation_pairing_binding_mismatch", "approval target does not match the expected peer");
  }
  if (options.expectedTokenHash && body.token_hash !== options.expectedTokenHash) {
    return fail("federation_pairing_binding_mismatch", "approval token hash does not match the local token");
  }
  if (options.expectedRequestNonce && body.request_nonce !== options.expectedRequestNonce) {
    return fail("federation_pairing_binding_mismatch", "approval request nonce does not match");
  }
  // The approver must be the target node and must prove possession of its key.
  if (hasRotation) {
    const generation = body.approver_key_generation;
    const chain = body.approver_rotation_chain;
    if (typeof body.approver_genesis_public_key !== "string" || !Number.isSafeInteger(generation)
      || (generation as number) < 0 || !Array.isArray(chain) || chain.length !== generation) {
      return fail("federation_key_rotation_invalid", "pair.approve rotation fields are missing or inconsistent");
    }
    const verified = verifyNodeKeyRotationChain(chain, {
      genesisPublicKey: body.approver_genesis_public_key,
      expectedNodeId: body.target_node_id,
      expectedWorkspaceId: body.workspace_id,
      isOperatorAuthorized: (operatorPublicKey) => operatorPublicKey === body.operator_public_key,
    });
    if (!verified.ok) {
      return fail(verified.code ?? "federation_key_rotation_invalid", verified.detail);
    }
    if (verified.current_public_key !== body.approver_public_key || verified.generation !== generation) {
      return fail("federation_key_rotation_invalid", "pair.approve public key is not the verified rotation head");
    }
    if (!verifyNodePayload(pairingApprovePayload(body), record.signature as string, body.approver_public_key)) {
      return fail("federation_signature_invalid", "pair.approve signature is invalid");
    }
  } else {
    let approver: { node_id: string };
    try {
      approver = nodeIdFromPublicKeyB64(body.approver_public_key);
    } catch {
      return fail("federation_node_key_invalid", "approver public key is invalid");
    }
    if (approver.node_id !== body.target_node_id) {
      return fail("federation_not_paired", "approver key does not belong to the target node");
    }
    const proof = verifyNodeProof({
      payload: pairingApprovePayload(body),
      signature: record.signature as string,
      publicKeyB64: body.approver_public_key,
      nodeId: body.target_node_id,
    });
    if (!proof.ok) return fail(proof.code, "pair.approve signature is invalid");
  }
  const operator = verifyPairingOperator({
    binding: {
      role: "approve",
      workspace_id: body.workspace_id,
      requester_node_id: body.requester_node_id,
      target_node_id: body.target_node_id,
      token_hash: body.token_hash,
      nonce: body.nonce,
      expires_at: body.expires_at,
      request_nonce: body.request_nonce,
      operator_id: body.operator_id,
      operator_public_key: body.operator_public_key,
    },
    signature: body.operator_signature,
  });
  if (!operator.ok) return fail(operator.code, operator.detail);
  return { ok: true, value: body };
}
