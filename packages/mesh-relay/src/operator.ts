/**
 * Operator-signature verification on the relay (phase 7.1 hardening).
 *
 * The relay routes frames, so it must not *apply* a membership-affecting frame
 * just because an authenticated node asked. A `federation.revoke` is applied only
 * when it carries an operator signature over the exact revocation scope
 * (workspace + target + action + generation + freshness + nonce), the operator
 * key is pinned for that workspace (learned from signed pairing records), and the
 * generation is above the durable per-workspace high-water mark.
 */
import {
  OPERATOR_ID_RE,
  OPERATOR_SCOPE_MAX_AGE_MS,
  OPERATOR_SCOPE_MAX_TTL_MS,
  WORKSPACE_RE,
  NODE_ID_RE,
  operatorScopePayload,
  pairingOperatorPayload,
  verifyPayload,
  type OperatorScope,
  type OperatorSignature,
  type PairingOperatorBinding,
} from "./protocol.js";
import { operatorIdFromPublicKeyB64, relayPublicKeyFromB64 } from "./identity.js";

export type OperatorFailureCode =
  | "relay.operator_signature_required"
  | "relay.operator_signature_invalid"
  | "relay.operator_scope_invalid"
  | "relay.operator_nonce_replayed"
  | "relay.workspace_mismatch"
  | "relay.revocation_stale";

export type OperatorResult =
  | { ok: true; operator_id: string; operator_public_key: string }
  | { ok: false; code: OperatorFailureCode; detail: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function verifyOperatorScopeSignature(options: {
  scope: unknown;
  signature: unknown;
  expected: { workspaceId: string; targetNodeId: string; action: "revoke" };
  now: number;
  minGeneration: number;
}): OperatorResult {
  const fail = (code: OperatorFailureCode, detail: string): OperatorResult => ({ ok: false, code, detail });
  if (!isRecord(options.scope)) {
    return fail("relay.operator_signature_required", "federation.revoke has no operator scope");
  }
  const scope = options.scope as unknown as OperatorScope;
  if (typeof scope.workspace_id !== "string" || !WORKSPACE_RE.test(scope.workspace_id)) {
    return fail("relay.operator_scope_invalid", "operator scope workspace is invalid");
  }
  if (scope.workspace_id !== options.expected.workspaceId) {
    return fail("relay.workspace_mismatch", "operator scope workspace does not match the revocation/connection");
  }
  if (typeof scope.target_node_id !== "string" || !NODE_ID_RE.test(scope.target_node_id)) {
    return fail("relay.operator_scope_invalid", "operator scope target is not a node id");
  }
  if (scope.target_node_id !== options.expected.targetNodeId) {
    return fail("relay.operator_scope_invalid", "operator scope target does not match the revocation target");
  }
  if (scope.action !== "revoke" || scope.action !== options.expected.action) {
    return fail("relay.operator_scope_invalid", "operator scope action must be revoke");
  }
  if (typeof scope.generation !== "number" || !Number.isInteger(scope.generation) || scope.generation <= 0) {
    return fail("relay.operator_scope_invalid", "operator scope generation is invalid");
  }
  if (typeof scope.nonce !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(scope.nonce)) {
    return fail("relay.operator_scope_invalid", "operator scope nonce is invalid");
  }
  const issuedAt = typeof scope.issued_at === "string" ? Date.parse(scope.issued_at) : NaN;
  const expiresAt = typeof scope.expires_at === "string" ? Date.parse(scope.expires_at) : NaN;
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt)) {
    return fail("relay.operator_scope_invalid", "operator scope timestamps are invalid");
  }
  if (issuedAt - options.now > 120_000) return fail("relay.operator_scope_invalid", "operator scope was issued in the future");
  if (options.now - issuedAt > OPERATOR_SCOPE_MAX_AGE_MS) return fail("relay.operator_scope_invalid", "operator scope is too old");
  if (expiresAt <= options.now) return fail("relay.operator_scope_invalid", "operator scope has expired");
  if (expiresAt - issuedAt > OPERATOR_SCOPE_MAX_TTL_MS) {
    return fail("relay.operator_scope_invalid", "operator scope TTL exceeds the cap");
  }
  if (scope.generation <= options.minGeneration) {
    return fail("relay.revocation_stale", "operator scope generation is not above the workspace high-water mark");
  }
  if (!isRecord(options.signature)) {
    return fail("relay.operator_signature_required", "federation.revoke has no operator signature");
  }
  const signature = options.signature as unknown as OperatorSignature;
  if (signature.alg !== "Ed25519") return fail("relay.operator_signature_invalid", "operator signature alg is invalid");
  if (typeof signature.operator_id !== "string" || !OPERATOR_ID_RE.test(signature.operator_id)) {
    return fail("relay.operator_signature_invalid", "operator id is invalid");
  }
  if (typeof signature.operator_public_key !== "string" || typeof signature.value !== "string" || signature.value.length === 0) {
    return fail("relay.operator_signature_required", "operator signature key/value is missing");
  }
  let derived: string;
  try {
    derived = operatorIdFromPublicKeyB64(signature.operator_public_key);
  } catch {
    return fail("relay.operator_signature_invalid", "operator public key is invalid");
  }
  if (derived !== signature.operator_id) {
    return fail("relay.operator_signature_invalid", "operator id does not derive from the operator key");
  }
  if (derived === options.expected.targetNodeId) {
    return fail("relay.operator_signature_invalid", "operator id collides with a node id");
  }
  if (!verifyPayload(operatorScopePayload(scope), signature.value, relayPublicKeyFromB64(signature.operator_public_key))) {
    return fail("relay.operator_signature_invalid", "operator signature over the scope is invalid");
  }
  return { ok: true, operator_id: signature.operator_id, operator_public_key: signature.operator_public_key };
}

export function verifyPairingOperatorSignature(options: {
  binding: PairingOperatorBinding;
  signature: string;
}): OperatorResult {
  const fail = (code: OperatorFailureCode, detail: string): OperatorResult => ({ ok: false, code, detail });
  const binding = options.binding;
  if (typeof binding.operator_id !== "string" || !OPERATOR_ID_RE.test(binding.operator_id)) {
    return fail("relay.operator_signature_invalid", "pairing operator id is invalid");
  }
  if (typeof binding.operator_public_key !== "string" || typeof options.signature !== "string") {
    return fail("relay.operator_signature_required", "pairing operator key/signature is missing");
  }
  let derived: string;
  try {
    derived = operatorIdFromPublicKeyB64(binding.operator_public_key);
  } catch {
    return fail("relay.operator_signature_invalid", "pairing operator key is invalid");
  }
  if (derived !== binding.operator_id) {
    return fail("relay.operator_signature_invalid", "pairing operator id does not derive from its key");
  }
  if (!verifyPayload(pairingOperatorPayload(binding), options.signature, relayPublicKeyFromB64(binding.operator_public_key))) {
    return fail("relay.operator_signature_invalid", "pairing operator signature is invalid");
  }
  return { ok: true, operator_id: binding.operator_id, operator_public_key: binding.operator_public_key };
}
