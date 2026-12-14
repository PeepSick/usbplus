/**
 * Persistent Ed25519 **operator** identity (phase 7.1 hardening).
 *
 * A node key proves which machine is talking; it is not human authority. A
 * compromised node daemon therefore must not be able to revoke another node
 * from the federation. Membership-affecting actions (a federation-wide
 * `revoke`) require this separate operator key, which:
 *
 *   - lives in `<state>/federation/operator.key` with the same owner-only
 *     protection as the node key (POSIX 0600, Windows owner-only ACL — see
 *     keyfile.ts),
 *   - is created by `usb mesh federation init` (or `federation operator-init`),
 *     never by the relay and never automatically by a peer frame,
 *   - is published only as a public key, pinned per workspace from signed
 *     pairing records.
 *
 * `operator_id = "usb-mesh-operator:" + base32(sha256(raw_public_key))`, the
 * same fingerprint form as node/relay ids. No key material is ever logged.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import {
  FederationError,
  FEDERATION_OPERATOR_ID_PREFIX,
  FEDERATION_OPERATOR_ID_RE,
  FEDERATION_OPERATOR_KEY_SCHEMA,
  FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS,
  FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS,
  FEDERATION_WORKSPACE_RE,
  operatorScopePayload,
  type FederationErrorCode,
  type OperatorScope,
  type OperatorSignature,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { encodeBase32 } from "../protocol/ids.js";
import { atomicWriteFile0600, readJsonFile } from "../store/fsutil.js";
import { assertPrivateKeyPermissions, hardenPrivateKeyFile } from "./keyfile.js";
import { ensureFederationDir, operatorKeyPath } from "./paths.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface OperatorIdentity {
  operator_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
}

export interface OperatorKeyFile {
  schema: typeof FEDERATION_OPERATOR_KEY_SCHEMA;
  operator_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
}

function rawPublicKey(key: crypto.KeyObject): Buffer {
  const der = key.export({ type: "spki", format: "der" }) as Buffer;
  return der.subarray(der.length - 32);
}

export function operatorIdFromPublicKeyB64(publicKey: string): { operator_id: string; fingerprint: string; key_id: string } {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "operator public key is not 32 bytes");
  const fingerprint = crypto.createHash("sha256").update(raw).digest("hex");
  const base32 = encodeBase32(Buffer.from(fingerprint, "hex"));
  return {
    operator_id: `${FEDERATION_OPERATOR_ID_PREFIX}${base32}`,
    fingerprint,
    key_id: `ed25519:${base32}`,
  };
}

export function isOperatorId(value: unknown): value is string {
  return typeof value === "string" && FEDERATION_OPERATOR_ID_RE.test(value);
}

export function operatorPublicKeyFromB64(publicKey: string): crypto.KeyObject {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "operator public key is not 32 bytes");
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

export function operatorIdentityFromKeys(publicKey: crypto.KeyObject, privateKey: crypto.KeyObject): OperatorIdentity {
  const publicKeyB64 = rawPublicKey(publicKey).toString("base64url");
  const derived = operatorIdFromPublicKeyB64(publicKeyB64);
  return { ...derived, public_key: publicKeyB64, privateKey, publicKey };
}

export function generateOperatorIdentity(): OperatorIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return operatorIdentityFromKeys(publicKey, privateKey);
}

export function operatorIdentityToFile(identity: OperatorIdentity): OperatorKeyFile {
  return {
    schema: FEDERATION_OPERATOR_KEY_SCHEMA,
    operator_id: identity.operator_id,
    fingerprint: identity.fingerprint,
    key_id: identity.key_id,
    public_key: identity.public_key,
    private_key_pem: identity.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: new Date().toISOString(),
  };
}

export function operatorIdentityFromFile(file: OperatorKeyFile): OperatorIdentity {
  if (file.schema !== FEDERATION_OPERATOR_KEY_SCHEMA) {
    throw new FederationError("federation_node_key_invalid", "operator key file schema mismatch");
  }
  let privateKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey({ key: file.private_key_pem, format: "pem" });
  } catch {
    throw new FederationError("federation_node_key_invalid", "operator key file is not a readable PEM key");
  }
  const identity = operatorIdentityFromKeys(crypto.createPublicKey(privateKey), privateKey);
  if (identity.operator_id !== file.operator_id) {
    throw new FederationError("federation_node_key_invalid", "operator key file id does not match its private key");
  }
  if (identity.public_key !== file.public_key) {
    throw new FederationError("federation_node_key_invalid", "operator key file public key does not match its private key");
  }
  return identity;
}

export function loadOperatorIdentity(stateRoot: string): OperatorIdentity | null {
  const file = operatorKeyPath(stateRoot);
  if (!fs.existsSync(file)) return null;
  assertPrivateKeyPermissions(file);
  const parsed = readJsonFile<OperatorKeyFile>(file);
  if (!parsed) throw new FederationError("federation_node_key_invalid", "operator key file is not valid JSON");
  return operatorIdentityFromFile(parsed);
}

export interface LoadOrCreateOperatorIdentityResult {
  identity: OperatorIdentity;
  created: boolean;
  file: string;
}

export function loadOrCreateOperatorIdentity(stateRoot: string): LoadOrCreateOperatorIdentityResult {
  const existing = loadOperatorIdentity(stateRoot);
  if (existing) return { identity: existing, created: false, file: operatorKeyPath(stateRoot) };
  ensureFederationDir(stateRoot);
  const identity = generateOperatorIdentity();
  atomicWriteFile0600(operatorKeyPath(stateRoot), `${JSON.stringify(operatorIdentityToFile(identity), null, 2)}\n`);
  hardenPrivateKeyFile(operatorKeyPath(stateRoot));
  return { identity, created: true, file: operatorKeyPath(stateRoot) };
}

export function signOperatorPayload(payload: unknown, identity: OperatorIdentity): string {
  return crypto.sign(null, Buffer.from(canonicalJson(payload), "utf8"), identity.privateKey).toString("base64url");
}

export function verifyOperatorPayload(payload: unknown, signature: string, publicKeyB64: string): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(payload), "utf8"),
      operatorPublicKeyFromB64(publicKeyB64),
      Buffer.from(signature, "base64url"),
    );
  } catch {
    return false;
  }
}

export function createOperatorScope(options: {
  workspaceId: string;
  targetNodeId: string;
  action?: "revoke";
  generation: number;
  now?: number;
  ttlMs?: number;
  nonce?: string;
}): OperatorScope {
  const now = options.now ?? Date.now();
  const ttlMs = Math.min(
    Math.max(1_000, options.ttlMs ?? FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS),
    FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS,
  );
  return {
    workspace_id: options.workspaceId,
    target_node_id: options.targetNodeId,
    action: options.action ?? "revoke",
    generation: options.generation,
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + ttlMs).toISOString(),
    nonce: options.nonce ?? crypto.randomBytes(24).toString("base64url"),
  };
}

/** Convenience: build the operator signature object a revocation frame carries. */
export function signOperatorScope(identity: OperatorIdentity, scope: OperatorScope): OperatorSignature {
  return {
    alg: "Ed25519",
    operator_id: identity.operator_id,
    operator_public_key: identity.public_key,
    value: signOperatorPayload(operatorScopePayload(scope), identity),
  };
}

export interface OperatorScopeFailure {
  ok: false;
  code: FederationErrorCode;
  detail: string;
}

export interface OperatorScopeSuccess {
  ok: true;
  operator_id: string;
  operator_public_key: string;
}

/**
 * Verify an operator signature over a revocation scope, including freshness and
 * scope binding. This checks *authorization math* only; whether that operator is
 * authorized for the workspace is the caller's pinned-registry decision.
 */
export function verifyOperatorScope(options: {
  scope: unknown;
  signature: unknown;
  expected?: { workspaceId?: string; targetNodeId?: string; action?: "revoke" };
  now?: number;
  maxAgeMs?: number;
  minGeneration?: number;
}): OperatorScopeSuccess | OperatorScopeFailure {
  const fail = (code: FederationErrorCode, detail: string): OperatorScopeFailure => ({ ok: false, code, detail });
  const now = options.now ?? Date.now();
  const maxAgeMs = options.maxAgeMs ?? FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS;
  const scope = options.scope as Record<string, unknown> | null;
  if (!scope || typeof scope !== "object" || Array.isArray(scope)) {
    return fail("federation_operator_scope_invalid", "operator scope is missing or not an object");
  }
  if (typeof scope.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(scope.workspace_id)) {
    return fail("federation_workspace_mismatch", "operator scope workspace is invalid");
  }
  if (typeof scope.target_node_id !== "string" || !/^usb-mesh-node:[A-Z2-7]{52}$/.test(scope.target_node_id)) {
    return fail("federation_operator_scope_invalid", "operator scope target is not a node id");
  }
  if (scope.action !== "revoke") {
    return fail("federation_operator_scope_invalid", "operator scope action must be revoke");
  }
  const generation = scope.generation;
  if (typeof generation !== "number" || !Number.isInteger(generation) || generation <= 0) {
    return fail("federation_operator_scope_invalid", "operator scope generation is invalid");
  }
  if (typeof scope.nonce !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(scope.nonce)) {
    return fail("federation_operator_scope_invalid", "operator scope nonce is invalid");
  }
  const issuedAt = typeof scope.issued_at === "string" ? Date.parse(scope.issued_at) : NaN;
  const expiresAt = typeof scope.expires_at === "string" ? Date.parse(scope.expires_at) : NaN;
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt)) {
    return fail("federation_operator_scope_invalid", "operator scope timestamps are invalid");
  }
  if (issuedAt - now > 120_000) return fail("federation_operator_scope_invalid", "operator scope was issued in the future");
  if (now - issuedAt > maxAgeMs) return fail("federation_operator_scope_invalid", "operator scope is too old");
  if (expiresAt <= now) return fail("federation_operator_scope_invalid", "operator scope has expired");
  if (expiresAt - issuedAt > FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS) {
    return fail("federation_operator_scope_invalid", "operator scope TTL exceeds the cap");
  }
  if (options.expected?.workspaceId && scope.workspace_id !== options.expected.workspaceId) {
    return fail("federation_workspace_mismatch", "operator scope workspace does not match the action");
  }
  if (options.expected?.targetNodeId && scope.target_node_id !== options.expected.targetNodeId) {
    return fail("federation_operator_scope_invalid", "operator scope target does not match the action");
  }
  if (options.expected?.action && scope.action !== options.expected.action) {
    return fail("federation_operator_scope_invalid", "operator scope action does not match the action");
  }
  if (options.minGeneration !== undefined && generation < options.minGeneration) {
    return fail("federation_revocation_stale", "operator scope generation is below the local high-water mark");
  }
  const signatureRecord = options.signature as Record<string, unknown> | null;
  if (!signatureRecord || typeof signatureRecord !== "object" || Array.isArray(signatureRecord)) {
    return fail("federation_operator_signature_required", "operator signature is missing");
  }
  if (signatureRecord.alg !== "Ed25519") {
    return fail("federation_operator_signature_invalid", "operator signature alg is invalid");
  }
  if (typeof signatureRecord.operator_id !== "string" || !FEDERATION_OPERATOR_ID_RE.test(signatureRecord.operator_id)) {
    return fail("federation_operator_signature_invalid", "operator id is invalid");
  }
  if (typeof signatureRecord.operator_public_key !== "string" || signatureRecord.operator_public_key.length === 0) {
    return fail("federation_operator_signature_invalid", "operator public key is missing");
  }
  if (typeof signatureRecord.value !== "string" || signatureRecord.value.length === 0) {
    return fail("federation_operator_signature_invalid", "operator signature value is missing");
  }
  let derived;
  try {
    derived = operatorIdFromPublicKeyB64(signatureRecord.operator_public_key);
  } catch {
    return fail("federation_operator_signature_invalid", "operator public key is invalid");
  }
  if (derived.operator_id !== signatureRecord.operator_id) {
    return fail("federation_operator_signature_invalid", "operator id does not derive from the operator key");
  }
  if (!verifyOperatorPayload(operatorScopePayload(scope as unknown as OperatorScope), signatureRecord.value, signatureRecord.operator_public_key)) {
    return fail("federation_operator_signature_invalid", "operator signature over the scope is invalid");
  }
  return {
    ok: true,
    operator_id: signatureRecord.operator_id,
    operator_public_key: signatureRecord.operator_public_key,
  };
}

/** A node-side operator signature is fresh for this long; used only for display. */
export const OPERATOR_SCOPE_DISPLAY_MAX_AGE_MS = FEDERATION_OPERATOR_SCOPE_MAX_AGE_MS;
