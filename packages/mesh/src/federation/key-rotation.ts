/**
 * Node signing-key rotation with a stable node identity (phase 7.4 A).
 *
 * `node_id` is derived from the genesis key and never changes. A rotation is a
 * hash-linked, monotonic chain of dual-signed (old + new key) records, each
 * carrying an operator-authorized scope. Retired public keys remain in the
 * chain so old-key signatures can be recognized and rejected after grace.
 */
import crypto from "node:crypto";
import { canonicalJson } from "../protocol/canonical.js";
import { encodeBase32 } from "../protocol/ids.js";
import {
  FederationError,
  FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS,
  FEDERATION_NODE_KEY_ROTATION_MAX_CHAIN,
  FEDERATION_NODE_KEY_ROTATION_SCHEMA,
  FEDERATION_NODE_KEY_ROTATION_SCOPE_SCHEMA,
  FEDERATION_NODE_ID_RE,
  FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS,
  FEDERATION_WORKSPACE_RE,
  type FederationErrorCode,
  type NodeKeyRotation,
  type NodeKeyRotationScope,
  type OperatorSignature,
} from "./protocol.js";
import {
  operatorIdFromPublicKeyB64,
  signOperatorPayload,
  verifyOperatorPayload,
  type OperatorIdentity,
} from "./operator.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const KEY_ID_RE = /^ed25519:[A-Z2-7]{52}$/;
const HASH_RE = /^sha256:[a-f0-9]{64}$/;

export interface NodeRotationKeyMaterial {
  public_key: string;
  privateKey: crypto.KeyObject;
}

export interface CreateNodeKeyRotationOptions {
  operator: OperatorIdentity;
  workspaceId: string;
  nodeId: string;
  generation: number;
  previousRecordHash: string | null;
  oldKey: NodeRotationKeyMaterial;
  newKey: NodeRotationKeyMaterial;
  notBefore?: number;
  notAfter?: number;
  reason?: string;
  now?: number;
  nonce?: string;
}

export interface KeyRotationVerificationOptions {
  now?: number;
  expectedWorkspaceId?: string;
  expectedNodeId?: string;
  expectedGeneration?: number;
  expectedOldKeyId?: string;
  expectedOldPublicKey?: string;
  expectedPreviousRecordHash?: string | null;
  isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
}

export interface KeyRotationVerification {
  ok: boolean;
  code: FederationErrorCode | null;
  detail: string;
}

export interface KeyRotationChainOptions {
  genesisPublicKey: string;
  expectedWorkspaceId?: string;
  expectedNodeId?: string;
  isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
  maxChain?: number;
}

export interface KeyRotationKeyWindow {
  key_id: string;
  public_key: string;
  generation: number;
  not_before: string | null;
  not_after: string | null;
}

export interface KeyRotationChainResult {
  ok: boolean;
  code: FederationErrorCode | null;
  detail: string;
  node_id: string | null;
  genesis_public_key: string | null;
  current_key_id: string | null;
  current_public_key: string | null;
  generation: number;
  chain_head_hash: string | null;
  keys: KeyRotationKeyWindow[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function rawPublic(publicKeyB64: string): Buffer {
  const raw = Buffer.from(publicKeyB64, "base64url");
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "node public key is not 32 bytes");
  return raw;
}

function publicKeyObject(publicKeyB64: string): crypto.KeyObject {
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, rawPublic(publicKeyB64)]),
    format: "der",
    type: "spki",
  });
}

function sha256Base32(raw: Buffer): string {
  return encodeBase32(crypto.createHash("sha256").update(raw).digest());
}

export function nodeIdFromGenesisPublicKeyB64(publicKeyB64: string): { node_id: string; fingerprint: string; key_id: string } {
  const raw = rawPublic(publicKeyB64);
  const base32 = sha256Base32(raw);
  return {
    node_id: `usb-mesh-node:${base32}`,
    fingerprint: crypto.createHash("sha256").update(raw).digest("hex"),
    key_id: `ed25519:${base32}`,
  };
}

export function keyIdFromPublicKeyB64(publicKeyB64: string): string {
  return nodeIdFromGenesisPublicKeyB64(publicKeyB64).key_id;
}

function signNodePayloadRaw(payload: unknown, privateKey: crypto.KeyObject): string {
  return crypto.sign(null, Buffer.from(canonicalJson(payload), "utf8"), privateKey).toString("base64url");
}

function verifyNodePayloadRaw(payload: unknown, signature: string, publicKeyB64: string): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(payload), "utf8"),
      publicKeyObject(publicKeyB64),
      Buffer.from(signature, "base64url"),
    );
  } catch {
    return false;
  }
}

function parseTime(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export function keyRotationScopeSigningPayload(scope: NodeKeyRotationScope): Record<string, unknown> {
  return {
    schema: scope.schema,
    workspace_id: scope.workspace_id,
    target_node_id: scope.target_node_id,
    action: scope.action,
    generation: scope.generation,
    old_key_id: scope.old_key_id,
    new_key_id: scope.new_key_id,
    not_before: scope.not_before,
    not_after: scope.not_after,
    issued_at: scope.issued_at,
    expires_at: scope.expires_at,
    nonce: scope.nonce,
  };
}

/** Canonical payload dual-signed by the old and new node keys. */
export function keyRotationSigningPayload(record: NodeKeyRotation): Record<string, unknown> {
  return {
    schema: record.schema,
    workspace_id: record.workspace_id,
    node_id: record.node_id,
    generation: record.generation,
    old_key_id: record.old_key_id,
    old_public_key: record.old_public_key,
    new_key_id: record.new_key_id,
    new_public_key: record.new_public_key,
    previous_record_hash: record.previous_record_hash,
    not_before: record.not_before,
    not_after: record.not_after,
    reason: record.reason,
    operator_scope: record.operator_scope,
    operator_signature: record.operator_signature,
  };
}

export function keyRotationRecordHash(record: NodeKeyRotation): string {
  return `sha256:${crypto.createHash("sha256").update(canonicalJson(record), "utf8").digest("hex")}`;
}

function fail(code: FederationErrorCode, detail: string): KeyRotationVerification {
  return { ok: false, code, detail };
}

export function verifyNodeKeyRotationScope(scope: unknown): KeyRotationVerification {
  if (!isRecord(scope) || scope.schema !== FEDERATION_NODE_KEY_ROTATION_SCOPE_SCHEMA) {
    return fail("federation_key_rotation_invalid", "rotation operator scope schema is invalid");
  }
  if (typeof scope.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(scope.workspace_id)) {
    return fail("federation_key_rotation_invalid", "rotation operator scope workspace is invalid");
  }
  if (typeof scope.target_node_id !== "string" || !FEDERATION_NODE_ID_RE.test(scope.target_node_id)) {
    return fail("federation_key_rotation_invalid", "rotation operator scope target is invalid");
  }
  if (scope.action !== "rotate") {
    return fail("federation_key_rotation_invalid", "rotation operator scope action must be rotate");
  }
  if (!Number.isSafeInteger(scope.generation) || (scope.generation as number) < 1) {
    return fail("federation_key_rotation_invalid", "rotation operator scope generation is invalid");
  }
  for (const field of ["old_key_id", "new_key_id"] as const) {
    if (typeof scope[field] !== "string" || !KEY_ID_RE.test(scope[field] as string)) {
      return fail("federation_key_rotation_invalid", `rotation operator scope ${field} is invalid`);
    }
  }
  if (scope.old_key_id === scope.new_key_id) {
    return fail("federation_key_rotation_invalid", "rotation must change the key id");
  }
  const issued = parseTime(scope.issued_at);
  const expires = parseTime(scope.expires_at);
  const notBefore = parseTime(scope.not_before);
  const notAfter = parseTime(scope.not_after);
  if (issued === null || expires === null || notBefore === null || notAfter === null) {
    return fail("federation_key_rotation_invalid", "rotation operator scope timestamps are invalid");
  }
  if (expires <= issued || expires - issued > FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS) {
    return fail("federation_operator_scope_invalid", "rotation operator scope lifetime is invalid");
  }
  if (notAfter <= notBefore || notAfter - notBefore > FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS) {
    return fail("federation_key_rotation_invalid", "rotation grace window is invalid");
  }
  if (notBefore < issued - 60_000 || notAfter > expires + FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS) {
    return fail("federation_key_rotation_invalid", "rotation window is not bound by the operator scope");
  }
  if (typeof scope.nonce !== "string" || scope.nonce.length < 8 || scope.nonce.length > 200) {
    return fail("federation_key_rotation_invalid", "rotation operator scope nonce is invalid");
  }
  return { ok: true, code: null, detail: "rotation operator scope is valid" };
}

export function createNodeKeyRotationRecord(options: CreateNodeKeyRotationOptions): NodeKeyRotation {
  const now = options.now ?? Date.now();
  const notBefore = options.notBefore ?? now;
  const notAfter = options.notAfter ?? now + FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS;
  if (!Number.isSafeInteger(options.generation) || options.generation < 1) {
    throw new FederationError("federation_key_rotation_invalid", "rotation generation must be a positive integer");
  }
  if (options.previousRecordHash !== null && !HASH_RE.test(options.previousRecordHash)) {
    throw new FederationError("federation_key_rotation_invalid", "previous rotation record hash is invalid");
  }
  const oldKeyId = keyIdFromPublicKeyB64(options.oldKey.public_key);
  const newKeyId = keyIdFromPublicKeyB64(options.newKey.public_key);
  if (oldKeyId === newKeyId) {
    throw new FederationError("federation_key_rotation_invalid", "rotation must use a different key");
  }
  if (!FEDERATION_WORKSPACE_RE.test(options.workspaceId) || !FEDERATION_NODE_ID_RE.test(options.nodeId)) {
    throw new FederationError("federation_key_rotation_invalid", "rotation workspace or node id is invalid");
  }
  if (options.generation === 1) {
    if (nodeIdFromGenesisPublicKeyB64(options.oldKey.public_key).node_id !== options.nodeId) {
      throw new FederationError("federation_key_chain_invalid", "genesis key does not derive to the stable node id");
    }
  }
  const scope: NodeKeyRotationScope = {
    schema: FEDERATION_NODE_KEY_ROTATION_SCOPE_SCHEMA,
    workspace_id: options.workspaceId,
    target_node_id: options.nodeId,
    action: "rotate",
    generation: options.generation,
    old_key_id: oldKeyId,
    new_key_id: newKeyId,
    not_before: new Date(notBefore).toISOString(),
    not_after: new Date(notAfter).toISOString(),
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + FEDERATION_OPERATOR_SCOPE_MAX_TTL_MS).toISOString(),
    nonce: options.nonce ?? `kr_${crypto.randomBytes(18).toString("base64url")}`,
  };
  const scopeCheck = verifyNodeKeyRotationScope(scope);
  if (!scopeCheck.ok) throw new FederationError(scopeCheck.code ?? "federation_key_rotation_invalid", scopeCheck.detail);
  const operatorSignature: OperatorSignature = {
    alg: "Ed25519",
    operator_id: options.operator.operator_id,
    operator_public_key: options.operator.public_key,
    value: signOperatorPayload(keyRotationScopeSigningPayload(scope), options.operator),
  };
  const unsigned: Omit<NodeKeyRotation, "old_key_signature" | "new_key_signature"> = {
    schema: FEDERATION_NODE_KEY_ROTATION_SCHEMA,
    workspace_id: options.workspaceId,
    node_id: options.nodeId,
    generation: options.generation,
    old_key_id: oldKeyId,
    old_public_key: options.oldKey.public_key,
    new_key_id: newKeyId,
    new_public_key: options.newKey.public_key,
    previous_record_hash: options.previousRecordHash,
    not_before: scope.not_before,
    not_after: scope.not_after,
    reason: options.reason ?? "operator-approved rotation",
    operator_scope: scope,
    operator_signature: operatorSignature,
  };
  const record = {
    ...unsigned,
    old_key_signature: signNodePayloadRaw(unsigned, options.oldKey.privateKey),
    new_key_signature: signNodePayloadRaw(unsigned, options.newKey.privateKey),
  } as NodeKeyRotation;
  const verification = verifyNodeKeyRotationRecord(record, {
    expectedWorkspaceId: options.workspaceId,
    expectedNodeId: options.nodeId,
    expectedGeneration: options.generation,
    expectedOldKeyId: oldKeyId,
    expectedOldPublicKey: options.oldKey.public_key,
  });
  if (!verification.ok) throw new FederationError(verification.code ?? "federation_key_rotation_invalid", verification.detail);
  return record;
}

export function verifyNodeKeyRotationRecord(
  input: unknown,
  options: KeyRotationVerificationOptions = {},
): KeyRotationVerification {
  if (!isRecord(input) || input.schema !== FEDERATION_NODE_KEY_ROTATION_SCHEMA) {
    return fail("federation_key_rotation_invalid", "rotation record schema is invalid");
  }
  const record = input as unknown as NodeKeyRotation;
  if (typeof record.workspace_id !== "string" || !FEDERATION_WORKSPACE_RE.test(record.workspace_id)) {
    return fail("federation_key_rotation_invalid", "rotation record workspace is invalid");
  }
  if (typeof record.node_id !== "string" || !FEDERATION_NODE_ID_RE.test(record.node_id)) {
    return fail("federation_key_rotation_invalid", "rotation record node id is invalid");
  }
  if (!Number.isSafeInteger(record.generation) || record.generation < 1) {
    return fail("federation_key_rotation_invalid", "rotation record generation is invalid");
  }
  if (record.previous_record_hash !== null
    && (typeof record.previous_record_hash !== "string" || !HASH_RE.test(record.previous_record_hash))) {
    return fail("federation_key_rotation_invalid", "rotation previous record hash is invalid");
  }
  if (typeof record.reason !== "string" || record.reason.length > 300) {
    return fail("federation_key_rotation_invalid", "rotation reason is invalid");
  }
  if (typeof record.old_public_key !== "string" || typeof record.new_public_key !== "string"
    || typeof record.old_key_id !== "string" || typeof record.new_key_id !== "string") {
    return fail("federation_key_rotation_invalid", "rotation keys are missing");
  }
  let oldKeyId: string;
  let newKeyId: string;
  try {
    oldKeyId = keyIdFromPublicKeyB64(record.old_public_key);
    newKeyId = keyIdFromPublicKeyB64(record.new_public_key);
  } catch {
    return fail("federation_key_rotation_invalid", "rotation key material is invalid");
  }
  if (oldKeyId !== record.old_key_id || newKeyId !== record.new_key_id) {
    return fail("federation_key_rotation_invalid", "rotation key ids do not derive from their public keys");
  }
  if (record.old_key_id === record.new_key_id || record.old_public_key === record.new_public_key) {
    return fail("federation_key_rotation_invalid", "rotation must change key material");
  }
  const notBefore = parseTime(record.not_before);
  const notAfter = parseTime(record.not_after);
  if (notBefore === null || notAfter === null || notAfter <= notBefore) {
    return fail("federation_key_rotation_invalid", "rotation record window is invalid");
  }
  if (notAfter - notBefore > FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS) {
    return fail("federation_key_rotation_invalid", "rotation grace exceeds the maximum");
  }
  if (!isRecord(record.operator_scope) || !isRecord(record.operator_signature)) {
    return fail("federation_key_rotation_invalid", "rotation operator authorization is missing");
  }
  const scope = record.operator_scope as unknown as NodeKeyRotationScope;
  const scopeCheck = verifyNodeKeyRotationScope(scope);
  if (!scopeCheck.ok) return scopeCheck;
  if (scope.workspace_id !== record.workspace_id || scope.target_node_id !== record.node_id
    || scope.generation !== record.generation || scope.old_key_id !== record.old_key_id
    || scope.new_key_id !== record.new_key_id || scope.not_before !== record.not_before
    || scope.not_after !== record.not_after) {
    return fail("federation_key_rotation_invalid", "operator scope does not bind the rotation record");
  }
  const signature = record.operator_signature as OperatorSignature;
  if (signature.alg !== "Ed25519" || typeof signature.operator_id !== "string"
    || typeof signature.operator_public_key !== "string" || typeof signature.value !== "string") {
    return fail("federation_operator_signature_invalid", "rotation operator signature is malformed");
  }
  let derivedOperator: { operator_id: string };
  try {
    derivedOperator = operatorIdFromPublicKeyB64(signature.operator_public_key);
  } catch {
    return fail("federation_operator_signature_invalid", "rotation operator public key is invalid");
  }
  if (derivedOperator.operator_id !== signature.operator_id) {
    return fail("federation_operator_signature_invalid", "rotation operator id does not derive from its key");
  }
  if (!verifyOperatorPayload(keyRotationScopeSigningPayload(scope), signature.value, signature.operator_public_key)) {
    return fail("federation_operator_signature_invalid", "rotation operator signature is invalid");
  }
  if (options.isOperatorAuthorized && !options.isOperatorAuthorized(signature.operator_public_key)) {
    return fail("federation_operator_not_authorized", "rotation operator key is not pinned for this workspace");
  }
  if (typeof record.old_key_signature !== "string" || typeof record.new_key_signature !== "string") {
    return fail("federation_key_rotation_invalid", "rotation dual signatures are missing");
  }
  if (!verifyNodePayloadRaw(keyRotationSigningPayload(record), record.old_key_signature, record.old_public_key)) {
    return fail("federation_key_rotation_invalid", "rotation old-key signature is invalid");
  }
  if (!verifyNodePayloadRaw(keyRotationSigningPayload(record), record.new_key_signature, record.new_public_key)) {
    return fail("federation_key_rotation_invalid", "rotation new-key signature is invalid");
  }
  if (options.expectedWorkspaceId !== undefined && record.workspace_id !== options.expectedWorkspaceId) {
    return fail("federation_workspace_mismatch", "rotation record workspace does not match");
  }
  if (options.expectedNodeId !== undefined && record.node_id !== options.expectedNodeId) {
    return fail("federation_key_rotation_invalid", "rotation record node does not match");
  }
  if (options.expectedGeneration !== undefined && record.generation !== options.expectedGeneration) {
    return fail("federation_key_rotation_stale", "rotation generation does not match the expected chain position");
  }
  if (options.expectedOldKeyId !== undefined && record.old_key_id !== options.expectedOldKeyId) {
    return fail("federation_key_chain_invalid", "rotation old key id does not match the chain");
  }
  if (options.expectedOldPublicKey !== undefined && record.old_public_key !== options.expectedOldPublicKey) {
    return fail("federation_key_chain_invalid", "rotation old public key does not match the chain");
  }
  if (options.expectedPreviousRecordHash !== undefined
    && record.previous_record_hash !== options.expectedPreviousRecordHash) {
    return fail("federation_key_chain_invalid", "rotation previous hash does not match the chain");
  }
  return { ok: true, code: null, detail: "rotation record is valid" };
}

export function verifyNodeKeyRotationChain(
  input: unknown,
  options: KeyRotationChainOptions,
): KeyRotationChainResult {
  const chain = Array.isArray(input) ? input : [];
  const maxChain = options.maxChain ?? FEDERATION_NODE_KEY_ROTATION_MAX_CHAIN;
  const empty = (code: FederationErrorCode, detail: string): KeyRotationChainResult => ({
    ok: false, code, detail, node_id: null, genesis_public_key: null, current_key_id: null,
    current_public_key: null, generation: 0, chain_head_hash: null, keys: [],
  });
  if (!Array.isArray(input)) return empty("federation_key_chain_invalid", "rotation chain must be an array");
  if (chain.length > maxChain) return empty("federation_key_chain_invalid", "rotation chain exceeds its bound");
  let genesis: { node_id: string; key_id: string };
  try {
    genesis = nodeIdFromGenesisPublicKeyB64(options.genesisPublicKey);
  } catch {
    return empty("federation_key_chain_invalid", "genesis public key is invalid");
  }
  if (options.expectedNodeId !== undefined && genesis.node_id !== options.expectedNodeId) {
    return empty("federation_key_chain_invalid", "genesis key does not derive to the node identity");
  }
  if (options.expectedWorkspaceId !== undefined) {
    for (const item of chain) {
      if (!isRecord(item) || item.workspace_id !== options.expectedWorkspaceId) {
        return empty("federation_workspace_mismatch", "rotation chain workspace does not match");
      }
    }
  }
  let currentKeyId = genesis.key_id;
  let currentPublicKey = options.genesisPublicKey;
  let previousHash: string | null = null;
  const keys: KeyRotationKeyWindow[] = [];
  for (let index = 0; index < chain.length; index += 1) {
    const record = chain[index] as NodeKeyRotation;
    const verified = verifyNodeKeyRotationRecord(record, {
      expectedWorkspaceId: options.expectedWorkspaceId,
      expectedNodeId: genesis.node_id,
      expectedGeneration: index + 1,
      expectedOldKeyId: currentKeyId,
      expectedOldPublicKey: currentPublicKey,
      expectedPreviousRecordHash: previousHash,
      isOperatorAuthorized: options.isOperatorAuthorized,
    });
    if (!verified.ok) {
      return {
        ok: false, code: verified.code, detail: verified.detail, node_id: genesis.node_id,
        genesis_public_key: options.genesisPublicKey, current_key_id: currentKeyId,
        current_public_key: currentPublicKey, generation: index, chain_head_hash: previousHash, keys,
      };
    }
    keys.push({
      key_id: currentKeyId,
      public_key: currentPublicKey,
      generation: index,
      not_before: null,
      not_after: record.not_after,
    });
    currentKeyId = record.new_key_id;
    currentPublicKey = record.new_public_key;
    previousHash = keyRotationRecordHash(record);
  }
  keys.push({
    key_id: currentKeyId,
    public_key: currentPublicKey,
    generation: chain.length,
    not_before: chain.length > 0 ? (chain[chain.length - 1] as NodeKeyRotation).not_before : null,
    not_after: null,
  });
  return {
    ok: true,
    code: null,
    detail: "rotation chain is valid",
    node_id: genesis.node_id,
    genesis_public_key: options.genesisPublicKey,
    current_key_id: currentKeyId,
    current_public_key: currentPublicKey,
    generation: chain.length,
    chain_head_hash: previousHash,
    keys,
  };
}

/** Return the key window accepted at `now`; current key plus unexpired retired keys. */
export function keyRotationAcceptedKeys(
  chain: KeyRotationChainResult,
  now: number,
): KeyRotationKeyWindow[] {
  return chain.keys.filter((entry) => {
    if (entry.not_after !== null && now >= Date.parse(entry.not_after)) return false;
    if (entry.not_before !== null && now < Date.parse(entry.not_before) && entry.not_after === null) return false;
    return true;
  });
}

/** Resolve one signature key id for a node at a verified chain state. */
export function resolveKeyRotationKey(
  chain: KeyRotationChainResult,
  keyId: string,
  now: number,
): KeyRotationKeyWindow | null {
  const accepted = keyRotationAcceptedKeys(chain, now);
  return accepted.find((entry) => entry.key_id === keyId) ?? null;
}

export function nodeKeyRotationRecordHash(record: NodeKeyRotation): string {
  return keyRotationRecordHash(record);
}
