/**
 * Relay-side structural verification of stable-node-id key rotation chains.
 *
 * The relay is transport, not the policy authority: it verifies the dual node
 * signatures, operator-signed scope, genesis anchor and generation/hash-link
 * continuity so it can keep a per-node key high-water mark and deliver the
 * signed chain to peers. Operator pinning is enforced by nodes (and, when
 * available, by the relay's pinned operator key set).
 */
import crypto from "node:crypto";
import { canonicalJson } from "./canonical.js";
import {
  NODE_ID_RE,
  WORKSPACE_RE,
  verifyPayload,
} from "./protocol.js";
import {
  nodeIdFromPublicKeyB64,
  operatorIdFromPublicKeyB64,
  relayPublicKeyFromB64,
} from "./identity.js";

export const RELAY_NODE_KEY_ROTATION_SCHEMA = "usb-mesh-federation-key-rotation/v1";
export const RELAY_NODE_KEY_ROTATION_SCOPE_SCHEMA = "usb-mesh-federation-key-rotation-scope/v1";
export const RELAY_NODE_KEY_ROTATION_MAX_CHAIN = 64;
export const RELAY_NODE_KEY_ROTATION_MAX_GRACE_MS = 24 * 60 * 60_000;
const KEY_ID_RE = /^ed25519:[A-Z2-7]{52}$/;
const HASH_RE = /^sha256:[a-f0-9]{64}$/;

export interface RelayNodeKeyRotationScope {
  schema: typeof RELAY_NODE_KEY_ROTATION_SCOPE_SCHEMA;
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

export interface RelayNodeKeyRotation {
  schema: typeof RELAY_NODE_KEY_ROTATION_SCHEMA;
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
  operator_scope: RelayNodeKeyRotationScope;
  operator_signature: { alg: "Ed25519"; operator_id: string; operator_public_key: string; value: string };
  old_key_signature: string;
  new_key_signature: string;
}

export interface RelayKeyRotationChainOptions {
  genesisPublicKey: string;
  expectedWorkspaceId?: string;
  expectedNodeId?: string;
  isOperatorAuthorized?: (operatorPublicKey: string) => boolean;
  maxChain?: number;
}

export interface RelayKeyRotationChainResult {
  ok: boolean;
  code: string | null;
  detail: string;
  node_id: string | null;
  genesis_public_key: string | null;
  current_key_id: string | null;
  current_public_key: string | null;
  generation: number;
  chain_head_hash: string | null;
  rotation_chain: RelayNodeKeyRotation[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function keyIdFromPublicKeyB64(publicKey: string): string {
  const nodeId = nodeIdFromPublicKeyB64(publicKey);
  return `ed25519:${nodeId.slice("usb-mesh-node:".length)}`;
}

function parseTime(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function scopePayload(scope: RelayNodeKeyRotationScope): Record<string, unknown> {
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

function recordPayload(record: RelayNodeKeyRotation): Record<string, unknown> {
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

export function relayKeyRotationRecordHash(record: RelayNodeKeyRotation): string {
  return `sha256:${crypto.createHash("sha256").update(canonicalJson(record), "utf8").digest("hex")}`;
}

function fail(code: string, detail: string): RelayKeyRotationChainResult {
  return {
    ok: false, code, detail, node_id: null, genesis_public_key: null,
    current_key_id: null, current_public_key: null, generation: 0,
    chain_head_hash: null, rotation_chain: [],
  };
}

function verifyScope(
  scope: unknown,
  isOperatorAuthorized?: (operatorPublicKey: string) => boolean,
): { ok: true } | { ok: false; code: string; detail: string } {
  if (!isRecord(scope) || scope.schema !== RELAY_NODE_KEY_ROTATION_SCOPE_SCHEMA) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation operator scope schema is invalid" };
  }
  if (typeof scope.workspace_id !== "string" || !WORKSPACE_RE.test(scope.workspace_id)) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation workspace is invalid" };
  }
  if (typeof scope.target_node_id !== "string" || !NODE_ID_RE.test(scope.target_node_id)) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation target node is invalid" };
  }
  if (scope.action !== "rotate") {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation scope action is invalid" };
  }
  if (!Number.isSafeInteger(scope.generation) || (scope.generation as number) < 1) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation generation is invalid" };
  }
  for (const field of ["old_key_id", "new_key_id"] as const) {
    if (typeof scope[field] !== "string" || !KEY_ID_RE.test(scope[field] as string)) {
      return { ok: false, code: "relay.key_rotation_invalid", detail: `rotation ${field} is invalid` };
    }
  }
  if (scope.old_key_id === scope.new_key_id) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation must change key id" };
  }
  const issued = parseTime(scope.issued_at);
  const expires = parseTime(scope.expires_at);
  const notBefore = parseTime(scope.not_before);
  const notAfter = parseTime(scope.not_after);
  if (issued === null || expires === null || notBefore === null || notAfter === null) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation timestamps are invalid" };
  }
  if (expires <= issued || expires - issued > 10 * 60_000) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation operator scope lifetime is invalid" };
  }
  if (notAfter <= notBefore || notAfter - notBefore > RELAY_NODE_KEY_ROTATION_MAX_GRACE_MS) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation grace window is invalid" };
  }
  if (notBefore < issued - 60_000 || notAfter > expires + RELAY_NODE_KEY_ROTATION_MAX_GRACE_MS) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation window is not bound by scope" };
  }
  if (typeof scope.nonce !== "string" || scope.nonce.length < 8 || scope.nonce.length > 200) {
    return { ok: false, code: "relay.key_rotation_invalid", detail: "rotation nonce is invalid" };
  }
  const signature = scope as unknown as Record<string, unknown>;
  void signature;
  if (isOperatorAuthorized) {
    // The operator signature itself is part of the record, not the scope.
    // Authorization is checked by the caller after the signature verifies.
  }
  return { ok: true };
}

export interface RelayAcceptedKey {
  key_id: string;
  public_key: string;
  generation: number;
  not_before: string | null;
  not_after: string | null;
}

export function relayKeyRotationAcceptedKeys(
  chain: RelayKeyRotationChainResult,
  now: number,
): RelayAcceptedKey[] {
  if (!chain.ok || chain.genesis_public_key === null) return [];
  const records = chain.rotation_chain;
  const keys: RelayAcceptedKey[] = [];
  if (records.length === 0) {
    return [{
      key_id: chain.current_key_id ?? keyIdFromPublicKeyB64(chain.genesis_public_key),
      public_key: chain.genesis_public_key,
      generation: 0,
      not_before: null,
      not_after: null,
    }];
  }
  let previousId = keyIdFromPublicKeyB64(chain.genesis_public_key);
  let previousKey = chain.genesis_public_key;
  for (const record of records) {
    keys.push({
      key_id: previousId, public_key: previousKey, generation: record.generation - 1,
      not_before: null, not_after: record.not_after,
    });
    previousId = record.new_key_id;
    previousKey = record.new_public_key;
  }
  keys.push({
    key_id: chain.current_key_id ?? previousId,
    public_key: chain.current_public_key ?? previousKey,
    generation: records.length,
    not_before: records[records.length - 1].not_before,
    not_after: null,
  });
  return keys.filter((key) => {
    if (key.not_after !== null && now >= Date.parse(key.not_after)) return false;
    if (key.not_before !== null && key.not_after === null && now < Date.parse(key.not_before)) return false;
    return true;
  });
}

export function verifyRelayKeyRotationChain(
  input: unknown,
  options: RelayKeyRotationChainOptions,
): RelayKeyRotationChainResult {
  if (!Array.isArray(input)) return fail("relay.key_rotation_invalid", "rotation chain must be an array");
  if (input.length > (options.maxChain ?? RELAY_NODE_KEY_ROTATION_MAX_CHAIN)) {
    return fail("relay.key_rotation_invalid", "rotation chain exceeds its bound");
  }
  let genesisNodeId: string;
  let genesisKeyId: string;
  try {
    genesisNodeId = nodeIdFromPublicKeyB64(options.genesisPublicKey);
    genesisKeyId = keyIdFromPublicKeyB64(options.genesisPublicKey);
  } catch {
    return fail("relay.key_rotation_invalid", "genesis public key is invalid");
  }
  if (options.expectedNodeId !== undefined && genesisNodeId !== options.expectedNodeId) {
    return fail("relay.key_rotation_invalid", "genesis key does not derive to the node identity");
  }
  if (options.expectedWorkspaceId !== undefined) {
    for (const item of input) {
      if (!isRecord(item) || item.workspace_id !== options.expectedWorkspaceId) {
        return fail("relay.workspace_mismatch", "rotation chain workspace does not match");
      }
    }
  }
  let currentKeyId = genesisKeyId;
  let currentPublicKey = options.genesisPublicKey;
  let previousHash: string | null = null;
  const chain = input as RelayNodeKeyRotation[];
  for (let index = 0; index < chain.length; index += 1) {
    const record = chain[index];
    const next: RelayKeyRotationChainResult = {
      ok: false, code: null, detail: "", node_id: genesisNodeId,
      genesis_public_key: options.genesisPublicKey, current_key_id: currentKeyId,
      current_public_key: currentPublicKey, generation: index,
      chain_head_hash: previousHash, rotation_chain: chain.slice(0, index),
    };
    if (!isRecord(record) || record.schema !== RELAY_NODE_KEY_ROTATION_SCHEMA) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation record schema is invalid" };
    }
    if (record.node_id !== genesisNodeId || record.workspace_id !== (options.expectedWorkspaceId ?? record.workspace_id)) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation record node/workspace mismatch" };
    }
    if (!WORKSPACE_RE.test(record.workspace_id)) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation record workspace is invalid" };
    }
    if (record.generation !== index + 1) {
      return { ...next, code: "relay.key_rotation_stale", detail: "rotation generation is not contiguous" };
    }
    if (record.previous_record_hash !== previousHash) {
      return { ...next, code: "relay.key_rotation_fork", detail: "rotation previous hash does not link" };
    }
    if (record.previous_record_hash !== null && !HASH_RE.test(record.previous_record_hash)) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation previous hash is malformed" };
    }
    if (record.old_key_id !== currentKeyId || record.old_public_key !== currentPublicKey) {
      return { ...next, code: "relay.key_rotation_fork", detail: "rotation old key does not continue the chain" };
    }
    let newKeyId: string;
    try {
      newKeyId = keyIdFromPublicKeyB64(record.new_public_key);
    } catch {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation new public key is invalid" };
    }
    if (newKeyId !== record.new_key_id || record.old_key_id === record.new_key_id) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation new key id does not derive" };
    }
    const notBefore = parseTime(record.not_before);
    const notAfter = parseTime(record.not_after);
    if (notBefore === null || notAfter === null || notAfter <= notBefore
      || notAfter - notBefore > RELAY_NODE_KEY_ROTATION_MAX_GRACE_MS) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation record window is invalid" };
    }
    if (typeof record.reason !== "string" || record.reason.length > 300) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "rotation reason is invalid" };
    }
    const scopeResult = verifyScope(record.operator_scope, options.isOperatorAuthorized);
    if (!scopeResult.ok) return { ...next, code: scopeResult.code, detail: scopeResult.detail };
    const scope = record.operator_scope as unknown as RelayNodeKeyRotationScope;
    if (scope.workspace_id !== record.workspace_id || scope.target_node_id !== record.node_id
      || scope.generation !== record.generation || scope.old_key_id !== record.old_key_id
      || scope.new_key_id !== record.new_key_id || scope.not_before !== record.not_before
      || scope.not_after !== record.not_after) {
      return { ...next, code: "relay.key_rotation_invalid", detail: "operator scope does not bind the record" };
    }
    const signature = record.operator_signature;
    if (!isRecord(signature) || signature.alg !== "Ed25519"
      || typeof signature.operator_id !== "string" || typeof signature.operator_public_key !== "string"
      || typeof signature.value !== "string") {
      return { ...next, code: "relay.operator_signature_invalid", detail: "rotation operator signature is malformed" };
    }
    let operatorId: string;
    try {
      operatorId = operatorIdFromPublicKeyB64(signature.operator_public_key);
    } catch {
      return { ...next, code: "relay.operator_signature_invalid", detail: "rotation operator key is invalid" };
    }
    if (operatorId !== signature.operator_id) {
      return { ...next, code: "relay.operator_signature_invalid", detail: "rotation operator id does not derive" };
    }
    if (!verifyPayload(scopePayload(scope), signature.value, relayPublicKeyFromB64(signature.operator_public_key))) {
      return { ...next, code: "relay.operator_signature_invalid", detail: "rotation operator signature is invalid" };
    }
    if (options.isOperatorAuthorized && !options.isOperatorAuthorized(signature.operator_public_key)) {
      return { ...next, code: "relay.operator_not_authorized", detail: "rotation operator key is not pinned" };
    }
    if (typeof record.old_key_signature !== "string"
      || !verifyPayload(recordPayload(record), record.old_key_signature, relayPublicKeyFromB64(record.old_public_key))) {
      return { ...next, code: "relay.signature_invalid", detail: "rotation old-key signature is invalid" };
    }
    if (typeof record.new_key_signature !== "string"
      || !verifyPayload(recordPayload(record), record.new_key_signature, relayPublicKeyFromB64(record.new_public_key))) {
      return { ...next, code: "relay.signature_invalid", detail: "rotation new-key signature is invalid" };
    }
    previousHash = relayKeyRotationRecordHash(record);
    currentKeyId = record.new_key_id;
    currentPublicKey = record.new_public_key;
  }
  return {
    ok: true,
    code: null,
    detail: "rotation chain is valid",
    node_id: genesisNodeId,
    genesis_public_key: options.genesisPublicKey,
    current_key_id: currentKeyId,
    current_public_key: currentPublicKey,
    generation: chain.length,
    chain_head_hash: previousHash,
    rotation_chain: chain,
  };
}
