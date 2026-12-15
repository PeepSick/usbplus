/**
 * Persistent Ed25519 node identity (phase 7.1).
 *
 * `node_id = "usb-mesh-node:" + base32(sha256(raw_public_key))`, exactly the
 * agent-id derivation with the node prefix from protocol.md §1. The private key
 * is generated locally and persists at `<state>/federation/node.key` with mode
 * 0600; a world-readable key file is refused, never silently repaired.
 *
 * The relay is *not* an identity authority: `relay_id` uses the same fingerprint
 * form, but the relay only proves transport possession of its key. Nodes pin the
 * relay fingerprint out of band (`federation init --relay-key`) and reject any
 * relay whose presented key hashes to a different id.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import {
  FederationError,
  FEDERATION_NODE_ID_PREFIX,
  FEDERATION_NODE_ID_RE,
  FEDERATION_NODE_KEY_SCHEMA_V2,
  FEDERATION_RELAY_ID_PREFIX,
  FEDERATION_RELAY_ID_RE,
  type NodeKeyRotation,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { encodeBase32 } from "../protocol/ids.js";
import { atomicWriteFile0600, readJsonFile } from "../store/fsutil.js";
import { ensureFederationDir, nodeKeyPath } from "./paths.js";
import { assertPrivateKeyPermissions, hardenPrivateKeyFile, inspectPrivateKeyPermissions } from "./keyfile.js";
import {
  createNodeKeyRotationRecord,
  keyRotationRecordHash,
  nodeIdFromGenesisPublicKeyB64,
  verifyNodeKeyRotationChain,
} from "./key-rotation.js";
import type { OperatorIdentity } from "./operator.js";

export const NODE_KEY_SCHEMA = "usb-mesh-federation-node-key/v1";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface NodeIdentity {
  node_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  /** Genesis-anchored signing key generation; 0 for a never-rotated node. */
  key_generation: number;
  /** Full operator-authorized rotation chain; empty for a v1/never-rotated node. */
  rotation_chain: NodeKeyRotation[];
  /** Genesis public key whose hash is the stable node_id. */
  genesis_public_key: string;
}

export interface NodeKeyFileV1 {
  schema: typeof NODE_KEY_SCHEMA;
  node_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
}

export interface NodeKeyFileV2 {
  schema: typeof FEDERATION_NODE_KEY_SCHEMA_V2;
  node_id: string;
  fingerprint: string;
  genesis_public_key: string;
  key_generation: number;
  key_id: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
  rotation_chain: NodeKeyRotation[];
}

export type NodeKeyFile = NodeKeyFileV1 | NodeKeyFileV2;

export function rawPublicKey(key: crypto.KeyObject): Buffer {
  const der = key.export({ type: "spki", format: "der" }) as Buffer;
  return der.subarray(der.length - 32);
}

export function publicKeyFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "ed25519 public key is not 32 bytes");
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

export function publicKeyFromB64(publicKey: string): crypto.KeyObject {
  return publicKeyFromRaw(Buffer.from(publicKey, "base64url"));
}

export function fingerprintOfRaw(raw: Buffer): string {
  return crypto.createHash("sha256").update(raw).digest("hex");
}

export function nodeIdFromPublicKeyB64(publicKey: string): { node_id: string; fingerprint: string; key_id: string } {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "node public key is not 32 bytes");
  const fingerprint = fingerprintOfRaw(raw);
  const base32 = encodeBase32(Buffer.from(fingerprint, "hex"));
  return {
    node_id: `${FEDERATION_NODE_ID_PREFIX}${base32}`,
    fingerprint,
    key_id: `ed25519:${base32}`,
  };
}

export function relayIdFromPublicKeyB64(publicKey: string): { relay_id: string; fingerprint: string } {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new FederationError("federation_relay_key_mismatch", "relay public key is not 32 bytes");
  const fingerprint = fingerprintOfRaw(raw);
  return { relay_id: `${FEDERATION_RELAY_ID_PREFIX}${encodeBase32(Buffer.from(fingerprint, "hex"))}`, fingerprint };
}

export function isNodeId(value: unknown): value is string {
  return typeof value === "string" && FEDERATION_NODE_ID_RE.test(value);
}

export function isRelayId(value: unknown): value is string {
  return typeof value === "string" && FEDERATION_RELAY_ID_RE.test(value);
}

export function identityFromKeys(publicKey: crypto.KeyObject, privateKey: crypto.KeyObject): NodeIdentity {
  const publicKeyB64 = rawPublicKey(publicKey).toString("base64url");
  const derived = nodeIdFromPublicKeyB64(publicKeyB64);
  return {
    node_id: derived.node_id,
    fingerprint: derived.fingerprint,
    key_id: derived.key_id,
    public_key: publicKeyB64,
    privateKey,
    publicKey,
    key_generation: 0,
    rotation_chain: [],
    genesis_public_key: publicKeyB64,
  };
}

export function generateNodeIdentity(): NodeIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return identityFromKeys(publicKey, privateKey);
}

export function nodeIdentityToFile(identity: NodeIdentity): NodeKeyFile {
  const private_key_pem = identity.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  if (identity.key_generation === 0 && identity.rotation_chain.length === 0) {
    return {
      schema: NODE_KEY_SCHEMA,
      node_id: identity.node_id,
      fingerprint: identity.fingerprint,
      key_id: identity.key_id,
      public_key: identity.public_key,
      private_key_pem,
      created_at: new Date().toISOString(),
    };
  }
  return {
    schema: FEDERATION_NODE_KEY_SCHEMA_V2,
    node_id: identity.node_id,
    fingerprint: identity.fingerprint,
    genesis_public_key: identity.genesis_public_key,
    key_generation: identity.key_generation,
    key_id: identity.key_id,
    public_key: identity.public_key,
    private_key_pem,
    created_at: new Date().toISOString(),
    rotation_chain: identity.rotation_chain,
  };
}

export function nodeIdentityFromFile(file: NodeKeyFile): NodeIdentity {
  if (!file || (file.schema !== NODE_KEY_SCHEMA && file.schema !== FEDERATION_NODE_KEY_SCHEMA_V2)) {
    throw new FederationError("federation_node_key_invalid", "node key file schema mismatch");
  }
  let privateKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey({ key: file.private_key_pem, format: "pem" });
  } catch {
    throw new FederationError("federation_node_key_invalid", "node key file is not a readable PEM key");
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const current = identityFromKeys(publicKey, privateKey);
  if (current.public_key !== file.public_key) {
    throw new FederationError("federation_node_key_invalid", "node key file public key does not match its private key");
  }
  if (file.schema === NODE_KEY_SCHEMA) {
    if (current.node_id !== file.node_id) {
      throw new FederationError("federation_node_key_invalid", "node key file node_id does not match its private key");
    }
    if (current.key_id !== file.key_id) {
      throw new FederationError("federation_node_key_invalid", "node key file key_id does not match its private key");
    }
    return current;
  }
  const generation = file.key_generation;
  const chain = file.rotation_chain;
  if (!Number.isSafeInteger(generation) || generation < 0 || !Array.isArray(chain) || chain.length !== generation) {
    throw new FederationError("federation_key_chain_invalid", "rotated node key file generation/chain is inconsistent");
  }
  let genesisDerived: { node_id: string; fingerprint: string; key_id: string };
  try {
    genesisDerived = nodeIdFromGenesisPublicKeyB64(file.genesis_public_key);
  } catch {
    throw new FederationError("federation_key_chain_invalid", "rotated node genesis key is invalid");
  }
  if (genesisDerived.node_id !== file.node_id || genesisDerived.fingerprint !== file.fingerprint) {
    throw new FederationError("federation_key_chain_invalid", "rotated node node_id/fingerprint does not match the genesis key");
  }
  const verified = verifyNodeKeyRotationChain(chain, {
    genesisPublicKey: file.genesis_public_key,
    expectedNodeId: file.node_id,
  });
  if (!verified.ok) {
    throw new FederationError(verified.code ?? "federation_key_chain_invalid", verified.detail);
  }
  if (verified.current_public_key !== file.public_key || verified.current_key_id !== file.key_id
    || verified.generation !== generation) {
    throw new FederationError("federation_key_chain_invalid", "rotated node key file does not match the chain head");
  }
  if (current.key_id !== file.key_id) {
    throw new FederationError("federation_key_chain_invalid", "rotated node key_id does not match the current private key");
  }
  return {
    ...current,
    node_id: file.node_id,
    fingerprint: file.fingerprint,
    key_generation: generation,
    rotation_chain: chain,
    genesis_public_key: file.genesis_public_key,
  };
}

/** POSIX owner-only mode and Windows owner-only ACL; see keyfile.ts. */
function assertOwnerOnly(file: string): void {
  assertPrivateKeyPermissions(file);
}

export function loadNodeIdentity(stateRoot: string): NodeIdentity | null {
  const file = nodeKeyPath(stateRoot);
  if (!fs.existsSync(file)) return null;
  assertOwnerOnly(file);
  const parsed = readJsonFile<NodeKeyFile>(file);
  if (!parsed) throw new FederationError("federation_node_key_invalid", "node key file is not valid JSON");
  return nodeIdentityFromFile(parsed);
}

/** Diagnostics for status/evidence: never returns key material. */
export function nodeKeyPermissionReport(stateRoot: string): ReturnType<typeof inspectPrivateKeyPermissions> | null {
  const file = nodeKeyPath(stateRoot);
  if (!fs.existsSync(file)) return null;
  return inspectPrivateKeyPermissions(file);
}

export function writeNodeIdentity(stateRoot: string, identity: NodeIdentity): string {
  ensureFederationDir(stateRoot);
  const destination = nodeKeyPath(stateRoot);
  atomicWriteFile0600(destination, `${JSON.stringify(nodeIdentityToFile(identity), null, 2)}\n`);
  hardenPrivateKeyFile(destination);
  return destination;
}

export interface CreateRotatedNodeIdentityOptions {
  current: NodeIdentity;
  newKey: NodeIdentity;
  operator: OperatorIdentity;
  workspaceId: string;
  now?: number;
  notBefore?: number;
  notAfter?: number;
  reason?: string;
  nonce?: string;
}

/**
 * Local dual-signed rotation: the current key signs the transition to the new
 * key and the operator authorizes the scope. The stable node id/fingerprint are
 * preserved; the caller persists the returned identity with writeNodeIdentity.
 */
export function createRotatedNodeIdentity(options: CreateRotatedNodeIdentityOptions): {
  identity: NodeIdentity;
  record: NodeKeyRotation;
} {
  const current = options.current;
  if (current.node_id !== nodeIdFromGenesisPublicKeyB64(current.genesis_public_key).node_id) {
    throw new FederationError("federation_key_chain_invalid", "current node identity is not anchored to its genesis key");
  }
  if (options.newKey.public_key === current.public_key) {
    throw new FederationError("federation_key_rotation_invalid", "new rotation key is identical to the current key");
  }
  const previousRecordHash = current.rotation_chain.length > 0
    ? keyRotationRecordHash(current.rotation_chain[current.rotation_chain.length - 1])
    : null;
  const record = createNodeKeyRotationRecord({
    operator: options.operator,
    workspaceId: options.workspaceId,
    nodeId: current.node_id,
    generation: current.key_generation + 1,
    previousRecordHash,
    oldKey: { public_key: current.public_key, privateKey: current.privateKey },
    newKey: { public_key: options.newKey.public_key, privateKey: options.newKey.privateKey },
    notBefore: options.notBefore ?? options.now,
    notAfter: options.notAfter,
    reason: options.reason,
    now: options.now,
    nonce: options.nonce,
  });
  return {
    identity: {
      ...options.newKey,
      node_id: current.node_id,
      fingerprint: current.fingerprint,
      key_generation: current.key_generation + 1,
      rotation_chain: [...current.rotation_chain, record],
      genesis_public_key: current.genesis_public_key,
    },
    record,
  };
}

export interface LoadOrCreateNodeIdentityResult {
  identity: NodeIdentity;
  created: boolean;
  file: string;
}

export function loadOrCreateNodeIdentity(stateRoot: string): LoadOrCreateNodeIdentityResult {
  const existing = loadNodeIdentity(stateRoot);
  if (existing) return { identity: existing, created: false, file: nodeKeyPath(stateRoot) };
  ensureFederationDir(stateRoot);
  const identity = generateNodeIdentity();
  const file = nodeIdentityToFile(identity);
  atomicWriteFile0600(nodeKeyPath(stateRoot), `${JSON.stringify(file, null, 2)}\n`);
  hardenPrivateKeyFile(nodeKeyPath(stateRoot));
  return { identity, created: true, file: nodeKeyPath(stateRoot) };
}

export function signNodePayload(payload: unknown, identity: NodeIdentity): string {
  return crypto
    .sign(null, Buffer.from(canonicalJson(payload), "utf8"), identity.privateKey)
    .toString("base64url");
}

export function verifyNodePayload(payload: unknown, signature: string, publicKeyB64: string): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(payload), "utf8"),
      publicKeyFromB64(publicKeyB64),
      Buffer.from(signature, "base64url"),
    );
  } catch {
    return false;
  }
}

/** Verify a node signature and that the claimed node id really derives from the key. */
export function verifyNodeProof(options: {
  payload: unknown;
  signature: string;
  publicKeyB64: string;
  nodeId: string;
}): { ok: true; identity: { node_id: string; fingerprint: string; key_id: string } } | { ok: false; code: "federation_signature_invalid" | "federation_node_key_invalid" | "federation_not_paired" } {
  let derived: { node_id: string; fingerprint: string; key_id: string };
  try {
    derived = nodeIdFromPublicKeyB64(options.publicKeyB64);
  } catch {
    return { ok: false, code: "federation_node_key_invalid" };
  }
  if (derived.node_id !== options.nodeId) return { ok: false, code: "federation_not_paired" };
  if (!verifyNodePayload(options.payload, options.signature, options.publicKeyB64)) {
    return { ok: false, code: "federation_signature_invalid" };
  }
  return { ok: true, identity: derived };
}
