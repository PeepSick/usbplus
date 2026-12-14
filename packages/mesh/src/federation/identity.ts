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
  FEDERATION_RELAY_ID_PREFIX,
  FEDERATION_RELAY_ID_RE,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { encodeBase32 } from "../protocol/ids.js";
import { atomicWriteFile0600, readJsonFile } from "../store/fsutil.js";
import { ensureFederationDir, nodeKeyPath } from "./paths.js";
import { assertPrivateKeyPermissions, hardenPrivateKeyFile, inspectPrivateKeyPermissions } from "./keyfile.js";

export const NODE_KEY_SCHEMA = "usb-mesh-federation-node-key/v1";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface NodeIdentity {
  node_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
}

export interface NodeKeyFile {
  schema: typeof NODE_KEY_SCHEMA;
  node_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
}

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
  };
}

export function generateNodeIdentity(): NodeIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return identityFromKeys(publicKey, privateKey);
}

export function nodeIdentityToFile(identity: NodeIdentity): NodeKeyFile {
  return {
    schema: NODE_KEY_SCHEMA,
    node_id: identity.node_id,
    fingerprint: identity.fingerprint,
    key_id: identity.key_id,
    public_key: identity.public_key,
    private_key_pem: identity.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: new Date().toISOString(),
  };
}

export function nodeIdentityFromFile(file: NodeKeyFile): NodeIdentity {
  if (file.schema !== NODE_KEY_SCHEMA) {
    throw new FederationError("federation_node_key_invalid", "node key file schema mismatch");
  }
  let privateKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey({ key: file.private_key_pem, format: "pem" });
  } catch {
    throw new FederationError("federation_node_key_invalid", "node key file is not a readable PEM key");
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const identity = identityFromKeys(publicKey, privateKey);
  if (identity.node_id !== file.node_id) {
    throw new FederationError("federation_node_key_invalid", "node key file node_id does not match its private key");
  }
  if (identity.public_key !== file.public_key) {
    throw new FederationError("federation_node_key_invalid", "node key file public key does not match its private key");
  }
  return identity;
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
