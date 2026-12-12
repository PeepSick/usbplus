/**
 * Ed25519 agent identity (design-brief D4, protocol.md §12, schema.md §2).
 *
 * `agent_id = "usb-mesh:" + base32(sha256(raw_ed25519_public_key))`. The private
 * key never enters the workspace store; it is persisted only under
 * `~/.usb-mesh/identity/` with mode 0600 by the CLI.
 */
import crypto from "node:crypto";
import { encodeBase32 } from "../protocol/ids.js";

export const AGENT_ID_PREFIX = "usb-mesh:";
export const KEY_ID_PREFIX = "ed25519:";

/** Raw Ed25519 public key = last 32 bytes of the SPKI DER encoding. */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface AgentIdentity {
  agent_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  /** Node KeyObject; never serialized by anything that writes the store. */
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
}

export interface AgentIdentityFile {
  schema: "usb-mesh-identity/v1";
  agent_id: string;
  fingerprint: string;
  key_id: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
}

export function rawPublicKey(key: crypto.KeyObject): Buffer {
  const der = key.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 32);
}

export function publicKeyFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) throw new Error(`ed25519 public key must be 32 bytes, got ${raw.length}`);
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

export interface DerivedAgentId {
  agent_id: string;
  fingerprint: string;
  key_id: string;
}

export function deriveAgentId(rawPublicKeyBytes: Buffer): DerivedAgentId {
  const fingerprint = crypto.createHash("sha256").update(rawPublicKeyBytes).digest("hex");
  const base32 = encodeBase32(Buffer.from(fingerprint, "hex"));
  return {
    agent_id: `${AGENT_ID_PREFIX}${base32}`,
    fingerprint,
    key_id: `${KEY_ID_PREFIX}${base32}`,
  };
}

export function generateIdentity(): AgentIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return identityFromKeys(publicKey, privateKey);
}

export function identityFromKeys(publicKey: crypto.KeyObject, privateKey: crypto.KeyObject): AgentIdentity {
  const raw = rawPublicKey(publicKey);
  const derived = deriveAgentId(raw);
  return {
    agent_id: derived.agent_id,
    fingerprint: derived.fingerprint,
    key_id: derived.key_id,
    public_key: raw.toString("base64url"),
    privateKey,
    publicKey,
  };
}

export function identityFromPublicKey(publicKeyB64Url: string): {
  agent_id: string;
  fingerprint: string;
  key_id: string;
  publicKey: crypto.KeyObject;
} {
  const raw = Buffer.from(publicKeyB64Url, "base64url");
  const derived = deriveAgentId(raw);
  return { ...derived, publicKey: publicKeyFromRaw(raw) };
}

export function identityFromAgentId(agent_id: string, publicKeyB64Url: string): boolean {
  const derived = identityFromPublicKey(publicKeyB64Url);
  return derived.agent_id === agent_id;
}

export function identityToFile(identity: AgentIdentity): AgentIdentityFile {
  return {
    schema: "usb-mesh-identity/v1",
    agent_id: identity.agent_id,
    fingerprint: identity.fingerprint,
    key_id: identity.key_id,
    public_key: identity.public_key,
    private_key_pem: identity.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: new Date().toISOString(),
  };
}

export function identityFromFile(file: AgentIdentityFile): AgentIdentity {
  const privateKey = crypto.createPrivateKey({ key: file.private_key_pem, format: "pem" });
  const publicKey = crypto.createPublicKey(privateKey);
  const identity = identityFromKeys(publicKey, privateKey);
  if (identity.agent_id !== file.agent_id) {
    throw new Error("identity file agent_id does not match its private key");
  }
  return identity;
}
