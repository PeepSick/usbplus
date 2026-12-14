/**
 * Relay transport identity (Ed25519), persisted at `<state>/relay.key` 0600.
 *
 * This key proves which relay a node is talking to; it is **not** an authority.
 * Losing it changes `relay_id`, which forces operators to re-pin (a node refuses
 * an unpinned relay). The relay never receives or stores node private keys.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { OPERATOR_ID_PREFIX, RELAY_ID_PREFIX, RELAY_KEY_SCHEMA } from "./protocol.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface RelayIdentity {
  relay_id: string;
  fingerprint: string;
  public_key: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
}

interface RelayKeyFile {
  schema: typeof RELAY_KEY_SCHEMA;
  relay_id: string;
  fingerprint: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
}

function encodeBase32(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

export function relayIdFromPublicKeyB64(publicKey: string): { relay_id: string; fingerprint: string } {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new Error("relay public key is not 32 bytes");
  const fingerprint = crypto.createHash("sha256").update(raw).digest("hex");
  return { relay_id: `${RELAY_ID_PREFIX}${encodeBase32(Buffer.from(fingerprint, "hex"))}`, fingerprint };
}

/** Node-id derivation used only to verify a frame's claimed signer. */
export function nodeIdFromPublicKeyB64(publicKey: string): string {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new Error("node public key is not 32 bytes");
  const fingerprint = crypto.createHash("sha256").update(raw).digest("hex");
  return `usb-mesh-node:${encodeBase32(Buffer.from(fingerprint, "hex"))}`;
}

/** Operator-id derivation (operator keys are distinct from node keys). */
export function operatorIdFromPublicKeyB64(publicKey: string): string {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new Error("operator public key is not 32 bytes");
  const fingerprint = crypto.createHash("sha256").update(raw).digest("hex");
  return `${OPERATOR_ID_PREFIX}${encodeBase32(Buffer.from(fingerprint, "hex"))}`;
}

export function rawPublicKey(key: crypto.KeyObject): Buffer {
  const der = key.export({ type: "spki", format: "der" }) as Buffer;
  return der.subarray(der.length - 32);
}

export function relayPublicKeyFromB64(publicKey: string): crypto.KeyObject {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new Error("relay public key is not 32 bytes");
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function identityFromKeys(publicKey: crypto.KeyObject, privateKey: crypto.KeyObject): RelayIdentity {
  const publicKeyB64 = rawPublicKey(publicKey).toString("base64url");
  const derived = relayIdFromPublicKeyB64(publicKeyB64);
  return { ...derived, public_key: publicKeyB64, privateKey, publicKey };
}

export function loadOrCreateRelayIdentity(stateDir: string): { identity: RelayIdentity; created: boolean } {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const file = path.join(stateDir, "relay.key");
  if (fs.existsSync(file)) {
    if (process.platform !== "win32") {
      const stat = fs.statSync(file);
      if ((stat.mode & 0o077) !== 0) throw new Error(`relay key ${file} is group/world accessible`);
    }
    const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as RelayKeyFile;
    if (parsed.schema !== RELAY_KEY_SCHEMA) throw new Error("relay key schema mismatch");
    const privateKey = crypto.createPrivateKey({ key: parsed.private_key_pem, format: "pem" });
    const identity = identityFromKeys(crypto.createPublicKey(privateKey), privateKey);
    if (identity.relay_id !== parsed.relay_id) throw new Error("relay key id does not match its key");
    return { identity, created: false };
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const identity = identityFromKeys(publicKey, privateKey);
  const record: RelayKeyFile = {
    schema: RELAY_KEY_SCHEMA,
    relay_id: identity.relay_id,
    fingerprint: identity.fingerprint,
    public_key: identity.public_key,
    private_key_pem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: new Date().toISOString(),
  };
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    /* Windows ACL intent documented in the relay README */
  }
  return { identity, created: true };
}
