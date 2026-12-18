/**
 * Phase 7.4 C — coordination payload/result end-to-end confidentiality.
 *
 * Construction reuses the repository's node:crypto X25519/HKDF-SHA256/AES-256-GCM
 * building blocks (no new dependency). A coordination request carries an
 * ephemeral X25519 sender key in the signed request; the authority encrypts the
 * response to that ephemeral key using the authority X25519 key announced in
 * the operator-signed designation. The relay sees routing/authorization
 * metadata and an authenticated ciphertext envelope, never protected plaintext.
 *
 * AAD binds the outer signed coordination metadata (request/response schema,
 * ids, sequence, action, workspace, authority epoch and timestamps) and the
 * envelope's sender/recipient key identities. Moving an envelope to another
 * request/response, changing the metadata, substituting a key or tampering with
 * ciphertext therefore fails closed.
 */
import crypto from "node:crypto";
import {
  FederationError,
  FEDERATION_COORDINATION_E2E_SCHEMA,
  FEDERATION_COORDINATION_REQUEST_SCHEMA,
  FEDERATION_COORDINATION_RESPONSE_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  type CoordinationE2eEnvelope,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { e2eKeyIdFromPublicKeyB64, E2eKeyStore, type E2eKeyEntry } from "./e2e.js";

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function rawPublicFromKey(key: crypto.KeyObject): Buffer {
  const der = key.export({ type: "spki", format: "der" }) as Buffer;
  return der.subarray(der.length - 32);
}

function publicKeyFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "x25519 public key is not 32 bytes");
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function nonceBytes(): Buffer {
  return crypto.randomBytes(12);
}

function sealAesGcm(key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): { ciphertext: Buffer; tag: Buffer } {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, tag: cipher.getAuthTag() };
}

function openAesGcm(key: Buffer, nonce: Buffer, ciphertext: Buffer, tag: Buffer, aad: Buffer): Buffer {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** Build a fresh, non-persisted X25519 entry for one request. */
export function generateCoordinationE2eKeyEntry(now: number = Date.now()): E2eKeyEntry {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const publicKeyB64 = rawPublicFromKey(publicKey).toString("base64url");
  return {
    key_id: e2eKeyIdFromPublicKeyB64(publicKeyB64),
    public_key: publicKeyB64,
    private_key_pem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: new Date(now).toISOString(),
    retired_at: null,
    not_after: null,
  };
}

/**
 * Load (or create) this node's persistent coordination X25519 key. The key is
 * kept in the same node-local E2E keystore as agent E2E keys, under the node id
 * namespace; its public half is announced in signed pairing frames.
 */
export function ensureCoordinationE2eKeyEntry(
  stateRoot: string,
  nodeId: string,
  now: number = Date.now(),
): E2eKeyEntry {
  const store = new E2eKeyStore(stateRoot);
  return store.active(nodeId, now);
}

export function loadCoordinationE2eKeyEntry(stateRoot: string, nodeId: string): E2eKeyEntry | null {
  const store = new E2eKeyStore(stateRoot);
  try {
    return store.active(nodeId);
  } catch {
    return null;
  }
}

export function coordinationE2eKeyId(publicKey: string): string {
  return e2eKeyIdFromPublicKeyB64(publicKey);
}

export interface CoordinationE2eContext {
  kind: "request" | "response";
  schema: typeof FEDERATION_COORDINATION_REQUEST_SCHEMA | typeof FEDERATION_COORDINATION_RESPONSE_SCHEMA;
  workspace_id: string;
  protocol_version: string;
  request_id: string;
  request_seq: number;
  action: string;
  authority_node_id: string;
  requester_node_id: string;
  issued_at: string;
  expires_at?: string;
  authority_epoch?: number;
}

export function requestE2eContext(request: {
  schema: typeof FEDERATION_COORDINATION_REQUEST_SCHEMA;
  workspace_id: string;
  protocol_version: string;
  request_id: string;
  request_seq: number;
  action: string;
  authority_node_id: string;
  requester_node_id: string;
  issued_at: string;
  expires_at: string;
}): CoordinationE2eContext {
  return {
    kind: "request",
    schema: request.schema,
    workspace_id: request.workspace_id,
    protocol_version: request.protocol_version,
    request_id: request.request_id,
    request_seq: request.request_seq,
    action: request.action,
    authority_node_id: request.authority_node_id,
    requester_node_id: request.requester_node_id,
    issued_at: request.issued_at,
    expires_at: request.expires_at,
  };
}

export function responseE2eContext(response: {
  schema: typeof FEDERATION_COORDINATION_RESPONSE_SCHEMA;
  workspace_id: string;
  protocol_version: string;
  request_id: string;
  request_seq: number;
  action: string;
  authority_node_id: string;
  requester_node_id: string;
  issued_at: string;
  authority_epoch: number;
}): CoordinationE2eContext {
  return {
    kind: "response",
    schema: response.schema,
    workspace_id: response.workspace_id,
    protocol_version: response.protocol_version,
    request_id: response.request_id,
    request_seq: response.request_seq,
    action: response.action,
    authority_node_id: response.authority_node_id,
    requester_node_id: response.requester_node_id,
    authority_epoch: response.authority_epoch,
    issued_at: response.issued_at,
  };
}

function envelopeAad(
  context: CoordinationE2eContext,
  purpose: "payload" | "key-wrap",
  sender: { key_id: string; public_key: string },
  recipient: { key_id: string; public_key: string },
  salt: Buffer,
): Buffer {
  return Buffer.from(canonicalJson({
    schema: FEDERATION_COORDINATION_E2E_SCHEMA,
    purpose,
    context,
    sender_key_id: sender.key_id,
    sender_public_key: sender.public_key,
    recipient_key_id: recipient.key_id,
    recipient_public_key: recipient.public_key,
    salt: salt.toString("base64url"),
  }), "utf8");
}

export interface CoordinationE2eEncryptOptions {
  kind: "request" | "response";
  context: CoordinationE2eContext;
  sender: E2eKeyEntry;
  recipientPublicKey: string;
  recipientKeyId?: string;
  plaintext: Buffer | string;
  now?: number;
  /** Test-only deterministic values; production callers must omit them. */
  payloadNonce?: Buffer;
  contentKey?: Buffer;
  wrapNonce?: Buffer;
  wrapSalt?: Buffer;
}

export function encryptCoordinationE2ePayload(options: CoordinationE2eEncryptOptions): CoordinationE2eEnvelope {
  if (options.context.kind !== options.kind) {
    throw new FederationError("federation_coordination_e2e_required", "coordination E2E kind does not match its context");
  }
  if (options.context.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    throw new FederationError("federation_version_unsupported", "coordination E2E protocol version unsupported");
  }
  const senderKeyId = e2eKeyIdFromPublicKeyB64(options.sender.public_key);
  if (senderKeyId !== options.sender.key_id) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "coordination sender key id is invalid");
  }
  const recipientKeyId = e2eKeyIdFromPublicKeyB64(options.recipientPublicKey);
  if (options.recipientKeyId !== undefined && options.recipientKeyId !== recipientKeyId) {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "coordination recipient key id is invalid");
  }
  const contentKey = options.contentKey ?? crypto.randomBytes(32);
  const wrapSalt = options.wrapSalt ?? crypto.randomBytes(32);
  const wrapNonce = options.wrapNonce ?? nonceBytes();
  const payloadNonce = options.payloadNonce ?? nonceBytes();
  if (contentKey.length !== 32 || wrapSalt.length !== 32 || wrapNonce.length !== 12 || payloadNonce.length !== 12) {
    throw new FederationError("federation_invalid_message", "coordination E2E key/nonce lengths are invalid");
  }
  let shared: Buffer;
  try {
    const senderPrivate = crypto.createPrivateKey({ key: options.sender.private_key_pem, format: "pem" });
    shared = crypto.diffieHellman({
      privateKey: senderPrivate,
      publicKey: publicKeyFromRaw(Buffer.from(options.recipientPublicKey, "base64url")),
    });
  } catch {
    throw new FederationError("federation_coordination_e2e_key_mismatch", "coordination sender/recipient keys are invalid");
  }
  const sender = { key_id: senderKeyId, public_key: options.sender.public_key };
  const recipient = { key_id: recipientKeyId, public_key: options.recipientPublicKey };
  const wrapAad = envelopeAad(options.context, "key-wrap", sender, recipient, wrapSalt);
  const payloadAad = envelopeAad(options.context, "payload", sender, recipient, wrapSalt);
  const wrapKey = Buffer.from(crypto.hkdfSync("sha256", shared, wrapSalt, wrapAad, 32));
  const wrapped = sealAesGcm(wrapKey, wrapNonce, contentKey, wrapAad);
  const plaintext = typeof options.plaintext === "string" ? Buffer.from(options.plaintext, "utf8") : options.plaintext;
  const sealed = sealAesGcm(contentKey, payloadNonce, plaintext, payloadAad);
  return {
    schema: FEDERATION_COORDINATION_E2E_SCHEMA,
    kind: options.kind,
    content_alg: "AES-256-GCM",
    sender_key_id: sender.key_id,
    sender_public_key: sender.public_key,
    recipient_key_id: recipient.key_id,
    recipient_public_key: recipient.public_key,
    salt: wrapSalt.toString("base64url"),
    nonce: wrapNonce.toString("base64url"),
    wrapped_key: wrapped.ciphertext.toString("base64url"),
    tag: wrapped.tag.toString("base64url"),
    payload_nonce: payloadNonce.toString("base64url"),
    ciphertext: sealed.ciphertext.toString("base64url"),
    payload_tag: sealed.tag.toString("base64url"),
  };
}

export interface CoordinationE2eDecryptOptions {
  envelope: CoordinationE2eEnvelope;
  kind: "request" | "response";
  context: CoordinationE2eContext;
  recipient: E2eKeyEntry;
  /** For a response, the authority key pinned by the operator-signed designation. */
  expectedSenderPublicKey?: string;
  expectedSenderKeyId?: string;
}

/** Hard-failure decryption: structural/AAD/key failures never return partial plaintext. */
export function decryptCoordinationE2ePayload(options: CoordinationE2eDecryptOptions): Buffer {
  const envelope = options.envelope;
  const fail = (detail: string): never => {
    throw new FederationError("federation_decrypt_failed", detail);
  };
  if (!envelope || typeof envelope !== "object" || envelope.schema !== FEDERATION_COORDINATION_E2E_SCHEMA) {
    fail("coordination E2E envelope schema mismatch");
  }
  if (envelope.kind !== options.kind || options.context.kind !== options.kind) {
    fail("coordination E2E envelope kind mismatch");
  }
  if (options.context.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    throw new FederationError("federation_version_unsupported", "coordination E2E protocol version unsupported");
  }
  if (envelope.content_alg !== "AES-256-GCM") fail("coordination E2E content algorithm unsupported");
  try {
    if (e2eKeyIdFromPublicKeyB64(envelope.sender_public_key) !== envelope.sender_key_id) fail("coordination sender key id is invalid");
    if (e2eKeyIdFromPublicKeyB64(envelope.recipient_public_key) !== envelope.recipient_key_id) fail("coordination recipient key id is invalid");
    if (e2eKeyIdFromPublicKeyB64(options.recipient.public_key) !== options.recipient.key_id) fail("coordination local key id is invalid");
    if (envelope.recipient_key_id !== options.recipient.key_id
      || envelope.recipient_public_key !== options.recipient.public_key) {
      fail("coordination envelope recipient key does not match the local key");
    }
    if (options.expectedSenderPublicKey !== undefined && envelope.sender_public_key !== options.expectedSenderPublicKey) {
      throw new FederationError("federation_coordination_e2e_key_mismatch", "coordination sender key does not match the pinned authority key");
    }
    if (options.expectedSenderKeyId !== undefined && envelope.sender_key_id !== options.expectedSenderKeyId) {
      throw new FederationError("federation_coordination_e2e_key_mismatch", "coordination sender key id does not match the pinned authority key");
    }
    const recipientPrivate = crypto.createPrivateKey({ key: options.recipient.private_key_pem, format: "pem" });
    const senderPublic = publicKeyFromRaw(Buffer.from(envelope.sender_public_key, "base64url"));
    const shared = crypto.diffieHellman({ privateKey: recipientPrivate, publicKey: senderPublic });
    const salt = Buffer.from(envelope.salt, "base64url");
    if (salt.length !== 32) fail("coordination E2E salt is invalid");
    const sender = { key_id: envelope.sender_key_id, public_key: envelope.sender_public_key };
    const recipient = { key_id: envelope.recipient_key_id, public_key: envelope.recipient_public_key };
    const wrapAad = envelopeAad(options.context, "key-wrap", sender, recipient, salt);
    const payloadAad = envelopeAad(options.context, "payload", sender, recipient, salt);
    const wrapKey = Buffer.from(crypto.hkdfSync("sha256", shared, salt, wrapAad, 32));
    const contentKey = openAesGcm(
      wrapKey,
      Buffer.from(envelope.nonce, "base64url"),
      Buffer.from(envelope.wrapped_key, "base64url"),
      Buffer.from(envelope.tag, "base64url"),
      wrapAad,
    );
    return openAesGcm(
      contentKey,
      Buffer.from(envelope.payload_nonce, "base64url"),
      Buffer.from(envelope.ciphertext, "base64url"),
      Buffer.from(envelope.payload_tag, "base64url"),
      payloadAad,
    );
  } catch (error) {
    if (error instanceof FederationError) throw error;
    fail("coordination E2E authentication failed");
    throw error;
  }
}
