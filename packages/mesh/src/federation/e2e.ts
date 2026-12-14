/**
 * Phase 7.2 — end-to-end encryption for DIRECT/TEAM/BROADCAST payloads.
 *
 * Construction (node:crypto only, no new dependency):
 *   - per-agent persistent X25519 key pairs (`<state>/federation/e2e/`), public
 *     half published in a signed `E2eKeyRecord` (Ed25519 by the agent identity);
 *   - X25519 ECDH + HKDF-SHA256 to derive per-recipient key-wrap keys;
 *   - a random 256-bit content key per message encrypts the payload with
 *     AES-256-GCM; that content key is wrapped once per recipient (TEAM/
 *     BROADCAST naturally use the same content key with N wraps, DIRECT has one);
 *   - AAD is a canonical context binding schema, mode, workspace, protocol
 *     version, message id, sender identity/key id/public key and every
 *     recipient's agent/key id/public key. Any mismatch or ciphertext tamper is
 *     a hard `federation_decrypt_failed` refusal, never partial plaintext;
 *   - nonces are random per wrap/payload and tracked so reuse is rejected;
 *   - sender public keys are resolved through pinned signed records, so a relay
 *     or peer cannot substitute a sender key for one it controls.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  FederationError,
  FEDERATION_E2E_KEY_SCHEMA,
  FEDERATION_E2E_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_WORKSPACE_RE,
  type FederationErrorCode,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import { encodeBase32 } from "../protocol/ids.js";
import { atomicWriteFile0600, ensureDir0700, readJsonFile } from "../store/fsutil.js";
import { hardenPrivateKeyFile, assertPrivateKeyPermissions } from "./keyfile.js";
import type { AgentIdentity } from "../identity/keys.js";
import { identityFromFile, identityFromPublicKey } from "../identity/keys.js";

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const E2E_KEYSTORE_SCHEMA = "usb-mesh-federation-e2e-keystore/v1";
const E2E_TRUST_SCHEMA = "usb-mesh-federation-e2e-trust/v1";
const E2E_NONCE_SCHEMA = "usb-mesh-federation-e2e-nonces/v1";
const DEFAULT_RETENTION_MS = 30 * 24 * 60 * 60_000;
const NONCE_CACHE_MAX = 8192;

/** Existing but corrupt E2E state must fail closed, never reset trust/nonce pins. */
function readE2eStateFile<T>(file: string, label: string): T | null {
  if (!fs.existsSync(file)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new FederationError("federation_state_corrupt", `${label} exists but is not valid JSON`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new FederationError("federation_state_corrupt", `${label} is not a JSON object`);
  }
  return parsed as T;
}

function e2eDir(stateRoot: string): string {
  return path.join(stateRoot, "federation", "e2e");
}

function safeAgentFile(agentId: string): string {
  return `${agentId.replace(/[^A-Za-z0-9_-]/g, "_")}.key`;
}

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

export function e2eKeyIdFromPublicKeyB64(publicKey: string): string {
  const raw = Buffer.from(publicKey, "base64url");
  if (raw.length !== 32) throw new FederationError("federation_node_key_invalid", "x25519 public key is not 32 bytes");
  const fingerprint = crypto.createHash("sha256").update(raw).digest();
  return `x25519:${encodeBase32(Buffer.from(fingerprint))}`;
}

export interface E2eKeyEntry {
  key_id: string;
  public_key: string;
  private_key_pem: string;
  created_at: string;
  retired_at: string | null;
  not_after: string | null;
}

export interface E2eKeystoreFile {
  schema: typeof E2E_KEYSTORE_SCHEMA;
  agent_id: string;
  active_key_id: string;
  keys: E2eKeyEntry[];
}

function generateX25519(now: number): E2eKeyEntry {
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

/** Persistent per-agent X25519 key store with bounded-retention rotation. */
export class E2eKeyStore {
  readonly stateRoot: string;
  private readonly cache = new Map<string, E2eKeystoreFile>();

  constructor(stateRoot: string) {
    this.stateRoot = stateRoot;
    ensureDir0700(e2eDir(stateRoot));
  }

  private fileFor(agentId: string): string {
    return path.join(e2eDir(this.stateRoot), safeAgentFile(agentId));
  }

  private load(agentId: string): E2eKeystoreFile | null {
    const cached = this.cache.get(agentId);
    if (cached) return cached;
    const file = this.fileFor(agentId);
    if (!fs.existsSync(file)) return null;
    assertPrivateKeyPermissions(file);
    const parsed = readJsonFile<E2eKeystoreFile>(file);
    if (!parsed || parsed.schema !== E2E_KEYSTORE_SCHEMA || parsed.agent_id !== agentId) {
      throw new FederationError("federation_node_key_invalid", "E2E keystore is invalid");
    }
    this.cache.set(agentId, parsed);
    return parsed;
  }

  private persist(store: E2eKeystoreFile): void {
    const file = this.fileFor(store.agent_id);
    atomicWriteFile0600(file, `${JSON.stringify(store, null, 2)}\n`);
    hardenPrivateKeyFile(file);
    this.cache.set(store.agent_id, store);
  }

  loadOrCreate(agentId: string, now: number = Date.now()): E2eKeystoreFile {
    const existing = this.load(agentId);
    if (existing) return existing;
    const entry = generateX25519(now);
    const store: E2eKeystoreFile = {
      schema: E2E_KEYSTORE_SCHEMA,
      agent_id: agentId,
      active_key_id: entry.key_id,
      keys: [entry],
    };
    this.persist(store);
    return store;
  }

  /** Operator rotation: new active key, old key retained until `not_after`. */
  rotate(agentId: string, options: { now?: number; retentionMs?: number } = {}): E2eKeystoreFile {
    const now = options.now ?? Date.now();
    const store = this.loadOrCreate(agentId, now);
    for (const key of store.keys) {
      if (key.key_id === store.active_key_id && key.retired_at === null) {
        key.retired_at = new Date(now).toISOString();
        key.not_after = new Date(now + (options.retentionMs ?? DEFAULT_RETENTION_MS)).toISOString();
      }
    }
    const entry = generateX25519(now);
    store.keys.push(entry);
    store.active_key_id = entry.key_id;
    this.persist(store);
    return store;
  }

  active(agentId: string, now: number = Date.now()): E2eKeyEntry {
    const store = this.loadOrCreate(agentId, now);
    const entry = store.keys.find((key) => key.key_id === store.active_key_id);
    if (!entry) throw new FederationError("federation_node_key_invalid", "E2E keystore has no active key");
    return entry;
  }

  resolve(agentId: string, keyId: string): E2eKeyEntry | undefined {
    const store = this.load(agentId);
    return store?.keys.find((key) => key.key_id === keyId);
  }

  list(agentId: string): E2eKeyEntry[] {
    return [...(this.load(agentId)?.keys ?? [])];
  }

  /** Remove retired keys past their retention window. */
  prune(agentId: string, now: number = Date.now()): number {
    const store = this.load(agentId);
    if (!store) return 0;
    const before = store.keys.length;
    store.keys = store.keys.filter((key) => {
      if (key.key_id === store.active_key_id) return true;
      if (!key.not_after) return true;
      return Date.parse(key.not_after) > now;
    });
    if (store.keys.length !== before) this.persist(store);
    return before - store.keys.length;
  }
}

/* ------------------------------------------------------------------ */
/* Signed key records and trust store                                  */
/* ------------------------------------------------------------------ */

export interface E2eKeyRecord {
  schema: typeof FEDERATION_E2E_KEY_SCHEMA;
  agent_id: string;
  key_id: string;
  public_key: string;
  generation: number;
  created_at: string;
  not_before: string;
  not_after: string | null;
  /** Signer is the agent's existing Ed25519 identity (same agent_id). */
  signer_public_key: string;
  signature: string;
}

export function e2eKeyRecordPayload(record: Omit<E2eKeyRecord, "signature"> | E2eKeyRecord): Record<string, unknown> {
  return {
    schema: record.schema,
    agent_id: record.agent_id,
    key_id: record.key_id,
    public_key: record.public_key,
    generation: record.generation,
    created_at: record.created_at,
    not_before: record.not_before,
    not_after: record.not_after,
    signer_public_key: record.signer_public_key,
  };
}

export function createE2eKeyRecord(options: {
  identity: AgentIdentity;
  entry: E2eKeyEntry;
  generation: number;
  now?: number;
}): E2eKeyRecord {
  const now = options.now ?? Date.now();
  const unsigned: Omit<E2eKeyRecord, "signature"> = {
    schema: FEDERATION_E2E_KEY_SCHEMA,
    agent_id: options.identity.agent_id,
    key_id: options.entry.key_id,
    public_key: options.entry.public_key,
    generation: options.generation,
    created_at: new Date(now).toISOString(),
    not_before: new Date(now).toISOString(),
    not_after: null,
    signer_public_key: options.identity.public_key,
  };
  if (e2eKeyIdFromPublicKeyB64(options.entry.public_key) !== options.entry.key_id) {
    throw new FederationError("federation_invalid_message", "E2E key id does not derive from its public key");
  }
  const signature = crypto.sign(null, Buffer.from(canonicalJson(e2eKeyRecordPayload(unsigned)), "utf8"), options.identity.privateKey);
  return { ...unsigned, signature: signature.toString("base64url") };
}

export function verifyE2eKeyRecord(record: unknown): { ok: boolean; code: FederationErrorCode | null; detail: string } {
  if (!record || typeof record !== "object") return { ok: false, code: "federation_e2e_key_untrusted", detail: "record is not an object" };
  const value = record as E2eKeyRecord;
  if (value.schema !== FEDERATION_E2E_KEY_SCHEMA) {
    return { ok: false, code: "federation_e2e_key_untrusted", detail: "E2E key record schema mismatch" };
  }
  try {
    if (e2eKeyIdFromPublicKeyB64(value.public_key) !== value.key_id) {
      return { ok: false, code: "federation_e2e_key_untrusted", detail: "E2E key id does not derive from its public key" };
    }
    const signer = identityFromPublicKey(value.signer_public_key);
    if (signer.agent_id !== value.agent_id) {
      return { ok: false, code: "federation_e2e_key_untrusted", detail: "E2E key record signer is a different agent" };
    }
    const ok = crypto.verify(
      null,
      Buffer.from(canonicalJson(e2eKeyRecordPayload(value)), "utf8"),
      signer.publicKey,
      Buffer.from(value.signature, "base64url"),
    );
    if (!ok) return { ok: false, code: "federation_e2e_key_untrusted", detail: "E2E key record signature is invalid" };
    if (!Number.isInteger(value.generation) || value.generation < 1) {
      return { ok: false, code: "federation_e2e_key_untrusted", detail: "E2E key record generation is invalid" };
    }
  } catch {
    return { ok: false, code: "federation_e2e_key_untrusted", detail: "E2E key record is malformed" };
  }
  return { ok: true, code: null, detail: "E2E key record verified" };
}

export interface E2eTrustFile {
  schema: typeof E2E_TRUST_SCHEMA;
  keys: Record<string, E2eKeyRecord[]>;
}

/** Pinned signed key records. First pin wins per key id; rollback is refused. */
export class E2eTrustStore {
  readonly stateRoot: string;
  private file: string;

  constructor(stateRoot: string) {
    this.stateRoot = stateRoot;
    ensureDir0700(e2eDir(stateRoot));
    this.file = path.join(e2eDir(stateRoot), "trust.json");
  }

  private load(): E2eTrustFile {
    const parsed = readE2eStateFile<E2eTrustFile>(this.file, "E2E trust store");
    if (parsed === null) return { schema: E2E_TRUST_SCHEMA, keys: {} };
    if (parsed.schema !== E2E_TRUST_SCHEMA) {
      throw new FederationError("federation_state_corrupt", "E2E trust store schema is invalid");
    }
    return parsed;
  }

  private persist(state: E2eTrustFile): void {
    atomicWriteFile0600(this.file, `${JSON.stringify(state, null, 2)}\n`);
  }

  /**
   * Pin a verified key record. A different key for an existing key id is a
   * substitution (refused); a lower/equal generation for a different key id is
   * a rollback (refused). Idempotent for the exact same record.
   */
  pin(record: E2eKeyRecord): { pinned: boolean; code: FederationErrorCode | null; detail: string } {
    const verified = verifyE2eKeyRecord(record);
    if (!verified.ok) return { pinned: false, code: verified.code, detail: verified.detail };
    const state = this.load();
    const list = state.keys[record.agent_id] ?? [];
    const sameKey = list.find((entry) => entry.key_id === record.key_id);
    if (sameKey) {
      if (sameKey.public_key !== record.public_key) {
        return { pinned: false, code: "federation_e2e_key_untrusted", detail: "key substitution: same key id with another public key" };
      }
      return { pinned: false, code: null, detail: "key already pinned" };
    }
    const maxGeneration = list.reduce((max, entry) => Math.max(max, entry.generation), 0);
    if (record.generation <= maxGeneration) {
      return { pinned: false, code: "federation_e2e_key_untrusted", detail: "key rollback: generation is not newer than pinned keys" };
    }
    list.push(record);
    state.keys[record.agent_id] = list;
    this.persist(state);
    return { pinned: true, code: null, detail: "key pinned" };
  }

  resolve(agentId: string, keyId: string): E2eKeyRecord | undefined {
    return (this.load().keys[agentId] ?? []).find((entry) => entry.key_id === keyId);
  }

  list(agentId: string): E2eKeyRecord[] {
    return [...(this.load().keys[agentId] ?? [])];
  }
}

/* ------------------------------------------------------------------ */
/* Nonce registry (unique per message, persistent)                     */
/* ------------------------------------------------------------------ */

export class E2eNonceRegistry {
  readonly stateRoot: string;
  private file: string;
  private seen: Record<string, string> | null = null;

  constructor(stateRoot: string) {
    this.stateRoot = stateRoot;
    ensureDir0700(e2eDir(stateRoot));
    this.file = path.join(e2eDir(stateRoot), "nonces.json");
  }

  private load(): Record<string, string> {
    if (this.seen) return this.seen;
    const parsed = readE2eStateFile<{ schema: string; seen: Record<string, string> }>(this.file, "E2E nonce registry");
    if (parsed === null) {
      this.seen = {};
      return this.seen;
    }
    if (parsed.schema !== E2E_NONCE_SCHEMA || typeof parsed.seen !== "object" || parsed.seen === null || Array.isArray(parsed.seen)) {
      throw new FederationError("federation_state_corrupt", "E2E nonce registry schema is invalid");
    }
    this.seen = parsed.seen;
    return this.seen;
  }

  private persist(): void {
    const seen = this.load();
    const keys = Object.keys(seen);
    if (keys.length > NONCE_CACHE_MAX) {
      for (const key of keys.slice(0, keys.length - NONCE_CACHE_MAX)) delete seen[key];
    }
    atomicWriteFile0600(this.file, `${JSON.stringify({ schema: E2E_NONCE_SCHEMA, seen }, null, 2)}\n`);
  }

  /** Returns false if this nonce was already recorded for this scope. */
  record(scope: string, nonce: string, now: number = Date.now()): boolean {
    const seen = this.load();
    const key = `${scope}|${nonce}`;
    if (seen[key]) return false;
    seen[key] = new Date(now).toISOString();
    this.persist();
    return true;
  }

  has(scope: string, nonce: string): boolean {
    return Boolean(this.load()[`${scope}|${nonce}`]);
  }
}

/* ------------------------------------------------------------------ */
/* Envelope encryption                                                 */
/* ------------------------------------------------------------------ */

export type E2eMode = "DIRECT" | "TEAM" | "BROADCAST";

export interface E2eRecipientWrap {
  agent_id: string;
  key_id: string;
  public_key: string;
  salt: string;
  nonce: string;
  wrapped_key: string;
  tag: string;
}

export interface E2eEnvelope {
  schema: typeof FEDERATION_E2E_SCHEMA;
  mode: E2eMode;
  workspace_id: string;
  protocol_version: string;
  message_id: string;
  sender_agent_id: string;
  sender_key_id: string;
  sender_public_key: string;
  content_alg: "AES-256-GCM";
  payload_nonce: string;
  ciphertext: string;
  tag: string;
  recipients: E2eRecipientWrap[];
}

export interface E2eEncryptOptions {
  mode: E2eMode;
  workspace_id: string;
  message_id: string;
  sender: { agent_id: string; entry: E2eKeyEntry };
  recipients: Array<{ agent_id: string; entry: E2eKeyEntry }>;
  plaintext: Buffer | string;
  now?: number;
  nonceRegistry?: E2eNonceRegistry;
  /** Test-only deterministic nonce (reuse is rejected). */
  payloadNonce?: Buffer;
  /**
   * Test-only deterministic values for language-independent interop vectors.
   * Production callers must omit them and let the CSPRNG generate fresh
   * content keys, salts and wrap nonces.
   */
  contentKey?: Buffer;
  wrapSalts?: Buffer[];
  wrapNonces?: Buffer[];
}

function nonceBytes(value?: Buffer): Buffer {
  const nonce = value ?? crypto.randomBytes(12);
  if (nonce.length !== 12) throw new FederationError("federation_invalid_message", "nonce must be 12 bytes");
  return nonce;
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

function payloadAad(envelope: Pick<E2eEnvelope,
  "schema" | "mode" | "workspace_id" | "protocol_version" | "message_id" |
  "sender_agent_id" | "sender_key_id" | "sender_public_key" | "recipients">): Buffer {
  return Buffer.from(canonicalJson({
    schema: envelope.schema,
    purpose: "payload",
    mode: envelope.mode,
    workspace_id: envelope.workspace_id,
    protocol_version: envelope.protocol_version,
    message_id: envelope.message_id,
    sender_agent_id: envelope.sender_agent_id,
    sender_key_id: envelope.sender_key_id,
    sender_public_key: envelope.sender_public_key,
    recipients: envelope.recipients.map((entry) => ({
      agent_id: entry.agent_id,
      key_id: entry.key_id,
      public_key: entry.public_key,
    })),
  }), "utf8");
}

function wrapAad(base: {
  workspace_id: string;
  protocol_version: string;
  message_id: string;
  sender_agent_id: string;
  sender_key_id: string;
  sender_public_key: string;
  agent_id: string;
  key_id: string;
  public_key: string;
}, purpose: "key-wrap"): Buffer {
  return Buffer.from(canonicalJson({
    schema: FEDERATION_E2E_SCHEMA,
    purpose,
    workspace_id: base.workspace_id,
    protocol_version: base.protocol_version,
    message_id: base.message_id,
    sender_agent_id: base.sender_agent_id,
    sender_key_id: base.sender_key_id,
    sender_public_key: base.sender_public_key,
    recipient_agent_id: base.agent_id,
    recipient_key_id: base.key_id,
    recipient_public_key: base.public_key,
  }), "utf8");
}

function deriveWrapKey(sharedSecret: Buffer, salt: Buffer, info: Buffer): Buffer {
  return Buffer.from(crypto.hkdfSync("sha256", sharedSecret, salt, info, 32));
}

export function encryptE2eMessage(options: E2eEncryptOptions): E2eEnvelope {
  if (!FEDERATION_WORKSPACE_RE.test(options.workspace_id)) {
    throw new FederationError("federation_workspace_mismatch", "E2E workspace id is invalid");
  }
  if (options.mode === "DIRECT" && options.recipients.length !== 1) {
    throw new FederationError("federation_invalid_message", "DIRECT has exactly one recipient");
  }
  if (options.recipients.length === 0) {
    throw new FederationError("federation_invalid_message", "at least one recipient is required");
  }
  const seenRecipients = new Set<string>();
  for (const recipient of options.recipients) {
    if (seenRecipients.has(recipient.agent_id)) {
      throw new FederationError("federation_invalid_message", "duplicate recipient");
    }
    seenRecipients.add(recipient.agent_id);
    if (e2eKeyIdFromPublicKeyB64(recipient.entry.public_key) !== recipient.entry.key_id) {
      throw new FederationError("federation_invalid_message", "recipient key id does not derive from its public key");
    }
  }
  if (e2eKeyIdFromPublicKeyB64(options.sender.entry.public_key) !== options.sender.entry.key_id) {
    throw new FederationError("federation_invalid_message", "sender key id does not derive from its public key");
  }

  const contentKey = options.contentKey ?? crypto.randomBytes(32);
  if (contentKey.length !== 32) {
    throw new FederationError("federation_invalid_message", "content key must be 32 bytes");
  }
  const payloadNonce = nonceBytes(options.payloadNonce);
  if (options.wrapSalts && options.wrapSalts.length !== options.recipients.length) {
    throw new FederationError("federation_invalid_message", "wrapSalts must match the recipient count");
  }
  if (options.wrapNonces && options.wrapNonces.length !== options.recipients.length) {
    throw new FederationError("federation_invalid_message", "wrapNonces must match the recipient count");
  }
  const now = options.now ?? Date.now();
  if (options.nonceRegistry) {
    if (options.nonceRegistry.has(`send-payload|${options.sender.entry.key_id}`, payloadNonce.toString("base64url"))) {
      throw new FederationError("federation_nonce_reused", "payload nonce was already used for this sender key");
    }
  }
  const senderPrivate = crypto.createPrivateKey({ key: options.sender.entry.private_key_pem, format: "pem" });
  const senderPublic = publicKeyFromRaw(Buffer.from(options.sender.entry.public_key, "base64url"));

  const wraps: E2eRecipientWrap[] = [];
  const base = {
    workspace_id: options.workspace_id,
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    message_id: options.message_id,
    sender_agent_id: options.sender.agent_id,
    sender_key_id: options.sender.entry.key_id,
    sender_public_key: options.sender.entry.public_key,
  };
  for (let index = 0; index < options.recipients.length; index += 1) {
    const recipient = options.recipients[index];
    const recipientPublic = publicKeyFromRaw(Buffer.from(recipient.entry.public_key, "base64url"));
    const shared = crypto.diffieHellman({ privateKey: senderPrivate, publicKey: recipientPublic });
    const salt = options.wrapSalts?.[index] ?? crypto.randomBytes(32);
    const wrapNonce = options.wrapNonces?.[index] ?? crypto.randomBytes(12);
    if (salt.length !== 32 || wrapNonce.length !== 12) {
      throw new FederationError("federation_invalid_message", "wrap salt/nonce lengths are invalid");
    }
    const aad = wrapAad({
      ...base,
      agent_id: recipient.agent_id,
      key_id: recipient.entry.key_id,
      public_key: recipient.entry.public_key,
    }, "key-wrap");
    const wrapKey = deriveWrapKey(shared, salt, aad);
    const sealed = sealAesGcm(wrapKey, wrapNonce, contentKey, aad);
    if (options.nonceRegistry
      && !options.nonceRegistry.record(`send-wrap|${options.sender.entry.key_id}`, wrapNonce.toString("base64url"), now)) {
      throw new FederationError("federation_nonce_reused", "wrap nonce was already used for this sender key");
    }
    wraps.push({
      agent_id: recipient.agent_id,
      key_id: recipient.entry.key_id,
      public_key: recipient.entry.public_key,
      salt: salt.toString("base64url"),
      nonce: wrapNonce.toString("base64url"),
      wrapped_key: sealed.ciphertext.toString("base64url"),
      tag: sealed.tag.toString("base64url"),
    });
  }

  const envelopeBase: Omit<E2eEnvelope, "payload_nonce" | "ciphertext" | "tag"> = {
    schema: FEDERATION_E2E_SCHEMA,
    mode: options.mode,
    workspace_id: options.workspace_id,
    protocol_version: FEDERATION_PROTOCOL_VERSION,
    message_id: options.message_id,
    sender_agent_id: options.sender.agent_id,
    sender_key_id: options.sender.entry.key_id,
    sender_public_key: options.sender.entry.public_key,
    content_alg: "AES-256-GCM",
    recipients: wraps,
  };
  const plaintext = typeof options.plaintext === "string" ? Buffer.from(options.plaintext, "utf8") : options.plaintext;
  const aad = payloadAad({ ...envelopeBase, schema: FEDERATION_E2E_SCHEMA });
  const sealedPayload = sealAesGcm(contentKey, payloadNonce, plaintext, aad);
  if (options.nonceRegistry
    && !options.nonceRegistry.record(`send-payload|${options.sender.entry.key_id}`, payloadNonce.toString("base64url"), now)) {
    throw new FederationError("federation_nonce_reused", "payload nonce was already used for this sender key");
  }
  void senderPublic;
  return {
    ...envelopeBase,
    payload_nonce: payloadNonce.toString("base64url"),
    ciphertext: sealedPayload.ciphertext.toString("base64url"),
    tag: sealedPayload.tag.toString("base64url"),
  };
}

export interface E2eDecryptOptions {
  envelope: E2eEnvelope;
  recipient: { agent_id: string; entry: E2eKeyEntry };
  trust: E2eTrustStore;
  workspace_id: string;
  now?: number;
  nonceRegistry?: E2eNonceRegistry;
}

export interface E2eDecryptResult {
  ok: true;
  mode: E2eMode;
  message_id: string;
  sender_agent_id: string;
  sender_key_id: string;
  plaintext: Buffer;
}

/**
 * Hard-refusal decryption. Any structural/context/trust/auth failure throws a
 * FederationError; no partial plaintext is ever returned.
 */
export function decryptE2eMessage(options: E2eDecryptOptions): E2eDecryptResult {
  const envelope = options.envelope;
  const failDecrypt = (detail: string): never => {
    throw new FederationError("federation_decrypt_failed", detail);
  };
  if (!envelope || envelope.schema !== FEDERATION_E2E_SCHEMA) failDecrypt("E2E envelope schema mismatch");
  if (envelope.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
    throw new FederationError("federation_version_unsupported", "E2E protocol version is not supported");
  }
  if (envelope.workspace_id !== options.workspace_id) {
    throw new FederationError("federation_workspace_mismatch", "E2E envelope is for another workspace");
  }
  if (envelope.content_alg !== "AES-256-GCM") failDecrypt("unsupported content algorithm");
  if (envelope.mode !== "DIRECT" && envelope.mode !== "TEAM" && envelope.mode !== "BROADCAST") {
    failDecrypt("unsupported E2E mode");
  }
  if (envelope.mode === "DIRECT" && envelope.recipients.length !== 1) failDecrypt("DIRECT must have one recipient");

  // Sender key identity must match a pinned signed record — a relay/peer cannot
  // substitute a key it controls.
  const record = options.trust.resolve(envelope.sender_agent_id, envelope.sender_key_id);
  if (!record) throw new FederationError("federation_e2e_key_untrusted", "sender E2E key is not pinned");
  if (record.public_key !== envelope.sender_public_key) {
    throw new FederationError("federation_e2e_key_untrusted", "sender E2E public key does not match the pinned record");
  }
  const verifiedRecord = verifyE2eKeyRecord(record);
  if (!verifiedRecord.ok) throw new FederationError("federation_e2e_key_untrusted", verifiedRecord.detail);

  const localEntry = options.recipient.entry;
  if (e2eKeyIdFromPublicKeyB64(localEntry.public_key) !== localEntry.key_id) failDecrypt("local E2E key id is invalid");
  const wrap = envelope.recipients.find((entry) => entry.agent_id === options.recipient.agent_id);
  if (!wrap) throw new FederationError("federation_decrypt_failed", "no recipient wrap for this agent");
  if (wrap.key_id !== localEntry.key_id || wrap.public_key !== localEntry.public_key) {
    failDecrypt("recipient key does not match the wrap");
  }
  if (localEntry.not_after && Date.parse(localEntry.not_after) <= (options.now ?? Date.now())) {
    failDecrypt("recipient key retention window has expired");
  }
  const now = options.now ?? Date.now();
  const recipientPublic = publicKeyFromRaw(Buffer.from(localEntry.public_key, "base64url"));
  const senderPublic = publicKeyFromRaw(Buffer.from(envelope.sender_public_key, "base64url"));
  let contentKey: Buffer;
  try {
    const shared = crypto.diffieHellman({ privateKey: credentialPrivateKey(localEntry), publicKey: senderPublic });
    const aad = wrapAad({
      workspace_id: envelope.workspace_id,
      protocol_version: envelope.protocol_version,
      message_id: envelope.message_id,
      sender_agent_id: envelope.sender_agent_id,
      sender_key_id: envelope.sender_key_id,
      sender_public_key: envelope.sender_public_key,
      agent_id: wrap.agent_id,
      key_id: wrap.key_id,
      public_key: wrap.public_key,
    }, "key-wrap");
    const salt = Buffer.from(wrap.salt, "base64url");
    const wrapKey = deriveWrapKey(shared, salt, aad);
    contentKey = openAesGcm(
      wrapKey,
      Buffer.from(wrap.nonce, "base64url"),
      Buffer.from(wrap.wrapped_key, "base64url"),
      Buffer.from(wrap.tag, "base64url"),
      aad,
    );
  } catch {
    failDecrypt("content key unwrap failed");
  }
  void recipientPublic;
  let plaintext: Buffer;
  try {
    plaintext = openAesGcm(
      contentKey!,
      Buffer.from(envelope.payload_nonce, "base64url"),
      Buffer.from(envelope.ciphertext, "base64url"),
      Buffer.from(envelope.tag, "base64url"),
      payloadAad(envelope),
    );
  } catch {
    failDecrypt("payload authentication failed");
  }
  if (options.nonceRegistry) {
    for (const wrapEntry of envelope.recipients) {
      if (wrapEntry.agent_id !== options.recipient.agent_id) continue;
      if (!options.nonceRegistry.record(`recv-wrap|${envelope.sender_key_id}`, wrapEntry.nonce, now)) {
        throw new FederationError("federation_nonce_reused", "wrap nonce was already used");
      }
    }
    if (!options.nonceRegistry.record(`recv-payload|${envelope.sender_key_id}`, envelope.payload_nonce, now)) {
      throw new FederationError("federation_nonce_reused", "payload nonce was already used");
    }
  }
  return {
    ok: true,
    mode: envelope.mode,
    message_id: envelope.message_id,
    sender_agent_id: envelope.sender_agent_id,
    sender_key_id: envelope.sender_key_id,
    plaintext: plaintext!,
  };
}

function credentialPrivateKey(entry: E2eKeyEntry): crypto.KeyObject {
  return crypto.createPrivateKey({ key: entry.private_key_pem, format: "pem" });
}

/** Test/CLI helper: load an agent identity file as an Ed25519 signer. */
export function loadAgentIdentityFromFile(file: string): AgentIdentity {
  const parsed = readJsonFile<Parameters<typeof identityFromFile>[0]>(file);
  if (!parsed) throw new FederationError("federation_node_key_invalid", "agent identity file is unreadable");
  return identityFromFile(parsed);
}
