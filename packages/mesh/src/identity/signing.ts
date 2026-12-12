/**
 * Message signing and provenance verification (protocol.md §12).
 *
 * A sender signs the RFC 8785 canonical JSON of the envelope with `signature`
 * removed. The daemon verifies the signature before persisting or routing and
 * audits every failure. Keys rotate by `key_id` without changing the agent id.
 */
import crypto from "node:crypto";
import { canonicalJson } from "../protocol/canonical.js";
import type { Envelope, EnvelopeSignature } from "../protocol/envelope.js";
import { signingPayload } from "../protocol/envelope.js";
import { MeshError } from "../protocol/errors.js";
import { BASE64URL_RE, KEY_ID_RE, RFC3339_MS_RE } from "../protocol/ids.js";
import type { AgentIdentity } from "./keys.js";
import { deriveAgentId, identityFromPublicKey, publicKeyFromRaw } from "./keys.js";

export interface ProvenanceResult {
  ok: boolean;
  detail?: string;
  agent_id?: string;
}

export function signEnvelope(envelope: Envelope, identity: AgentIdentity): Envelope {
  if (envelope.sender_agent_id !== identity.agent_id) {
    throw new Error("cannot sign an envelope for another agent id");
  }
  const payload = Buffer.from(canonicalJson(signingPayload(envelope)), "utf8");
  const value = crypto.sign(null, payload, identity.privateKey).toString("base64url");
  const signature: EnvelopeSignature = {
    alg: "Ed25519",
    key_id: identity.key_id,
    value,
  };
  return { ...envelope, signature };
}

export function signBytes(bytes: Buffer | string, identity: AgentIdentity): string {
  return crypto.sign(null, Buffer.from(bytes), identity.privateKey).toString("base64url");
}

export function verifyBytes(bytes: Buffer | string, signature: string, publicKey: crypto.KeyObject): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(bytes),
      publicKey,
      Buffer.from(signature, "base64url"),
    );
  } catch {
    return false;
  }
}

export function verifyEnvelopeSignature(
  envelope: Envelope,
  publicKey: crypto.KeyObject,
): ProvenanceResult {
  const signature = envelope.signature;
  if (!signature) return { ok: false, detail: "signature_required" };
  if (signature.alg !== "Ed25519") return { ok: false, detail: "signature_alg_invalid" };
  if (!signature.value || !BASE64URL_RE.test(signature.value)) {
    return { ok: false, detail: "signature_value_invalid" };
  }
  const derived = deriveAgentId(
    (publicKey.export({ type: "spki", format: "der" }) as Buffer).subarray(-32),
  );
  if (derived.agent_id !== envelope.sender_agent_id) {
    return { ok: false, detail: "sender_key_mismatch" };
  }
  const payload = Buffer.from(canonicalJson(signingPayload(envelope)), "utf8");
  const valid = verifyBytes(payload, signature.value, publicKey);
  return valid ? { ok: true, agent_id: derived.agent_id } : { ok: false, detail: "signature_invalid" };
}

export type PublicKeyResolver = (keyId: string) => crypto.KeyObject | null;

/**
 * Resolve the sender's key from the workspace keyring and verify provenance.
 * The keyring is the authorization source: a key that is not registered for this
 * workspace cannot sign for an agent, and a key registered for agent A cannot
 * sign an envelope that claims agent B.
 */
export function verifyEnvelopeProvenance(
  envelope: Envelope,
  resolve: PublicKeyResolver,
): ProvenanceResult {
  const signature = envelope.signature;
  if (!signature) return { ok: false, detail: "signature_required" };
  if (!KEY_ID_RE.test(signature.key_id)) return { ok: false, detail: "signature_key_id_invalid" };
  const key = resolve(signature.key_id);
  if (!key) return { ok: false, detail: "unknown_key_id" };
  return verifyEnvelopeSignature(envelope, key);
}

/** Registration proof: the agent proves possession of its key before a session. */
export interface RegistrationProof {
  agent_id: string;
  key_id: string;
  public_key: string;
  display_name: string;
  nonce: string;
  timestamp: string;
  signature: string;
}

export interface VerifiedRegistration {
  agent_id: string;
  key_id: string;
  public_key: string;
  display_name: string;
  fingerprint: string;
}

export function registrationProofPayload(proof: Omit<RegistrationProof, "signature">): Record<string, unknown> {
  return {
    agent_id: proof.agent_id,
    key_id: proof.key_id,
    public_key: proof.public_key,
    display_name: proof.display_name,
    nonce: proof.nonce,
    timestamp: proof.timestamp,
  };
}

export function createRegistrationProof(
  identity: AgentIdentity,
  displayName: string,
  options: { now?: number; nonce?: string } = {},
): RegistrationProof {
  const now = options.now ?? Date.now();
  const unsigned = {
    agent_id: identity.agent_id,
    key_id: identity.key_id,
    public_key: identity.public_key,
    display_name: displayName,
    nonce: options.nonce ?? crypto.randomBytes(16).toString("base64url"),
    timestamp: new Date(now).toISOString(),
  };
  return {
    ...unsigned,
    signature: signBytes(canonicalJson(unsigned), identity),
  };
}

export function verifyRegistrationProof(
  proof: unknown,
  options: { now?: number; skewSeconds?: number } = {},
): { ok: true; value: VerifiedRegistration } | { ok: false; error: MeshError } {
  if (typeof proof !== "object" || proof === null || Array.isArray(proof)) {
    return { ok: false, error: new MeshError("invalid_envelope", "registration_not_an_object") };
  }
  const record = proof as Record<string, unknown>;
  for (const field of ["agent_id", "key_id", "public_key", "display_name", "nonce", "timestamp", "signature"] as const) {
    if (typeof record[field] !== "string" || (record[field] as string).length === 0) {
      return { ok: false, error: new MeshError("invalid_envelope", `registration_${field}_required`) };
    }
  }
  const agentId = record.agent_id as string;
  const keyId = record.key_id as string;
  const publicKeyB64 = record.public_key as string;
  const displayName = record.display_name as string;
  const nonce = record.nonce as string;
  const timestamp = record.timestamp as string;
  const signature = record.signature as string;

  if (!RFC3339_MS_RE.test(timestamp)) {
    return { ok: false, error: new MeshError("invalid_envelope", "registration_timestamp_invalid") };
  }
  const now = options.now ?? Date.now();
  const skewSeconds = options.skewSeconds ?? 120;
  if (Math.abs(now - Date.parse(timestamp)) > skewSeconds * 1000) {
    return { ok: false, error: new MeshError("invalid_envelope", "clock_skew") };
  }
  if (nonce.length < 16 || nonce.length > 128 || !BASE64URL_RE.test(nonce)) {
    return { ok: false, error: new MeshError("invalid_envelope", "registration_nonce_invalid") };
  }

  let identity: ReturnType<typeof identityFromPublicKey>;
  try {
    identity = identityFromPublicKey(publicKeyB64);
  } catch {
    return { ok: false, error: new MeshError("unauthorized", "public_key_invalid") };
  }
  if (identity.agent_id !== agentId) {
    return { ok: false, error: new MeshError("unauthorized", "agent_id_key_mismatch") };
  }
  if (identity.key_id !== keyId) {
    return { ok: false, error: new MeshError("unauthorized", "key_id_mismatch") };
  }

  const unsigned = {
    agent_id: agentId,
    key_id: keyId,
    public_key: publicKeyB64,
    display_name: displayName,
    nonce,
    timestamp,
  };
  if (!verifyBytes(canonicalJson(unsigned), signature, identity.publicKey)) {
    return { ok: false, error: new MeshError("unauthorized", "registration_signature_invalid") };
  }

  return {
    ok: true,
    value: {
      agent_id: identity.agent_id,
      key_id: identity.key_id,
      public_key: publicKeyB64,
      display_name: displayName,
      fingerprint: identity.fingerprint,
    },
  };
}

/** Rebuild a KeyObject from a stored base64url raw public key. */
export function publicKeyFromStored(value: string): crypto.KeyObject | null {
  try {
    return publicKeyFromRaw(Buffer.from(value, "base64url"));
  } catch {
    return null;
  }
}
