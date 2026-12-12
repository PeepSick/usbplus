/**
 * Envelope validation (protocol.md §3, §9, §12).
 *
 * Validation is structural only. Provenance (the Ed25519 signature) is verified
 * by `identity/signing.ts` after this returns, because the keyring lives there.
 * Fail-closed: an unknown message type, an unknown enum value, an oversized
 * payload, a cross-workspace id or a secret-shaped payload is refused, never
 * silently ignored.
 */
import { canonicalByteLength } from "./canonical.js";
import { LIMITS, MESH_PROTOCOL_VERSION } from "./constants.js";
import type { Envelope, EnvelopeSignature } from "./envelope.js";
import type { MeshErrorCode } from "./errors.js";
import { MeshError } from "./errors.js";
import type { Priority, PresenceState } from "./enums.js";
import { PRESENCE_ACTIONS, PRESENCE_STATES, PRIORITIES } from "./enums.js";
import { AGENT_ID_RE, BASE64URL_RE, ID_PATTERNS, KEY_ID_RE, RFC3339_MS_RE } from "./ids.js";
import { isMessageType } from "./message-types.js";

export interface EnvelopeValidationOptions {
  /** The daemon's workspace; any other workspace id is refused. */
  workspaceId?: string;
  /** Require an agent signature (true for every agent-sent envelope). */
  requireSignature?: boolean;
  /** Clock authority for skew checks; omitted means "do not check the clock". */
  now?: number;
}

export type EnvelopeValidation =
  | { ok: true; envelope: Envelope }
  | { ok: false; error: MeshError };

const RECIPIENT_PATTERNS: readonly RegExp[] = [
  AGENT_ID_RE,
  ID_PATTERNS.agt_,
  /^team:ch_[0-9A-HJKMNP-TV-Z]{26}$/,
  /^task:task_[0-9A-HJKMNP-TV-Z]{26}$/,
  /^workspace:ws_[0-9A-HJKMNP-TV-Z]{26}$/,
  /^supervisor$/,
];

const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bghp_[A-Za-z0-9]{36}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|PASSWORD)\s*=\s*\S{8,}/,
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringOrNull(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function fail(code: MeshErrorCode, detail?: string): EnvelopeValidation {
  return { ok: false, error: new MeshError(code, detail) };
}

function checkScalarId(
  value: unknown,
  pattern: RegExp,
  optional: boolean,
  field: string,
): EnvelopeValidation | null {
  if (value === undefined || value === null) {
    if (optional) return null;
    return fail("invalid_envelope", `${field}_required`);
  }
  if (typeof value !== "string" || !pattern.test(value)) {
    return fail("invalid_envelope", `${field}_invalid`);
  }
  return null;
}

export function validateEnvelope(input: unknown, options: EnvelopeValidationOptions = {}): EnvelopeValidation {
  if (!isRecord(input)) return fail("invalid_envelope", "not_an_object");

  // Size first: never parse or echo an oversized envelope (protocol.md §12).
  let envelopeBytes: number;
  try {
    envelopeBytes = canonicalByteLength(input);
  } catch {
    return fail("invalid_envelope", "not_serializable");
  }
  if (envelopeBytes > LIMITS.max_envelope_bytes) return fail("payload_too_large", "envelope_too_large");

  // Required core fields.
  const requiredStrings = [
    "message_id",
    "protocol_version",
    "sender_agent_id",
    "recipient_agent_id",
    "workspace_id",
    "message_type",
    "timestamp",
    "nonce",
  ] as const;
  for (const field of requiredStrings) {
    const value = input[field];
    if (typeof value !== "string" || value.length === 0) {
      return fail("invalid_envelope", `${field}_required`);
    }
    if (Buffer.byteLength(value, "utf8") > LIMITS.max_field_bytes) {
      return fail("payload_too_large", `${field}_too_large`);
    }
  }

  if (input.protocol_version !== MESH_PROTOCOL_VERSION) {
    return fail("version_unsupported", String(input.protocol_version));
  }

  const messageId = input.message_id as string;
  if (!ID_PATTERNS.msg_.test(messageId)) return fail("invalid_envelope", "message_id_invalid");

  const sender = input.sender_agent_id as string;
  if (!AGENT_ID_RE.test(sender)) return fail("unauthorized", "sender_agent_id_invalid");

  const recipient = input.recipient_agent_id as string;
  if (!RECIPIENT_PATTERNS.some((pattern) => pattern.test(recipient))) {
    return fail("invalid_envelope", "recipient_agent_id_invalid");
  }

  const workspaceId = input.workspace_id as string;
  if (!ID_PATTERNS.ws_.test(workspaceId)) return fail("invalid_envelope", "workspace_id_invalid");
  if (options.workspaceId !== undefined && workspaceId !== options.workspaceId) {
    return fail("not_member", "cross_workspace");
  }

  const messageType = input.message_type as string;
  if (!isMessageType(messageType)) return fail("unknown_type", messageType);

  const timestamp = input.timestamp as string;
  if (!RFC3339_MS_RE.test(timestamp)) return fail("invalid_envelope", "timestamp_invalid");
  const timestampMs = Date.parse(timestamp);
  if (!Number.isFinite(timestampMs)) return fail("invalid_envelope", "timestamp_invalid");
  if (options.now !== undefined && Math.abs(options.now - timestampMs) > LIMITS.skew_seconds * 1000) {
    return fail("invalid_envelope", "clock_skew");
  }

  const nonce = input.nonce as string;
  if (nonce.length < 22 || nonce.length > 64 || !BASE64URL_RE.test(nonce)) {
    return fail("invalid_envelope", "nonce_invalid");
  }

  // Optional scalar fields.
  if (input.priority !== undefined) {
    if (typeof input.priority !== "string" || !(PRIORITIES as readonly string[]).includes(input.priority)) {
      return fail("invalid_envelope", "priority_invalid");
    }
  }
  if (input.acknowledgement_required !== undefined && typeof input.acknowledgement_required !== "boolean") {
    return fail("invalid_envelope", "acknowledgement_required_invalid");
  }
  if (input.expiry !== undefined && input.expiry !== null) {
    if (typeof input.expiry !== "string" || !RFC3339_MS_RE.test(input.expiry)) {
      return fail("invalid_envelope", "expiry_invalid");
    }
  }

  const optionalIds: Array<[string, RegExp]> = [
    ["project_id", ID_PATTERNS.prj_],
    ["task_id", ID_PATTERNS.task_],
    ["channel_id", ID_PATTERNS.ch_],
  ];
  for (const [field, pattern] of optionalIds) {
    const value = input[field];
    if (value === undefined || value === null) continue;
    if (typeof value !== "string" || !pattern.test(value)) {
      return fail("invalid_envelope", `${field}_invalid`);
    }
  }
  if (input.correlation_id !== undefined && input.correlation_id !== null) {
    if (typeof input.correlation_id !== "string" || !/^(?:msg_|task_|dec_|res_|ho_)[0-9A-HJKMNP-TV-Z]{26}$/.test(input.correlation_id)) {
      return fail("invalid_envelope", "correlation_id_invalid");
    }
  }

  if (!isRecord(input.payload)) return fail("invalid_envelope", "payload_required");
  if (canonicalByteLength(input.payload) > LIMITS.max_payload_bytes) {
    return fail("payload_too_large", "payload_too_large");
  }
  for (const field of ["text", "statement"]) {
    const value = input.payload[field];
    if (typeof value === "string" && value.length > LIMITS.max_text_chars) {
      return fail("payload_too_large", `${field}_too_long`);
    }
  }
  const secret = findSecret(input.payload);
  if (secret !== null) return fail("invalid_envelope", "secret_detected");

  // Signature shape. Required for agent senders; daemon/operator are reserved.
  const signature = input.signature;
  const reservedSender = sender === "usb-mesh:daemon" || sender === "usb-mesh:operator";
  if (signature === undefined) {
    if (options.requireSignature === true && !reservedSender) {
      return fail("unauthorized", "signature_required");
    }
  } else {
    const check = validateSignatureShape(signature);
    if (check) return check;
  }

  // Type-specific payload checks that phase 1 actually consumes.
  if (messageType === "PRESENCE") {
    const presence = validatePresencePayload(input.payload);
    if (!presence.ok) return { ok: false, error: presence.error };
  }

  return { ok: true, envelope: input as unknown as Envelope };
}

function validateSignatureShape(value: unknown): EnvelopeValidation | null {
  if (!isRecord(value)) return fail("invalid_envelope", "signature_invalid");
  if (value.alg !== "Ed25519") return fail("invalid_envelope", "signature_alg_invalid");
  if (typeof value.key_id !== "string" || !KEY_ID_RE.test(value.key_id)) {
    return fail("invalid_envelope", "signature_key_id_invalid");
  }
  if (typeof value.value !== "string" || value.value.length < 40 || !BASE64URL_RE.test(value.value)) {
    return fail("invalid_envelope", "signature_value_invalid");
  }
  return null;
}

export interface PresencePayloadValidation {
  action: (typeof PRESENCE_ACTIONS)[number];
  state?: PresenceState;
  ttl_s?: number;
}

export function validatePresencePayload(payload: Record<string, unknown>):
  | { ok: true; value: PresencePayloadValidation }
  | { ok: false; error: MeshError } {
  const action = payload.action;
  if (typeof action !== "string" || !(PRESENCE_ACTIONS as readonly string[]).includes(action)) {
    return { ok: false, error: new MeshError("invalid_envelope", "presence_action_invalid") };
  }
  if (payload.state !== undefined) {
    if (typeof payload.state !== "string" || !(PRESENCE_STATES as readonly string[]).includes(payload.state)) {
      return { ok: false, error: new MeshError("invalid_envelope", "presence_state_invalid") };
    }
  }
  if (payload.ttl_s !== undefined) {
    if (typeof payload.ttl_s !== "number" || !Number.isFinite(payload.ttl_s) || payload.ttl_s <= 0) {
      return { ok: false, error: new MeshError("invalid_envelope", "presence_ttl_invalid") };
    }
  }
  return { ok: true, value: payload as unknown as PresencePayloadValidation };
}

function findSecret(value: unknown, depth = 0): string | null {
  if (depth > 8) return null;
  if (typeof value === "string") {
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.test(value)) return pattern.source;
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findSecret(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (isRecord(value)) {
    for (const item of Object.values(value)) {
      const hit = findSecret(item, depth + 1);
      if (hit) return hit;
    }
  }
  return null;
}

export function isPriority(value: string): value is Priority {
  return (PRIORITIES as readonly string[]).includes(value);
}

export function validateEnvelopeSignatureShape(value: unknown): value is EnvelopeSignature {
  return validateSignatureShape(value) === null;
}
