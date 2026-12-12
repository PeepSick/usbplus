/**
 * The protocol envelope (protocol.md §3). The first fourteen fields are the PRD
 * core and keep their PRD names; `channel_id`, `signature` and `nonce` are the
 * protocol additions. Stored form adds runtime fields, never renames these.
 */
import crypto from "node:crypto";
import { MESH_PROTOCOL_VERSION } from "./constants.js";
import type { Priority } from "./enums.js";
import { newMessageId, nowIso } from "./ids.js";

export interface EnvelopeSignature {
  alg: "Ed25519";
  key_id: string;
  value: string;
}

export interface Envelope {
  message_id: string;
  protocol_version: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  workspace_id: string;
  project_id?: string | null;
  task_id?: string | null;
  channel_id?: string | null;
  message_type: string;
  priority?: Priority;
  timestamp: string;
  correlation_id?: string | null;
  payload: Record<string, unknown>;
  acknowledgement_required?: boolean;
  expiry?: string | null;
  signature?: EnvelopeSignature;
  nonce: string;
}

export interface CreateEnvelopeInput {
  sender_agent_id: string;
  recipient_agent_id: string;
  workspace_id: string;
  message_type: string;
  payload?: Record<string, unknown>;
  project_id?: string | null;
  task_id?: string | null;
  channel_id?: string | null;
  correlation_id?: string | null;
  priority?: Priority;
  acknowledgement_required?: boolean;
  expiry?: string | null;
  timestamp?: string;
  nonce?: string;
  message_id?: string;
}

/** 22 base64url chars = 132 bits, inside the required 22–64 range. */
export function randomNonce(): string {
  return crypto.randomBytes(16).toString("base64url");
}

/** Build a well-formed unsigned envelope; the caller signs it before sending. */
export function createEnvelope(input: CreateEnvelopeInput): Envelope {
  return {
    message_id: input.message_id ?? newMessageId(),
    protocol_version: MESH_PROTOCOL_VERSION,
    sender_agent_id: input.sender_agent_id,
    recipient_agent_id: input.recipient_agent_id,
    workspace_id: input.workspace_id,
    project_id: input.project_id ?? null,
    task_id: input.task_id ?? null,
    channel_id: input.channel_id ?? null,
    message_type: input.message_type,
    priority: input.priority ?? "NORMAL",
    timestamp: input.timestamp ?? nowIso(),
    correlation_id: input.correlation_id ?? null,
    payload: input.payload ?? {},
    acknowledgement_required: input.acknowledgement_required ?? false,
    expiry: input.expiry ?? null,
    nonce: input.nonce ?? randomNonce(),
  };
}

/** The exact object an Ed25519 sender signs: canonical JSON without `signature`. */
export function signingPayload(envelope: Envelope): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...envelope };
  delete copy.signature;
  return copy;
}
