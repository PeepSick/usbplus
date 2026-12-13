/**
 * Identifier helpers (schema.md §2). ULIDs are time-sortable Crockford base32, so
 * index files stay append-friendly and ids sort in log order.
 *
 * Agent ids use RFC 4648 base32 (A-Z2-7) over the 32-byte SHA-256 fingerprint of
 * the raw Ed25519 public key: `usb-mesh:` + 52 chars, per design-brief D4.
 */
import crypto from "node:crypto";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RFC4648 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Encode bytes as RFC 4648 base32 without padding (agent fingerprint form). */
export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += RFC4648[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += RFC4648[(value << (5 - bits)) & 31];
  }
  return out;
}

/** Encode bytes as Crockford base32 (ULID alphabet). */
function encodeCrockford(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += CROCKFORD[(value << (5 - bits)) & 31];
  }
  return out;
}

/** 26-character Crockford ULID: 48-bit time + 80 bits of randomness. */
export function ulid(now: number = Date.now()): string {
  let time = Math.max(0, Math.floor(now));
  let timePart = "";
  for (let index = 0; index < 10; index += 1) {
    timePart = CROCKFORD[time % 32] + timePart;
    time = Math.floor(time / 32);
  }
  const randomPart = encodeCrockford(crypto.randomBytes(10));
  return `${timePart}${randomPart}`;
}

const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;

export function isUlid(value: string): boolean {
  return ULID_RE.test(value);
}

export type IdPrefix =
  | "ws_"
  | "prj_"
  | "task_"
  | "dec_"
  | "res_"
  | "msg_"
  | "agt_"
  | "ses_"
  | "adp_"
  | "ho_"
  | "ch_"
  | "lck_"
  | "evt_"
  | "aud_"
  | "cf_"
  | "council_";

export function newId(prefix: IdPrefix): string {
  return `${prefix}${ulid()}`;
}

export const newWorkspaceId = (): string => newId("ws_");
export const newProjectId = (): string => newId("prj_");
export const newTaskId = (): string => newId("task_");
export const newDecisionId = (): string => newId("dec_");
export const newResourceId = (): string => newId("res_");
export const newMessageId = (): string => newId("msg_");
export const newAgentRowId = (): string => newId("agt_");
export const newSessionId = (): string => newId("ses_");
export const newAdapterId = (): string => newId("adp_");
export const newHandoffId = (): string => newId("ho_");
export const newChannelId = (): string => newId("ch_");
export const newLockId = (): string => newId("lck_");
export const newConflictId = (): string => newId("cf_");
export const newEventId = (): string => newId("evt_");
export const newAuditId = (): string => newId("aud_");
export const newCouncilId = (): string => newId("council_");

export const ID_PATTERNS: Record<Exclude<IdPrefix, "evt_" | "aud_">, RegExp> = {
  ws_: /^ws_[0-9A-HJKMNP-TV-Z]{26}$/,
  prj_: /^prj_[0-9A-HJKMNP-TV-Z]{26}$/,
  task_: /^task_[0-9A-HJKMNP-TV-Z]{26}$/,
  dec_: /^dec_[0-9A-HJKMNP-TV-Z]{26}$/,
  res_: /^res_[0-9A-HJKMNP-TV-Z]{26}$/,
  msg_: /^msg_[0-9A-HJKMNP-TV-Z]{26}$/,
  agt_: /^agt_[0-9A-HJKMNP-TV-Z]{26}$/,
  ses_: /^ses_[0-9A-HJKMNP-TV-Z]{26}$/,
  adp_: /^adp_[0-9A-HJKMNP-TV-Z]{26}$/,
  ho_: /^ho_[0-9A-HJKMNP-TV-Z]{26}$/,
  ch_: /^ch_[0-9A-HJKMNP-TV-Z]{26}$/,
  lck_: /^lck_[0-9A-HJKMNP-TV-Z]{26}$/,
  cf_: /^cf_[0-9A-HJKMNP-TV-Z]{26}$/,
  council_: /^council_[0-9A-HJKMNP-TV-Z]{26}$/,
};

export const AGENT_ID_RE = /^usb-mesh:(?:daemon|operator|[A-Z2-7]{52})$/;
export const AGENT_FINGERPRINT_RE = /^[a-f0-9]{64}$/;
export const RFC3339_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
export const KEY_ID_RE = /^ed25519:[A-Z2-7]{52}$/;
export const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function nowIso(now: number = Date.now()): string {
  return new Date(now).toISOString();
}
