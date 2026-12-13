/**
 * The PRD handoff packet (protocol.md §6.4) and its completeness rule.
 *
 * Eight parts are required before `OFFERED` is valid. The four narrative parts
 * must be non-empty because a blank sentence carries no context; the four list
 * parts must be present as arrays but may legitimately be empty ("no known
 * issues", "no files modified"). The rule is stated here so a refusal is
 * explainable instead of arbitrary.
 */
import crypto from "node:crypto";
import { canonicalJson } from "../protocol/canonical.js";
import { MeshError } from "../protocol/errors.js";
import type { HandoffPacket } from "../store/types.js";

export const HANDOFF_PACKET_KEYS = [
  "task_context",
  "completed_work",
  "remaining_work",
  "modified_files",
  "relevant_decisions",
  "known_issues",
  "required_resources",
  "next_recommended_action",
] as const;

const NARRATIVE_KEYS = [
  "task_context",
  "completed_work",
  "remaining_work",
  "next_recommended_action",
] as const;

const LIST_KEYS = [
  "modified_files",
  "relevant_decisions",
  "known_issues",
  "required_resources",
] as const;

const MAX_NARRATIVE_CHARS = 1000;
const MAX_LIST_ITEMS = 32;

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function stringList(value: unknown, field: string): string[] {
  if (!Array.isArray(value)) {
    throw new MeshError("invalid_envelope", `handoff_packet_${field}_required`);
  }
  if (value.length > MAX_LIST_ITEMS) {
    throw new MeshError("invalid_envelope", `handoff_packet_${field}_too_long`);
  }
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || item.trim().length === 0) {
      throw new MeshError("invalid_envelope", `handoff_packet_${field}_invalid`);
    }
    out.push(item.trim());
  }
  return out;
}

/**
 * Validate and normalize a handoff packet. A missing part, a blank narrative
 * part or a non-array list part is refused (`invalid_envelope`); nothing is
 * silently filled in, because a fabricated packet would be a false transfer.
 */
export function normalizeHandoffPacket(value: unknown): HandoffPacket {
  const packet = asRecord(value);
  const out = {} as HandoffPacket;
  for (const key of NARRATIVE_KEYS) {
    const raw = packet[key];
    if (typeof raw !== "string" || raw.trim().length === 0) {
      throw new MeshError("invalid_envelope", `handoff_packet_${key}_required`);
    }
    const trimmed = raw.trim();
    if (trimmed.length > MAX_NARRATIVE_CHARS) {
      throw new MeshError("invalid_envelope", `handoff_packet_${key}_too_long`);
    }
    out[key] = trimmed;
  }
  for (const key of LIST_KEYS) {
    out[key] = stringList(packet[key], key);
  }
  return out;
}

/** SHA-256 over the canonical packet, recorded only when the offer is accepted. */
export function handoffPacketHash(packet: HandoffPacket): string {
  return `sha256:${crypto.createHash("sha256").update(canonicalJson(packet)).digest("hex")}`;
}
