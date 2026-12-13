/**
 * Lock compatibility, lease math and the phase-3 trust rule (protocol.md §6.3).
 *
 * Compatibility is the frozen matrix: READ and SHARED coexist with each other;
 * WRITE and EXCLUSIVE are single-holder and exclude every mode, including
 * themselves.
 *
 * Phase-3 trust decision, recorded here so it is testable and documented:
 *   - WRITE is allowed for any registered agent, including UNTRUSTED. It is
 *     lease-bound (short TTL, explicit renewal) and is the mode a worker needs
 *     to claim a file it is editing.
 *   - EXCLUSIVE requires trust_level >= VERIFIED. Only an operator can raise a
 *     trust level (`POST /mesh/v1/agents/<id>/trust`), so an agent cannot
 *     self-elevate into exclusive ownership.
 * `protocol.md` §5/§12 asks for VERIFIED+ on both; the phase-3 request narrows
 * that to EXCLUSIVE only, and the protocol appendix records the deviation.
 */
import type { LockMode, LockStatus, TrustLevel } from "../protocol/enums.js";
import { trustAtLeast } from "../protocol/enums.js";

export const DEFAULT_LEASE_MS = 120_000;
export const MIN_LEASE_MS = 50;
export const MAX_LEASE_MS = 3_600_000;

/** Statuses that still hold a lease (expiry is decided by the clock, not the status alone). */
export function isHeldStatus(status: LockStatus): boolean {
  return status === "GRANTED" || status === "RENEWED";
}

export function isLeaseActive(lock: { status: LockStatus; expires_at: string }, nowMs: number): boolean {
  if (!isHeldStatus(lock.status)) return false;
  const expiresAt = Date.parse(lock.expires_at);
  return Number.isFinite(expiresAt) && expiresAt > nowMs;
}

/** The frozen compatibility matrix: `true` means the request may be granted. */
export function modeCompatible(requested: LockMode, held: LockMode): boolean {
  const requestedReader = requested === "READ" || requested === "SHARED";
  const heldReader = held === "READ" || held === "SHARED";
  return requestedReader && heldReader;
}

export function trustAllowsMode(trustLevel: TrustLevel, mode: LockMode): boolean {
  if (mode === "EXCLUSIVE") return trustAtLeast(trustLevel, "VERIFIED");
  return true;
}

export function normalizeLeaseMs(input: unknown, fallback = DEFAULT_LEASE_MS): number {
  if (input === undefined || input === null) return fallback;
  let ms: number;
  if (typeof input === "number") {
    ms = input;
  } else if (typeof input === "string" && /^[0-9]+$/.test(input)) {
    ms = Number(input);
  } else {
    return fallback;
  }
  if (!Number.isFinite(ms)) return fallback;
  return Math.min(MAX_LEASE_MS, Math.max(MIN_LEASE_MS, Math.round(ms)));
}

/** `lease_duration` in seconds, the protocol-facing field, derived from ms. */
export function leaseSeconds(leaseMs: number): number {
  return Math.round((leaseMs / 1000) * 1000) / 1000;
}
