/**
 * Presence state machine (protocol.md §6.1) and the heartbeat lease.
 *
 * Eight frozen states. Presence is per session; the tracker keeps one record per
 * agent for phase 1 and the roster shows the most advanced state. The daemon is
 * the clock authority: expiry is decided here, never by a client claim.
 */
import { MeshError } from "../protocol/errors.js";
import type { PresenceState } from "../protocol/enums.js";
import { PRESENCE_STATES } from "../protocol/enums.js";
import type { MeshState } from "../store/types.js";

const NORMAL_TRANSITIONS: Record<PresenceState, readonly PresenceState[]> = {
  ONLINE: ["IDLE", "WORKING", "WAITING", "BLOCKED", "ERROR", "STOPPED", "DISCONNECTED"],
  IDLE: ["ONLINE", "WORKING", "WAITING", "BLOCKED", "ERROR", "STOPPED", "DISCONNECTED"],
  WORKING: ["IDLE", "WAITING", "BLOCKED", "ERROR", "STOPPED", "DISCONNECTED"],
  WAITING: ["IDLE", "WORKING", "BLOCKED", "ERROR", "STOPPED", "DISCONNECTED"],
  BLOCKED: ["IDLE", "WORKING", "WAITING", "ERROR", "STOPPED", "DISCONNECTED"],
  DISCONNECTED: ["ONLINE", "STOPPED", "ERROR"],
  ERROR: ["IDLE", "ONLINE", "STOPPED"],
  STOPPED: ["ONLINE"],
};

export function isPresenceState(value: unknown): value is PresenceState {
  return typeof value === "string" && (PRESENCE_STATES as readonly string[]).includes(value);
}

export function canTransition(from: PresenceState, to: PresenceState, newSession = false): boolean {
  if (from === to) return true;
  if (to === "ERROR") return from !== "STOPPED";
  if (to === "STOPPED") return true;
  if (from === "DISCONNECTED" || from === "STOPPED") return newSession && to === "ONLINE";
  return NORMAL_TRANSITIONS[from].includes(to);
}

export interface PresenceRecord {
  state: PresenceState;
  session_id: string | null;
  lastHeartbeatMs: number | null;
  lastActivityMs: number;
}

export interface PresenceChange {
  agent_id: string;
  from: PresenceState;
  to: PresenceState;
  reason: string;
}

export interface PresenceLeaseExpiry {
  agent_id: string;
  state: PresenceState;
  last_heartbeat_at: string;
}

export interface HeartbeatResult {
  state: PresenceState;
  leaseExpiresAtMs: number;
  change: PresenceChange | null;
}

export interface SweepResult {
  changes: PresenceChange[];
  expiredLeases: PresenceLeaseExpiry[];
}

export class PresenceTracker {
  private readonly records = new Map<string, PresenceRecord>();

  constructor(initial: MeshState, nowMs: number, ttlMs: number) {
    for (const [agentId, agent] of Object.entries(initial.agents)) {
      const lastHeartbeatMs = agent.last_heartbeat_at === null ? null : Date.parse(agent.last_heartbeat_at);
      this.records.set(agentId, {
        state: agent.presence_state,
        session_id: null,
        lastHeartbeatMs: Number.isFinite(lastHeartbeatMs) ? lastHeartbeatMs : null,
        lastActivityMs: Number.isFinite(lastHeartbeatMs) && lastHeartbeatMs !== null ? lastHeartbeatMs : nowMs,
      });
    }
    void ttlMs;
  }

  has(agentId: string): boolean {
    return this.records.has(agentId);
  }

  get(agentId: string): PresenceRecord | undefined {
    return this.records.get(agentId);
  }

  state(agentId: string): PresenceState | null {
    return this.records.get(agentId)?.state ?? null;
  }

  register(agentId: string, nowMs: number): void {
    if (this.records.has(agentId)) return;
    this.records.set(agentId, {
      state: "DISCONNECTED",
      session_id: null,
      lastHeartbeatMs: null,
      lastActivityMs: nowMs,
    });
  }

  /**
   * Record a heartbeat and apply an optional requested state. A new session is
   * the only way out of DISCONNECTED/STOPPED (protocol.md §6.1).
   */
  heartbeat(
    agentId: string,
    sessionId: string,
    requested: PresenceState | undefined,
    nowMs: number,
    ttlMs: number,
  ): HeartbeatResult {
    const record = this.records.get(agentId);
    if (!record) throw new MeshError("unauthorized", "agent_not_registered");
    const from = record.state;
    const newSession = record.session_id !== sessionId;
    if ((from === "DISCONNECTED" || from === "STOPPED") && !newSession) {
      throw new MeshError("conflict", "session_disconnected");
    }
    let to = from;
    if (from === "DISCONNECTED" || from === "STOPPED" || from === "ERROR") {
      to = requested ?? "ONLINE";
    } else if (requested !== undefined && requested !== from) {
      if (!canTransition(from, requested, newSession)) {
        throw new MeshError("conflict", `presence_transition_invalid:${from}->${requested}`);
      }
      to = requested;
    }
    record.session_id = sessionId;
    record.lastHeartbeatMs = nowMs;
    record.lastActivityMs = nowMs;
    const change = to === from ? null : { agent_id: agentId, from, to, reason: "heartbeat" };
    record.state = to;
    return { state: to, leaseExpiresAtMs: nowMs + ttlMs, change };
  }

  /** Apply a declared transition (PRESENCE{UPDATE} or operator action). */
  setState(agentId: string, to: PresenceState, reason: string, nowMs: number): PresenceChange {
    const record = this.records.get(agentId);
    if (!record) throw new MeshError("unauthorized", "agent_not_registered");
    if (record.state === to) {
      return { agent_id: agentId, from: record.state, to, reason };
    }
    if (!canTransition(record.state, to, false)) {
      throw new MeshError("conflict", `presence_transition_invalid:${record.state}->${to}`);
    }
    const from = record.state;
    record.state = to;
    record.lastActivityMs = nowMs;
    return { agent_id: agentId, from, to, reason };
  }

  /**
   * Expire leases and move idle agents. Disconnect wins over idle: silence is
   * not a block (protocol.md §6.1).
   */
  sweep(nowMs: number, ttlMs: number, idleAfterMs: number): SweepResult {
    const changes: PresenceChange[] = [];
    const expiredLeases: PresenceLeaseExpiry[] = [];
    for (const [agentId, record] of this.records) {
      if (record.lastHeartbeatMs !== null && nowMs - record.lastHeartbeatMs >= ttlMs) {
        if (record.state !== "DISCONNECTED" && record.state !== "STOPPED") {
          const from = record.state;
          record.state = "DISCONNECTED";
          changes.push({ agent_id: agentId, from, to: "DISCONNECTED", reason: "heartbeat_expired" });
          expiredLeases.push({
            agent_id: agentId,
            state: "DISCONNECTED",
            last_heartbeat_at: new Date(record.lastHeartbeatMs).toISOString(),
          });
        }
        continue;
      }
      if (record.state === "ONLINE" && nowMs - record.lastActivityMs >= idleAfterMs) {
        record.state = "IDLE";
        changes.push({ agent_id: agentId, from: "ONLINE", to: "IDLE", reason: "idle" });
      }
    }
    return { changes, expiredLeases };
  }

  snapshot(): Record<string, PresenceRecord> {
    return Object.fromEntries(this.records);
  }
}
