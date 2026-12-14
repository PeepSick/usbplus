/**
 * `AdapterCore` — the transport-independent half of a family-B adapter.
 *
 * It implements the behaviour an adapter must not re-invent per transport:
 *
 *  - identity/session lifecycle (`welcome`, re-register, expiry);
 *  - `subscribe` / `resume` on an opaque cursor, with the cursor advanced only
 *    after a frame is accepted;
 *  - ACK (`ack` frame) with the recipient guard: an adapter can only ACK a
 *    message it actually received, never another agent's message;
 *  - an ordering guard per `(workspace_id, scope)` over the daemon-assigned
 *    `scope_seq`, so a resume that replays an older sequence cannot move a
 *    consumer backwards;
 *  - duplicate suppression by `message_id` inside the protocol dedupe window;
 *  - a bounded inbound queue with an explicit overflow policy and counters;
 *  - reconnect planning (exponential backoff + cursor, re-register after an
 *    expired session) and session-expiry detection.
 *
 * It never opens a socket and never calls HTTP. All I/O goes through the
 * injected `TransportAdapter`; the WS adapter supplies the real one.
 */
import { decodeCursor, encodeCursor } from "../../protocol/cursor.js";
import type { Envelope } from "../../protocol/envelope.js";
import { effectiveAckRequired, scopeKeyOf } from "../../protocol/messages.js";
import type { AckStatus } from "../../protocol/messages.js";
import { MESH_PROTOCOL_VERSION } from "../../protocol/constants.js";
import { CAPABILITY_IDS } from "../types.js";
import type {
  AdapterCoreOptions,
  AdapterFrame,
  DeclaredCapability,
  InboundMessage,
  NegotiatedCapability,
  OverflowPolicy,
  TransportAdapter,
  TransportCloseInfo,
} from "./types.js";

export interface AdapterSession {
  agent_id: string;
  session_id: string;
  workspace_id: string;
  protocol_version: string;
  cursor: string;
  limits: Record<string, number>;
}

export type SessionState = "none" | "active" | "expired" | "closed";

export interface ReconnectPlan {
  attempt: number;
  delayMs: number;
  action: "reregister" | "resume";
  cursor: string;
  session_expired: boolean;
}

export interface AdapterMetrics {
  frames_in: number;
  frames_out: number;
  messages_received: number;
  messages_acked: number;
  duplicates_suppressed: number;
  ordering_stale_dropped: number;
  ordering_gaps: number;
  queue_accepted: number;
  queue_overflow_dropped: number;
  queue_high_water: number;
  queued: number;
  reconnects: number;
  session_expiries: number;
  foreign_ignored: number;
  ack_refused: number;
}

export type AdapterEvent =
  | { type: "message"; message: InboundMessage }
  | { type: "ack"; message_id: string; status: AckStatus }
  | { type: "session"; state: SessionState; session: AdapterSession | null; reason: string }
  | { type: "error"; code: string; detail: string }
  | { type: "overflow"; policy: OverflowPolicy; dropped_message_id: string | null; queued: number }
  | { type: "reconnect"; plan: ReconnectPlan };

type AdapterEventListener = (event: AdapterEvent) => void;

interface PendingSend {
  resolve: (frame: AdapterFrame) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface SeenMessage {
  at: number;
  acked: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function numberOr(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

export class AdapterCore {
  readonly transport: TransportAdapter;
  readonly agentId: string;

  private readonly workspaceIdFallback: string | null;
  private readonly maxQueue: number;
  private readonly overflowPolicy: OverflowPolicy;
  private readonly dedupeWindowMs: number;
  private readonly dedupeMaxEntries: number;
  private readonly backoffBaseMs: number;
  private readonly backoffMaxMs: number;
  private readonly backoffJitter: number;
  private readonly protocolVersion: string;
  private readonly autoAck: boolean;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly declaredCapabilities: Record<string, DeclaredCapability>;
  private readonly listeners = new Set<AdapterEventListener>();
  private readonly rawFrameListeners = new Set<(frame: AdapterFrame) => void>();
  private readonly pendingSends = new Map<string, PendingSend>();

  private session: AdapterSession | null = null;
  private sessionState: SessionState = "none";
  private cursorValue: string;
  private cursorPinned = false;
  private negotiated: NegotiatedCapability[] = [];

  private readonly seen = new Map<string, SeenMessage>();
  private readonly scopeLast = new Map<string, number>();
  private readonly queue: InboundMessage[] = [];
  private draining = false;

  private framesIn = 0;
  private framesOut = 0;
  private messagesReceived = 0;
  private messagesAcked = 0;
  private duplicatesSuppressed = 0;
  private orderingStaleDropped = 0;
  private orderingGaps = 0;
  private queueAccepted = 0;
  private queueOverflowDropped = 0;
  private queueHighWater = 0;
  private reconnects = 0;
  private sessionExpiries = 0;
  private foreignIgnored = 0;
  private ackRefused = 0;
  private reconnectAttempts = 0;
  private sessionExpired = false;
  private detachedFrame: (() => void) | null = null;
  private detachedClose: (() => void) | null = null;

  constructor(options: AdapterCoreOptions) {
    this.transport = options.transport;
    this.agentId = options.agentId;
    this.workspaceIdFallback = options.workspaceId ?? null;
    this.maxQueue = Math.max(1, options.maxQueue ?? 256);
    this.overflowPolicy = options.overflowPolicy ?? "drop_oldest";
    this.dedupeWindowMs = options.dedupeWindowMs ?? 24 * 60 * 60 * 1000;
    this.dedupeMaxEntries = Math.max(1, options.dedupeMaxEntries ?? 50_000);
    this.backoffBaseMs = Math.max(1, options.backoffBaseMs ?? 250);
    this.backoffMaxMs = Math.max(this.backoffBaseMs, options.backoffMaxMs ?? 15_000);
    this.backoffJitter = Math.min(0.5, Math.max(0, options.backoffJitter ?? 0.2));
    this.protocolVersion = options.protocolVersion ?? MESH_PROTOCOL_VERSION;
    this.autoAck = options.autoAck !== false;
    this.now = options.now ?? (() => Date.now());
    this.random = options.random ?? Math.random;
    this.declaredCapabilities = options.capabilities ?? {};
    this.cursorValue = encodeCursor(0);
    this.negotiateCapabilities();
  }

  // --- lifecycle ----------------------------------------------------------

  /** Attach to the transport. Must be called once, before frames flow. */
  start(): void {
    if (this.detachedFrame !== null) return;
    this.detachedFrame = this.transport.onFrame((frame) => this.handleFrame(frame));
    this.detachedClose = this.transport.onClose((info) => this.handleTransportClose(info));
  }

  async stop(reason = "adapter_stopped"): Promise<void> {
    this.detachedFrame?.();
    this.detachedClose?.();
    this.detachedFrame = null;
    this.detachedClose = null;
    this.sessionState = "closed";
    this.rejectAllPending(new Error(`adapter stopped: ${reason}`));
    this.emit({ type: "session", state: "closed", session: this.session, reason });
    try {
      await this.transport.close(reason);
    } catch {
      // The transport is already gone; shutdown stays idempotent.
    }
  }

  // --- session ------------------------------------------------------------

  get currentSession(): AdapterSession | null {
    return this.session;
  }

  get state(): SessionState {
    return this.sessionState;
  }

  get cursor(): string {
    return this.cursorValue;
  }

  /** Apply the daemon's `welcome` frame (registration result). */
  applyWelcome(frame: AdapterFrame): AdapterSession {
    const previous = this.session;
    const cursor = typeof frame.cursor === "string" ? frame.cursor : this.cursorValue;
    const session: AdapterSession = {
      agent_id: typeof frame.agent_id === "string" ? frame.agent_id : this.agentId,
      session_id: typeof frame.session_id === "string" ? frame.session_id : "",
      workspace_id: typeof frame.workspace_id === "string" ? frame.workspace_id : (this.workspaceIdFallback ?? ""),
      protocol_version: typeof frame.protocol_version === "string"
        ? frame.protocol_version
        : this.protocolVersion,
      cursor,
      limits: isRecord(frame.limits) ? (frame.limits as Record<string, number>) : {},
    };
    if (session.agent_id !== this.agentId) {
      // The daemon echoes the session identity; a mismatch is a refusal, never a silent re-bind.
      this.sessionState = "expired";
      this.sessionExpired = true;
      this.emit({
        type: "error",
        code: "identity_mismatch",
        detail: `welcome agent_id ${session.agent_id} != adapter agent ${this.agentId}`,
      });
      throw new Error("welcome_identity_mismatch");
    }
    this.session = session;
    this.sessionState = "active";
    // `welcome.cursor` is the daemon's *current head*, not this consumer's read
    // position. It seeds a brand-new adapter only; on a reconnect or an explicit
    // cursor it must never move the resume point forward (that would silently
    // skip everything the adapter missed while disconnected).
    if (previous === null && !this.cursorPinned) {
      this.cursorValue = this.maxCursor(this.cursorValue, cursor);
    }
    if (previous !== null && previous.session_id !== session.session_id) this.reconnects += 1;
    if (previous === null || previous.session_id !== session.session_id) {
      this.emit({ type: "session", state: "active", session, reason: "welcome" });
    }
    return session;
  }

  /** The session token is dead: close the transport, re-register, resume. */
  markSessionExpired(reason: string): void {
    if (this.sessionState === "expired") return;
    this.sessionState = "expired";
    this.sessionExpired = true;
    this.sessionExpiries += 1;
    this.rejectAllPending(new Error(`session expired: ${reason}`));
    this.emit({ type: "session", state: "expired", session: this.session, reason });
  }

  /** An HTTP call returned 401/403 for the session token. */
  sessionCheckFailed(status: number, detail = ""): void {
    if (status === 401 || status === 403) {
      this.markSessionExpired(detail || `http_${status}`);
    }
  }

  private handleTransportClose(info: TransportCloseInfo): void {
    if (info.code === 4401 || info.code === 4409 || info.code === 4426) {
      this.markSessionExpired(`ws_close_${info.code}`);
    } else if (this.sessionState === "active") {
      this.sessionState = "expired";
      this.emit({
        type: "session",
        state: "expired",
        session: this.session,
        reason: info.reason || `ws_close_${info.code}`,
      });
    }
    this.rejectAllPending(new Error(`transport closed: ${info.code} ${info.reason}`));
  }

  /** Note that the transport dropped without a close frame. */
  noteDisconnect(reason: string): void {
    if (this.sessionState !== "active") return;
    this.sessionState = "expired";
    this.emit({ type: "session", state: "expired", session: this.session, reason });
  }

  get isExpired(): boolean {
    return this.sessionState === "expired" || this.sessionExpired;
  }

  /**
   * Exponential backoff with jitter. The action is `reregister` after an expired
   * session and `resume` otherwise; the cursor always travels with the plan, so
   * a reconnect never silently starts from "now".
   */
  nextReconnectPlan(): ReconnectPlan {
    this.reconnectAttempts += 1;
    const raw = Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** (this.reconnectAttempts - 1));
    const jitter = raw * this.backoffJitter * (this.random() * 2 - 1);
    const plan: ReconnectPlan = {
      attempt: this.reconnectAttempts,
      delayMs: Math.max(0, Math.round(raw + jitter)),
      action: this.sessionExpired ? "reregister" : "resume",
      cursor: this.cursorValue,
      session_expired: this.sessionExpired,
    };
    this.emit({ type: "reconnect", plan });
    return plan;
  }

  /** Reset the backoff after a successful reconnect; keeps the cursor. */
  markReconnected(): void {
    this.reconnectAttempts = 0;
    this.sessionExpired = false;
    this.sessionState = this.session === null ? "none" : "active";
  }

  /** The frame the host sends after `hello` to recover from a stored cursor. */
  resumeFrame(): AdapterFrame {
    return { frame: "resume", cursor: this.cursorValue };
  }

  setCursor(cursor: string): void {
    this.cursorValue = this.maxCursor(this.cursorValue, cursor);
    this.cursorPinned = true;
  }

  /** Used by tests/recovery tooling to replay from an older point deliberately. */
  rewindCursor(cursor: string): void {
    try {
      decodeCursor(cursor);
      this.cursorValue = cursor;
      this.cursorPinned = true;
    } catch {
      throw new Error("cursor_invalid");
    }
  }

  // --- capability negotiation --------------------------------------------

  private negotiateCapabilities(): void {
    const negotiated: NegotiatedCapability[] = [];
    for (const [capability, declared] of Object.entries(this.declaredCapabilities)) {
      let state = declared.state;
      let reason = declared.reason ?? null;
      let downgraded = false;
      // The capability vocabulary is closed: an unknown id is not a capability
      // the runtime will ever enforce, so it can never negotiate as supported.
      if (!(CAPABILITY_IDS as readonly string[]).includes(capability)) {
        negotiated.push({
          capability,
          state: "unsupported",
          reason: "unknown_capability",
          downgraded: state !== "unsupported",
        });
        continue;
      }
      if (state === "supported" && !this.transportSupported(capability)) {
        state = "degraded";
        reason = this.transportDowngradeReason(capability);
        downgraded = true;
      }
      negotiated.push({ capability, state, reason, downgraded });
    }
    this.negotiated = negotiated;
  }

  private transportSupported(capability: string): boolean {
    if (capability === "events.subscribe") return this.transport.push;
    if (capability === "messaging.direct" || capability === "messaging.team") {
      return this.transport.push || this.transport.poll;
    }
    if (capability === "presence") return this.transport.push || this.transport.poll;
    return true;
  }

  private transportDowngradeReason(capability: string): string {
    if (capability === "events.subscribe") {
      return `transport ${this.transport.name} has no server push`;
    }
    return `transport ${this.transport.name} cannot keep ${capability} live`;
  }

  negotiatedCapabilities(): NegotiatedCapability[] {
    return this.negotiated.map((entry) => ({ ...entry }));
  }

  capabilityState(capability: string): NegotiatedCapability["state"] {
    return this.negotiated.find((entry) => entry.capability === capability)?.state ?? "unsupported";
  }

  // --- frames -------------------------------------------------------------

  handleFrame(frame: AdapterFrame): void {
    if (!isRecord(frame)) return;
    this.framesIn += 1;
    for (const listener of this.rawFrameListeners) {
      try {
        listener(frame);
      } catch {
        // A listener cannot break the transport loop.
      }
    }
    const kind = frame.frame;
    if (kind === "welcome") {
      this.applyWelcome(frame);
      return;
    }
    if (kind === "subscribed") {
      if (typeof frame.cursor === "string") this.cursorValue = this.maxCursor(this.cursorValue, frame.cursor);
      return;
    }
    if (kind === "message") {
      const envelope = frame.envelope;
      if (!isRecord(envelope)) return;
      this.acceptInbound({
        envelope: envelope as unknown as Envelope,
        log_seq: numberOr(frame.log_seq, 0),
        scope_seq: numberOr(frame.scope_seq, 0),
        channel_kind: typeof frame.channel_kind === "string" ? frame.channel_kind : "DIRECT",
        scope_key: null,
        delivery: "push",
      });
      return;
    }
    if (kind === "event") {
      this.handleEventFrame(frame);
      return;
    }
    if (kind === "ack_receipt") {
      const messageId = typeof frame.message_id === "string" ? frame.message_id : null;
      if (messageId !== null) {
        const pending = this.pendingSends.get(messageId);
        if (pending) {
          this.pendingSends.delete(messageId);
          clearTimeout(pending.timer);
          pending.resolve(frame);
        }
      }
      return;
    }
    if (kind === "error") {
      const error = isRecord(frame.error) ? frame.error : {};
      const code = typeof error.code === "string" ? error.code : "invalid_envelope";
      const detail = typeof error.detail === "string" ? error.detail : "";
      this.emit({ type: "error", code, detail });
      if (code === "unauthorized" || code === "replay_detected" || code === "version_unsupported") {
        this.markSessionExpired(`${code}:${detail}`);
      }
      return;
    }
  }

  private handleEventFrame(frame: AdapterFrame): void {
    const event = frame.event;
    if (!isRecord(event) || typeof event.type !== "string") return;
    const seq = numberOr(event.seq, 0);
    if (seq > 0) this.cursorValue = this.maxCursor(this.cursorValue, encodeCursor(seq));
    if (!event.type.startsWith("message.")) {
      return;
    }
    const payload = isRecord(event.payload) ? event.payload : {};
    const envelope = payload.envelope;
    if (!isRecord(envelope)) return;
    this.acceptInbound({
      envelope: envelope as unknown as Envelope,
      log_seq: seq,
      scope_seq: numberOr(payload.scope_seq, 0),
      channel_kind: typeof payload.channel_kind === "string" ? payload.channel_kind : "DIRECT",
      scope_key: typeof payload.scope_key === "string" ? payload.scope_key : null,
      delivery: "replay",
    });
  }

  /** Accept, order, dedupe, bound and deliver one inbound message. */
  private acceptInbound(input: {
    envelope: Envelope;
    log_seq: number;
    scope_seq: number;
    channel_kind: string;
    scope_key: string | null;
    delivery: "push" | "replay";
  }): void {
    const envelope = input.envelope;
    if (typeof envelope.message_id !== "string" || typeof envelope.sender_agent_id !== "string") return;
    if (envelope.sender_agent_id === this.agentId) return;
    if (!this.addressedToMe(envelope)) {
      this.foreignIgnored += 1;
      return;
    }
    if (input.log_seq > 0) this.cursorValue = this.maxCursor(this.cursorValue, encodeCursor(input.log_seq));

    const now = this.now();
    this.pruneSeen(now);
    if (this.seen.has(envelope.message_id)) {
      this.duplicatesSuppressed += 1;
      return;
    }

    const scopeKey = this.scopeKeyOf(input.scope_key, input.envelope, input.channel_kind);
    if (input.scope_seq > 0) {
      const last = this.scopeLast.get(scopeKey) ?? 0;
      if (input.scope_seq <= last) {
        this.orderingStaleDropped += 1;
        return;
      }
      if (input.scope_seq > last + 1) {
        this.orderingGaps += 1;
      }
      this.scopeLast.set(scopeKey, input.scope_seq);
    }

    this.seen.set(envelope.message_id, { at: now, acked: false });
    const message: InboundMessage = {
      envelope,
      message_id: envelope.message_id,
      log_seq: input.log_seq,
      scope_seq: input.scope_seq,
      scope_key: scopeKey,
      channel_kind: input.channel_kind,
      delivery: input.delivery,
    };
    this.enqueue(message);
  }

  private scopeKeyOf(
    fromPayload: string | null,
    envelope: Envelope,
    channelKind: string,
  ): string {
    const workspace = this.session?.workspace_id ?? envelope.workspace_id ?? this.workspaceIdFallback ?? "unknown";
    const base = fromPayload ?? scopeKeyOf(envelope) ?? `kind:${channelKind}`;
    return `${workspace}|${base}`;
  }

  private addressedToMe(envelope: Envelope): boolean {
    const recipient = envelope.recipient_agent_id;
    if (typeof recipient !== "string") return false;
    if (recipient === this.agentId) return true;
    if (recipient.startsWith("usb-mesh:")) return false;
    if (recipient.startsWith("team:") || recipient.startsWith("task:")
      || recipient.startsWith("workspace:") || recipient === "supervisor"
      || recipient.startsWith("agt_")) {
      // Scoped addressing is visible workspace-wide; the daemon still gates
      // membership and the adapter ACKs only what it received.
      return true;
    }
    return false;
  }

  private enqueue(message: InboundMessage): void {
    if (this.queue.length >= this.maxQueue) {
      this.queueOverflowDropped += 1;
      if (this.overflowPolicy === "drop_new") {
        this.emit({
          type: "overflow",
          policy: this.overflowPolicy,
          dropped_message_id: message.message_id,
          queued: this.queue.length,
        });
        return;
      }
      const dropped = this.queue.shift() ?? null;
      this.emit({
        type: "overflow",
        policy: this.overflowPolicy,
        dropped_message_id: dropped?.message_id ?? null,
        queued: this.queue.length,
      });
    }
    this.queue.push(message);
    this.queueAccepted += 1;
    this.queueHighWater = Math.max(this.queueHighWater, this.queue.length);
    void this.drain();
  }

  private async drain(): Promise<void> {
    if (this.draining) return;
    this.draining = true;
    try {
      while (this.queue.length > 0) {
        const message = this.queue.shift() as InboundMessage;
        await this.deliver(message);
      }
    } finally {
      this.draining = false;
    }
  }

  private async deliver(message: InboundMessage): Promise<void> {
    this.messagesReceived += 1;
    this.emit({ type: "message", message });
    const required = effectiveAckRequired(
      message.envelope.message_type,
      message.envelope.acknowledgement_required === true,
    );
    if (this.autoAck && required) {
      try {
        await this.ack(message.message_id, "RECEIVED");
      } catch {
        // The daemon may have expired the message; the retry path owns it.
      }
    }
  }

  // --- ACK ----------------------------------------------------------------

  /**
   * ACK one message. Only a message this adapter received may be ACKed; a
   * foreign id is refused locally (`ack_refused`) and would also be refused by
   * the daemon with `not_member`.
   */
  async ack(
    messageId: string,
    status: AckStatus = "RECEIVED",
    code?: string,
    note?: string,
  ): Promise<boolean> {
    const seen = this.seen.get(messageId);
    if (!seen) {
      this.ackRefused += 1;
      return false;
    }
    const frame: AdapterFrame = { frame: "ack", message_id: messageId, status };
    if (code !== undefined) frame.code = code;
    if (note !== undefined) frame.note = note;
    await this.sendFrame(frame);
    if (!seen.acked) {
      seen.acked = true;
      this.messagesAcked += 1;
    }
    this.emit({ type: "ack", message_id: messageId, status });
    return true;
  }

  hasReceived(messageId: string): boolean {
    return this.seen.has(messageId);
  }

  // --- outbound -----------------------------------------------------------

  private async sendFrame(frame: AdapterFrame): Promise<void> {
    await this.transport.send(frame);
    this.framesOut += 1;
  }

  /** Send one signed envelope and wait for the daemon's `ack_receipt`. */
  async sendEnvelope(envelope: Envelope, timeoutMs = 10_000): Promise<AdapterFrame> {
    if (this.sessionState !== "active") throw new Error("adapter_session_not_active");
    if (envelope.sender_agent_id !== this.agentId) {
      throw new Error("sender_agent_id_mismatch");
    }
    if (this.pendingSends.has(envelope.message_id)) throw new Error("message_id_in_flight");
    return new Promise<AdapterFrame>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingSends.delete(envelope.message_id);
        reject(new Error("send_receipt_timeout"));
      }, timeoutMs);
      this.pendingSends.set(envelope.message_id, { resolve, reject, timer });
      this.sendFrame({ frame: "send", envelope }).catch((error: unknown) => {
        const pending = this.pendingSends.get(envelope.message_id);
        if (pending) {
          this.pendingSends.delete(envelope.message_id);
          clearTimeout(pending.timer);
          pending.reject(error instanceof Error ? error : new Error(String(error)));
        }
      });
    });
  }

  /** Send a control frame (`subscribe`, `heartbeat`, `lock`, …). */
  async sendControl(frame: AdapterFrame): Promise<void> {
    await this.sendFrame(frame);
  }

  /** Wait for the next raw frame matching a predicate (heartbeat/lock results). */
  waitForFrame(
    predicate: (frame: AdapterFrame) => boolean,
    timeoutMs = 5_000,
  ): Promise<AdapterFrame> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.rawFrameListeners.delete(listener);
        reject(new Error("frame_timeout"));
      }, timeoutMs);
      const listener = (frame: AdapterFrame): void => {
        if (!predicate(frame)) return;
        clearTimeout(timer);
        this.rawFrameListeners.delete(listener);
        resolve(frame);
      };
      this.rawFrameListeners.add(listener);
    });
  }

  onRawFrame(handler: (frame: AdapterFrame) => void): () => void {
    this.rawFrameListeners.add(handler);
    return () => this.rawFrameListeners.delete(handler);
  }

  private rejectAllPending(error: Error): void {
    for (const [messageId, pending] of this.pendingSends) {
      this.pendingSends.delete(messageId);
      clearTimeout(pending.timer);
      pending.reject(error);
    }
  }

  // --- events/metrics -----------------------------------------------------

  onEvent(listener: AdapterEventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(event: AdapterEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // A listener cannot break the core.
      }
    }
  }

  metrics(): AdapterMetrics {
    return {
      frames_in: this.framesIn,
      frames_out: this.framesOut,
      messages_received: this.messagesReceived,
      messages_acked: this.messagesAcked,
      duplicates_suppressed: this.duplicatesSuppressed,
      ordering_stale_dropped: this.orderingStaleDropped,
      ordering_gaps: this.orderingGaps,
      queue_accepted: this.queueAccepted,
      queue_overflow_dropped: this.queueOverflowDropped,
      queue_high_water: this.queueHighWater,
      queued: this.queue.length,
      reconnects: this.reconnects,
      session_expiries: this.sessionExpiries,
      foreign_ignored: this.foreignIgnored,
      ack_refused: this.ackRefused,
    };
  }

  snapshot(): Record<string, unknown> {
    return {
      agent_id: this.agentId,
      session: this.session,
      session_state: this.sessionState,
      cursor: this.cursorValue,
      transport: { name: this.transport.name, push: this.transport.push, poll: this.transport.poll },
      capabilities: this.negotiatedCapabilities(),
      metrics: this.metrics(),
      ordering_scopes: this.scopeLast.size,
      dedupe_entries: this.seen.size,
      overflow_policy: this.overflowPolicy,
      max_queue: this.maxQueue,
    };
  }

  private maxCursor(left: string, right: string): string {
    let a = 0;
    let b = 0;
    try {
      a = decodeCursor(left);
    } catch {
      a = 0;
    }
    try {
      b = decodeCursor(right);
    } catch {
      b = 0;
    }
    return encodeCursor(Math.max(a, b));
  }

  private pruneSeen(now: number): void {
    if (this.seen.size < this.dedupeMaxEntries && this.seen.size < 1024) return;
    const cutoff = now - this.dedupeWindowMs;
    for (const [id, entry] of this.seen) {
      if (entry.at < cutoff) this.seen.delete(id);
    }
    // Hard cap: evict oldest insertions (Map preserves insertion order).
    while (this.seen.size > this.dedupeMaxEntries) {
      const oldest = this.seen.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.seen.delete(oldest);
    }
  }
}
