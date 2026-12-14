/**
 * `PollTransport` — the HTTP-polling half of a family-C adapter.
 *
 * Family B's `AdapterCore` is transport-independent: it owns session lifecycle,
 * cursor/resume, ordering, dedupe, ACK, backpressure and reconnect planning. This
 * module is the concrete `TransportAdapter` for a client that has **no server
 * push**: it turns the daemon's inbox into a frame stream.
 *
 *   GET  /mesh/v1/messages?box=inbox&limit=N&cursor=<opaque>
 *        -> { items[], cursor, has_more, pending }
 *   POST /mesh/v1/messages/<id>/ack
 *   POST /mesh/v1/agents/<id>/heartbeat      (session + presence refresh)
 *   POST /mesh/v1/messages                   (signed envelope out)
 *   POST /mesh/v1/resources/request|.../release
 *
 * Each stored message is replayed into the core as an `event` frame, so the core
 * labels it `delivery: "replay"` — polling is a replay of the durable log, never
 * a push. `push` is `false`; `poll` is `true`. A capability that needs server
 * push (`events.subscribe`) is therefore negotiated down by `AdapterCore` and
 * this transport never claims otherwise.
 *
 * Guarantees and limits, stated as facts:
 *   - at-least-once: an inbox item stays readable until it is ACKed, so a
 *     message seen but not ACKed before a crash is redelivered after restart;
 *   - pagination: `has_more` is followed until caught up (bounded by
 *     `maxPagesPerCycle`), and an all-duplicate page ends the cycle so a lagging
 *     ACK cannot spin the loop;
 *   - duplicate suppression is the core's `message_id` window; this transport
 *     also counts overlapping duplicates but never drops a frame itself;
 *   - latency is bounded below by `pollIntervalMs`: there is no push, so a
 *     message waits up to one interval plus one page round trip;
 *   - the cursor travels with every poll and is reported back through
 *     `onCursor`, so a host can persist it across reconnects/restarts.
 *
 * Like the core, this module opens no socket and calls no HTTP: the injected
 * `request` function owns the network, and the real implementation lives in
 * `packages/mesh/bin/mesh-poll-adapter.mjs`.
 */
import type { AdapterFrame, TransportAdapter, TransportCloseInfo } from "./types.js";

/** One HTTP response, already parsed; the transport never parses bytes itself. */
export interface PollHttpResponse {
  status: number;
  body: Record<string, unknown> | null;
  text: string;
}

export interface PollHttpRequest {
  method: "GET" | "POST";
  /** Path only (e.g. `/mesh/v1/messages?box=inbox`); the host owns the base URL. */
  path: string;
  token?: string | null;
  body?: unknown;
}

export type PollFetcher = (request: PollHttpRequest) => Promise<PollHttpResponse>;

export type PollLogLevel = "debug" | "info" | "warn" | "error";

export interface PollTransportMetrics {
  polls: number;
  pages: number;
  items: number;
  new_items: number;
  duplicate_items: number;
  empty_pages: number;
  ack_posts: number;
  acks_delivered: number;
  ack_refused: number;
  send_posts: number;
  heartbeats: number;
  failures: number;
  last_poll_at: string | null;
  last_cursor: string;
  last_page_ids: string[];
}

export interface PollTransportOptions {
  agentId: string;
  /** Network seam; the host supplies a real `fetch` wrapper. */
  request: PollFetcher;
  /** Current session token (may rotate after re-registration). */
  getToken: () => string | null;
  /** Resume position before the first poll. */
  initialCursor?: string;
  /** Page size (`limit`); the daemon caps it at its replay batch. */
  pageLimit?: number;
  /** Upper bound on pages fetched in one catch-up cycle. */
  maxPagesPerCycle?: number;
  /** Delay between polls. Latency floor for every message. */
  pollIntervalMs?: number;
  /** Artificial ACK latency, used to make overlap observable. */
  ackDelayMs?: number;
  /** Wait before retrying a page whose items were all duplicates. */
  duplicatePageRetryMs?: number;
  /** Consecutive all-duplicate pages before the cycle ends. */
  maxDuplicatePages?: number;
  /** Cursor sink: the host persists it (survives reconnect and restart). */
  onCursor?: (cursor: string) => void;
  onLog?: (level: PollLogLevel, event: string, fields?: Record<string, unknown>) => void;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

export interface PollLockResult {
  status: number;
  body: Record<string, unknown> | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorFields(response: PollHttpResponse): Record<string, unknown> {
  const error = isRecord(response.body) && isRecord(response.body.error) ? response.body.error : null;
  return {
    status: response.status,
    code: error !== null && typeof error.code === "string" ? error.code : null,
    detail: error !== null && typeof error.detail === "string" ? error.detail : null,
  };
}

/** A 401, or a 403 whose body says `unauthorized`, means the session is dead. */
function isSessionRefusal(response: PollHttpResponse): boolean {
  if (response.status === 401) return true;
  if (response.status !== 403) return false;
  const error = isRecord(response.body) && isRecord(response.body.error) ? response.body.error : null;
  return error === null || error.code === "unauthorized" || error.code === "session_token_invalid";
}

function refusalCode(response: PollHttpResponse): string {
  const error = isRecord(response.body) && isRecord(response.body.error) ? response.body.error : null;
  if (error !== null && typeof error.code === "string") return error.code;
  return `http_${response.status}`;
}

export class PollTransport implements TransportAdapter {
  readonly name = "poll";
  /** Polling never receives a server-initiated frame. */
  readonly push = false;
  /** The inbox is pullable on demand. */
  readonly poll = true;

  readonly agentId: string;

  private readonly request: PollFetcher;
  private readonly getToken: () => string | null;
  private readonly pageLimit: number;
  private readonly maxPagesPerCycle: number;
  private readonly pollIntervalMs: number;
  private readonly ackDelayMs: number;
  private readonly duplicatePageRetryMs: number;
  private readonly maxDuplicatePages: number;
  private readonly onCursor: ((cursor: string) => void) | null;
  private readonly onLog: ((level: PollLogLevel, event: string, fields?: Record<string, unknown>) => void) | null;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  private readonly frameHandlers = new Set<(frame: AdapterFrame) => void>();
  private readonly closeHandlers = new Set<(info: TransportCloseInfo) => void>();

  private cursorValue: string;
  private session: { session_id: string; workspace_id: string } | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private polling = false;
  private paused = false;
  private closed = false;
  private failed = false;
  private lastPage: Record<string, unknown> | null = null;

  private counters = {
    polls: 0,
    pages: 0,
    items: 0,
    new_items: 0,
    duplicate_items: 0,
    empty_pages: 0,
    ack_posts: 0,
    acks_delivered: 0,
    ack_refused: 0,
    send_posts: 0,
    heartbeats: 0,
    failures: 0,
    last_poll_at: null as string | null,
    last_cursor: "",
    last_page_ids: [] as string[],
  };

  constructor(options: PollTransportOptions) {
    this.agentId = options.agentId;
    this.request = options.request;
    this.getToken = options.getToken;
    this.cursorValue = options.initialCursor ?? "";
    this.counters.last_cursor = this.cursorValue;
    this.pageLimit = Math.max(1, options.pageLimit ?? 20);
    this.maxPagesPerCycle = Math.max(1, options.maxPagesPerCycle ?? 20);
    this.pollIntervalMs = Math.max(0, options.pollIntervalMs ?? 2_000);
    this.ackDelayMs = Math.max(0, options.ackDelayMs ?? 0);
    this.duplicatePageRetryMs = Math.max(0, options.duplicatePageRetryMs ?? 50);
    this.maxDuplicatePages = Math.max(0, options.maxDuplicatePages ?? 2);
    this.onCursor = options.onCursor ?? null;
    this.onLog = options.onLog ?? null;
    this.now = options.now ?? (() => Date.now());
    this.sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  }

  // --- TransportAdapter surface -------------------------------------------

  onFrame(handler: (frame: AdapterFrame) => void): () => void {
    this.frameHandlers.add(handler);
    return () => this.frameHandlers.delete(handler);
  }

  onClose(handler: (info: TransportCloseInfo) => void): () => void {
    this.closeHandlers.add(handler);
    return () => this.closeHandlers.delete(handler);
  }

  /**
   * All outbound frames are HTTP calls here; there is no socket to write to.
   * `hello`/`subscribe`/`resume` are bookkeeping that produce synthetic frames,
   * so `AdapterCore`'s frame contract is unchanged for a poll transport.
   */
  async send(frame: AdapterFrame): Promise<void> {
    const kind = typeof frame.frame === "string" ? frame.frame : "";
    if (kind === "ack") return this.sendAck(frame);
    if (kind === "send") return this.sendEnvelope(frame);
    if (kind === "heartbeat") {
      await this.heartbeat(typeof frame.presence_state === "string" ? frame.presence_state : "ONLINE");
      return;
    }
    if (kind === "hello") {
      if (this.session === null) {
        // There is no socket handshake to replay; a welcome only exists once the
        // host has registered and called `setSession`.
        this.log("warn", "hello.no_session", {});
        return;
      }
      this.emit({
        frame: "welcome",
        protocol_version: "usb-mesh-protocol/v1",
        agent_id: this.agentId,
        session_id: this.session.session_id,
        workspace_id: this.session.workspace_id,
        cursor: this.cursorValue,
        limits: {},
      });
      return;
    }
    if (kind === "subscribe") {
      this.emit({ frame: "subscribed", cursor: this.cursorValue });
      void this.pollNow("subscribe");
      return;
    }
    if (kind === "resume") {
      if (typeof frame.cursor === "string") this.applyResumeCursor(frame.cursor);
      this.emit({ frame: "subscribed", cursor: this.cursorValue });
      void this.pollNow("resume");
      return;
    }
    if (kind === "lock" || kind === "unlock") {
      this.log("debug", "frame.unsupported", { frame: kind });
      return;
    }
    this.log("debug", "frame.ignored", { frame: kind });
  }

  async close(_reason = "adapter_shutdown"): Promise<void> {
    this.closed = true;
    this.stopTimer();
  }

  // --- host hooks ----------------------------------------------------------

  setSession(session: { session_id: string; workspace_id: string } | null): void {
    this.session = session;
  }

  /**
   * Set the resume position. The host uses this on registration, on reconnect
   * and (in tests) to rewind deliberately; page cursors never move it backwards.
   */
  setCursor(cursor: string): void {
    this.applyResumeCursor(cursor);
  }

  get cursor(): string {
    return this.cursorValue;
  }

  get isPolling(): boolean {
    return this.timer !== null || this.polling;
  }

  get isPaused(): boolean {
    return this.paused;
  }

  metrics(): PollTransportMetrics {
    return {
      ...this.counters,
      last_page_ids: [...this.counters.last_page_ids],
      last_cursor: this.cursorValue,
    };
  }

  /** Start the real poll loop; idempotent. */
  startPolling(): void {
    if (this.closed || this.paused) return;
    this.failed = false;
    this.stopTimer();
    this.timer = setTimeout(() => void this.tick(), 0);
  }

  /**
   * Stop polling without declaring the session dead. A paused poller is a live
   * adapter that is simply not reading; resuming it must not burn a new
   * registration (the daemon allows 10 per minute per agent).
   */
  pause(): void {
    this.paused = true;
    this.stopTimer();
  }

  resume(): void {
    this.paused = false;
    this.closed = false;
    this.failed = false;
    this.startPolling();
  }

  /** One immediate catch-up cycle (used by `resume`, control and tests). */
  async pollNow(reason = "manual"): Promise<boolean> {
    if (this.closed || this.paused || this.failed || this.polling) return false;
    const ok = await this.cycle(reason);
    this.scheduleNext();
    return ok;
  }

  /**
   * Reconnect: reset the failure flags, run one real poll, and only then start
   * the interval loop. Returns false when the very first poll failed, so the
   * host does not announce a reconnect that never carried a frame.
   */
  async restartPolling(reason = "reconnect"): Promise<boolean> {
    this.paused = false;
    this.closed = false;
    this.failed = false;
    this.stopTimer();
    if (this.polling) return false;
    const ok = await this.cycle(reason);
    if (ok) this.scheduleNext();
    return ok;
  }

  /** Re-serve the last HTTP page body (duplicate-page suppression evidence). */
  replayLastPage(): number {
    const page = this.lastPage;
    if (page === null) return 0;
    const items = Array.isArray(page.items) ? page.items : [];
    let replayed = 0;
    for (const item of items) {
      if (!isRecord(item)) continue;
      const built = this.frameFor(item);
      if (built === null) continue;
      this.emit(built.frame);
      replayed += 1;
    }
    this.log("info", "poll.page_replayed", { items: replayed });
    return replayed;
  }

  // --- poll loop -----------------------------------------------------------

  private scheduleNext(): void {
    this.stopTimer();
    if (this.closed || this.paused) return;
    this.timer = setTimeout(() => void this.tick(), this.pollIntervalMs);
  }

  private stopTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private async tick(): Promise<void> {
    this.timer = null;
    if (this.closed || this.paused) return;
    await this.cycle("interval");
    this.scheduleNext();
  }

  private async cycle(reason: string): Promise<boolean> {
    if (this.polling) return false;
    this.polling = true;
    try {
      let duplicatePages = 0;
      for (let page = 0; page < this.maxPagesPerCycle; page += 1) {
        const outcome = await this.fetchPage();
        if (!outcome.ok) return false;
        this.counters.polls += 1;
        this.counters.last_poll_at = new Date(this.now()).toISOString();
        const body = outcome.body;
        const items = Array.isArray(body.items) ? body.items : [];
        if (items.length === 0) {
          this.counters.empty_pages += 1;
          this.counters.pages += 1;
          this.log("debug", "poll.empty", { reason, pending: body.pending ?? 0 });
          return true;
        }
        this.counters.pages += 1;
        const ids: string[] = [];
        let newItems = 0;
        for (const item of items) {
          if (!isRecord(item)) continue;
          const built = this.frameFor(item);
          if (built === null) continue;
          ids.push(built.messageId);
          if (!built.duplicate) newItems += 1;
          this.emit(built.frame);
        }
        this.counters.items += ids.length;
        this.counters.new_items += newItems;
        this.counters.duplicate_items += ids.length - newItems;
        this.counters.last_page_ids = ids;
        this.lastPage = body;
        const pageCursor = typeof body.cursor === "string" ? body.cursor : this.cursorValue;
        this.applyForwardCursor(pageCursor);
        this.log("info", "poll.page", {
          reason,
          page: page + 1,
          items: ids.length,
          new_items: newItems,
          has_more: body.has_more === true,
          pending: body.pending ?? 0,
          cursor: this.cursorValue,
        });
        if (body.has_more !== true) return true;
        if (newItems === 0) {
          // Every item on the page was already accepted (an ACK is still in
          // flight). Do not spin: retry a bounded number of times, then let the
          // next interval pick it up once the ACK has landed.
          duplicatePages += 1;
          if (duplicatePages > this.maxDuplicatePages) {
            this.log("info", "poll.cycle.paused_for_ack", { duplicate_pages: duplicatePages });
            return true;
          }
          if (this.duplicatePageRetryMs > 0) await this.sleep(this.duplicatePageRetryMs);
          continue;
        }
        duplicatePages = 0;
      }
      this.log("info", "poll.cycle.bounded", { max_pages: this.maxPagesPerCycle });
      return true;
    } catch (error) {
      this.counters.failures += 1;
      const detail = error instanceof Error ? error.message : String(error);
      this.log("warn", "poll.failed", { detail, cursor: this.cursorValue });
      this.fail(1006, `poll_failed:${detail}`);
      return false;
    } finally {
      this.polling = false;
    }
  }

  private async fetchPage(): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false }> {
    const query = new URLSearchParams({ box: "inbox", limit: String(this.pageLimit) });
    // The inbox cursor is the resume position; the daemon returns the effective
    // cursor for the page it served (opaque to us).
    if (this.cursorValue.length > 0) query.set("cursor", this.cursorValue);
    const response = await this.request({
      method: "GET",
      path: `/mesh/v1/messages?${query.toString()}`,
      token: this.getToken(),
    });
    if (response.status === 200 && isRecord(response.body)) {
      return { ok: true, body: response.body };
    }
    this.counters.failures += 1;
    const fields = errorFields(response);
    if (isSessionRefusal(response)) {
      this.log("warn", "session.expired", { ...fields });
      this.fail(4401, `session_refused_${response.status}`);
      return { ok: false };
    }
    this.log("warn", "poll.refused", fields);
    this.emit({
      frame: "error",
      error: { code: refusalCode(response), detail: `read_messages_http_${response.status}` },
    });
    this.fail(1006, `read_messages_http_${response.status}`);
    return { ok: false };
  }

  /**
   * Build the core frame for one stored message. `event` (not `message`) is
   * deliberate: a polled message is replay, so the core records
   * `delivery: "replay"` and advances its cursor by `log_seq`.
   */
  private frameFor(item: Record<string, unknown>): { frame: AdapterFrame; messageId: string; duplicate: boolean } | null {
    const envelope = isRecord(item.envelope) ? item.envelope : null;
    if (envelope === null) return null;
    const messageId = typeof item.message_id === "string" ? item.message_id : "";
    if (messageId.length === 0) return null;
    const duplicate = this.counters.last_page_ids.includes(messageId);
    return {
      messageId,
      duplicate,
      frame: {
        frame: "event",
        event: {
          type: "message.stored",
          seq: typeof item.log_seq === "number" ? item.log_seq : 0,
          payload: {
            envelope,
            message_id: messageId,
            scope_seq: typeof item.scope_seq === "number" ? item.scope_seq : 0,
            scope_key: typeof item.scope_key === "string" ? item.scope_key : null,
            channel_kind: typeof item.channel_kind === "string" ? item.channel_kind : "DIRECT",
          },
        },
      },
    };
  }

  // --- outbound HTTP -------------------------------------------------------

  private async sendAck(frame: AdapterFrame): Promise<void> {
    const messageId = String(frame.message_id ?? "");
    if (messageId.length === 0) return;
    const status = typeof frame.status === "string" ? frame.status : "RECEIVED";
    const body: Record<string, unknown> = { status };
    if (typeof frame.code === "string") body.code = frame.code;
    if (typeof frame.note === "string") body.note = frame.note;
    if (this.ackDelayMs > 0) await this.sleep(this.ackDelayMs);
    this.counters.ack_posts += 1;
    const response = await this.request({
      method: "POST",
      path: `/mesh/v1/messages/${encodeURIComponent(messageId)}/ack`,
      token: this.getToken(),
      body,
    });
    if (response.status === 200) {
      this.counters.acks_delivered += 1;
      this.log("info", "ack.posted", {
        message_id: messageId,
        status,
        deduped: isRecord(response.body) ? response.body.deduped === true : false,
      });
      return;
    }
    this.counters.ack_refused += 1;
    this.log("warn", "ack.refused", { message_id: messageId, ...errorFields(response) });
    if (isSessionRefusal(response)) {
      this.fail(4401, `ack_session_refused_${response.status}`);
      return;
    }
    // The daemon's own refusal (e.g. `not_member` for a foreign message) is a
    // protocol error frame, never a silent success and never a session expiry.
    this.emit({
      frame: "error",
      error: { code: refusalCode(response), detail: `ack_http_${response.status}` },
    });
  }

  private async sendEnvelope(frame: AdapterFrame): Promise<void> {
    const envelope = isRecord(frame.envelope) ? frame.envelope : null;
    if (envelope === null) {
      this.emit({ frame: "error", error: { code: "invalid_envelope", detail: "envelope_required" } });
      return;
    }
    this.counters.send_posts += 1;
    const response = await this.request({
      method: "POST",
      path: "/mesh/v1/messages",
      token: this.getToken(),
      body: { envelope },
    });
    if (response.status === 200 && isRecord(response.body)) {
      this.emit({
        frame: "ack_receipt",
        message_id: String(response.body.message_id ?? envelope.message_id ?? ""),
        log_seq: response.body.log_seq ?? 0,
        scope_seq: response.body.scope_seq ?? 0,
        channel_kind: response.body.channel_kind ?? "DIRECT",
        delivery_status: response.body.delivery_status ?? "PENDING",
        deduped: response.body.deduped === true,
        cursor: response.body.cursor ?? this.cursorValue,
      });
      return;
    }
    const fields = errorFields(response);
    this.log("warn", "send.refused", fields);
    if (isSessionRefusal(response)) {
      this.fail(4401, `send_session_refused_${response.status}`);
      return;
    }
    this.emit({
      frame: "error",
      error: { code: refusalCode(response), detail: `send_http_${response.status}` },
    });
  }

  async heartbeat(state = "ONLINE"): Promise<PollHttpResponse> {
    this.counters.heartbeats += 1;
    const response = await this.request({
      method: "POST",
      path: `/mesh/v1/agents/${encodeURIComponent(this.agentId)}/heartbeat`,
      token: this.getToken(),
      body: { presence_state: state },
    });
    if (response.status === 200 && isRecord(response.body)) {
      this.emit({
        frame: "presence",
        state: response.body.state ?? state,
        lease_expires_at: response.body.lease_expires_at ?? null,
        cursor: response.body.cursor ?? this.cursorValue,
      });
      return response;
    }
    if (isSessionRefusal(response)) {
      this.log("warn", "session.expired", errorFields(response));
      this.fail(4401, `heartbeat_session_refused_${response.status}`);
    }
    return response;
  }

  /** Real WRITE/SHARED lock request over HTTP (advisory, lease-bound). */
  async lock(
    resourceId: string,
    options: { mode?: string; leaseMs?: number; reason?: string } = {},
  ): Promise<PollLockResult> {
    const response = await this.request({
      method: "POST",
      path: "/mesh/v1/resources/request",
      token: this.getToken(),
      body: {
        resource_id: resourceId,
        mode: options.mode ?? "WRITE",
        lease_ms: options.leaseMs ?? 60_000,
        reason: options.reason ?? "family-C poll adapter",
      },
    });
    if (isSessionRefusal(response)) this.fail(4401, `lock_session_refused_${response.status}`);
    return { status: response.status, body: response.body };
  }

  /** Explicit release of a lock this session holds. */
  async unlock(resourceId: string, lockId?: string, reason = "family-C poll adapter release"): Promise<PollLockResult> {
    const response = await this.request({
      method: "POST",
      path: `/mesh/v1/resources/${encodeURIComponent(resourceId)}/release`,
      token: this.getToken(),
      body: { lock_id: lockId, reason },
    });
    if (isSessionRefusal(response)) this.fail(4401, `unlock_session_refused_${response.status}`);
    return { status: response.status, body: response.body };
  }

  // --- internals -----------------------------------------------------------

  private applyResumeCursor(cursor: string): void {
    if (cursor.length === 0) return;
    this.cursorValue = cursor;
    this.counters.last_cursor = cursor;
    this.onCursor?.(cursor);
  }

  /** Cursor advance is forward-only: a replayed older page never rewinds. */
  private applyForwardCursor(cursor: string): void {
    if (cursor.length === 0 || cursor === this.cursorValue) return;
    const current = decodeSeq(this.cursorValue);
    const next = decodeSeq(cursor);
    if (next < current) {
      this.log("debug", "cursor.stale_page", { cursor, current: this.cursorValue });
      return;
    }
    this.cursorValue = cursor;
    this.counters.last_cursor = cursor;
    this.onCursor?.(cursor);
  }

  private emit(frame: AdapterFrame): void {
    for (const handler of [...this.frameHandlers]) {
      try {
        handler(frame);
      } catch {
        // A handler cannot break the transport loop.
      }
    }
  }

  private fail(code: number, reason: string): void {
    if (this.closed || this.failed) return;
    this.failed = true;
    this.stopTimer();
    this.emitClose({ code, reason, wasClean: code === 1000 });
  }

  private emitClose(info: TransportCloseInfo): void {
    for (const handler of [...this.closeHandlers]) {
      try {
        handler(info);
      } catch {
        // ignore
      }
    }
  }

  private log(level: PollLogLevel, event: string, fields: Record<string, unknown> = {}): void {
    this.onLog?.(level, event, fields);
  }
}

/** Decode the SDK's `v1:<seq>` cursor form; an unknown form sorts as 0. */
function decodeSeq(cursor: string): number {
  if (cursor.length === 0) return 0;
  try {
    const decoded = Buffer.from(cursor, "base64url").toString("utf8");
    const match = /^v1:(\d+)$/.exec(decoded);
    return match === null ? 0 : Number(match[1]);
  } catch {
    return 0;
  }
}
