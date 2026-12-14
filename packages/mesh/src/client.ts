/**
 * `@peepsick/usb-mesh/client` — loopback HTTP + WebSocket client.
 *
 * Phase 1: registration with a signed proof, one WebSocket per client, presence
 * heartbeat and event subscription, and one-shot envelope send.
 *
 * Phase 2 adds the delivery surface: `send`, `inbox`, `ack`, `history`, and a
 * reconnect that recovers from the HTTP cursor ("Last-Event-ID" semantics). The
 * client holds no delivery authority: the daemon owns delivery state, the
 * client reads it and never maintains its own delivery claim. Duplicate
 * suppression is the receiver's `message_id` check, and `inbox` may legitimately
 * return the same message again after a disconnect (at-least-once, never
 * exactly-once).
 */
import fs from "node:fs";
import path from "node:path";
import WebSocket from "ws";
import type { AuditRecord } from "./audit/chain.js";
import type { AgentIdentity } from "./identity/keys.js";
import { generateIdentity } from "./identity/keys.js";
import { createRegistrationProof, signEnvelope } from "./identity/signing.js";
import { tokenFromAuthorizationHeader } from "./identity/session.js";
import type { Envelope } from "./protocol/envelope.js";
import { createEnvelope } from "./protocol/envelope.js";
import type { MeshErrorDetail } from "./protocol/errors.js";
import type { LockMode, PresenceState, Priority, TaskStatus } from "./protocol/enums.js";
import type { AckStatus } from "./protocol/messages.js";
import {
  MESH_PROTOCOL_VERSION,
  WELCOME_SCHEMA,
} from "./protocol/constants.js";
import { decodeCursor, encodeCursor } from "./protocol/cursor.js";
import { isProcessAlive } from "./store/fsutil.js";
import { readOperatorToken, resolveStateDir } from "./store/workspace.js";
import type {
  ConflictRecord,
  CouncilRecord,
  DecisionVersionRecord,
  HandoffPacket,
  HandoffRecord,
  MessageRecord,
  MeshEvent,
  ResourceLockRecord,
  TaskRecord,
  TransferRecord,
} from "./store/types.js";
import type { ResourceView } from "./resources/manager.js";
export interface DaemonInfo {
  schema: "usb-mesh-daemon/v1";
  pid: number;
  host: string;
  port: number;
  protocol_version: string;
  daemon_version: string;
  workspace_id: string;
  started_at: string;
  token_hash: string;
}

export class MeshOfflineError extends Error {
  constructor(message = "USB mesh daemon is offline") {
    super(message);
    this.name = "MeshOfflineError";
  }
}

export interface Welcome {
  schema: typeof WELCOME_SCHEMA;
  protocol_version: string;
  daemon_version: string;
  workspace_id: string;
  agent_id: string;
  session_id: string;
  session_token: string;
  limits: Record<string, number>;
  cursor: string;
  reserved_ids: { daemon: string; operator: string };
  deprecated_types: string[];
}

export interface MeshClientOptions {
  stateDir?: string;
  stateRoot?: string;
  workspaceId?: string;
  identity?: AgentIdentity;
  displayName?: string;
  /** Optional daemon URL override; by default it is read from daemon.json. */
  url?: string;
  /** Resume a previous inbox/history position after connecting. */
  resumeCursor?: string;
}

export interface HeartbeatResponse {
  state: PresenceState;
  lease_expires_at: string;
  ttl_s: number;
  cursor: string;
}

export interface SendReceipt {
  message_id: string;
  log_seq: number;
  scope_seq: number;
  channel_kind: string;
  delivery_status: string;
  deduped: boolean;
  cursor: string;
}

export interface InboxPage {
  box: "inbox" | "history";
  items: MessageRecord[];
  cursor: string;
  has_more: boolean;
  pending: number;
}

export interface AckResponse {
  message_id: string;
  deduped: boolean;
  delivery_status: string;
  ack: { status: AckStatus; code: string | null; note: string | null; acked_at: string };
  cursor: string;
}

/** A non-2xx daemon response, carrying the structured error body (phase 3). */
export class MeshApiError extends Error {
  readonly status: number;
  readonly body: unknown;
  readonly code: string | null;
  readonly detail: string | null;

  constructor(message: string, status: number, body: unknown) {
    super(message);
    this.name = "MeshApiError";
    this.status = status;
    this.body = body;
    const error = typeof body === "object" && body !== null && !Array.isArray(body)
      ? (body as Record<string, unknown>).error
      : null;
    const record = typeof error === "object" && error !== null && !Array.isArray(error)
      ? (error as Record<string, unknown>)
      : {};
    this.code = typeof record.code === "string" ? record.code : null;
    this.detail = typeof record.detail === "string" ? record.detail : null;
  }
}

export interface LockGrant {
  lock: ResourceLockRecord;
  holders: Array<{ agent_id: string; lock_id: string; lock_mode: string; expires_at: string }>;
  conflict: ConflictRecord | null;
}

export interface ResourceList {
  resources: ResourceView[];
  counts: { resources: number; locks_active: number; conflicts_open: number };
  cursor: string;
}

export interface WorkspaceView {
  agent_id: string;
  workspace: {
    agent_id: string;
    path: string;
    shared_path: string;
    created_at: string;
  } | null;
  shared_path: string;
  entries: Array<{ name: string; relative_path: string; kind: "file" | "directory"; size: number }>;
  shared_entries: Array<{ name: string; relative_path: string; kind: "file" | "directory"; size: number }>;
  cursor: string;
}

export interface TransferList {
  box: "inbox" | "sent";
  transfers: TransferRecord[];
  cursor: string;
}

function errorFromResponse(response: { status: number; body: unknown; text: string }, context: string): MeshApiError {
  const message = typeof response.body === "object" && response.body !== null
    ? `${context} failed (${response.status}): ${JSON.stringify(response.body)}`
    : `${context} failed (${response.status}): ${response.text}`;
  return new MeshApiError(message, response.status, response.body);
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function requestJson(
  url: string,
  options: { method?: string; body?: unknown; token?: string | null } = {},
): Promise<{ status: number; body: unknown; text: string }> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  let response: Response;
  try {
    response = await fetch(url, {
      method: options.method ?? "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
  } catch (error) {
    throw new MeshOfflineError(`cannot reach the mesh daemon at ${url}: ${(error as Error).message}`);
  }
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: response.status, body, text };
}

export function readDaemonInfo(stateDir: string): DaemonInfo | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(stateDir, "daemon.json"), "utf8")) as DaemonInfo;
    if (parsed.schema !== "usb-mesh-daemon/v1") return null;
    if (!isProcessAlive(parsed.pid)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function daemonBaseUrl(info: DaemonInfo): string {
  return `http://${info.host}:${info.port}`;
}

function maxCursor(a: string, b: string): string {
  let left = 0;
  let right = 0;
  try {
    left = decodeCursor(a);
  } catch {
    left = 0;
  }
  try {
    right = decodeCursor(b);
  } catch {
    right = 0;
  }
  return encodeCursor(Math.max(left, right));
}

export class MeshClient {
  readonly identity: AgentIdentity;
  readonly stateDir: string;
  private currentInfo: DaemonInfo;
  private currentWelcome: Welcome;
  private socket: WebSocket;
  private readonly eventListeners = new Set<(event: MeshEvent) => void>();
  private readonly messageListeners = new Set<
    (envelope: Envelope, meta: { log_seq: number; scope_seq: number; channel_kind: string }) => void
  >();
  private readonly eventWaiters: Array<{
    predicate: (event: MeshEvent) => boolean;
    resolve: (event: MeshEvent) => void;
    reject: (error: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];
  private readonly pending = new Map<string, Pending>();
  private heartbeatWaiter: ((value: HeartbeatResponse) => void) | null = null;
  private heartbeatReject: ((error: Error) => void) | null = null;
  private closed = false;
  private lastError: MeshErrorDetail | null = null;
  private cursorValue: string;

  private constructor(
    info: DaemonInfo,
    welcome: Welcome,
    identity: AgentIdentity,
    socket: WebSocket,
    stateDir: string,
  ) {
    this.currentInfo = info;
    this.currentWelcome = welcome;
    this.identity = identity;
    this.socket = socket;
    this.stateDir = stateDir;
    this.cursorValue = welcome.cursor ?? encodeCursor(0);
    this.attachSocket();
  }

  get welcome(): Welcome {
    return this.currentWelcome;
  }

  get info(): DaemonInfo {
    return this.currentInfo;
  }

  get sessionToken(): string {
    return this.currentWelcome.session_token;
  }

  get agentId(): string {
    return this.currentWelcome.agent_id;
  }

  get workspaceId(): string {
    return this.currentWelcome.workspace_id;
  }

  get httpUrl(): string {
    return daemonBaseUrl(this.currentInfo);
  }

  /** Last cursor this client has read, used as the resume pointer. */
  get cursor(): string {
    return this.cursorValue;
  }

  get connected(): boolean {
    return !this.closed && this.socket.readyState === WebSocket.OPEN;
  }

  static async connect(options: MeshClientOptions = {}): Promise<MeshClient> {
    const stateDir = options.stateDir
      ?? resolveStateDir({ stateRoot: options.stateRoot, workspaceId: options.workspaceId });
    const info = readDaemonInfo(stateDir);
    if (!info) throw new MeshOfflineError(`no live USB mesh daemon for ${stateDir}`);
    const identity = options.identity ?? generateIdentity();
    const welcome = await register(info, identity, options.displayName ?? "simulated mesh client");

    const wsUrl = options.url ?? socketUrl(info);
    const socket = new WebSocket(wsUrl, {
      headers: { authorization: `Bearer ${welcome.session_token}` },
    });
    const client = new MeshClient(info, welcome, identity, socket, stateDir);
    await client.waitForOpen();
    await client.hello();
    if (options.resumeCursor !== undefined) {
      client.cursorValue = maxCursor(client.cursorValue, options.resumeCursor);
      client.socket.send(JSON.stringify({ frame: "resume", cursor: client.cursorValue }));
    }
    return client;
  }

  /**
   * Re-register and reconnect, resuming from the last read cursor. Sessions are
   * short-lived; a fresh session is the normal path after a disconnect, and the
   * cursor (not the session) is what carries delivery position.
   */
  async reconnect(options: { resumeCursor?: string } = {}): Promise<Welcome> {
    const resumeCursor = options.resumeCursor
      ?? this.cursorValue;
    this.closed = true;
    try {
      this.socket.removeAllListeners();
      this.socket.close(1000, "client_reconnect");
    } catch {
      // Already gone.
    }
    this.rejectPending(new Error("mesh reconnecting"));
    const info = readDaemonInfo(this.stateDir);
    if (!info) throw new MeshOfflineError(`no live USB mesh daemon for ${this.stateDir}`);
    this.currentInfo = info;
    this.currentWelcome = await register(info, this.identity, "simulated mesh client");
    this.closed = false;
    this.socket = new WebSocket(
      socketUrl(info),
      { headers: { authorization: `Bearer ${this.currentWelcome.session_token}` } },
    );
    this.attachSocket();
    await this.waitForOpen();
    await this.hello();
    this.cursorValue = maxCursor(this.cursorValue, resumeCursor);
    this.socket.send(JSON.stringify({ frame: "resume", cursor: this.cursorValue }));
    return this.currentWelcome;
  }

  private waitForOpen(): Promise<void> {
    const promise = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("mesh websocket open timed out")), 5000);
      this.socket.once("open", () => {
        clearTimeout(timer);
        resolve();
      });
      this.socket.once("error", (error) => {
        clearTimeout(timer);
        reject(error);
      });
    });
    promise.catch(() => undefined);
    return promise;
  }

  private hello(): Promise<void> {
    const promise = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete("hello");
        reject(new Error("mesh welcome timed out"));
      }, 5000);
      this.pending.set("hello", {
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
        timer,
      });
      this.socket.send(JSON.stringify({
        frame: "hello",
        protocol_version: MESH_PROTOCOL_VERSION,
        min_protocol_version: 1,
        max_protocol_version: 1,
        cursor: this.cursorValue,
      }));
    });
    // A late daemon error/close can reject a handshake nobody awaits anymore;
    // keep it from becoming an unhandled rejection (await callers still see it).
    promise.catch(() => undefined);
    return promise;
  }

  private attachSocket(): void {
    const socket = this.socket;
    socket.on("message", (raw) => {
      if (socket !== this.socket) return;
      let frame: unknown;
      try {
        frame = JSON.parse(typeof raw === "string" ? raw : raw.toString("utf8"));
      } catch {
        return;
      }
      if (!isRecord(frame) || typeof frame.frame !== "string") return;
      switch (frame.frame) {
        case "welcome": {
          const pending = this.pending.get("hello");
          this.pending.delete("hello");
          pending?.resolve(frame);
          break;
        }
        case "presence": {
          const waiter = this.heartbeatWaiter;
          this.heartbeatWaiter = null;
          waiter?.({
            state: frame.state as PresenceState,
            lease_expires_at: String(frame.lease_expires_at),
            ttl_s: Number(frame.ttl_s),
            cursor: String(frame.cursor),
          });
          break;
        }
        case "event": {
          const event = frame.event as MeshEvent;
          for (const listener of this.eventListeners) {
            try {
              listener(event);
            } catch {
              // A listener cannot break the transport.
            }
          }
          for (let index = this.eventWaiters.length - 1; index >= 0; index -= 1) {
            const waiter = this.eventWaiters[index];
            if (!waiter.predicate(event)) continue;
            this.eventWaiters.splice(index, 1);
            clearTimeout(waiter.timer);
            waiter.resolve(event);
          }
          break;
        }
        case "message": {
          const envelope = frame.envelope as Envelope;
          if (!isRecord(envelope)) break;
          const meta = {
            log_seq: Number(frame.log_seq ?? 0),
            scope_seq: Number(frame.scope_seq ?? 0),
            channel_kind: String(frame.channel_kind ?? "DIRECT"),
          };
          this.cursorValue = maxCursor(this.cursorValue, encodeCursor(meta.log_seq));
          for (const listener of this.messageListeners) {
            try {
              listener(envelope, meta);
            } catch {
              // A listener cannot break the transport.
            }
          }
          break;
        }
        case "ack_receipt": {
          const messageId = typeof frame.message_id === "string" ? frame.message_id : null;
          if (messageId !== null) {
            const pending = this.pending.get(messageId);
            this.pending.delete(messageId);
            pending?.resolve(frame);
          }
          break;
        }
        case "error": {
          this.lastError = (frame.error as MeshErrorDetail) ?? null;
          this.rejectPending(new Error(`mesh error: ${JSON.stringify(this.lastError)}`));
          break;
        }
        case "bye": {
          this.closed = true;
          break;
        }
        default:
          break;
      }
    });
    socket.on("close", () => {
      if (socket !== this.socket) return;
      this.closed = true;
      this.rejectPending(new Error("mesh websocket closed"));
    });
  }

  private rejectPending(error: Error): void {
    for (const [key, pending] of this.pending) {
      this.pending.delete(key);
      pending.reject(error);
    }
    for (const waiter of this.eventWaiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.reject(error);
    }
    // A refused heartbeat frame is an explicit error from the daemon, not a
    // silent timeout: surface it on the waiting promise.
    if (this.heartbeatReject !== null) {
      const reject = this.heartbeatReject;
      this.heartbeatReject = null;
      this.heartbeatWaiter = null;
      reject(error);
    }
  }

  /** Presence heartbeat over the real WebSocket transport. */
  async heartbeat(state: PresenceState = "ONLINE"): Promise<HeartbeatResponse> {
    if (this.closed) throw new Error("mesh client is closed");
    const promise = new Promise<HeartbeatResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.heartbeatWaiter = null;
        this.heartbeatReject = null;
        reject(new Error("mesh heartbeat timed out"));
      }, 5000);
      this.heartbeatReject = (error) => {
        clearTimeout(timer);
        reject(error);
      };
      this.heartbeatWaiter = (value) => {
        clearTimeout(timer);
        this.heartbeatReject = null;
        resolve(value);
      };
      this.socket.send(JSON.stringify({ frame: "heartbeat", presence_state: state }));
    });
    // A daemon error frame can arrive while the caller is already tearing the
    // test/daemon down and no longer observes this promise. Mark it handled so a
    // late `session_disconnected` is not an unhandled rejection that crashes the
    // process; callers that await it still receive the rejection.
    promise.catch(() => undefined);
    return promise;
  }

  /** Send one signed envelope over the live socket. */
  async send(envelope: Envelope): Promise<SendReceipt> {
    if (this.closed) throw new Error("mesh client is closed");
    const promise = new Promise<SendReceipt>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(envelope.message_id);
        reject(new Error("mesh send timed out"));
      }, 5000);
      this.pending.set(envelope.message_id, {
        resolve: (value) => {
          clearTimeout(timer);
          const record = value as Record<string, unknown>;
          resolve({
            message_id: String(record.message_id ?? envelope.message_id),
            log_seq: Number(record.log_seq ?? 0),
            scope_seq: Number(record.scope_seq ?? 0),
            channel_kind: String(record.channel_kind ?? "DIRECT"),
            delivery_status: String(record.delivery_status ?? "PENDING"),
            deduped: record.deduped === true,
            cursor: String(record.cursor ?? encodeCursor(0)),
          });
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
        timer,
      });
      this.socket.send(JSON.stringify({ frame: "send", envelope }));
    });
    promise.catch(() => undefined);
    return promise;
  }

  /** Build, sign and send one envelope for this client's agent. */
  async sendMessage(input: {
    recipient_agent_id: string;
    message_type: string;
    payload?: Record<string, unknown>;
    project_id?: string | null;
    task_id?: string | null;
    channel_id?: string | null;
    correlation_id?: string | null;
    acknowledgement_required?: boolean;
    expiry?: string | null;
  }): Promise<SendReceipt> {
    const envelope = signEnvelope(createEnvelope({
      sender_agent_id: this.agentId,
      recipient_agent_id: input.recipient_agent_id,
      workspace_id: this.workspaceId,
      message_type: input.message_type,
      payload: input.payload,
      project_id: input.project_id,
      task_id: input.task_id,
      channel_id: input.channel_id,
      correlation_id: input.correlation_id,
      acknowledgement_required: input.acknowledgement_required,
      expiry: input.expiry,
    }), this.identity);
    return this.send(envelope);
  }

  /**
   * Read this agent's inbox: messages addressed to it that still await an
   * acknowledgement. A message stays here until `ack` is called, so a reconnect
   * without a cursor recovers the backlog by construction.
   */
  async inbox(options: { limit?: number; cursor?: string; channelId?: string; status?: string } = {}): Promise<InboxPage> {
    const page = await this.readMessages("inbox", options);
    this.advanceCursor(page.cursor);
    return page;
  }

  /** Read visible history after the cursor (includes own sent messages). */
  async history(options: { limit?: number; cursor?: string; channelId?: string; taskId?: string } = {}): Promise<InboxPage> {
    const page = await this.readMessages("history", options);
    this.advanceCursor(page.cursor);
    return page;
  }

  private async readMessages(
    box: "inbox" | "history",
    options: { limit?: number; cursor?: string; channelId?: string; taskId?: string; status?: string },
  ): Promise<InboxPage> {
    if (this.closed) throw new Error("mesh client is closed");
    const params = new URLSearchParams({ box });
    if (options.limit !== undefined) params.set("limit", String(options.limit));
    if (options.cursor !== undefined) params.set("cursor", options.cursor);
    if (options.channelId !== undefined) params.set("channel_id", options.channelId);
    if (options.taskId !== undefined) params.set("task_id", options.taskId);
    if (options.status !== undefined) params.set("status", options.status);
    const response = await requestJson(`${this.httpUrl}/mesh/v1/messages?${params.toString()}`, {
      token: this.sessionToken,
    });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw new Error(`mesh ${box} failed (${response.status}): ${response.text}`);
    }
    const body = response.body;
    return {
      box: body.box === "history" ? "history" : "inbox",
      items: Array.isArray(body.items) ? (body.items as MessageRecord[]) : [],
      cursor: typeof body.cursor === "string" ? body.cursor : this.cursorValue,
      has_more: body.has_more === true,
      pending: typeof body.pending === "number" ? body.pending : 0,
    };
  }

  /** Acknowledge one message (the protocol ACKNOWLEDGEMENT over HTTP). */
  async ack(
    messageId: string,
    status: AckStatus = "RECEIVED",
    extra: { code?: string; note?: string } = {},
  ): Promise<AckResponse> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/messages/${encodeURIComponent(messageId)}/ack`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { status, code: extra.code, note: extra.note },
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw new Error(`mesh ack failed (${response.status}): ${response.text}`);
    }
    const body = response.body;
    const ack = isRecord(body.ack) ? body.ack : {};
    const ackStatus: AckStatus = ack.status === "ACCEPTED" || ack.status === "REJECTED" ? ack.status : "RECEIVED";
    return {
      message_id: String(body.message_id ?? messageId),
      deduped: body.deduped === true,
      delivery_status: String(body.delivery_status ?? "ACKED"),
      ack: {
        status: ackStatus,
        code: typeof ack.code === "string" ? ack.code : null,
        note: typeof ack.note === "string" ? ack.note : null,
        acked_at: String(ack.acked_at ?? ""),
      },
      cursor: String(body.cursor ?? this.cursorValue),
    };
  }

  /** Resume from an opaque cursor; returned events may overlap with prior ones. */
  async replay(cursor: string): Promise<void> {
    if (this.closed) throw new Error("mesh client is closed");
    this.cursorValue = maxCursor(this.cursorValue, cursor);
    this.socket.send(JSON.stringify({ frame: "resume", cursor }));
  }

  // --- phase 3: resources, locks, workspace, transfers ---------------------

  /**
   * Request a lock. `mode` defaults to SHARED. A refused request throws a
   * `MeshApiError` whose `body.conflict` names the holder(s): the gate requires
   * the refusal to be attributable, not a bare 409.
   */
  async lock(
    resourceId: string,
    options: { mode?: LockMode; leaseMs?: number; leaseDuration?: number; reason?: string } = {},
  ): Promise<LockGrant> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(`${this.httpUrl}/mesh/v1/resources/request`, {
      method: "POST",
      token: this.sessionToken,
      body: {
        resource_id: resourceId,
        mode: options.mode ?? "SHARED",
        lease_ms: options.leaseMs,
        lease_duration: options.leaseDuration,
        reason: options.reason ?? "",
      },
    });
    if (response.status !== 201 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh lock");
    }
    const body = response.body;
    const holders = Array.isArray(body.holders) ? (body.holders as LockGrant["holders"]) : [];
    const conflict = isRecord(body.conflict) ? (body.conflict as unknown as ConflictRecord) : null;
    return { lock: body.lock as ResourceLockRecord, holders, conflict };
  }

  async unlock(
    resourceId: string,
    options: { lockId?: string; reason?: string } = {},
  ): Promise<ResourceLockRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/resources/${encodeURIComponent(resourceId)}/release`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { lock_id: options.lockId, reason: options.reason },
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh unlock");
    }
    return response.body.lock as ResourceLockRecord;
  }

  async renew(
    resourceId: string,
    options: { lockId?: string; leaseMs?: number; fence?: number } = {},
  ): Promise<ResourceLockRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/resources/${encodeURIComponent(resourceId)}/renew`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { lock_id: options.lockId, lease_ms: options.leaseMs, fence: options.fence },
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh renew");
    }
    return response.body.lock as ResourceLockRecord;
  }

  async resources(): Promise<ResourceList> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(`${this.httpUrl}/mesh/v1/resources`, { token: this.sessionToken });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh resources");
    }
    const body = response.body;
    return {
      resources: Array.isArray(body.resources) ? (body.resources as ResourceView[]) : [],
      counts: isRecord(body.counts)
        ? {
          resources: Number(body.counts.resources ?? 0),
          locks_active: Number(body.counts.locks_active ?? 0),
          conflicts_open: Number(body.counts.conflicts_open ?? 0),
        }
        : { resources: 0, locks_active: 0, conflicts_open: 0 },
      cursor: String(body.cursor ?? this.cursorValue),
    };
  }

  async workspace(): Promise<WorkspaceView> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(`${this.httpUrl}/mesh/v1/workspace`, { token: this.sessionToken });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh workspace");
    }
    const body = response.body;
    return {
      agent_id: String(body.agent_id ?? this.agentId),
      workspace: isRecord(body.workspace) ? (body.workspace as unknown as WorkspaceView["workspace"]) : null,
      shared_path: String(body.shared_path ?? ""),
      entries: Array.isArray(body.entries) ? (body.entries as WorkspaceView["entries"]) : [],
      shared_entries: Array.isArray(body.shared_entries) ? (body.shared_entries as WorkspaceView["entries"]) : [],
      cursor: String(body.cursor ?? this.cursorValue),
    };
  }

  /** Operator-only: all conflict records, including open ones. */
  async conflicts(): Promise<ConflictRecord[]> {
    const body = await this.operatorCall("GET", "/mesh/v1/conflicts");
    return Array.isArray(body.conflicts) ? (body.conflicts as ConflictRecord[]) : [];
  }

  /** Operator-only: resolve one conflict (`deny | revoke_holder | queue`). */
  async resolveConflict(
    conflictId: string,
    resolution: "deny" | "revoke_holder" | "queue",
    note?: string,
  ): Promise<ConflictRecord> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/conflicts/${encodeURIComponent(conflictId)}/resolve`,
      { resolution, note },
    );
    return body.conflict as ConflictRecord;
  }

  /** Operator-only: revoke every live lease on a resource. */
  async forceUnlock(resourceId: string, reason?: string): Promise<ResourceLockRecord[]> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/resources/${encodeURIComponent(resourceId)}/force-unlock`,
      { reason },
    );
    return Array.isArray(body.revoked) ? (body.revoked as ResourceLockRecord[]) : [];
  }

  /** Operator-only: change an agent's trust level (never self-service). */
  async setTrust(agentId: string, trustLevel: "RESTRICTED" | "VERIFIED" | "TRUSTED"): Promise<{
    agent_id: string;
    trust_level: string;
    previous_trust_level: string;
  }> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/agents/${encodeURIComponent(agentId)}/trust`,
      { trust_level: trustLevel },
    );
    return body as { agent_id: string; trust_level: string; previous_trust_level: string };
  }

  /** Send one managed transfer from this agent's workspace to one recipient. */
  async transferSend(options: {
    recipients?: string[];
    recipient?: string;
    path: string;
    name?: string;
  }): Promise<TransferRecord[]> {
    if (this.closed) throw new Error("mesh client is closed");
    const recipients = options.recipients ?? (options.recipient ? [options.recipient] : []);
    const response = await requestJson(`${this.httpUrl}/mesh/v1/transfers`, {
      method: "POST",
      token: this.sessionToken,
      body: { recipients, path: options.path, name: options.name },
    });
    if (response.status !== 201 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh transfer send");
    }
    return Array.isArray(response.body.transfers) ? (response.body.transfers as TransferRecord[]) : [];
  }

  async transferList(options: { box?: "inbox" | "sent" } = {}): Promise<TransferList> {
    if (this.closed) throw new Error("mesh client is closed");
    const params = new URLSearchParams({ box: options.box ?? "inbox" });
    const response = await requestJson(`${this.httpUrl}/mesh/v1/transfers?${params.toString()}`, {
      token: this.sessionToken,
    });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh transfer list");
    }
    return {
      box: response.body.box === "sent" ? "sent" : "inbox",
      transfers: Array.isArray(response.body.transfers)
        ? (response.body.transfers as TransferRecord[])
        : [],
      cursor: String(response.body.cursor ?? this.cursorValue),
    };
  }

  async acceptTransfer(transferId: string): Promise<TransferRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/transfers/${encodeURIComponent(transferId)}/accept`,
      { method: "POST", token: this.sessionToken, body: {} },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh transfer accept");
    }
    return response.body.transfer as TransferRecord;
  }

  // --- phase 4: tasks, handoff, decisions, councils -------------------------

  /** Operator-only: create a task (optionally with dependencies and an assignee). */
  async createTask(input: {
    title: string;
    description?: string;
    projectId?: string;
    taskId?: string;
    priority?: Priority;
    dependencies?: string[];
    requiredCapabilities?: string[];
    resources?: string[];
    assignTo?: string;
  }): Promise<TaskRecord> {
    const body = await this.operatorCall("POST", "/mesh/v1/tasks", {
      title: input.title,
      description: input.description,
      project_id: input.projectId,
      task_id: input.taskId,
      priority: input.priority,
      dependencies: input.dependencies,
      required_capabilities: input.requiredCapabilities,
      resources: input.resources,
      assign_to: input.assignTo,
    });
    return body.task as TaskRecord;
  }

  async listTasks(filter: {
    status?: string;
    assignedAgent?: string;
    projectId?: string;
    dependency?: string;
  } = {}): Promise<TaskRecord[]> {
    if (this.closed) throw new Error("mesh client is closed");
    const params = new URLSearchParams();
    if (filter.status !== undefined) params.set("status", filter.status);
    if (filter.assignedAgent !== undefined) params.set("assigned_agent", filter.assignedAgent);
    if (filter.projectId !== undefined) params.set("project_id", filter.projectId);
    if (filter.dependency !== undefined) params.set("dependency", filter.dependency);
    const suffix = params.toString().length > 0 ? `?${params.toString()}` : "";
    const response = await requestJson(`${this.httpUrl}/mesh/v1/tasks${suffix}`, {
      token: this.sessionToken,
    });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh task list");
    }
    return Array.isArray(response.body.tasks) ? (response.body.tasks as TaskRecord[]) : [];
  }

  async getTask(taskId: string): Promise<{ task: TaskRecord; handoff: HandoffRecord | null; handoffs: HandoffRecord[] }> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/tasks/${encodeURIComponent(taskId)}`,
      { token: this.sessionToken },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh task get");
    }
    return {
      task: response.body.task as TaskRecord,
      handoff: isRecord(response.body.handoff) ? (response.body.handoff as unknown as HandoffRecord) : null,
      handoffs: Array.isArray(response.body.handoffs) ? (response.body.handoffs as HandoffRecord[]) : [],
    };
  }

  /** Operator-only: assign (or, with `reassign`, replace) the owner. */
  async assignTask(taskId: string, agentId: string, options: { reassign?: boolean } = {}): Promise<TaskRecord> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/tasks/${encodeURIComponent(taskId)}/assign`,
      { agent_id: agentId, reassign: options.reassign === true },
    );
    return body.task as TaskRecord;
  }

  /** Agent claim on an unassigned, ready task (the second claim is refused). */
  async claimTask(taskId: string): Promise<TaskRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/tasks/${encodeURIComponent(taskId)}/claim`,
      { method: "POST", token: this.sessionToken, body: {} },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh task claim");
    }
    return response.body.task as TaskRecord;
  }

  /** Owner-only status move; completion requires IN_PROGRESS plus a result. */
  async setTaskStatus(
    taskId: string,
    status: TaskStatus,
    options: {
      result?: { summary: string; detail?: string } | string;
      artifacts?: Array<{ kind: string; locator: string; sha256?: string }>;
      reason?: string;
    } = {},
  ): Promise<TaskRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/tasks/${encodeURIComponent(taskId)}/status`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { status, result: options.result, artifacts: options.artifacts, reason: options.reason },
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh task status");
    }
    return response.body.task as TaskRecord;
  }

  async offerHandoff(
    taskId: string,
    toAgentId: string,
    packet: HandoffPacket,
    reason?: string,
  ): Promise<HandoffRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/tasks/${encodeURIComponent(taskId)}/handoff`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { to: toAgentId, packet, reason },
      },
    );
    if (response.status !== 201 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh task handoff");
    }
    return response.body.handoff as HandoffRecord;
  }

  async acceptHandoff(taskId: string, handoffId?: string): Promise<{ task: TaskRecord; handoff: HandoffRecord }> {
    return this.respondHandoff(taskId, "accept-handoff", { handoffId });
  }

  async declineHandoff(
    taskId: string,
    options: { handoffId?: string; reason?: string } = {},
  ): Promise<{ task: TaskRecord; handoff: HandoffRecord }> {
    return this.respondHandoff(taskId, "decline-handoff", options);
  }

  private async respondHandoff(
    taskId: string,
    action: "accept-handoff" | "decline-handoff",
    options: { handoffId?: string; reason?: string } = {},
  ): Promise<{ task: TaskRecord; handoff: HandoffRecord }> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/tasks/${encodeURIComponent(taskId)}/${action}`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { handoff_id: options.handoffId, reason: options.reason },
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, `mesh ${action}`);
    }
    return {
      task: response.body.task as TaskRecord,
      handoff: response.body.handoff as HandoffRecord,
    };
  }

  /** Operator-only: cancel a non-terminal task. */
  async cancelTask(taskId: string, reason?: string): Promise<TaskRecord> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/tasks/${encodeURIComponent(taskId)}/cancel`,
      { reason },
    );
    return body.task as TaskRecord;
  }

  /** Operator-only: add a dependency edge (a cycle is refused). */
  async addTaskDependency(taskId: string, dependsOnTaskId: string): Promise<TaskRecord> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/tasks/${encodeURIComponent(taskId)}/dependencies`,
      { depends_on_task_id: dependsOnTaskId },
    );
    return body.task as TaskRecord;
  }

  /** Council member: propose an append-only, versioned decision. */
  async proposeDecision(input: {
    title: string;
    statement: string;
    alternatives: Array<{ option_id?: string; description: string; tradeoffs?: string }>;
    councilId?: string;
    owner?: string;
    taskId?: string;
    proposal?: string;
  }): Promise<DecisionVersionRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(`${this.httpUrl}/mesh/v1/decisions`, {
      method: "POST",
      token: this.sessionToken,
      body: {
        title: input.title,
        statement: input.statement,
        proposal: input.proposal,
        alternatives: input.alternatives,
        council_id: input.councilId,
        owner: input.owner,
        task_id: input.taskId,
      },
    });
    if (response.status !== 201 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh decision propose");
    }
    return response.body.decision as DecisionVersionRecord;
  }

  async listDecisions(): Promise<DecisionVersionRecord[]> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(`${this.httpUrl}/mesh/v1/decisions`, {
      token: this.sessionToken,
    });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh decision list");
    }
    return Array.isArray(response.body.decisions)
      ? (response.body.decisions as DecisionVersionRecord[])
      : [];
  }

  async getDecision(decisionId: string): Promise<{
    decision: DecisionVersionRecord;
    history: DecisionVersionRecord[];
  }> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/decisions/${encodeURIComponent(decisionId)}`,
      { token: this.sessionToken },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh decision get");
    }
    return {
      decision: response.body.decision as DecisionVersionRecord,
      history: Array.isArray(response.body.history)
        ? (response.body.history as DecisionVersionRecord[])
        : [],
    };
  }

  /** One vote per member per version; a duplicate is refused, not overwritten. */
  async voteDecision(
    decisionId: string,
    vote: "ACKNOWLEDGE" | "OBJECT",
    options: { statement?: string; version?: number } = {},
  ): Promise<DecisionVersionRecord> {
    const action = vote === "OBJECT" ? "object" : "vote";
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/decisions/${encodeURIComponent(decisionId)}/${action}`,
      {
        method: "POST",
        token: this.sessionToken,
        body: { vote, statement: options.statement, version: options.version },
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh decision vote");
    }
    return response.body.decision as DecisionVersionRecord;
  }

  async supersedeDecision(
    decisionId: string,
    input: {
      statement: string;
      title?: string;
      alternatives?: Array<{ option_id?: string; description: string; tradeoffs?: string }>;
      note?: string;
    },
  ): Promise<DecisionVersionRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/decisions/${encodeURIComponent(decisionId)}/supersede`,
      {
        method: "POST",
        token: this.sessionToken,
        body: input,
      },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh decision supersede");
    }
    return response.body.decision as DecisionVersionRecord;
  }

  /** Operator-only: create a Council with fixed membership and threshold. */
  async createCouncil(input: {
    name: string;
    members: string[];
    threshold?: "MAJORITY" | "UNANIMOUS";
    quorum?: number;
  }): Promise<CouncilRecord> {
    const body = await this.operatorCall("POST", "/mesh/v1/councils", {
      name: input.name,
      members: input.members,
      threshold: input.threshold,
      quorum: input.quorum,
    });
    return body.council as CouncilRecord;
  }

  async listCouncils(): Promise<CouncilRecord[]> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(`${this.httpUrl}/mesh/v1/councils`, {
      token: this.sessionToken,
    });
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh council list");
    }
    return Array.isArray(response.body.councils) ? (response.body.councils as CouncilRecord[]) : [];
  }

  async getCouncil(councilId: string): Promise<CouncilRecord> {
    if (this.closed) throw new Error("mesh client is closed");
    const response = await requestJson(
      `${this.httpUrl}/mesh/v1/councils/${encodeURIComponent(councilId)}`,
      { token: this.sessionToken },
    );
    if (response.status !== 200 || !isRecord(response.body)) {
      throw errorFromResponse(response, "mesh council get");
    }
    return response.body.council as CouncilRecord;
  }

  /** Operator-only: add or remove a Council member (no agent-facing route exists). */
  async councilMembership(
    councilId: string,
    action: "join" | "leave",
    agentId: string,
  ): Promise<CouncilRecord> {
    const body = await this.operatorCall(
      "POST",
      `/mesh/v1/councils/${encodeURIComponent(councilId)}/${action}`,
      { agent_id: agentId },
    );
    return body.council as CouncilRecord;
  }

  private async operatorCall(
    method: "GET" | "POST",
    pathname: string,
    body?: unknown,
  ): Promise<Record<string, unknown>> {
    const token = process.env.USB_MESH_OPERATOR_TOKEN ?? readOperatorToken(this.stateDir);
    if (!token) {
      throw new Error("operator token unavailable; run \"usb mesh init\" or set USB_MESH_OPERATOR_TOKEN");
    }
    const response = await requestJson(`${this.httpUrl}${pathname}`, { method, token, body });
    if (response.status < 200 || response.status >= 300 || !isRecord(response.body)) {
      throw errorFromResponse(response, `operator ${method} ${pathname}`);
    }
    return response.body;
  }

  onEvent(listener: (event: MeshEvent) => void): () => void {
    this.eventListeners.add(listener);
    return () => this.eventListeners.delete(listener);
  }

  onMessage(
    listener: (envelope: Envelope, meta: { log_seq: number; scope_seq: number; channel_kind: string }) => void,
  ): () => void {
    this.messageListeners.add(listener);
    return () => this.messageListeners.delete(listener);
  }

  waitForEvent(predicate: (event: MeshEvent) => boolean, timeoutMs = 5000): Promise<MeshEvent> {
    const promise = new Promise<MeshEvent>((resolve, reject) => {
      const timer = setTimeout(() => {
        const index = this.eventWaiters.findIndex((waiter) => waiter.timer === timer);
        if (index >= 0) this.eventWaiters.splice(index, 1);
        reject(new Error("mesh event timed out"));
      }, timeoutMs);
      this.eventWaiters.push({ predicate, resolve, reject, timer });
    });
    promise.catch(() => undefined);
    return promise;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      this.socket.close(1000, "client_close");
    } catch {
      // Already closed.
    }
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 500);
      this.socket.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  private advanceCursor(cursor: string): void {
    this.cursorValue = maxCursor(this.cursorValue, cursor);
  }
}

function socketUrl(info: DaemonInfo): string {
  return `ws://${info.host}:${info.port}/mesh/v1/socket?workspace=${encodeURIComponent(info.workspace_id)}`;
}

async function register(
  info: DaemonInfo,
  identity: AgentIdentity,
  displayName: string,
): Promise<Welcome> {
  const proof = createRegistrationProof(identity, displayName);
  const registration = await requestJson(`${daemonBaseUrl(info)}/mesh/v1/agents/register`, {
    method: "POST",
    body: proof,
  });
  if (registration.status !== 201 || !isRecord(registration.body)) {
    throw new Error(`mesh registration failed (${registration.status}): ${registration.text}`);
  }
  const welcome = registration.body as unknown as Welcome;
  if (welcome.schema !== WELCOME_SCHEMA) {
    throw new Error(`unexpected registration response schema ${String(welcome.schema)}`);
  }
  return welcome;
}

export interface OperatorOptions {
  stateDir?: string;
  stateRoot?: string;
  workspaceId?: string;
  operatorToken?: string;
}

export function resolveOperatorContext(options: OperatorOptions = {}): {
  stateDir: string;
  info: DaemonInfo;
  operatorToken: string;
} {
  const stateDir = options.stateDir
    ?? resolveStateDir({ stateRoot: options.stateRoot, workspaceId: options.workspaceId });
  const info = readDaemonInfo(stateDir);
  if (!info) throw new MeshOfflineError(`no live USB mesh daemon for ${stateDir}`);
  const operatorToken = options.operatorToken ?? process.env.USB_MESH_OPERATOR_TOKEN ?? readOperatorToken(stateDir);
  if (!operatorToken) throw new Error("operator token unavailable; run \"usb mesh init\" or set USB_MESH_OPERATOR_TOKEN");
  return { stateDir, info, operatorToken };
}

export async function operatorJson<T = unknown>(
  options: OperatorOptions,
  method: "GET" | "POST",
  pathname: string,
  body?: unknown,
): Promise<T> {
  const { info, operatorToken } = resolveOperatorContext(options);
  const response = await requestJson(`${daemonBaseUrl(info)}${pathname}`, {
    method,
    body,
    token: operatorToken,
  });
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`operator request ${method} ${pathname} failed (${response.status}): ${response.text}`);
  }
  return response.body as T;
}

export async function verifyAuditOnDaemon(options: OperatorOptions): Promise<{ ok: boolean; entries: number }> {
  const status = await operatorJson<{ audit: { ok: boolean; entries: number } }>(options, "GET", "/mesh/v1/status");
  return status.audit;
}

export type { AuditRecord };
export { tokenFromAuthorizationHeader };
