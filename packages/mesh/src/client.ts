/**
 * `@peepsick/usb-mesh/client` — loopback HTTP + WebSocket client.
 *
 * Phase 1: registration with a signed proof, one WebSocket per client, presence
 * heartbeat and event subscription, and one-shot envelope send (stored, not
 * delivered). The client holds no delivery state and no operator authority; the
 * operator token is only read for explicit operator helpers used by the CLI.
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
import type { PresenceState } from "./protocol/enums.js";
import {
  MESH_PROTOCOL_VERSION,
  WELCOME_SCHEMA,
} from "./protocol/constants.js";
import { encodeCursor } from "./protocol/cursor.js";
import { isProcessAlive } from "./store/fsutil.js";
import { readOperatorToken, resolveStateDir } from "./store/workspace.js";
import type { MeshEvent } from "./store/types.js";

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
}

export interface HeartbeatResponse {
  state: PresenceState;
  lease_expires_at: string;
  ttl_s: number;
  cursor: string;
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

export class MeshClient {
  readonly identity: AgentIdentity;
  readonly welcome: Welcome;
  readonly sessionToken: string;
  readonly info: DaemonInfo;
  private readonly socket: WebSocket;
  private readonly eventListeners = new Set<(event: MeshEvent) => void>();
  private readonly eventWaiters: Array<{
    predicate: (event: MeshEvent) => boolean;
    resolve: (event: MeshEvent) => void;
    reject: (error: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];
  private readonly pending = new Map<string, Pending>();
  private heartbeatWaiter: ((value: HeartbeatResponse) => void) | null = null;
  private closed = false;
  private lastError: MeshErrorDetail | null = null;

  private constructor(info: DaemonInfo, welcome: Welcome, identity: AgentIdentity, socket: WebSocket) {
    this.info = info;
    this.welcome = welcome;
    this.identity = identity;
    this.sessionToken = welcome.session_token;
    this.socket = socket;
    this.attachSocket();
  }

  get agentId(): string {
    return this.welcome.agent_id;
  }

  get workspaceId(): string {
    return this.welcome.workspace_id;
  }

  get httpUrl(): string {
    return daemonBaseUrl(this.info);
  }

  static async connect(options: MeshClientOptions = {}): Promise<MeshClient> {
    const stateDir = options.stateDir
      ?? resolveStateDir({ stateRoot: options.stateRoot, workspaceId: options.workspaceId });
    const info = readDaemonInfo(stateDir);
    if (!info) throw new MeshOfflineError(`no live USB mesh daemon for ${stateDir}`);
    const identity = options.identity ?? generateIdentity();
    const proof = createRegistrationProof(identity, options.displayName ?? "simulated mesh client");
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

    const wsUrl = options.url
      ?? `ws://${info.host}:${info.port}/mesh/v1/socket?workspace=${encodeURIComponent(info.workspace_id)}`;
    const socket = new WebSocket(wsUrl, {
      headers: { authorization: `Bearer ${welcome.session_token}` },
    });
    const client = new MeshClient(info, welcome, identity, socket);
    await client.waitForOpen();
    await client.hello();
    return client;
  }

  private waitForOpen(): Promise<void> {
    return new Promise((resolve, reject) => {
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
  }

  private hello(): Promise<void> {
    return new Promise((resolve, reject) => {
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
        cursor: null,
      }));
    });
  }

  private attachSocket(): void {
    this.socket.on("message", (raw) => {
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
          for (const [key, pending] of this.pending) {
            this.pending.delete(key);
            pending.reject(new Error(`mesh error: ${JSON.stringify(this.lastError)}`));
          }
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
    this.socket.on("close", () => {
      this.closed = true;
      for (const [key, pending] of this.pending) {
        this.pending.delete(key);
        pending.reject(new Error("mesh websocket closed"));
      }
      for (const waiter of this.eventWaiters.splice(0)) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error("mesh websocket closed"));
      }
    });
  }

  /** Presence heartbeat over the real WebSocket transport. */
  async heartbeat(state: PresenceState = "ONLINE"): Promise<HeartbeatResponse> {
    if (this.closed) throw new Error("mesh client is closed");
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.heartbeatWaiter !== null) this.heartbeatWaiter = null;
        reject(new Error("mesh heartbeat timed out"));
      }, 5000);
      this.heartbeatWaiter = (value) => {
        clearTimeout(timer);
        resolve(value);
      };
      this.socket.send(JSON.stringify({ frame: "heartbeat", presence_state: state }));
    });
  }

  /** Send one signed envelope; phase 1 stores it and returns the receipt. */
  async send(envelope: Envelope): Promise<{ message_id: string; log_seq: number; cursor: string }> {
    if (this.closed) throw new Error("mesh client is closed");
    return new Promise((resolve, reject) => {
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
  }): Promise<{ message_id: string; log_seq: number; cursor: string }> {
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
    }), this.identity);
    return this.send(envelope);
  }

  /** Resume from an opaque cursor; returned events may overlap with prior ones. */
  async replay(cursor: string): Promise<void> {
    if (this.closed) throw new Error("mesh client is closed");
    this.socket.send(JSON.stringify({ frame: "resume", cursor }));
  }

  onEvent(listener: (event: MeshEvent) => void): () => void {
    this.eventListeners.add(listener);
    return () => this.eventListeners.delete(listener);
  }

  waitForEvent(predicate: (event: MeshEvent) => boolean, timeoutMs = 5000): Promise<MeshEvent> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const index = this.eventWaiters.findIndex((waiter) => waiter.timer === timer);
        if (index >= 0) this.eventWaiters.splice(index, 1);
        reject(new Error("mesh event timed out"));
      }, timeoutMs);
      this.eventWaiters.push({ predicate, resolve, reject, timer });
    });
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
