/**
 * The local mesh daemon (design-brief D1/D3/D8, architecture.md §5).
 *
 * One process per workspace. Binds 127.0.0.1 only (ephemeral port by default).
 * HTTP JSON for registration and one-shot reads, WebSocket for long-lived
 * transport clients, SSE is a later phase. The daemon owns presence, heartbeat
 * leases, event append/replay and the audit chain. Sessions are scoped agent
 * tokens; operator routes accept only the local operator token (D5). There is no
 * `child_process`, no repository execution and no non-loopback listener here.
 *
 * Phase 1 stores messages and verifies provenance but does not implement
 * delivery/ack/retry semantics; those are phase 2.
 */
import fs from "node:fs";
import http from "node:http";
import type { Socket } from "node:net";
import path from "node:path";
import WebSocket, { WebSocketServer } from "ws";
import { AuditChain } from "../audit/chain.js";
import { verifySignedAdapterManifest } from "../identity/manifest.js";
import type { Session } from "./sessions.js";
import { SessionManager } from "./sessions.js";
import { verifyEnvelopeProvenance, verifyRegistrationProof } from "../identity/signing.js";
import { publicKeyFromStored } from "../identity/signing.js";
import { tokenFromAuthorizationHeader, tokenMatches } from "../identity/session.js";
import {
  ACK_SCHEMA,
  CHANNELS_SCHEMA,
  CONFLICTS_SCHEMA,
  COUNCILS_SCHEMA,
  DAEMON_AGENT_ID,
  DAEMON_VERSION,
  DECISIONS_SCHEMA,
  ERROR_SCHEMA,
  HANDOFFS_SCHEMA,
  LIMITS,
  MESSAGES_SCHEMA,
  MESH_PROTOCOL_VERSION,
  OPERATOR_AGENT_ID,
  RESOURCES_SCHEMA,
  STATE_SCHEMA,
  STATUS_SCHEMA,
  TASKS_SCHEMA,
  TRANSFERS_SCHEMA,
  WELCOME_LIMITS,
  WELCOME_SCHEMA,
  WORKSPACE_SCHEMA,
} from "../protocol/constants.js";
import { canonicalByteLength } from "../protocol/canonical.js";
import { decodeCursor, encodeCursor } from "../protocol/cursor.js";
import type { Envelope } from "../protocol/envelope.js";
import { createEnvelope } from "../protocol/envelope.js";
import { MeshError } from "../protocol/errors.js";
import type { LockMode, PresenceState, Priority, TaskStatus, TrustLevel } from "../protocol/enums.js";
import { LOCK_MODES, TASK_STATUSES, TRUST_LEVELS } from "../protocol/enums.js";
import { isMessageType } from "../protocol/message-types.js";
import type { AckStatus, ChannelKind, RecipientClassification } from "../protocol/messages.js";
import {
  classifyRecipient,
  defaultExpiryIso,
  effectiveAckRequired,
  isAckStatus,
  scopeKeyFor,
} from "../protocol/messages.js";
import { validateEnvelope } from "../protocol/validate.js";
import { newChannelId, newMessageId, nowIso } from "../protocol/ids.js";
import { isPresenceState, PresenceTracker } from "./presence.js";
import { HeartbeatScheduler } from "./heartbeat.js";
import { RateLimiter } from "./rate-limit.js";
import { EventBus } from "./bus.js";
import {
  canAcknowledge,
  deliveryScheduler,
  isAwaitingAck,
  isInboxItem,
  isVisibleTo,
  nextAttemptAtIso,
  resolveDeliveryPolicy,
  retryDelayMs,
  type DeliveryPolicy,
} from "./delivery.js";
import {
  DaemonLockedError,
  openFileStore,
  type FileStore,
} from "../store/filestore.js";
import { acquireDaemonLock as acquireLockFile, releaseDaemonLock as releaseLockFile } from "../store/lock.js";
import { defaultStateRoot, fileBytes } from "../store/fsutil.js";
import { readOperatorToken, resolveStateDir } from "../store/workspace.js";
import type {
  ChannelRecord,
  ConflictRecord,
  DeadLetterRecord,
  MessageAckRecord,
  MessageRecord,
  MeshEvent,
  MeshState,
  TaskResult,
  TransferRecord,
} from "../store/types.js";
import { parseResourceId, parseResourceInput } from "../resources/resource-id.js";
import { ResourceConflictError, ResourceManager } from "../resources/manager.js";
import { normalizeLeaseMs } from "../resources/locks.js";
import { TaskRegistry } from "../tasks/registry.js";
import { DecisionRegistry } from "../decisions/registry.js";
import { CouncilRegistry } from "../decisions/council.js";
import { WorkspaceManager } from "../workspace/manager.js";
import { WorkspaceConfinementError } from "../workspace/confinement.js";
import {
  createTransferCopies,
  TRANSFER_MAX_RECIPIENTS,
} from "../workspace/transfer.js";

const LOOPBACK_HOST = "127.0.0.1";

/** Task sub-routes handled by one dispatcher (phase 4). */
type TaskActionName =
  | "assign"
  | "claim"
  | "status"
  | "handoff"
  | "accept-handoff"
  | "decline-handoff"
  | "cancel"
  | "dependencies";

export interface DaemonOptions {
  stateRoot?: string;
  stateDir?: string;
  workspaceId?: string;
  port?: number;
  /** Only `127.0.0.1` is accepted; anything else is a configuration error. */
  host?: string;
  heartbeatTtlMs?: number;
  heartbeatSweepMs?: number;
  idleAfterMs?: number;
  sessionTtlMs?: number;
  operatorToken?: string;
  daemonVersion?: string;
  /** Delivery policy: retry/backoff/dead-letter. Suites shrink it; defaults are protocol defaults. */
  delivery?: Partial<DeliveryPolicy>;
  /** Handoff offer TTL (protocol default 60 s; suites shrink it). */
  handoffTtlMs?: number;
  /** Caller-pinned publisher keys for signed adapter manifests (phase 6). */
  trustedPublishers?: Map<string, string>;
}

export interface DaemonAddress {
  host: string;
  port: number;
  family: string;
}

export interface DaemonStatus {
  schema: typeof STATUS_SCHEMA;
  protocol_version: string;
  daemon_version: string;
  workspace_id: string;
  pid: number;
  host: string;
  port: number;
  started_at: string;
  uptime_s: number;
  agents_online: number;
  sessions_active: number;
  events: number;
  messages_stored: number;
  workspaces: number;
  resources: number;
  locks_active: number;
  conflicts_open: number;
  transfers: number;
  tasks: number;
  tasks_open: number;
  decisions: number;
  councils: number;
  cursor: string;
  store: {
    schema_version: number;
    bytes: number;
    log_seq: number;
    tail_truncated: boolean;
  };
  audit: { ok: boolean; entries: number; last_hash: string };
}

export interface DaemonHandle {
  readonly store: FileStore;
  readonly audit: AuditChain;
  readonly workspaceId: string;
  readonly host: string;
  readonly port: number;
  readonly httpUrl: string;
  readonly wsUrl: string;
  state(): MeshState;
  status(): DaemonStatus;
  address(): DaemonAddress;
  stop(): Promise<void>;
}

interface ConnectionState {
  ws: WebSocket;
  session: Session;
  hello: boolean;
  cursor: string;
  /** Explicit event subscriptions; empty means "all events" (phase 1/2 behaviour). */
  subscriptions: Set<string>;
}

interface IngestResult {
  deduped: boolean;
  messageId: string | null;
  logSeq: number | null;
  scopeSeq: number | null;
  channelKind: ChannelKind | null;
  deliveryStatus: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === "function") timer.unref();
  });
}

export class MeshDaemon implements DaemonHandle {
  readonly store: FileStore;
  readonly audit: AuditChain;
  readonly workspaceId: string;
  readonly host: string;
  private boundPort = 0;

  private readonly options: Required<Pick<DaemonOptions, "heartbeatTtlMs" | "heartbeatSweepMs" | "idleAfterMs" | "sessionTtlMs">> & DaemonOptions;
  private readonly daemonVersion: string;
  private readonly startedAtMs: number;
  private readonly stateDir: string;
  private readonly operatorTokenHash: string;
  private readonly bus: EventBus;
  private readonly tracker: PresenceTracker;
  private readonly sessions = new SessionManager();
  private readonly workspaces: WorkspaceManager;
  private readonly resources: ResourceManager;
  private readonly tasks: TaskRegistry;
  private readonly decisions: DecisionRegistry;
  private readonly councils: CouncilRegistry;
  private readonly connections = new Map<WebSocket, ConnectionState>();
  private readonly messageLimiter = new RateLimiter(LIMITS.messages_per_second, 1000);
  private readonly broadcastLimiter = new RateLimiter(LIMITS.broadcast_per_minute, 60_000);
  private readonly registrationLimiter = new RateLimiter(LIMITS.registration_per_minute, 60_000);
  private readonly operatorLimiter = new RateLimiter(60, 60_000);
  private readonly nonceSeen = new Map<string, number>();
  private readonly deliveryPolicy: DeliveryPolicy;
  private readonly trustedPublishers: Map<string, string>;
  private readonly server: http.Server;
  private readonly wss: WebSocketServer;
  private readonly unsubscribeBus: () => void;
  private readonly sweepScheduler: HeartbeatScheduler;
  private readonly deliverySweepScheduler: HeartbeatScheduler;
  private readonly lockScheduler: HeartbeatScheduler;
  private stopped = false;
  private stopPromise: Promise<void> | null = null;

  private constructor(
    options: DaemonOptions,
    store: FileStore,
    audit: AuditChain,
    operatorTokenHash: string,
  ) {
    this.options = {
      ...options,
      heartbeatTtlMs: options.heartbeatTtlMs ?? 45_000,
      heartbeatSweepMs: options.heartbeatSweepMs ?? 5_000,
      idleAfterMs: options.idleAfterMs ?? 60_000,
      sessionTtlMs: options.sessionTtlMs ?? 15 * 60_000,
    };
    this.store = store;
    this.audit = audit;
    this.workspaceId = store.workspaceId;
    this.host = LOOPBACK_HOST;
    this.daemonVersion = options.daemonVersion ?? DAEMON_VERSION;
    this.startedAtMs = Date.now();
    this.stateDir = store.stateDir;
    this.operatorTokenHash = operatorTokenHash;
    this.trustedPublishers = options.trustedPublishers ?? new Map();
    this.deliveryPolicy = resolveDeliveryPolicy(options.delivery);
    this.bus = new EventBus(store);
    this.tracker = new PresenceTracker(store.state(), this.startedAtMs, this.options.heartbeatTtlMs);
    this.workspaces = new WorkspaceManager(store.stateDir);
    this.workspaces.ensureSharedWorkspace();
    // A workspace with a coordination authority designation reserves the
    // federated WRITE/EXCLUSIVE namespace for that authority. Local-only
    // acquire must not be able to bypass a cross-node grant; READ/SHARED
    // local locking and the entire local-first mode without a designation are
    // unchanged.
    const federationRoot = options.stateRoot
      ? path.resolve(options.stateRoot)
      : path.dirname(this.stateDir);
    let coordinationDesignated = false;
    try {
      const coordinationDir = path.join(federationRoot, "federation", "coordination");
      const authorityFile = path.join(coordinationDir, "authority.json");
      const latchFile = path.join(coordinationDir, "authority.latch");
      // The latch is written when the designation is installed and survives
      // accidental/attacker deletion of authority.json. It keeps local WRITE
      // reserved until the operator explicitly clears the coordination
      // designation (authority clear removes both files).
      if (fs.existsSync(latchFile)) {
        try {
          const latch = JSON.parse(fs.readFileSync(latchFile, "utf8")) as { workspace_id?: unknown };
          coordinationDesignated = latch?.workspace_id === undefined || latch.workspace_id === this.workspaceId;
        } catch {
          coordinationDesignated = true;
        }
      }
      if (!coordinationDesignated && fs.existsSync(authorityFile)) {
        // A corrupt local designation fails closed (local WRITE reserved); a
        // valid designation for another workspace does not affect this one.
        try {
          const parsed = JSON.parse(fs.readFileSync(authorityFile, "utf8")) as { workspace_id?: unknown };
          coordinationDesignated = parsed?.workspace_id === undefined || parsed.workspace_id === this.workspaceId;
        } catch {
          coordinationDesignated = true;
        }
      }
    } catch {
      coordinationDesignated = false;
    }
    this.resources = new ResourceManager({
      state: () => this.store.state(),
      append: (input) => this.bus.append(input),
      audit: (input) => this.audit.append(input),
      workspace: this.workspaces,
      emitConflict: (conflict) => this.emitConflictMessage(conflict),
      ...(coordinationDesignated
        ? {
          coordinationGuard: (input: { resourceId: string; mode: LockMode; agentId: string }) => {
            if (input.mode === "WRITE" || input.mode === "EXCLUSIVE") {
              return {
                allowed: false,
                detail: "federation_lock_authority_required",
              };
            }
            return { allowed: true };
          },
        }
        : {}),
    });
    this.tasks = new TaskRegistry({
      state: () => this.store.state(),
      append: (input) => this.bus.append(input),
      audit: (input) => this.audit.append(input),
      handoffTtlMs: options.handoffTtlMs,
    });
    this.councils = new CouncilRegistry({
      state: () => this.store.state(),
      append: (input) => this.bus.append(input),
      audit: (input) => this.audit.append(input),
    });
    this.decisions = new DecisionRegistry({
      state: () => this.store.state(),
      append: (input) => this.bus.append(input),
      audit: (input) => this.audit.append(input),
    });
    this.unsubscribeBus = this.bus.subscribe((event) => this.broadcast(event));
    this.server = http.createServer((request, response) => {
      void this.handleHttp(request, response);
    });
    this.wss = new WebSocketServer({ noServer: true, clientTracking: false });
    this.server.on("upgrade", (request, socket, head) => {
      this.handleUpgrade(request, socket as Socket, head);
    });
    this.sweepScheduler = new HeartbeatScheduler(this.options.heartbeatSweepMs, () => this.sweep());
    this.deliverySweepScheduler = deliveryScheduler(this.deliveryPolicy, () => this.sweepDelivery());
    this.lockScheduler = new HeartbeatScheduler(10_000, () => this.store.refreshDaemonLock());
  }

  static async start(options: DaemonOptions = {}): Promise<MeshDaemon> {
    if (options.host !== undefined && options.host !== LOOPBACK_HOST) {
      throw new Error(`the mesh daemon binds ${LOOPBACK_HOST} only; refusing host ${options.host}`);
    }
    const stateDir = resolveDaemonStateDir(options);
    if (!fs.existsSync(path.join(stateDir, "store.json"))) {
      throw new Error(`no USB mesh store at ${stateDir}; run "usb mesh init" first`);
    }

    // Lock before opening the store: a second daemon must not read (and possibly
    // torn-tail-truncate) a log another process is appending to.
    let lock: { lockPath: string; reclaimed: boolean };
    try {
      lock = acquireLockFile(stateDir, {
        daemon_version: options.daemonVersion ?? DAEMON_VERSION,
        workspace_id: options.workspaceId,
      });
    } catch (error) {
      if (error instanceof DaemonLockedError) throw error;
      throw error;
    }

    let store: FileStore;
    try {
      store = openFileStore({ stateDir, workspaceId: options.workspaceId });
    } catch (error) {
      releaseLockFile(lock.lockPath);
      throw error;
    }
    let audit: AuditChain;
    try {
      audit = new AuditChain({ file: path.join(stateDir, "audit.jsonl") });
    } catch (error) {
      store.close();
      releaseLockFile(lock.lockPath);
      throw error;
    }
    store.adoptDaemonLock(lock.lockPath);

    const operatorToken = options.operatorToken
      ?? process.env.USB_MESH_OPERATOR_TOKEN
      ?? readOperatorToken(stateDir);
    if (!operatorToken) {
      store.close();
      audit.close();
      store.releaseDaemonLock();
      throw new Error(`no operator token for ${stateDir}; run "usb mesh init" or set USB_MESH_OPERATOR_TOKEN`);
    }
    if (!tokenMatches(operatorToken, store.storeFile.operator_token_hash)) {
      store.close();
      audit.close();
      store.releaseDaemonLock();
      throw new Error("operator token does not match the stored hash");
    }

    const reclaimed = lock.reclaimed;

    const daemon = new MeshDaemon(options, store, audit, store.storeFile.operator_token_hash);
    try {
      const bound = await daemon.bind(options.port ?? 0);
      daemon.boundPort = bound.port;
      daemon.writeDaemonInfo();
      daemon.bus.append({
        type: "daemon.started",
        actor: DAEMON_AGENT_ID,
        payload: {
          pid: process.pid,
          port: daemon.port,
          host: daemon.host,
          protocol_version: MESH_PROTOCOL_VERSION,
          daemon_version: daemon.daemonVersion,
        },
      });
      audit.append({
        actor: DAEMON_AGENT_ID,
        action: "daemon.started",
        entity_type: "daemon",
        entity_id: daemon.workspaceId,
        detail: { pid: process.pid, port: daemon.port, host: daemon.host },
      });
      if (store.tailTruncated) {
        audit.append({
          actor: DAEMON_AGENT_ID,
          action: "store.tail_truncated",
          entity_type: "store",
          entity_id: daemon.workspaceId,
          detail: {
            truncated_bytes: store.tailTruncated.truncated_bytes,
            at_seq: store.tailTruncated.at_seq,
          },
        });
      }
      if (reclaimed) {
        audit.append({
          actor: DAEMON_AGENT_ID,
          action: "daemon.lock_reclaimed",
          entity_type: "daemon",
          entity_id: daemon.workspaceId,
          detail: { pid: process.pid },
        });
      }
      daemon.closeStaleSessions();
      daemon.sweepScheduler.start();
      daemon.deliverySweepScheduler.start();
      daemon.lockScheduler.start();
      return daemon;
    } catch (error) {
      await daemon.stop().catch(() => undefined);
      throw error;
    }
  }

  // --- public surface -------------------------------------------------------

  get port(): number {
    return this.boundPort;
  }

  get httpUrl(): string {
    return `http://${this.host}:${this.port}`;
  }

  get wsUrl(): string {
    return `ws://${this.host}:${this.port}/mesh/v1/socket?workspace=${this.workspaceId}`;
  }

  state(): MeshState {
    return this.store.state();
  }

  address(): DaemonAddress {
    const address = this.server.address();
    if (address === null || typeof address === "string") {
      return { host: this.host, port: this.port, family: "IPv4" };
    }
    return { host: address.address, port: address.port, family: address.family };
  }

  status(): DaemonStatus {
    const state = this.store.state();
    const now = Date.now();
    const agentsOnline = Object.values(state.agents).filter((agent) =>
      agent.presence_state !== "DISCONNECTED"
      && agent.presence_state !== "STOPPED"
      && agent.presence_state !== "ERROR").length;
    const audit = this.audit.verify();
    return {
      schema: STATUS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      daemon_version: this.daemonVersion,
      workspace_id: this.workspaceId,
      pid: process.pid,
      host: this.host,
      port: this.port,
      started_at: nowIso(this.startedAtMs),
      uptime_s: Math.max(0, Math.round((now - this.startedAtMs) / 1000)),
      agents_online: agentsOnline,
      sessions_active: this.sessions.activeCount(),
      events: this.store.lastSeq(),
      messages_stored: state.counts.messages,
      workspaces: state.counts.workspaces,
      resources: state.counts.resources,
      locks_active: state.counts.locks_active,
      conflicts_open: state.counts.conflicts_open,
      transfers: state.counts.transfers,
      tasks: state.counts.tasks,
      tasks_open: state.counts.tasks_open,
      decisions: state.counts.decisions,
      councils: state.counts.councils,
      cursor: state.cursor,
      store: {
        schema_version: 1,
        bytes: fileBytes(this.store.eventsPath),
        log_seq: this.store.lastSeq(),
        tail_truncated: this.store.tailTruncated !== null,
      },
      audit: { ok: audit.ok, entries: audit.entries, last_hash: audit.last_hash },
    };
  }

  async stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise;
    this.stopPromise = this.doStop();
    return this.stopPromise;
  }

  // --- lifecycle ------------------------------------------------------------

  /** Bind the HTTP listener on the configured port (called from create()). */
  async bind(port: number): Promise<{ port: number; address: string }> {
    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error) => reject(error);
      this.server.once("error", onError);
      this.server.listen(port, this.host, () => {
        this.server.off("error", onError);
        resolve();
      });
    });
    const address = this.server.address();
    if (address === null || typeof address === "string") {
      throw new Error("daemon did not bind a TCP address");
    }
    if (address.address !== LOOPBACK_HOST) {
      await this.stop();
      throw new Error(`daemon bound ${address.address}, expected ${LOOPBACK_HOST}`);
    }
    this.boundPort = address.port;
    return { port: address.port, address: address.address };
  }

  private writeDaemonInfo(): void {
    const file = path.join(this.stateDir, "daemon.json");
    const body = {
      schema: "usb-mesh-daemon/v1",
      pid: process.pid,
      host: this.host,
      port: this.port,
      protocol_version: MESH_PROTOCOL_VERSION,
      daemon_version: this.daemonVersion,
      workspace_id: this.workspaceId,
      started_at: nowIso(this.startedAtMs),
      token_hash: this.operatorTokenHash,
    };
    const tmp = `${file}.tmp`;
    const fd = fs.openSync(tmp, "w", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify(body, null, 2)}\n`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, file);
    try {
      fs.chmodSync(file, 0o600);
    } catch {
      // Windows: best effort.
    }
  }

  private closeStaleSessions(): void {
    const state = this.store.state();
    const now = Date.now();
    for (const session of Object.values(state.sessions)) {
      if (session.closed_at !== null) continue;
      this.bus.append({
        type: "session.closed",
        actor: DAEMON_AGENT_ID,
        entity_id: session.session_id,
        payload: {
          session_id: session.session_id,
          agent_id: session.agent_id,
          closed_at: nowIso(now),
          close_reason: "daemon_restart",
        },
      });
      this.audit.append({
        actor: DAEMON_AGENT_ID,
        action: "session.closed",
        entity_type: "session",
        entity_id: session.session_id,
        detail: { reason: "daemon_restart" },
      });
    }
  }

  private async doStop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    this.sweepScheduler.stop();
    this.deliverySweepScheduler.stop();
    this.lockScheduler.stop();
    this.unsubscribeBus();

    try {
      this.bus.append({
        type: "daemon.stopping",
        actor: DAEMON_AGENT_ID,
        payload: { pid: process.pid },
      });
      this.audit.append({
        actor: DAEMON_AGENT_ID,
        action: "daemon.stopping",
        entity_type: "daemon",
        entity_id: this.workspaceId,
        detail: { pid: process.pid },
      });
    } catch {
      // Shutdown must still release resources if the store is already failing.
    }
    try {
      this.store.writeSnapshot();
    } catch {
      // The log is already durable; a snapshot is derived state.
    }

    for (const connection of this.connections.values()) {
      try {
        connection.ws.send(JSON.stringify({ frame: "bye", reason: "daemon_stopping" }));
      } catch {
        // Ignore a socket that is already gone.
      }
      try {
        connection.ws.close(1001, "daemon_stopping");
      } catch {
        // Ignore.
      }
    }
    for (const socket of this.connections.keys()) {
      try {
        socket.terminate();
      } catch {
        // Ignore.
      }
    }
    this.connections.clear();
    await new Promise<void>((resolve) => {
      this.wss.close(() => resolve());
      void delay(250).then(resolve);
    });

    await Promise.race([
      new Promise<void>((resolve) => {
        this.server.close(() => resolve());
        const withHooks = this.server as http.Server & { closeAllConnections?: () => void };
        withHooks.closeAllConnections?.();
      }),
      delay(2000),
    ]);

    try {
      fs.unlinkSync(path.join(this.stateDir, "daemon.json"));
    } catch {
      // Already gone.
    }
    this.store.releaseDaemonLock();
    try {
      this.audit.close();
    } finally {
      this.store.close();
    }
  }

  // --- HTTP ----------------------------------------------------------------

  private async handleHttp(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    try {
      const url = new URL(request.url ?? "/", `http://${this.host}:${this.port}`);
      const pathname = url.pathname;
      const method = request.method ?? "GET";

      // 127.0.0.1 alone is not a trust boundary: a page on evil.example can be
      // rebound to loopback and then look same-origin. Require the Host the
      // daemon was reached on to be one of its own loopback authorities.
      this.validateHostAndOrigin(request);

      if (method === "GET" && pathname === "/healthz") {
        this.sendJson(response, 200, {
          ok: true,
          protocol_version: MESH_PROTOCOL_VERSION,
          daemon_version: this.daemonVersion,
          store_schema_version: 1,
        });
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/agents/register") {
        await this.handleRegister(request, response);
        return;
      }

      const heartbeat = /^\/mesh\/v1\/agents\/([^/]+)\/heartbeat$/.exec(pathname);
      if (method === "POST" && heartbeat) {
        await this.handleHeartbeatHttp(decodeURIComponent(heartbeat[1]), request, response);
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/messages") {
        await this.handleSendHttp(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/messages") {
        this.handleReadMessages(url, request, response);
        return;
      }

      const ackRoute = /^\/mesh\/v1\/messages\/([^/]+)\/ack$/.exec(pathname);
      if (method === "POST" && ackRoute) {
        await this.handleAckHttp(decodeURIComponent(ackRoute[1]), request, response);
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/channels") {
        await this.handleCreateChannel(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/channels") {
        this.handleListChannels(request, response);
        return;
      }

      // --- phase 3: workspace, resources, conflicts, transfers ------------
      const trustRoute = /^\/mesh\/v1\/agents\/([^/]+)\/trust$/.exec(pathname);
      if (method === "POST" && trustRoute) {
        await this.handleTrust(decodeURIComponent(trustRoute[1]), request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/workspace") {
        this.handleGetWorkspace(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/workspaces") {
        this.handleListWorkspaces(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/resources") {
        this.handleListResources(request, response);
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/resources/request") {
        await this.handleResourceRequest(request, response);
        return;
      }

      const resourceAction = /^\/mesh\/v1\/resources\/([^/]+)\/(renew|release|force-unlock)$/.exec(pathname);
      if (method === "POST" && resourceAction) {
        await this.handleResourceAction(
          decodeURIComponent(resourceAction[1]),
          resourceAction[2] as "renew" | "release" | "force-unlock",
          request,
          response,
        );
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/conflicts") {
        this.requireOperator(request);
        const conflicts = this.resources.listConflicts();
        this.sendJson(response, 200, {
          schema: CONFLICTS_SCHEMA,
          protocol_version: MESH_PROTOCOL_VERSION,
          conflicts,
          cursor: this.store.state().cursor,
        });
        return;
      }

      const conflictResolve = /^\/mesh\/v1\/conflicts\/([^/]+)\/resolve$/.exec(pathname);
      if (method === "POST" && conflictResolve) {
        await this.handleResolveConflict(decodeURIComponent(conflictResolve[1]), request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/transfers") {
        this.handleListTransfers(url, request, response);
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/transfers") {
        await this.handleCreateTransfer(request, response);
        return;
      }

      const transferAccept = /^\/mesh\/v1\/transfers\/([^/]+)\/accept$/.exec(pathname);
      if (method === "POST" && transferAccept) {
        await this.handleAcceptTransfer(decodeURIComponent(transferAccept[1]), request, response);
        return;
      }

      // --- phase 4: tasks, handoffs, decisions, councils --------------------
      if (method === "POST" && pathname === "/mesh/v1/tasks") {
        await this.handleTaskCreate(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/tasks") {
        this.handleListTasks(url, request, response);
        return;
      }

      const taskRead = /^\/mesh\/v1\/tasks\/([^/]+)$/.exec(pathname);
      if (method === "GET" && taskRead) {
        this.handleGetTask(decodeURIComponent(taskRead[1]), request, response);
        return;
      }

      const taskAction = /^\/mesh\/v1\/tasks\/([^/]+)\/(assign|claim|status|handoff|accept-handoff|decline-handoff|cancel|dependencies)$/.exec(pathname);
      if (method === "POST" && taskAction) {
        await this.handleTaskAction(
          decodeURIComponent(taskAction[1]),
          taskAction[2] as TaskActionName,
          request,
          response,
        );
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/decisions") {
        await this.handleDecisionPropose(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/decisions") {
        this.handleListDecisions(request, response);
        return;
      }

      const decisionRead = /^\/mesh\/v1\/decisions\/([^/]+)$/.exec(pathname);
      if (method === "GET" && decisionRead) {
        this.handleGetDecision(decodeURIComponent(decisionRead[1]), request, response);
        return;
      }

      const decisionAction = /^\/mesh\/v1\/decisions\/([^/]+)\/(vote|object|supersede)$/.exec(pathname);
      if (method === "POST" && decisionAction) {
        await this.handleDecisionAction(
          decodeURIComponent(decisionAction[1]),
          decisionAction[2] as "vote" | "object" | "supersede",
          request,
          response,
        );
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/councils") {
        await this.handleCouncilCreate(request, response);
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/councils") {
        this.handleListCouncils(request, response);
        return;
      }

      const councilRead = /^\/mesh\/v1\/councils\/([^/]+)$/.exec(pathname);
      if (method === "GET" && councilRead) {
        this.handleGetCouncil(decodeURIComponent(councilRead[1]), request, response);
        return;
      }

      const councilAction = /^\/mesh\/v1\/councils\/([^/]+)\/(join|leave)$/.exec(pathname);
      if (method === "POST" && councilAction) {
        await this.handleCouncilAction(
          decodeURIComponent(councilAction[1]),
          councilAction[2] as "join" | "leave",
          request,
          response,
        );
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/state") {
        this.requireOperator(request);
        const state = this.store.state();
        this.sendJson(response, 200, { schema: STATE_SCHEMA, protocol_version: MESH_PROTOCOL_VERSION, ...state });
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/status") {
        this.requireOperator(request);
        this.sendJson(response, 200, this.status());
        return;
      }

      if (method === "GET" && pathname === "/mesh/v1/agents") {
        this.requireOperator(request);
        const state = this.store.state();
        this.sendJson(response, 200, {
          schema: "usb-mesh-agents/v1",
          protocol_version: MESH_PROTOCOL_VERSION,
          cursor: state.cursor,
          agents: Object.values(state.agents),
        });
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/operator/snapshot") {
        this.requireOperator(request);
        this.audit.append({
          actor: OPERATOR_AGENT_ID,
          action: "operator.snapshot",
          entity_type: "store",
          entity_id: this.workspaceId,
          detail: { remote: request.socket.remoteAddress ?? null },
        });
        const snapshot = this.store.writeSnapshot();
        this.sendJson(response, 200, {
          schema: "usb-mesh-snapshot/v1",
          snapshot_seq: snapshot.snapshot_seq,
          cursor: snapshot.cursor,
          checksum_sha256: snapshot.checksum_sha256,
        });
        return;
      }

      if (method === "POST" && pathname === "/mesh/v1/operator/stop") {
        this.requireOperator(request);
        this.audit.append({
          actor: OPERATOR_AGENT_ID,
          action: "operator.stop",
          entity_type: "daemon",
          entity_id: this.workspaceId,
          detail: {},
        });
        response.once("finish", () => {
          void this.stop().catch(() => undefined);
        });
        this.sendJson(response, 200, { ok: true, stopping: true });
        return;
      }

      this.sendJson(response, 404, {
        schema: ERROR_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        error: { code: "not_found", detail: "unknown_route" },
      });
    } catch (error) {
      this.sendError(response, error);
    }
  }

  private async handleRegister(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    const body = await this.readJsonBody(request);
    const proof = verifyRegistrationProof(body, { now: Date.now(), skewSeconds: LIMITS.skew_seconds });
    if (!proof.ok) throw proof.error;
    const agent = proof.value;
    const now = Date.now();

    const rate = this.registrationLimiter.take(agent.agent_id, now);
    if (!rate.ok) {
      throw new MeshError("rate_limited", "registration_rate_limited", 429, rate.retry_after_s);
    }

    let manifest: ReturnType<typeof verifySignedAdapterManifest> | null = null;
    if (isRecord(body) && body.adapter_manifest !== undefined) {
      manifest = verifySignedAdapterManifest(body.adapter_manifest, this.trustedPublishers);
      if (!manifest.ok) {
        throw new MeshError("unauthorized", `adapter_manifest_${manifest.reason}`);
      }
    }
    const verifiedManifest = manifest !== null && manifest.ok ? manifest : null;

    const state = this.store.state();
    const existing = state.agents[agent.agent_id];
    if (existing && existing.public_key !== agent.public_key) {
      this.auditRefusal(agent.agent_id, "unauthorized", "public_key_changed", null);
      throw new MeshError("unauthorized", "public_key_changed");
    }

    if (!existing) {
      const event = this.bus.append({
        type: "agent.registered",
        actor: agent.agent_id,
        entity_id: agent.agent_id,
        payload: {
          agent_id: agent.agent_id,
          display_name: agent.display_name,
          fingerprint: agent.fingerprint,
          key_id: agent.key_id,
          public_key: agent.public_key,
          trust_level: "UNTRUSTED",
          adapter_id: verifiedManifest?.manifest.name ?? null,
          adapter_manifest_hash: verifiedManifest?.manifestHash ?? null,
          capabilities: verifiedManifest?.manifest.capabilities ?? [],
          presence_state: "DISCONNECTED",
          created_at: nowIso(now),
        },
      });
      this.audit.append({
        actor: agent.agent_id,
        action: "agent.registered",
        entity_type: "agent",
        entity_id: agent.agent_id,
        detail: {
          fingerprint: agent.fingerprint,
          key_id: agent.key_id,
          event_seq: event.seq,
        },
      });
    } else if (verifiedManifest && existing.adapter_manifest_hash !== verifiedManifest.manifestHash) {
      this.bus.append({
        type: "agent.updated",
        actor: agent.agent_id,
        entity_id: agent.agent_id,
        payload: {
          agent_id: agent.agent_id,
          adapter_id: verifiedManifest.manifest.name,
          adapter_manifest_hash: verifiedManifest.manifestHash,
        },
      });
      this.audit.append({
        actor: agent.agent_id,
        action: "agent.updated",
        entity_type: "agent",
        entity_id: agent.agent_id,
        detail: { adapter_manifest_hash: verifiedManifest.manifestHash },
      });
    }

    this.tracker.register(agent.agent_id, now);
    this.ensureAgentWorkspace(agent.agent_id);
    const issued = this.sessions.issue({
      agentId: agent.agent_id,
      workspaceId: this.workspaceId,
      transport: "HTTP",
      ttlMs: this.options.sessionTtlMs as number,
      nowMs: now,
    });
    this.bus.append({
      type: "session.opened",
      actor: agent.agent_id,
      entity_id: issued.session.session_id,
      payload: {
        session_id: issued.session.session_id,
        agent_id: agent.agent_id,
        transport: "HTTP",
        issued_at: issued.session.issued_at,
        expires_at: issued.session.expires_at,
      },
    });
    this.audit.append({
      actor: agent.agent_id,
      action: "session.issued",
      entity_type: "session",
      entity_id: issued.session.session_id,
      detail: { transport: "HTTP" },
    });

    this.sendJson(response, 201, {
      schema: WELCOME_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      daemon_version: this.daemonVersion,
      workspace_id: this.workspaceId,
      agent_id: agent.agent_id,
      session_id: issued.session.session_id,
      session_token: issued.token,
      limits: WELCOME_LIMITS,
      cursor: this.store.state().cursor,
      reserved_ids: { daemon: DAEMON_AGENT_ID, operator: OPERATOR_AGENT_ID },
      deprecated_types: [],
    });
  }

  private async handleHeartbeatHttp(
    agentId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    if (session.agent_id !== agentId) throw new MeshError("not_member", "session_agent_mismatch");
    const body = await this.readJsonBody(request);
    let requested: PresenceState | undefined;
    if (isRecord(body) && body.presence_state !== undefined) {
      if (!isPresenceState(body.presence_state)) {
        throw new MeshError("invalid_envelope", "presence_state_invalid");
      }
      requested = body.presence_state;
    }
    const result = this.heartbeatAgent(agentId, session, requested);
    this.sendJson(response, 200, {
      protocol_version: MESH_PROTOCOL_VERSION,
      agent_id: agentId,
      state: result.state,
      ttl_s: (this.options.heartbeatTtlMs as number) / 1000,
      lease_expires_at: result.leaseExpiresAt,
      cursor: this.store.state().cursor,
    });
  }

  private async handleSendHttp(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const envelope = isRecord(body) && body.envelope !== undefined ? body.envelope : body;
    const result = this.ingestEnvelope(session, envelope);
    this.sendJson(response, 200, {
      protocol_version: MESH_PROTOCOL_VERSION,
      accepted: true,
      deduped: result.deduped,
      message_id: result.messageId,
      log_seq: result.logSeq,
      scope_seq: result.scopeSeq,
      channel_kind: result.channelKind,
      delivery_status: result.deliveryStatus,
      cursor: this.store.state().cursor,
    });
  }

  private async handleAckHttp(
    messageId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const status: AckStatus = isAckStatus(input.status) ? input.status : "RECEIVED";
    const code = typeof input.code === "string" ? input.code.slice(0, 64) : null;
    const note = typeof input.note === "string" ? input.note.slice(0, 200) : null;
    const result = this.ackMessage(session, messageId, status, code, note);
    this.sendJson(response, 200, {
      schema: ACK_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      message_id: messageId,
      deduped: result.deduped,
      delivery_status: "ACKED",
      ack: result.ack,
      cursor: this.store.state().cursor,
    });
  }

  private async handleCreateChannel(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const kind = input.kind === undefined ? "TEAM_CHANNEL" : input.kind;
    if (kind !== "TEAM_CHANNEL") {
      throw new MeshError("invalid_envelope", "channel_kind_unsupported");
    }
    const state = this.store.state();
    const members = new Set<string>([session.agent_id]);
    if (input.members !== undefined) {
      if (!Array.isArray(input.members)) throw new MeshError("invalid_envelope", "channel_members_invalid");
      for (const member of input.members) {
        if (typeof member !== "string" || !state.agents[member]) {
          throw new MeshError("not_member", "channel_member_unknown");
        }
        members.add(member);
      }
    }
    if (members.size > 20) throw new MeshError("invalid_envelope", "channel_members_too_many");
    const channelId = input.channel_id === undefined ? newChannelId() : input.channel_id;
    if (typeof channelId !== "string" || !/^ch_[0-9A-HJKMNP-TV-Z]{26}$/.test(channelId)) {
      throw new MeshError("invalid_envelope", "channel_id_invalid");
    }
    if (state.channels[channelId]) throw new MeshError("conflict", "channel_exists");
    const title = typeof input.title === "string" ? input.title.slice(0, 200) : null;
    const now = Date.now();
    const record: ChannelRecord = {
      channel_id: channelId,
      kind: "TEAM_CHANNEL",
      title,
      task_id: null,
      members: [...members].sort(),
      created_by: session.agent_id,
      created_at: nowIso(now),
      archived_at: null,
      retention_days: 30,
    };
    this.bus.append({
      type: "channel.created",
      actor: session.agent_id,
      entity_id: channelId,
      payload: { ...record },
    });
    this.audit.append({
      actor: session.agent_id,
      action: "channel.created",
      entity_type: "channel",
      entity_id: channelId,
      detail: { kind: record.kind, members: record.members.length },
    });
    this.sendJson(response, 201, {
      schema: CHANNELS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      channel: record,
      cursor: this.store.state().cursor,
    });
  }

  private handleListChannels(request: http.IncomingMessage, response: http.ServerResponse): void {
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    if (!token) throw new MeshError("unauthorized", "session_token_required", 401);
    const operator = tokenMatches(token, this.operatorTokenHash);
    const session = operator ? null : this.sessions.authenticate(token);
    if (!operator && !session) throw new MeshError("unauthorized", "session_token_invalid", 403);
    const state = this.store.state();
    const channels = Object.values(state.channels)
      .filter((channel) => operator || (session !== null && channel.members.includes(session.agent_id)))
      .sort((a, b) => (a.created_at < b.created_at ? -1 : a.created_at > b.created_at ? 1 : 0));
    this.sendJson(response, 200, {
      schema: CHANNELS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      channels,
      cursor: state.cursor,
    });
  }

  // --- phase 3: workspace ---------------------------------------------------

  private resolveReader(request: http.IncomingMessage): { operator: boolean; session: Session | null } {
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    if (!token) throw new MeshError("unauthorized", "session_token_required", 401);
    if (tokenMatches(token, this.operatorTokenHash)) return { operator: true, session: null };
    const session = this.sessions.authenticate(token);
    if (!session) throw new MeshError("unauthorized", "session_token_invalid", 403);
    return { operator: false, session };
  }

  private handleGetWorkspace(request: http.IncomingMessage, response: http.ServerResponse): void {
    const session = this.requireSession(request);
    const state = this.store.state();
    const record = state.workspaces[session.agent_id] ?? null;
    this.sendJson(response, 200, {
      schema: WORKSPACE_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      workspace_id: this.workspaceId,
      agent_id: session.agent_id,
      workspace: record,
      shared_path: this.workspaces.sharedRoot,
      entries: this.workspaces.listAgentWorkspace(session.agent_id),
      shared_entries: this.workspaces.listSharedWorkspace(),
      cursor: state.cursor,
    });
  }

  private handleListWorkspaces(request: http.IncomingMessage, response: http.ServerResponse): void {
    this.requireOperator(request);
    const state = this.store.state();
    this.sendJson(response, 200, {
      schema: WORKSPACE_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      shared_path: this.workspaces.sharedRoot,
      workspaces: Object.values(state.workspaces),
      cursor: state.cursor,
    });
  }

  private async handleTrust(
    agentId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    this.requireOperator(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const trustLevel = input.trust_level ?? input.level;
    if (
      typeof trustLevel !== "string"
      || !(TRUST_LEVELS as readonly string[]).includes(trustLevel)
      || trustLevel === "UNTRUSTED"
    ) {
      throw new MeshError("invalid_envelope", "trust_level_invalid");
    }
    const state = this.store.state();
    const agent = state.agents[agentId];
    if (!agent) throw new MeshError("not_member", "unknown_agent");
    const previous = agent.trust_level;
    this.bus.append({
      type: "agent.trust_changed",
      actor: OPERATOR_AGENT_ID,
      entity_id: agentId,
      payload: {
        agent_id: agentId,
        trust_level: trustLevel,
        previous_trust_level: previous,
        changed_at: nowIso(),
      },
    });
    this.audit.append({
      actor: OPERATOR_AGENT_ID,
      action: "agent.trust_changed",
      entity_type: "agent",
      entity_id: agentId,
      detail: { from: previous, to: trustLevel },
    });
    this.sendJson(response, 200, {
      schema: "usb-mesh-trust/v1",
      protocol_version: MESH_PROTOCOL_VERSION,
      agent_id: agentId,
      trust_level: trustLevel,
      previous_trust_level: previous,
      cursor: this.store.state().cursor,
    });
  }

  // --- phase 3: resources ---------------------------------------------------

  private handleListResources(request: http.IncomingMessage, response: http.ServerResponse): void {
    this.resolveReader(request);
    // Reading expires due leases, so read the list before the counts snapshot.
    const resources = this.resources.listResources();
    const state = this.store.state();
    this.sendJson(response, 200, {
      schema: RESOURCES_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      resources,
      counts: {
        resources: state.counts.resources,
        locks_active: state.counts.locks_active,
        conflicts_open: state.counts.conflicts_open,
      },
      cursor: state.cursor,
    });
  }

  private async handleResourceRequest(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const parsed = parseResourceInput(input);
    const mode = input.mode === undefined ? "SHARED" : input.mode;
    if (typeof mode !== "string" || !(LOCK_MODES as readonly string[]).includes(mode)) {
      throw new MeshError("invalid_envelope", "lock_mode_invalid");
    }
    const leaseMs = input.lease_ms !== undefined
      ? normalizeLeaseMs(input.lease_ms)
      : input.lease_duration !== undefined
        ? normalizeLeaseMs(Number(input.lease_duration) * 1000)
        : input.lease_duration_ms !== undefined
          ? normalizeLeaseMs(input.lease_duration_ms)
          : undefined;
    const trustLevel = this.trustLevelOf(session.agent_id);
    try {
      const lock = this.resources.acquire({
        agentId: session.agent_id,
        trustLevel,
        resource: parsed,
        mode: mode as LockMode,
        leaseMs,
        reason: typeof input.reason === "string" ? input.reason : typeof input.lock_reason === "string" ? input.lock_reason : "",
        taskId: typeof input.task_id === "string" ? input.task_id : null,
      });
      this.sendJson(response, 201, {
        schema: RESOURCES_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        granted: true,
        resource_id: parsed.resource_id,
        lock,
        holders: [{ agent_id: lock.owner_agent_id, lock_id: lock.lock_id, lock_mode: lock.lock_mode, expires_at: lock.expires_at }],
        cursor: this.store.state().cursor,
      });
    } catch (error) {
      if (error instanceof ResourceConflictError) {
        this.sendConflict(response, error.conflict);
        return;
      }
      throw error;
    }
  }

  private sendConflict(response: http.ServerResponse, conflict: ConflictRecord): void {
    this.sendJson(response, 409, {
      schema: ERROR_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      error: { code: "conflict", detail: "resource_locked" },
      conflict,
      holders: conflict.holders,
      holder_agent_id: conflict.holders[0]?.agent_id ?? null,
      cursor: (() => {
        try {
          return this.store.state().cursor;
        } catch {
          return encodeCursor(0);
        }
      })(),
    });
  }

  private async handleResourceAction(
    resourceIdInput: string,
    action: "renew" | "release" | "force-unlock",
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const parsed = parseResourceId(resourceIdInput);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};

    if (action === "force-unlock") {
      this.requireOperator(request);
      const revoked = this.resources.forceUnlock({
        resourceId: parsed.resource_id,
        actor: OPERATOR_AGENT_ID,
        reason: typeof input.reason === "string" ? input.reason : "operator_force_unlock",
      });
      this.sendJson(response, 200, {
        schema: RESOURCES_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        resource_id: parsed.resource_id,
        revoked,
        holder_agent_id: revoked[0]?.owner_agent_id ?? null,
        cursor: this.store.state().cursor,
      });
      return;
    }

    const session = this.requireSession(request);
    const lockId = typeof input.lock_id === "string" ? input.lock_id : undefined;
    const leaseMs = input.lease_ms !== undefined
      ? normalizeLeaseMs(input.lease_ms)
      : input.lease_duration !== undefined
        ? normalizeLeaseMs(Number(input.lease_duration) * 1000)
        : undefined;
    if (action === "renew") {
      const fence = typeof input.fence === "number" && Number.isFinite(input.fence) ? input.fence : undefined;
      const lock = this.resources.renew({
        agentId: session.agent_id,
        resourceId: parsed.resource_id,
        lockId,
        leaseMs,
        fence,
      });
      this.sendJson(response, 200, {
        schema: RESOURCES_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        granted: true,
        renewed: true,
        resource_id: parsed.resource_id,
        lock,
        cursor: this.store.state().cursor,
      });
      return;
    }
    const lock = this.resources.release({
      agentId: session.agent_id,
      resourceId: parsed.resource_id,
      lockId,
      reason: typeof input.reason === "string" ? input.reason : undefined,
    });
    this.sendJson(response, 200, {
      schema: RESOURCES_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      granted: false,
      released: true,
      resource_id: parsed.resource_id,
      lock,
      cursor: this.store.state().cursor,
    });
  }

  private async handleResolveConflict(
    conflictId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    this.requireOperator(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const resolution = input.resolution;
    if (resolution !== "deny" && resolution !== "revoke_holder" && resolution !== "queue") {
      throw new MeshError("invalid_envelope", "conflict_resolution_invalid");
    }
    const conflict = this.resources.resolveConflict({
      conflictId,
      resolution,
      actor: OPERATOR_AGENT_ID,
      note: typeof input.note === "string" ? input.note : undefined,
    });
    this.sendJson(response, 200, {
      schema: CONFLICTS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      conflict,
      cursor: this.store.state().cursor,
    });
  }

  // --- phase 3: transfers ---------------------------------------------------

  private async handleCreateTransfer(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const rawRecipients: unknown[] = Array.isArray(input.recipients)
      ? input.recipients
      : typeof input.to === "string"
        ? input.to.split(",")
        : typeof input.recipient_agent_id === "string"
          ? [input.recipient_agent_id]
          : [];
    const recipients = [...new Set(
      rawRecipients
        .filter((value): value is string => typeof value === "string")
        .map((value) => value.trim())
        .filter((value) => value.length > 0),
    )];
    if (recipients.length === 0) {
      throw new MeshError("invalid_envelope", "transfer_recipients_required");
    }
    if (recipients.length > TRANSFER_MAX_RECIPIENTS) {
      throw new MeshError("invalid_envelope", "transfer_recipients_too_many");
    }
    const state = this.store.state();
    for (const recipient of recipients) {
      if (recipient === DAEMON_AGENT_ID || recipient === OPERATOR_AGENT_ID) {
        throw new MeshError("not_member", "unknown_recipient");
      }
      if (!state.agents[recipient]) {
        // Every agent of this daemon shares one workspace; an id that is not a
        // registered member is either unknown or belongs to another workspace.
        throw new MeshError("not_member", "unknown_recipient");
      }
    }
    const sourcePath = input.path ?? input.source_path;
    if (typeof sourcePath !== "string" || sourcePath.length === 0) {
      throw new MeshError("invalid_envelope", "transfer_source_required");
    }
    const originalName = typeof input.name === "string" ? input.name : undefined;
    const createdAt = nowIso();
    const transfers: TransferRecord[] = [];
    for (const recipient of recipients) {
      const messageId = newMessageId();
      let copies;
      try {
        copies = createTransferCopies(this.workspaces, {
          workspaceId: this.workspaceId,
          senderAgentId: session.agent_id,
          recipientAgentIds: [recipient],
          sourcePath,
          originalName,
          messageId,
          createdAt,
        });
      } catch (error) {
        if (error instanceof WorkspaceConfinementError) {
          if (error.code === "file_too_large") {
            throw new MeshError("payload_too_large", "transfer_too_large", 413);
          }
          throw new MeshError("invalid_envelope", `transfer_${error.code}`);
        }
        throw error;
      }
      for (const copy of copies) {
        const record: TransferRecord = {
          ...copy.manifest,
          transfer_id: messageId,
          relative_path: copy.relative_path,
          manifest_relative_path: copy.manifest_relative_path,
          accepted_at: null,
          accepted_by: null,
        };
        this.bus.append({
          type: "transfer.created",
          actor: session.agent_id,
          entity_id: messageId,
          payload: { ...record },
        });
        this.audit.append({
          actor: session.agent_id,
          action: "transfer.created",
          entity_type: "transfer",
          entity_id: messageId,
          detail: {
            recipient_agent_id: recipient,
            size: record.size,
            sha256: record.sha256,
            original_name: record.original_name,
          },
        });
        transfers.push(record);
      }
    }
    this.sendJson(response, 201, {
      schema: TRANSFERS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      transfers,
      transfer: transfers[0] ?? null,
      cursor: this.store.state().cursor,
    });
  }

  private handleListTransfers(
    url: URL,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void {
    const reader = this.resolveReader(request);
    const state = this.store.state();
    const boxParam = url.searchParams.get("box");
    const box: "inbox" | "sent" = boxParam === "sent" ? "sent" : "inbox";
    const statusFilter = url.searchParams.get("status");
    let transfers = Object.values(state.transfers);
    if (reader.session !== null) {
      const agentId = reader.session.agent_id;
      transfers = transfers.filter((transfer) => box === "sent"
        ? transfer.sender_agent_id === agentId
        : transfer.recipient_agent_id === agentId);
    }
    if (statusFilter !== null) {
      const statuses = new Set(statusFilter.split(",").map((value) => value.trim()).filter(Boolean));
      transfers = transfers.filter((transfer) => statuses.has(transfer.status));
    }
    transfers.sort((a, b) => (a.created_at < b.created_at ? -1 : a.created_at > b.created_at ? 1 : 0));
    this.sendJson(response, 200, {
      schema: TRANSFERS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      box,
      transfers,
      cursor: state.cursor,
    });
  }

  private async handleAcceptTransfer(
    transferId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    const state = this.store.state();
    const transfer = state.transfers[transferId];
    if (!transfer) throw new MeshError("not_member", "unknown_transfer");
    if (transfer.recipient_agent_id !== session.agent_id) {
      throw new MeshError("not_member", "not_a_recipient");
    }
    if (transfer.status === "ACCEPTED") {
      this.sendJson(response, 200, {
        schema: TRANSFERS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        accepted: true,
        deduped: true,
        transfer,
        cursor: state.cursor,
      });
      return;
    }
    const acceptedAt = nowIso();
    this.bus.append({
      type: "transfer.accepted",
      actor: session.agent_id,
      entity_id: transferId,
      payload: {
        transfer_id: transferId,
        accepted_at: acceptedAt,
        accepted_by: session.agent_id,
      },
    });
    this.audit.append({
      actor: session.agent_id,
      action: "transfer.accepted",
      entity_type: "transfer",
      entity_id: transferId,
      detail: { original_name: transfer.original_name, sha256: transfer.sha256 },
    });
    const updated = this.store.state().transfers[transferId] ?? { ...transfer, status: "ACCEPTED" as const };
    this.sendJson(response, 200, {
      schema: TRANSFERS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      accepted: true,
      deduped: false,
      transfer: updated,
      cursor: this.store.state().cursor,
    });
  }

  private trustLevelOf(agentId: string): TrustLevel {
    return this.store.state().agents[agentId]?.trust_level ?? "UNTRUSTED";
  }

  // --- phase 4: tasks and handoff ------------------------------------------

  private requireActor(
    request: http.IncomingMessage,
  ): { actor: string; role: "AGENT" | "OPERATOR"; agentId: string | null } {
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    if (token && tokenMatches(token, this.operatorTokenHash)) {
      return { actor: OPERATOR_AGENT_ID, role: "OPERATOR", agentId: null };
    }
    const session = this.requireSession(request);
    return { actor: session.agent_id, role: "AGENT", agentId: session.agent_id };
  }

  private async handleTaskCreate(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    this.requireOperator(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const priority = typeof input.priority === "string" ? input.priority as Priority : undefined;
    const assignTo = typeof input.assign_to === "string"
      ? input.assign_to
      : typeof input.assigned_agent === "string"
        ? input.assigned_agent
        : null;
    const task = this.tasks.create({
      actor: OPERATOR_AGENT_ID,
      title: typeof input.title === "string" ? input.title : "",
      description: typeof input.description === "string" ? input.description : null,
      projectId: typeof input.project_id === "string" ? input.project_id : undefined,
      taskId: typeof input.task_id === "string" ? input.task_id : undefined,
      priority,
      dependencies: Array.isArray(input.dependencies) ? input.dependencies as string[] : [],
      requiredCapabilities: Array.isArray(input.required_capabilities)
        ? input.required_capabilities as string[]
        : [],
      resources: Array.isArray(input.resources) ? input.resources as string[] : [],
      assignTo,
    });
    this.sendJson(response, 201, {
      schema: TASKS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      task,
      cursor: this.store.state().cursor,
    });
  }

  private handleListTasks(
    url: URL,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void {
    this.resolveReader(request);
    const tasks = this.tasks.list({
      status: url.searchParams.get("status") ?? undefined,
      assignedAgent: url.searchParams.get("assigned_agent")
        ?? url.searchParams.get("assignee")
        ?? undefined,
      projectId: url.searchParams.get("project_id") ?? undefined,
      dependency: url.searchParams.get("dependency") ?? undefined,
    });
    const state = this.store.state();
    this.sendJson(response, 200, {
      schema: TASKS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      tasks,
      counts: { tasks: state.counts.tasks, tasks_open: state.counts.tasks_open },
      cursor: state.cursor,
    });
  }

  private handleGetTask(
    taskId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void {
    this.resolveReader(request);
    const task = this.tasks.get(taskId);
    const handoff = this.tasks.pendingHandoff(taskId);
    this.sendJson(response, 200, {
      schema: TASKS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      task,
      handoff,
      handoffs: this.tasks.handoffsFor(taskId),
      cursor: this.store.state().cursor,
    });
  }

  private async handleTaskAction(
    taskId: string,
    action: TaskActionName,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    if (action === "assign" || action === "cancel" || action === "dependencies") {
      this.requireOperator(request);
    }
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};

    if (action === "assign") {
      const agentId = typeof input.agent_id === "string"
        ? input.agent_id
        : typeof input.assigned_agent === "string"
          ? input.assigned_agent
          : typeof input.to === "string"
            ? input.to
            : "";
      const task = this.tasks.assign({
        taskId,
        agentId,
        actor: OPERATOR_AGENT_ID,
        reassign: input.reassign === true,
      });
      this.sendJson(response, 200, {
        schema: TASKS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        task,
        cursor: this.store.state().cursor,
      });
      return;
    }

    if (action === "claim") {
      const session = this.requireSession(request);
      const task = this.tasks.claim({ taskId, agentId: session.agent_id });
      this.sendJson(response, 200, {
        schema: TASKS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        task,
        cursor: this.store.state().cursor,
      });
      return;
    }

    if (action === "status") {
      const actor = this.requireActor(request);
      const rawStatus = typeof input.status === "string" ? input.status : input.to;
      if (typeof rawStatus !== "string" || !(TASK_STATUSES as readonly string[]).includes(rawStatus)) {
        throw new MeshError("invalid_envelope", "task_status_invalid");
      }
      const task = this.tasks.transition({
        taskId,
        to: rawStatus as TaskStatus,
        actor: actor.actor,
        role: actor.role,
        result: (input.result ?? input.summary ?? null) as TaskResult | null,
        artifacts: Array.isArray(input.artifacts) ? input.artifacts : [],
        reason: typeof input.reason === "string" ? input.reason : null,
      });
      this.sendJson(response, 200, {
        schema: TASKS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        task,
        cursor: this.store.state().cursor,
      });
      return;
    }

    if (action === "handoff") {
      const session = this.requireSession(request);
      const to = typeof input.to === "string"
        ? input.to
        : typeof input.to_agent_id === "string"
          ? input.to_agent_id
          : "";
      const handoff = this.tasks.offerHandoff({
        taskId,
        fromAgentId: session.agent_id,
        toAgentId: to,
        packet: input.packet,
        reason: typeof input.reason === "string" ? input.reason : null,
      });
      this.sendJson(response, 201, {
        schema: HANDOFFS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        handoff,
        task: this.tasks.get(taskId),
        cursor: this.store.state().cursor,
      });
      return;
    }

    if (action === "accept-handoff" || action === "decline-handoff") {
      const session = this.requireSession(request);
      const result = this.tasks.respondHandoff({
        taskId,
        agentId: session.agent_id,
        phase: action === "accept-handoff" ? "ACCEPTED" : "DECLINED",
        handoffId: typeof input.handoff_id === "string" ? input.handoff_id : undefined,
        reason: typeof input.reason === "string" ? input.reason : null,
      });
      this.sendJson(response, 200, {
        schema: HANDOFFS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        handoff: result.handoff,
        task: result.task,
        cursor: this.store.state().cursor,
      });
      return;
    }

    if (action === "cancel") {
      const task = this.tasks.cancel({
        taskId,
        actor: OPERATOR_AGENT_ID,
        reason: typeof input.reason === "string" ? input.reason : null,
      });
      this.sendJson(response, 200, {
        schema: TASKS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        task,
        cursor: this.store.state().cursor,
      });
      return;
    }

    // dependencies
    const dependsOnTaskId = typeof input.depends_on_task_id === "string"
      ? input.depends_on_task_id
      : typeof input.depends_on === "string"
        ? input.depends_on
        : "";
    const task = this.tasks.addDependency({
      taskId,
      dependsOnTaskId,
      actor: OPERATOR_AGENT_ID,
    });
    this.sendJson(response, 200, {
      schema: TASKS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      task,
      cursor: this.store.state().cursor,
    });
  }

  // --- phase 4: decisions and councils -------------------------------------

  private async handleDecisionPropose(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const decision = this.decisions.propose({
      actor: session.agent_id,
      trustLevel: this.trustLevelOf(session.agent_id),
      title: input.title,
      statement: input.statement,
      proposal: input.proposal,
      alternatives: input.alternatives,
      councilId: input.council_id ?? null,
      owner: input.owner,
      taskId: input.task_id ?? null,
      projectId: input.project_id ?? null,
      raw: input,
    });
    this.sendJson(response, 201, {
      schema: DECISIONS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      decision,
      cursor: this.store.state().cursor,
    });
  }

  private handleListDecisions(request: http.IncomingMessage, response: http.ServerResponse): void {
    this.resolveReader(request);
    const state = this.store.state();
    this.sendJson(response, 200, {
      schema: DECISIONS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      decisions: this.decisions.list(),
      counts: { decisions: state.counts.decisions },
      cursor: state.cursor,
    });
  }

  private handleGetDecision(
    decisionId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void {
    this.resolveReader(request);
    this.sendJson(response, 200, {
      schema: DECISIONS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      decision: this.decisions.latest(decisionId),
      history: this.decisions.history(decisionId),
      cursor: this.store.state().cursor,
    });
  }

  private async handleDecisionAction(
    decisionId: string,
    action: "vote" | "object" | "supersede",
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    if (action === "supersede") {
      const actor = this.requireActor(request);
      const body = await this.readJsonBody(request);
      const input = isRecord(body) ? body : {};
      const decision = this.decisions.supersede({
        actor: actor.actor,
        role: actor.role,
        decisionId,
        statement: input.statement ?? input.proposal,
        proposal: input.proposal,
        title: input.title,
        alternatives: input.alternatives,
        note: input.note,
        raw: input,
      });
      this.sendJson(response, 200, {
        schema: DECISIONS_SCHEMA,
        protocol_version: MESH_PROTOCOL_VERSION,
        decision,
        history: this.decisions.history(decisionId),
        cursor: this.store.state().cursor,
      });
      return;
    }
    const session = this.requireSession(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const decision = this.decisions.vote({
      actor: session.agent_id,
      decisionId,
      vote: action === "object" ? "OBJECT" : input.vote,
      statement: input.statement ?? input.note,
      version: input.version,
    });
    this.sendJson(response, 200, {
      schema: DECISIONS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      decision,
      cursor: this.store.state().cursor,
    });
  }

  private async handleCouncilCreate(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    this.requireOperator(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const council = this.councils.create({
      actor: OPERATOR_AGENT_ID,
      name: typeof input.name === "string" ? input.name : "",
      members: input.members,
      threshold: input.threshold,
      quorum: input.quorum,
      councilId: typeof input.council_id === "string" ? input.council_id : undefined,
    });
    this.sendJson(response, 201, {
      schema: COUNCILS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      council,
      cursor: this.store.state().cursor,
    });
  }

  private handleListCouncils(request: http.IncomingMessage, response: http.ServerResponse): void {
    this.resolveReader(request);
    this.sendJson(response, 200, {
      schema: COUNCILS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      councils: this.councils.list(),
      cursor: this.store.state().cursor,
    });
  }

  private handleGetCouncil(
    councilId: string,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void {
    this.resolveReader(request);
    this.sendJson(response, 200, {
      schema: COUNCILS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      council: this.councils.get(councilId),
      cursor: this.store.state().cursor,
    });
  }

  private async handleCouncilAction(
    councilId: string,
    action: "join" | "leave",
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    // Membership is operator-managed: an agent session is refused on both routes.
    this.requireOperator(request);
    const body = await this.readJsonBody(request);
    const input = isRecord(body) ? body : {};
    const agentId = typeof input.agent_id === "string" ? input.agent_id : "";
    const council = action === "join"
      ? this.councils.addMember({ councilId, agentId, actor: OPERATOR_AGENT_ID })
      : this.councils.removeMember({ councilId, agentId, actor: OPERATOR_AGENT_ID });
    this.sendJson(response, 200, {
      schema: COUNCILS_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      council,
      cursor: this.store.state().cursor,
    });
  }

  /**
   * A refused request is announced to the holder as a protocol `CONFLICT`
   * message (protocol.md §4.3), stored through the same event path as any other
   * message so the holder sees it in history and over the socket. The daemon is
   * the sender, so no agent signature is involved.
   */
  private emitConflictMessage(conflict: ConflictRecord): void {
    for (const holder of conflict.holders) {
      this.storeDaemonMessage(holder.agent_id, "CONFLICT", {
        resource_id: conflict.resource_id,
        requested_mode: conflict.requested_mode,
        holders: conflict.holders,
        resolution: "REFUSED",
        conflict_kind: conflict.conflict_kind,
        conflict_id: conflict.conflict_id,
        requester_agent_id: conflict.requester_agent_id,
      });
    }
  }

  private storeDaemonMessage(recipient: string, messageType: string, payload: Record<string, unknown>): void {
    if (!this.store.state().agents[recipient]) return;
    const now = Date.now();
    const envelope = createEnvelope({
      sender_agent_id: DAEMON_AGENT_ID,
      recipient_agent_id: recipient,
      workspace_id: this.workspaceId,
      message_type: messageType,
      payload,
      acknowledgement_required: true,
    });
    const state = this.store.state();
    const scopeKey = scopeKeyFor("DIRECT", {
      sender_agent_id: DAEMON_AGENT_ID,
      recipient_agent_id: recipient,
    });
    const scopeSeq = (state.scope_seqs[scopeKey] ?? 0) + 1;
    const event = this.bus.append({
      type: "message.stored",
      actor: DAEMON_AGENT_ID,
      entity_id: envelope.message_id,
      payload: {
        message_id: envelope.message_id,
        message_type: messageType,
        sender_agent_id: DAEMON_AGENT_ID,
        recipient_agent_id: recipient,
        timestamp: envelope.timestamp,
        received_at: nowIso(now),
        delivery_status: "PENDING",
        acknowledgement_required: true,
        channel_kind: "DIRECT",
        channel_id: null,
        task_id: null,
        scope_key: scopeKey,
        scope_seq: scopeSeq,
        attempts: 0,
        next_attempt_at: nextAttemptAtIso(this.deliveryPolicy, 1, now),
        expiry: defaultExpiryIso(messageType, now),
        envelope,
      },
    });
    this.pushMessage(envelope, event.seq);
  }

  // --- phase 2: message read surface ---------------------------------------

  private handleReadMessages(
    url: URL,
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void {
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    if (!token) throw new MeshError("unauthorized", "session_token_required", 401);
    const operator = tokenMatches(token, this.operatorTokenHash);
    const session = operator ? null : this.sessions.authenticate(token);
    if (!operator && !session) throw new MeshError("unauthorized", "session_token_invalid", 403);

    const boxParam = url.searchParams.get("box");
    const box: "inbox" | "history" = boxParam === "history" ? "history" : boxParam === "inbox" ? "inbox" : operator ? "history" : "inbox";
    const cursorParam = url.searchParams.get("cursor");
    const after = cursorParam === null ? 0 : decodeCursor(cursorParam);
    const limitParam = Number(url.searchParams.get("limit") ?? LIMITS.read_default_limit);
    const limit = Math.min(
      LIMITS.replay_batch,
      Math.max(1, Number.isFinite(limitParam) ? Math.floor(limitParam) : LIMITS.read_default_limit),
    );
    const channelId = url.searchParams.get("channel_id");
    const taskId = url.searchParams.get("task_id");
    const kindFilter = url.searchParams.get("channel_kind");
    const statusFilter = url.searchParams.get("status");

    const state = this.store.state();
    const all = Object.values(state.messages).sort((a, b) => a.log_seq - b.log_seq);
    const agentId = session?.agent_id ?? null;

    let candidates = all.filter((record) => {
      if (operator) return true;
      if (agentId === null) return false;
      return box === "inbox"
        ? isInboxItem(record, agentId, state.channels)
        : isVisibleTo(record, agentId, state.channels);
    });
    if (box === "inbox") {
      candidates = candidates.filter((record) => isAwaitingAck(record));
    } else {
      candidates = candidates.filter((record) => record.log_seq > after);
    }
    if (statusFilter !== null) {
      const statuses = new Set(statusFilter.split(",").map((value) => value.trim()).filter(Boolean));
      candidates = candidates.filter((record) => statuses.has(record.delivery_status));
    }
    if (channelId !== null) candidates = candidates.filter((record) => record.channel_id === channelId);
    if (taskId !== null) candidates = candidates.filter((record) => record.task_id === taskId);
    if (kindFilter !== null) candidates = candidates.filter((record) => record.channel_kind === kindFilter);

    const page = candidates.slice(0, limit);
    const hasMore = candidates.length > page.length;
    const lastSeq = page.length > 0 ? page[page.length - 1].log_seq : after;
    let items: MessageRecord[] = page;

    // Reading an inbox is the runtime's delivery observation: it advances the
    // delivery state (PENDING -> DELIVERED) and schedules the next retry. It is
    // not an acknowledgement and never marks anything ACKED.
    if (!operator && session !== null && box === "inbox" && page.length > 0) {
      const now = Date.now();
      for (const record of page) {
        if (record.delivery_status !== "PENDING" && record.delivery_status !== "DELIVERED") continue;
        const attempts = record.attempts + 1;
        const nextAttempt = record.acknowledgement_required
          ? nextAttemptAtIso(this.deliveryPolicy, attempts, now)
          : null;
        this.bus.append({
          type: "message.delivered",
          actor: DAEMON_AGENT_ID,
          entity_id: record.message_id,
          scope: { channel_id: record.channel_id, task_id: record.task_id },
          payload: {
            message_id: record.message_id,
            delivered_to: session.agent_id,
            delivered_at: nowIso(now),
            attempts,
            next_attempt_at: nextAttempt,
          },
        });
      }
      const updated = this.store.state();
      items = page.map((record) => updated.messages[record.message_id] ?? record);
    }

    const pending = agentId === null ? 0 : all.filter(
      (record) => isAwaitingAck(record) && isInboxItem(record, agentId, state.channels),
    ).length;

    this.sendJson(response, 200, {
      schema: MESSAGES_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      box,
      items,
      cursor: encodeCursor(Math.max(after, lastSeq)),
      has_more: hasMore,
      pending,
    });
  }

  // --- WebSocket ------------------------------------------------------------

  private handleUpgrade(request: http.IncomingMessage, socket: Socket, head: Buffer): void {
    try {
      this.validateHostAndOrigin(request);
    } catch {
      this.rejectUpgrade(socket, 403, "Forbidden");
      return;
    }
    const url = new URL(request.url ?? "/", `http://${this.host}:${this.port}`);
    if (url.pathname !== "/mesh/v1/socket") {
      this.rejectUpgrade(socket, 404, "Not Found");
      return;
    }
    const workspace = url.searchParams.get("workspace");
    if (workspace !== null && workspace !== this.workspaceId) {
      this.rejectUpgrade(socket, 403, "Forbidden");
      return;
    }
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    const session = this.sessions.authenticate(token);
    if (!session) {
      this.rejectUpgrade(socket, 401, "Unauthorized");
      return;
    }
    this.wss.handleUpgrade(request, socket, head, (ws) => {
      const connection: ConnectionState = {
        ws,
        session,
        hello: false,
        cursor: encodeCursor(this.store.lastSeq()),
        subscriptions: new Set<string>(),
      };
      this.connections.set(ws, connection);
      ws.on("message", (data) => {
        this.handleSocketMessage(connection, data).catch((error) => {
          this.sendSocketError(connection, error);
        });
      });
      ws.on("close", () => {
        this.connections.delete(ws);
      });
      ws.on("error", () => {
        this.connections.delete(ws);
      });
    });
  }

  private rejectUpgrade(socket: Socket, status: number, reason: string): void {
    try {
      socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    } finally {
      socket.destroy();
    }
  }

  private async handleSocketMessage(connection: ConnectionState, data: Buffer | string): Promise<void> {
    const text = typeof data === "string" ? data : data.toString("utf8");
    if (Buffer.byteLength(text, "utf8") > LIMITS.max_envelope_bytes * 2) {
      connection.ws.close(1009, "payload_too_large");
      return;
    }
    let frame: unknown;
    try {
      frame = JSON.parse(text);
    } catch {
      throw new MeshError("invalid_envelope", "frame_not_json");
    }
    if (!isRecord(frame) || typeof frame.frame !== "string") {
      throw new MeshError("invalid_envelope", "frame_missing");
    }
    switch (frame.frame) {
      case "hello":
        this.handleHello(connection, frame);
        return;
      case "heartbeat":
        this.handleHeartbeatFrame(connection, frame);
        return;
      case "send":
        this.handleSendFrame(connection, frame);
        return;
      case "subscribe":
        this.handleSubscribeFrame(connection, frame);
        return;
      case "resume":
        this.handleReplayFrame(connection, frame);
        return;
      case "lock":
        this.handleLockFrame(connection, frame);
        return;
      case "unlock":
        this.handleUnlockFrame(connection, frame);
        return;
      case "renew":
        this.handleRenewFrame(connection, frame);
        return;
      case "ping":
        this.sendFrame(connection, { frame: "pong", now: nowIso() });
        return;
      case "ack":
        this.handleAckFrame(connection, frame);
        return;
      default:
        throw new MeshError("invalid_envelope", `unknown_frame:${String(frame.frame)}`);
    }
  }

  private handleHello(connection: ConnectionState, frame: Record<string, unknown>): void {
    if (connection.hello) throw new MeshError("conflict", "hello_already_sent");
    const version = frame.protocol_version;
    const min = typeof frame.min_protocol_version === "number" ? frame.min_protocol_version : 1;
    const max = typeof frame.max_protocol_version === "number" ? frame.max_protocol_version : 1;
    if (version !== undefined && version !== MESH_PROTOCOL_VERSION) {
      throw new MeshError("version_unsupported", String(version));
    }
    if (min > 1 || max < 1) throw new MeshError("version_unsupported", `range_${min}_${max}`);
    connection.hello = true;
    this.sendFrame(connection, {
      frame: "welcome",
      protocol_version: MESH_PROTOCOL_VERSION,
      daemon_version: this.daemonVersion,
      workspace_id: this.workspaceId,
      agent_id: connection.session.agent_id,
      session_id: connection.session.session_id,
      limits: WELCOME_LIMITS,
      cursor: encodeCursor(this.store.lastSeq()),
      reserved_ids: { daemon: DAEMON_AGENT_ID, operator: OPERATOR_AGENT_ID },
      deprecated_types: [],
    });
  }

  private handleHeartbeatFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    let requested: PresenceState | undefined;
    if (frame.presence_state !== undefined) {
      if (!isPresenceState(frame.presence_state)) {
        throw new MeshError("invalid_envelope", "presence_state_invalid");
      }
      requested = frame.presence_state;
    }
    const result = this.heartbeatAgent(connection.session.agent_id, connection.session, requested);
    this.sendFrame(connection, {
      frame: "presence",
      agent_id: connection.session.agent_id,
      state: result.state,
      ttl_s: (this.options.heartbeatTtlMs as number) / 1000,
      lease_expires_at: result.leaseExpiresAt,
      cursor: this.store.state().cursor,
    });
  }

  private handleSendFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    const result = this.ingestEnvelope(connection.session, frame.envelope);
    this.sendFrame(connection, {
      frame: "ack_receipt",
      message_id: result.messageId,
      status: "RECEIVED",
      deduped: result.deduped,
      delivery_status: result.deliveryStatus,
      log_seq: result.logSeq,
      scope_seq: result.scopeSeq,
      channel_kind: result.channelKind,
      cursor: this.store.state().cursor,
    });
  }

  private handleAckFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    if (typeof frame.message_id !== "string") {
      throw new MeshError("invalid_envelope", "ack_message_id_required");
    }
    const status: AckStatus = isAckStatus(frame.status) ? frame.status : "RECEIVED";
    const code = typeof frame.code === "string" ? frame.code.slice(0, 64) : null;
    const note = typeof frame.note === "string" ? frame.note.slice(0, 200) : null;
    const result = this.ackMessage(connection.session, frame.message_id, status, code, note);
    this.sendFrame(connection, {
      frame: "ack_receipt",
      message_id: frame.message_id,
      status: result.ack.status,
      delivery_status: "ACKED",
      deduped: result.deduped,
      cursor: this.store.state().cursor,
    });
  }

  private handleReplayFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    const cursor = typeof frame.cursor === "string"
      ? frame.cursor
      : encodeCursor(this.store.lastSeq());
    const page = this.store.replay(cursor);
    connection.cursor = page.cursor;
    this.sendFrame(connection, { frame: "subscribed", cursor });
    const state = this.store.state();
    for (const event of page.items) {
      // Replay must not undo recipient isolation: the live push path filters by
      // `isInboxItem`, so a resumed socket may only see message events whose
      // record is visible to this session's agent. Other event kinds are
      // workspace-level coordination facts and stay unfiltered.
      if (event.type.startsWith("message.")) {
        const record = state.messages[event.entity_id ?? ""];
        if (record === undefined || !isVisibleTo(record, connection.session.agent_id, state.channels)) {
          continue;
        }
      }
      this.sendFrame(connection, { frame: "event", event });
    }
  }

  /**
   * Subscribe to event categories. Resource, conflict, lock and transfer events
   * are pushed over the same `event` frame; a connection that never subscribes
   * keeps the phase-1/2 behaviour of receiving every broadcast event.
   */
  private handleSubscribeFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    const scopes = Array.isArray(frame.scopes) ? frame.scopes : [];
    const kinds = new Set<string>();
    for (const scope of scopes) {
      if (!isRecord(scope) || typeof scope.kind !== "string") continue;
      kinds.add(scope.kind.toUpperCase());
    }
    connection.subscriptions = kinds;
    this.sendFrame(connection, {
      frame: "subscribed",
      cursor: connection.cursor,
      scopes: [...kinds],
    });
  }

  private handleLockFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    let parsed;
    try {
      parsed = parseResourceInput(frame);
    } catch (error) {
      this.sendSocketError(connection, error);
      return;
    }
    const mode = frame.mode === undefined ? "SHARED" : frame.mode;
    if (typeof mode !== "string" || !(LOCK_MODES as readonly string[]).includes(mode)) {
      this.sendSocketError(connection, new MeshError("invalid_envelope", "lock_mode_invalid"));
      return;
    }
    const leaseMs = frame.lease_ms !== undefined
      ? normalizeLeaseMs(frame.lease_ms)
      : frame.lease_duration !== undefined
        ? normalizeLeaseMs(Number(frame.lease_duration) * 1000)
        : undefined;
    try {
      const lock = this.resources.acquire({
        agentId: connection.session.agent_id,
        trustLevel: this.trustLevelOf(connection.session.agent_id),
        resource: parsed,
        mode: mode as LockMode,
        leaseMs,
        reason: typeof frame.reason === "string" ? frame.reason : "",
      });
      this.sendFrame(connection, {
        frame: "lock_result",
        ok: true,
        resource_id: parsed.resource_id,
        lock,
        cursor: this.store.state().cursor,
      });
    } catch (error) {
      if (error instanceof ResourceConflictError) {
        this.sendFrame(connection, {
          frame: "lock_result",
          ok: false,
          error: { code: "conflict", detail: "resource_locked" },
          conflict: error.conflict,
          holders: error.holders,
          holder_agent_id: error.holders[0]?.agent_id ?? null,
          cursor: this.store.state().cursor,
        });
        return;
      }
      this.sendSocketError(connection, error);
    }
  }

  private handleRenewFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    try {
      const parsed = parseResourceId(frame.resource_id);
      const lock = this.resources.renew({
        agentId: connection.session.agent_id,
        resourceId: parsed.resource_id,
        lockId: typeof frame.lock_id === "string" ? frame.lock_id : undefined,
        leaseMs: frame.lease_ms !== undefined ? normalizeLeaseMs(frame.lease_ms) : undefined,
        fence: typeof frame.fence === "number" ? frame.fence : undefined,
      });
      this.sendFrame(connection, {
        frame: "renew_result",
        ok: true,
        resource_id: parsed.resource_id,
        lock,
        cursor: this.store.state().cursor,
      });
    } catch (error) {
      this.sendSocketError(connection, error);
    }
  }

  private handleUnlockFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    this.requireHello(connection);
    try {
      const parsed = parseResourceId(frame.resource_id);
      const lock = this.resources.release({
        agentId: connection.session.agent_id,
        resourceId: parsed.resource_id,
        lockId: typeof frame.lock_id === "string" ? frame.lock_id : undefined,
        reason: typeof frame.reason === "string" ? frame.reason : undefined,
      });
      this.sendFrame(connection, {
        frame: "unlock_result",
        ok: true,
        resource_id: parsed.resource_id,
        lock,
        cursor: this.store.state().cursor,
      });
    } catch (error) {
      this.sendSocketError(connection, error);
    }
  }

  private requireHello(connection: ConnectionState): void {
    if (!connection.hello) throw new MeshError("unauthorized", "hello_required");
  }

  private sendSocketError(connection: ConnectionState, error: unknown): void {
    const meshError = error instanceof MeshError
      ? error
      : new MeshError("invalid_envelope", "internal_error");
    try {
      this.sendFrame(connection, {
        frame: "error",
        error: meshError.toJSON(),
        protocol_version: MESH_PROTOCOL_VERSION,
      });
      if (meshError.code === "unauthorized") connection.ws.close(4401, "unauthorized");
      else if (meshError.code === "replay_detected") connection.ws.close(4409, "replay_detected");
      else if (meshError.code === "version_unsupported") connection.ws.close(4426, "version_unsupported");
      else if (meshError.code === "payload_too_large") connection.ws.close(1009, "payload_too_large");
    } catch {
      // Socket already gone.
    }
  }

  private sendFrame(connection: ConnectionState, frame: Record<string, unknown>): void {
    if (connection.ws.readyState !== WebSocket.OPEN) return;
    connection.ws.send(JSON.stringify(frame));
  }

  private broadcast(event: MeshEvent): void {
    if (!BROADCAST_EVENT_TYPES.has(event.type)) return;
    const category = eventCategory(event.type);
    const frame = JSON.stringify({ frame: "event", event });
    const state = event.type.startsWith("message.") ? this.store.state() : null;
    for (const connection of this.connections.values()) {
      if (!connection.hello) continue;
      if (connection.ws.readyState !== WebSocket.OPEN) continue;
      if (connection.subscriptions.size > 0) {
        if (!connection.subscriptions.has(category) && !connection.subscriptions.has("EVENT")) continue;
      }
      // Recipient isolation holds for event broadcasts too: a client that
      // subscribes to MESSAGE must not learn about another agent's DIRECT
      // traffic. The live `message` push path is already filtered by inbox.
      if (state !== null) {
        const record = state.messages[event.entity_id ?? ""];
        if (record === undefined || !isVisibleTo(record, connection.session.agent_id, state.channels)) continue;
      }
      try {
        connection.ws.send(frame);
      } catch {
        // A slow or dead subscriber is dropped by its close handler.
      }
    }
  }

  // --- workspace -----------------------------------------------------------

  /**
   * Create the agent's private workspace (0700) on first registration and record
   * it once in the event log. Registration is the only path that creates a
   * workspace, so a client cannot invent a path or claim another agent's.
   */
  private ensureAgentWorkspace(agentId: string): void {
    const info = this.workspaces.ensureAgentWorkspace(agentId);
    const state = this.store.state();
    if (state.workspaces[agentId]) return;
    const createdAt = nowIso();
    this.bus.append({
      type: "workspace.registered",
      actor: agentId,
      entity_id: agentId,
      payload: {
        agent_id: agentId,
        path: info.path,
        shared_path: info.shared_path,
        created_at: createdAt,
      },
    });
    this.audit.append({
      actor: agentId,
      action: "workspace.registered",
      entity_type: "agent_workspace",
      entity_id: agentId,
      detail: { path: info.path, created: info.created },
    });
  }

  // --- presence and heartbeat ----------------------------------------------

  private heartbeatAgent(
    agentId: string,
    session: Session,
    requested: PresenceState | undefined,
  ): { state: PresenceState; leaseExpiresAt: string; change: boolean } {
    const now = Date.now();
    const result = this.tracker.heartbeat(
      agentId,
      session.session_id,
      requested,
      now,
      this.options.heartbeatTtlMs as number,
    );
    if (result.change) {
      this.appendPresenceChange(result.change, "heartbeat");
    }
    this.bus.append({
      type: "heartbeat.recorded",
      actor: agentId,
      entity_id: agentId,
      payload: {
        agent_id: agentId,
        at: nowIso(now),
        state: result.state,
        session_id: session.session_id,
        ttl_s: (this.options.heartbeatTtlMs as number) / 1000,
      },
    });
    if (result.state === "STOPPED") {
      for (const closed of this.sessions.closeAgentSessions(agentId, "presence_stopped", now)) {
        this.appendSessionClosed(closed, "presence_stopped", now);
      }
    }
    return {
      state: result.state,
      leaseExpiresAt: new Date(result.leaseExpiresAtMs).toISOString(),
      change: result.change !== null,
    };
  }

  private appendPresenceChange(
    change: { agent_id: string; from: PresenceState; to: PresenceState; reason: string },
    reason: string,
  ): void {
    this.bus.append({
      type: "presence.changed",
      actor: DAEMON_AGENT_ID,
      entity_id: change.agent_id,
      payload: {
        agent_id: change.agent_id,
        from: change.from,
        to: change.to,
        reason: change.reason || reason,
      },
    });
    this.audit.append({
      actor: DAEMON_AGENT_ID,
      action: "presence.changed",
      entity_type: "agent",
      entity_id: change.agent_id,
      detail: { from: change.from, to: change.to, reason: change.reason || reason },
    });
    // Partial-completion policy (phase 4): an owner that disappears mid-task
    // blocks its task. Reassignment stays an operator/handoff action; a presence
    // change must never move ownership on its own.
    if (change.to === "DISCONNECTED" || change.to === "STOPPED" || change.to === "ERROR") {
      this.tasks.applyAgentLost(change.agent_id, `presence_${change.to.toLowerCase()}`);
    }
  }

  private appendSessionClosed(session: Session, reason: string, nowMs: number): void {
    this.bus.append({
      type: "session.closed",
      actor: DAEMON_AGENT_ID,
      entity_id: session.session_id,
      payload: {
        session_id: session.session_id,
        agent_id: session.agent_id,
        closed_at: nowIso(nowMs),
        close_reason: reason,
      },
    });
    this.audit.append({
      actor: DAEMON_AGENT_ID,
      action: "session.closed",
      entity_type: "session",
      entity_id: session.session_id,
      detail: { reason },
    });
  }

  private sweep(): void {
    if (this.stopped) return;
    const now = Date.now();
    const sweep = this.tracker.sweep(
      now,
      this.options.heartbeatTtlMs as number,
      this.options.idleAfterMs as number,
    );
    for (const change of sweep.changes) {
      this.appendPresenceChange(change, change.reason);
    }
    for (const lease of sweep.expiredLeases) {
      this.bus.append({
        type: "lease.expired",
        actor: DAEMON_AGENT_ID,
        entity_id: lease.agent_id,
        payload: {
          agent_id: lease.agent_id,
          lease: "presence",
          last_heartbeat_at: lease.last_heartbeat_at,
          expired_at: nowIso(now),
        },
      });
      this.audit.append({
        actor: DAEMON_AGENT_ID,
        action: "lease.expired",
        entity_type: "agent",
        entity_id: lease.agent_id,
        detail: { lease: "presence", last_heartbeat_at: lease.last_heartbeat_at },
      });
    }
    for (const session of this.sessions.sweepExpired(now)) {
      this.appendSessionClosed(session, "expired", now);
    }
  }

  // --- message ingest and delivery ------------------------------------------

  private ingestEnvelope(session: Session, input: unknown): IngestResult {
    const now = Date.now();
    const validation = validateEnvelope(input, {
      workspaceId: this.workspaceId,
      requireSignature: true,
      now,
    });
    if (!validation.ok) {
      this.auditRefusal(session.agent_id, validation.error.code, validation.error.detail ?? null, messageIdOf(input));
      throw validation.error;
    }
    const envelope: Envelope = validation.envelope;
    if (envelope.sender_agent_id !== session.agent_id) {
      this.auditRefusal(session.agent_id, "unauthorized", "sender_session_mismatch", envelope.message_id);
      throw new MeshError("unauthorized", "sender_session_mismatch");
    }

    const rate = this.messageLimiter.take(session.agent_id, now);
    if (!rate.ok) {
      throw new MeshError("rate_limited", "message_rate_limited", 429, rate.retry_after_s);
    }

    const state = this.store.state();
    const keyring = new Map<string, string>();
    for (const agent of Object.values(state.agents)) {
      keyring.set(agent.key_id, agent.public_key);
    }
    const provenance = verifyEnvelopeProvenance(envelope, (keyId) => {
      const stored = keyring.get(keyId);
      return stored === undefined ? null : publicKeyFromStored(stored);
    });
    if (!provenance.ok) {
      this.auditRefusal(envelope.sender_agent_id, "unauthorized", provenance.detail ?? "signature_invalid", envelope.message_id);
      throw new MeshError("unauthorized", provenance.detail ?? "signature_invalid");
    }

    // Idempotency is checked before the nonce window: the same sender repeating
    // the same message_id is a retry and must return the stored result, while a
    // *different* message reusing a nonce is a replay (protocol.md §7, §12).
    const nonceKey = `${envelope.sender_agent_id}|${envelope.nonce}`;
    const existing = state.messages[envelope.message_id];
    if (existing) {
      if (existing.sender_agent_id !== envelope.sender_agent_id) {
        this.auditRefusal(envelope.sender_agent_id, "replay_detected", "message_id_owned_by_other_sender", envelope.message_id);
        throw new MeshError("replay_detected", "message_id_owned_by_other_sender");
      }
      this.nonceSeen.set(nonceKey, now);
      return {
        deduped: true,
        messageId: envelope.message_id,
        logSeq: existing.log_seq,
        scopeSeq: existing.scope_seq,
        channelKind: existing.channel_kind,
        deliveryStatus: existing.delivery_status,
      };
    }

    const seenAt = this.nonceSeen.get(nonceKey);
    if (seenAt !== undefined && now - seenAt <= LIMITS.nonce_window_s * 1000) {
      this.auditRefusal(envelope.sender_agent_id, "replay_detected", "nonce_reused", envelope.message_id);
      throw new MeshError("replay_detected", "nonce_reused");
    }
    this.pruneNonces(now);

    if (!isMessageType(envelope.message_type)) {
      throw new MeshError("unknown_type", envelope.message_type);
    }
    const classification = classifyRecipient(envelope.recipient_agent_id);
    if (classification === null) {
      throw new MeshError("invalid_envelope", "recipient_agent_id_invalid");
    }
    this.authorizeEnvelope(session, envelope, classification, state);

    const acknowledgementRequired = effectiveAckRequired(
      envelope.message_type,
      envelope.acknowledgement_required,
    );
    const expiry = envelope.expiry ?? defaultExpiryIso(envelope.message_type, now);
    const scopeKey = scopeKeyFor(classification.kind, {
      channel_id: envelope.channel_id ?? classification.channel_id,
      task_id: envelope.task_id ?? classification.task_id,
      sender_agent_id: envelope.sender_agent_id,
      recipient_agent_id: envelope.recipient_agent_id,
    });
    const scopeSeq = (state.scope_seqs[scopeKey] ?? 0) + 1;
    const receivedAt = nowIso(now);
    const nextAttemptAt = acknowledgementRequired
      ? nextAttemptAtIso(this.deliveryPolicy, 1, now)
      : null;

    const event = this.bus.append({
      type: "message.stored",
      actor: envelope.sender_agent_id,
      entity_id: envelope.message_id,
      scope: {
        channel_id: envelope.channel_id ?? classification.channel_id,
        task_id: envelope.task_id ?? classification.task_id,
      },
      payload: {
        message_id: envelope.message_id,
        message_type: envelope.message_type,
        sender_agent_id: envelope.sender_agent_id,
        recipient_agent_id: envelope.recipient_agent_id,
        timestamp: envelope.timestamp,
        received_at: receivedAt,
        delivery_status: "PENDING",
        acknowledgement_required: acknowledgementRequired,
        channel_kind: classification.kind,
        channel_id: envelope.channel_id ?? classification.channel_id,
        task_id: envelope.task_id ?? classification.task_id,
        scope_key: scopeKey,
        scope_seq: scopeSeq,
        attempts: 0,
        next_attempt_at: nextAttemptAt,
        expiry,
        envelope,
      },
    });
    this.nonceSeen.set(nonceKey, now);
    this.audit.append({
      actor: envelope.sender_agent_id,
      action: "message.accepted",
      entity_type: "message",
      entity_id: envelope.message_id,
      detail: {
        message_type: envelope.message_type,
        log_seq: event.seq,
        channel_kind: classification.kind,
        acknowledgement_required: acknowledgementRequired,
      },
    });
    if (envelope.message_type === "PRESENCE") {
      this.applyPresenceEnvelope(envelope, session);
    }
    this.pushMessage(envelope, event.seq);
    return {
      deduped: false,
      messageId: envelope.message_id,
      logSeq: event.seq,
      scopeSeq,
      channelKind: classification.kind,
      deliveryStatus: "PENDING",
    };
  }

  /**
   * Recipient authorization and scope membership (protocol.md §5, §12). A
   * refusal is audited and uses a stable `code`/`detail` pair, never a guess.
   */
  private authorizeEnvelope(
    session: Session,
    envelope: Envelope,
    classification: RecipientClassification,
    state: MeshState,
  ): void {
    if (classification.kind === "TEAM") {
      if (envelope.channel_id === undefined || envelope.channel_id === null) {
        throw new MeshError("invalid_envelope", "channel_id_required");
      }
      if (envelope.channel_id !== classification.channel_id) {
        throw new MeshError("invalid_envelope", "channel_id_mismatch");
      }
    } else if (envelope.channel_id !== undefined && envelope.channel_id !== null) {
      throw new MeshError("invalid_envelope", "channel_id_not_allowed");
    }
    if (classification.kind === "TASK") {
      if (envelope.task_id === undefined || envelope.task_id === null) {
        throw new MeshError("invalid_envelope", "task_id_required");
      }
      if (envelope.task_id !== classification.task_id) {
        throw new MeshError("invalid_envelope", "task_id_mismatch");
      }
    }

    switch (classification.kind) {
      case "DIRECT": {
        if (classification.reserved) return;
        if (envelope.recipient_agent_id === envelope.sender_agent_id) {
          throw new MeshError("invalid_envelope", "self_addressed");
        }
        if (!state.agents[envelope.recipient_agent_id]) {
          this.auditRefusal(
            envelope.sender_agent_id,
            "not_member",
            "unknown_recipient",
            envelope.message_id,
          );
          throw new MeshError("not_member", "unknown_recipient");
        }
        return;
      }
      case "TEAM": {
        const channelId = classification.channel_id as string;
        const channel = state.channels[channelId];
        if (!channel) {
          this.ensureTeamChannel(channelId, session.agent_id);
          return;
        }
        if (channel.archived_at !== null) throw new MeshError("conflict", "channel_archived");
        if (!channel.members.includes(session.agent_id)) {
          this.auditRefusal(
            envelope.sender_agent_id,
            "not_member",
            "channel_membership_required",
            envelope.message_id,
          );
          throw new MeshError("not_member", "channel_membership_required");
        }
        return;
      }
      case "BROADCAST": {
        if (classification.workspace_id !== this.workspaceId) {
          throw new MeshError("not_member", "cross_workspace");
        }
        const broadcast = this.broadcastLimiter.take(session.agent_id, Date.now());
        if (!broadcast.ok) {
          throw new MeshError("rate_limited", "broadcast_rate_limited", 429, broadcast.retry_after_s);
        }
        return;
      }
      case "TASK":
      case "SUPERVISOR":
        return;
      default:
        return;
    }
  }

  /** A TEAM channel is created by its first sender; membership is explicit after that. */
  private ensureTeamChannel(channelId: string, creator: string): void {
    const now = nowIso();
    this.bus.append({
      type: "channel.created",
      actor: creator,
      entity_id: channelId,
      payload: {
        channel_id: channelId,
        kind: "TEAM_CHANNEL",
        title: null,
        task_id: null,
        members: [creator],
        created_by: creator,
        created_at: now,
        retention_days: 30,
      },
    });
    this.audit.append({
      actor: creator,
      action: "channel.created",
      entity_type: "channel",
      entity_id: channelId,
      detail: { implicit: true },
    });
  }

  /** Best-effort real-time push; the inbox remains the source of truth. */
  private pushMessage(envelope: Envelope, logSeq: number): void {
    const state = this.store.state();
    const record = state.messages[envelope.message_id];
    if (!record) return;
    for (const connection of this.connections.values()) {
      if (!connection.hello) continue;
      if (connection.ws.readyState !== WebSocket.OPEN) continue;
      if (!isInboxItem(record, connection.session.agent_id, state.channels)) continue;
      try {
        connection.ws.send(JSON.stringify({
          frame: "message",
          log_seq: logSeq,
          scope_seq: record.scope_seq,
          channel_kind: record.channel_kind,
          envelope,
        }));
      } catch {
        // A dead subscriber is dropped by its close handler.
      }
    }
  }

  private ackMessage(
    session: Session,
    messageId: string,
    status: AckStatus,
    code: string | null,
    note: string | null,
  ): { ack: MessageAckRecord; deduped: boolean } {
    const state = this.store.state();
    const record = state.messages[messageId];
    if (!record) throw new MeshError("not_member", "unknown_message");
    if (!canAcknowledge(record, session.agent_id, state.channels)) {
      this.auditRefusal(session.agent_id, "not_member", "not_a_recipient", messageId);
      throw new MeshError("not_member", "not_a_recipient");
    }
    if (record.delivery_status === "EXPIRED" || record.delivery_status === "DEAD_LETTERED") {
      throw new MeshError("conflict", "message_terminal");
    }
    const existing = record.acks[session.agent_id];
    if (existing) {
      if (existing.status === status) return { ack: existing, deduped: true };
      throw new MeshError("conflict", "ack_status_conflict");
    }
    const now = Date.now();
    const ack: MessageAckRecord = {
      status,
      code,
      note,
      acked_at: nowIso(now),
    };
    this.bus.append({
      type: "message.acked",
      actor: session.agent_id,
      entity_id: messageId,
      scope: { channel_id: record.channel_id, task_id: record.task_id },
      payload: {
        message_id: messageId,
        acked_by: session.agent_id,
        ack_status: status,
        code,
        note,
        acked_at: ack.acked_at,
      },
    });
    this.audit.append({
      actor: session.agent_id,
      action: "message.acked",
      entity_type: "message",
      entity_id: messageId,
      detail: { status, channel_kind: record.channel_kind },
    });
    return { ack, deduped: false };
  }

  /**
   * Retry and expiry sweep. Only unacknowledged messages are retried; after
   * `maxAttempts` the message is dead-lettered, and an expired message is never
   * retried and never reaches the dead-letter queue (protocol.md §7).
   */
  private sweepDelivery(): void {
    if (this.stopped) return;
    const now = Date.now();
    const state = this.store.state();
    for (const record of Object.values(state.messages)) {
      const status = record.delivery_status;
      if (status === "ACKED" || status === "EXPIRED" || status === "DEAD_LETTERED") continue;
      if (record.expiry !== null && Date.parse(record.expiry) <= now) {
        this.bus.append({
          type: "message.expired",
          actor: DAEMON_AGENT_ID,
          entity_id: record.message_id,
          scope: { channel_id: record.channel_id, task_id: record.task_id },
          payload: {
            message_id: record.message_id,
            expired_at: nowIso(now),
            expiry: record.expiry,
          },
        });
        this.audit.append({
          actor: DAEMON_AGENT_ID,
          action: "message.expired",
          entity_type: "message",
          entity_id: record.message_id,
          detail: { expiry: record.expiry },
        });
        continue;
      }
      if (!record.acknowledgement_required) continue;
      if (record.next_attempt_at === null) continue;
      const due = Date.parse(record.next_attempt_at);
      if (!Number.isFinite(due) || due > now) continue;
      const attempts = record.attempts + 1;
      if (attempts >= this.deliveryPolicy.maxAttempts) {
        const deadLetter: DeadLetterRecord = {
          message_id: record.message_id,
          recipient_agent_id: record.recipient_agent_id,
          sender_agent_id: record.sender_agent_id,
          channel_kind: record.channel_kind,
          attempts,
          reason: "max_attempts",
          dead_lettered_at: nowIso(now),
          log_seq: record.log_seq,
          envelope: record.envelope,
        };
        this.bus.append({
          type: "message.dead_lettered",
          actor: DAEMON_AGENT_ID,
          entity_id: record.message_id,
          scope: { channel_id: record.channel_id, task_id: record.task_id },
          payload: {
            message_id: record.message_id,
            attempts,
            reason: "max_attempts",
            dead_lettered_at: deadLetter.dead_lettered_at,
          },
        });
        this.store.appendDeadLetter(deadLetter);
        this.audit.append({
          actor: DAEMON_AGENT_ID,
          action: "message.dead_lettered",
          entity_type: "message",
          entity_id: record.message_id,
          detail: { attempts, reason: "max_attempts" },
        });
      } else {
        this.bus.append({
          type: "message.retry_scheduled",
          actor: DAEMON_AGENT_ID,
          entity_id: record.message_id,
          scope: { channel_id: record.channel_id, task_id: record.task_id },
          payload: {
            message_id: record.message_id,
            attempts,
            next_attempt_at: nowIso(now + retryDelayMs(this.deliveryPolicy, attempts)),
            last_error: "ack_timeout",
          },
        });
      }
    }
  }

  private applyPresenceEnvelope(envelope: Envelope, session: Session): void {
    const action = envelope.payload.action;
    const now = Date.now();
    try {
      if (action === "REGISTER" || action === "HEARTBEAT") {
        const requested = typeof envelope.payload.state === "string" && isPresenceState(envelope.payload.state)
          ? envelope.payload.state
          : undefined;
        const result = this.tracker.heartbeat(
          envelope.sender_agent_id,
          session.session_id,
          requested,
          now,
          this.options.heartbeatTtlMs as number,
        );
        if (result.change) this.appendPresenceChange(result.change, "presence_envelope");
        return;
      }
      if (action === "LEAVE") {
        const change = this.tracker.setState(envelope.sender_agent_id, "STOPPED", "presence_leave", now);
        this.appendPresenceChange(change, "presence_leave");
        for (const closed of this.sessions.closeAgentSessions(envelope.sender_agent_id, "presence_leave", now)) {
          this.appendSessionClosed(closed, "presence_leave", now);
        }
        return;
      }
      if (action === "UPDATE" && typeof envelope.payload.state === "string" && isPresenceState(envelope.payload.state)) {
        const change = this.tracker.setState(
          envelope.sender_agent_id,
          envelope.payload.state,
          "presence_update",
          now,
        );
        this.appendPresenceChange(change, "presence_update");
      }
    } catch (error) {
      if (error instanceof MeshError) throw error;
    }
  }

  private pruneNonces(now: number): void {
    if (this.nonceSeen.size < 5000) return;
    const cutoff = now - LIMITS.nonce_window_s * 1000;
    for (const [key, timestamp] of this.nonceSeen) {
      if (timestamp < cutoff) this.nonceSeen.delete(key);
    }
  }

  private auditRefusal(actor: string, code: string, detail: string | null, messageId: string | null): void {
    try {
      this.audit.append({
        actor,
        action: "message.refused",
        entity_type: "message",
        entity_id: messageId,
        detail: { code, detail },
      });
    } catch {
      // Auditing a refusal must not mask the refusal itself.
    }
  }

  // --- auth and helpers -----------------------------------------------------

  private requireSession(request: http.IncomingMessage): Session {
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    if (!token) throw new MeshError("unauthorized", "session_token_required", 401);
    const session = this.sessions.authenticate(token);
    if (!session) throw new MeshError("unauthorized", "session_token_invalid", 403);
    return session;
  }

  private requireOperator(request: http.IncomingMessage): void {
    const rate = this.operatorLimiter.take(request.socket.remoteAddress ?? "unknown", Date.now());
    if (!rate.ok) {
      throw new MeshError("rate_limited", "operator_rate_limited", 429, rate.retry_after_s);
    }
    const token = tokenFromAuthorizationHeader(request.headers.authorization);
    if (!token) throw new MeshError("unauthorized", "operator_token_required", 401);
    if (!tokenMatches(token, this.operatorTokenHash)) {
      throw new MeshError("unauthorized", "operator_token_invalid", 403);
    }
  }

  /**
   * Loopback is not an authorization boundary. DNS rebinding makes a hostile
   * page look same-origin at http://evil.example:<port> while the socket lands
   * here, so the Host must be one of this daemon's own authorities. Browser
   * requests must also carry an origin this daemon serves; a missing Origin is
   * a native client (CLI/adapter) and is allowed.
   */
  private validateHostAndOrigin(request: http.IncomingMessage): void {
    const port = String(this.port);
    const authorities = new Set([`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]);
    const host = (request.headers.host ?? "").toLowerCase();
    if (!authorities.has(host)) {
      throw new MeshError("unauthorized", "host_not_allowed", 403);
    }
    const origin = request.headers.origin;
    if (origin === undefined) return;
    const origins = new Set([
      `http://127.0.0.1:${port}`,
      `http://localhost:${port}`,
      `http://[::1]:${port}`,
    ]);
    if (!origins.has(origin.toLowerCase())) {
      throw new MeshError("unauthorized", "origin_not_allowed", 403);
    }
  }

  private async readJsonBody(request: http.IncomingMessage): Promise<unknown> {
    // A JSON content type forces a CORS preflight for cross-site requests and
    // rejects the text/plain "simple request" CSRF shape.
    const contentType = request.headers["content-type"];
    if (typeof contentType !== "string" || !/^application\/json(\s*;|$)/i.test(contentType.trim())) {
      throw new MeshError("invalid_envelope", "content_type_must_be_json", 415);
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += buffer.length;
      if (size > LIMITS.max_envelope_bytes * 4) {
        throw new MeshError("payload_too_large", "body_too_large");
      }
      chunks.push(buffer);
    }
    if (size === 0) return {};
    const text = Buffer.concat(chunks).toString("utf8");
    try {
      return JSON.parse(text);
    } catch {
      throw new MeshError("invalid_envelope", "body_not_json");
    }
  }

  private sendJson(response: http.ServerResponse, status: number, body: unknown): void {
    if (response.writableEnded) return;
    const text = JSON.stringify(body);
    response.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "connection": "close",
      "x-usb-mesh-protocol": MESH_PROTOCOL_VERSION,
      "content-length": Buffer.byteLength(text),
    });
    response.end(text);
  }

  private sendError(response: http.ServerResponse, error: unknown): void {
    const meshError = error instanceof MeshError
      ? error
      : new MeshError("invalid_envelope", "internal_error", 500);
    const status = meshError.httpStatus;
    const body: Record<string, unknown> = {
      schema: ERROR_SCHEMA,
      protocol_version: MESH_PROTOCOL_VERSION,
      cursor: (() => {
        try {
          return this.store.state().cursor;
        } catch {
          return encodeCursor(0);
        }
      })(),
      error: meshError.toJSON(),
    };
    if (meshError.retryAfterS !== undefined) body.retry_after_s = meshError.retryAfterS;
    this.sendJson(response, status, body);
  }
}

const BROADCAST_EVENT_TYPES = new Set([
  "presence.changed",
  "lease.expired",
  "message.stored",
  "message.delivered",
  "message.retry_scheduled",
  "message.acked",
  "message.dead_lettered",
  "message.expired",
  "channel.created",
  "session.opened",
  "session.closed",
  "agent.registered",
  "agent.updated",
  "agent.trust_changed",
  "workspace.registered",
  "resource.registered",
  "lock.granted",
  "lock.renewed",
  "lock.released",
  "lock.expired",
  "lock.revoked",
  "conflict.opened",
  "conflict.resolved",
  "transfer.created",
  "transfer.accepted",
  "task.created",
  "task.assigned",
  "task.transitioned",
  "task.dependency_added",
  "task.handoff_offered",
  "task.handoff_responded",
  "decision.proposed",
  "decision.voted",
  "decision.superseded",
  "council.created",
  "council.membership_changed",
  "daemon.stopping",
  "operator.snapshot",
]);

/** Event category used by WebSocket subscriptions (RESOURCE, LOCK, CONFLICT, …). */
function eventCategory(type: string): string {
  if (type.startsWith("lock.")) return "LOCK";
  if (type.startsWith("conflict.")) return "CONFLICT";
  if (type.startsWith("resource.")) return "RESOURCE";
  if (type.startsWith("transfer.")) return "TRANSFER";
  if (type.startsWith("workspace.")) return "WORKSPACE";
  if (type.startsWith("task.")) return "TASK";
  if (type.startsWith("decision.")) return "DECISION";
  if (type.startsWith("council.")) return "COUNCIL";
  if (type.startsWith("agent.")) return "AGENT";
  if (type.startsWith("message.")) return "MESSAGE";
  if (type.startsWith("presence.") || type === "lease.expired") return "PRESENCE";
  if (type.startsWith("session.")) return "SESSION";
  if (type.startsWith("channel.")) return "CHANNEL";
  return "EVENT";
}

function messageIdOf(input: unknown): string | null {
  if (!isRecord(input)) return null;
  return typeof input.message_id === "string" ? input.message_id : null;
}

function resolveDaemonStateDir(options: DaemonOptions): string {
  if (options.stateDir !== undefined) return path.resolve(options.stateDir);
  if (options.workspaceId !== undefined) {
    const root = path.resolve(options.stateRoot ?? defaultStateRoot());
    return path.join(root, options.workspaceId);
  }
  return resolveStateDir({ stateRoot: options.stateRoot });
}

export async function startDaemon(options: DaemonOptions = {}): Promise<MeshDaemon> {
  return MeshDaemon.start(options);
}
