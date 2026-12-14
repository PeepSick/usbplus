#!/usr/bin/env node
/**
 * `mesh-ws-adapter` — the real family-B WebSocket push adapter.
 *
 * A long-lived process that plugs a custom CLI agent into the mesh:
 *
 *   register (HTTP, Ed25519 proof) -> `hello` -> `subscribe` -> `resume`
 *   -> pushed `message` frames -> ACK -> heartbeat -> reconnect (cursor) /
 *   re-register (expired session) -> graceful shutdown.
 *
 * The protocol behaviour lives in `AdapterCore` (`dist/adapters/sdk`, no socket
 * or HTTP code); this file supplies the real `ws` transport, the real HTTP
 * registration/lock calls and structured logging.
 *
 * Control channel (stdin JSON lines, `--control`): status, send, send_raw, ack,
 * force_ack, lock, unlock, heartbeat, rewind, drop_socket, offline, online,
 * shutdown. Replies are JSON lines on stdout so the behaviour suite and the
 * evidence recorder drive one real process, never a mock.
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import WebSocket from "ws";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.join(here, "..");

function parseArgs(argv) {
  const flags = { control: false };
  const valueFlags = new Set([
    "agent", "root", "workspace", "identity", "daemon-url", "cursor", "queue-max",
    "overflow", "heartbeat-ms", "session-check-ms", "backoff-base-ms", "backoff-max-ms",
    "handler-delay-ms", "exit-after-ms", "log-file", "subscribe", "display-name",
  ]);
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--control") {
      flags.control = true;
    } else if (arg === "--json") {
      flags.json = true;
    } else if (valueFlags.has(arg.replace(/^--/, ""))) {
      const key = arg.replace(/^--/, "");
      const value = argv[index + 1];
      if (value === undefined) throw new Error(`${arg} needs a value`);
      flags[key] = value;
      index += 1;
    } else if (arg === "--help" || arg === "-h") {
      flags.help = true;
    } else {
      throw new Error(`unknown option ${arg}`);
    }
  }
  return flags;
}

function intFlag(value, fallback, name) {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(String(value))) throw new Error(`--${name} must be a number`);
  return Number(value);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** `ws` transport implementing the SDK's TransportAdapter contract. */
class WsTransport {
  constructor(log) {
    this.name = "ws";
    this.push = true;
    this.poll = true;
    this.log = log;
    this.socket = null;
    this.frameHandlers = new Set();
    this.closeHandlers = new Set();
    this.intentional = false;
  }

  onFrame(handler) {
    this.frameHandlers.add(handler);
    return () => this.frameHandlers.delete(handler);
  }

  onClose(handler) {
    this.closeHandlers.add(handler);
    return () => this.closeHandlers.delete(handler);
  }

  async connect(url, token) {
    this.intentional = false;
    const socket = new WebSocket(url, {
      headers: { authorization: `Bearer ${token}` },
      handshakeTimeout: 10_000,
    });
    this.socket = socket;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("ws_open_timeout")), 10_000);
      const onOpen = () => {
        clearTimeout(timer);
        cleanup();
        resolve();
      };
      const onError = (error) => {
        clearTimeout(timer);
        cleanup();
        reject(error instanceof Error ? error : new Error(String(error)));
      };
      const onUnexpected = (_request, response) => {
        clearTimeout(timer);
        cleanup();
        const status = response?.statusCode ?? 0;
        reject(new Error(`ws_http_${status}`));
      };
      const cleanup = () => {
        socket.off("open", onOpen);
        socket.off("error", onError);
        socket.off("unexpected-response", onUnexpected);
      };
      socket.once("open", onOpen);
      socket.once("error", onError);
      socket.once("unexpected-response", onUnexpected);
    });
    socket.on("message", (raw) => {
      let frame;
      try {
        frame = JSON.parse(typeof raw === "string" ? raw : raw.toString("utf8"));
      } catch {
        return;
      }
      if (!isRecord(frame)) return;
      for (const handler of this.frameHandlers) {
        try {
          handler(frame);
        } catch {
          // A handler cannot break the transport.
        }
      }
    });
    socket.on("error", () => {
      // The close handler owns recovery.
    });
    socket.on("close", (code, reason) => {
      if (socket !== this.socket) return;
      const info = { code, reason: String(reason ?? ""), wasClean: code === 1000 };
      if (!this.intentional) this.log("warn", "ws.closed", info);
      for (const handler of this.closeHandlers) {
        try {
          handler(info);
        } catch {
          // ignore
        }
      }
    });
  }

  get open() {
    return this.socket !== null && this.socket.readyState === WebSocket.OPEN;
  }

  send(frame) {
    if (!this.open) throw new Error("ws_not_open");
    this.socket.send(JSON.stringify(frame));
  }

  /** Forced drop without a close handshake (simulates a network failure). */
  abort() {
    this.intentional = false;
    try {
      this.socket?.terminate();
    } catch {
      // Already gone.
    }
  }

  async close(reason = "adapter_shutdown") {
    this.intentional = true;
    if (!this.socket) return;
    const socket = this.socket;
    this.socket = null;
    try {
      if (socket.readyState === WebSocket.OPEN) socket.close(1000, reason);
      else socket.terminate?.();
    } catch {
      // Already gone.
    }
  }
}

const DECLARED_CAPABILITIES = {
  presence: { state: "degraded", reason: "heartbeat every 15 s while the adapter process lives; a dead process is only detected at the presence TTL" },
  "messaging.direct": { state: "degraded", reason: "real server push observed; at-least-once delivery with a bounded queue, so overflow can drop the oldest message (no exactly-once claim)" },
  "messaging.team": { state: "degraded", reason: "same push transport as DIRECT; TEAM traffic not exercised in the runtime bundle" },
  "events.publish": { state: "degraded", reason: "REPORT/ALERT can be sent over `send`; not exercised in the runtime bundle" },
  "events.subscribe": { state: "supported" },
  "resources.lock": { state: "degraded", reason: "advisory to non-mesh tooling; WRITE lock + release observed over the session" },
  "tasks.claim": { state: "unsupported", reason: "not implemented by the family-B adapter" },
  "tasks.report": { state: "unsupported", reason: "not implemented by the family-B adapter" },
  "tasks.handoff": { state: "unsupported", reason: "not implemented by the family-B adapter" },
  "observation.file_write": { state: "unsupported", reason: "no write interception (D6)" },
  "observation.process": { state: "unsupported", reason: "no process observation surface" },
  "identity.attestation": { state: "unsupported", reason: "USB cannot attest the process holding the key (ADR-0005)" },
};

async function loadRuntime() {
  const dist = path.join(pkgRoot, "dist", "index.js");
  if (!fs.existsSync(dist)) {
    throw new Error("packages/mesh is not built: run `npx tsc -p packages/mesh/tsconfig.json`");
  }
  return import(pathToFileURL(dist).href);
}

function readDaemonInfo(stateDir) {
  const file = path.join(stateDir, "daemon.json");
  const info = readJson(file);
  if (info.schema !== "usb-mesh-daemon/v1") throw new Error(`unexpected daemon schema at ${file}`);
  return info;
}

/** Real HTTP registration with the adapter's Ed25519 identity. */
async function registerAgent({ runtime, identity, baseUrl, displayName }) {
  const proof = runtime.createRegistrationProof(identity, displayName);
  const response = await fetch(`${baseUrl}/mesh/v1/agents/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(proof),
  });
  const text = await response.text();
  let body = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  if (response.status !== 201 || !isRecord(body)) {
    const error = new Error(`registration_failed_${response.status}`);
    error.status = response.status;
    error.body = body;
    throw error;
  }
  return body;
}

export async function runWsAdapter(argv) {
  const flags = parseArgs(argv);
  if (flags.help) {
    process.stdout.write(`usage: mesh-ws-adapter --agent <id> [--root DIR] [--control]

  --agent <id>             identity label under <state-root>/agents/<id>.json
  --root DIR               state root (default $USB_MESH_HOME or ~/.usb-mesh)
  --workspace ws_...       workspace id (default: daemon.json)
  --identity FILE          explicit usb-mesh-identity/v1 file
  --daemon-url URL         daemon base URL (default: daemon.json)
  --cursor C               resume cursor before the first subscribe
  --queue-max N            bounded inbound queue (default 256)
  --overflow drop_oldest|drop_new  explicit overflow policy (default drop_oldest)
  --heartbeat-ms N         WS presence heartbeat interval (default 15000)
  --session-check-ms N     HTTP session liveness probe interval (default 30000)
  --backoff-base-ms N      reconnect base delay (default 250)
  --backoff-max-ms N       reconnect max delay (default 15000)
  --handler-delay-ms N     test/controlled slow consumer (default 0)
  --exit-after-ms N        stop cleanly after N ms (evidence/test convenience)
  --log-file FILE          also append structured logs here
  --control                accept JSON control lines on stdin
`);
    return;
  }
  const agentLabel = flags.agent;
  if (typeof agentLabel !== "string" || !/^[A-Za-z0-9._-]+$/.test(agentLabel)) {
    throw new Error("--agent <id> is required (letters, digits, dot, underscore, dash)");
  }

  const runtime = await loadRuntime();
  const { AdapterCore } = runtime;
  if (typeof AdapterCore !== "function") {
    throw new Error("dist/adapters/sdk is missing from the build");
  }

  // Isolated state: HOME/USERPROFILE and USB_MESH_HOME are already redirected by
  // the caller; everything this process writes stays under that root.
  const stateRoot = flags.root ?? process.env.USB_MESH_HOME
    ?? path.join(process.env.USERPROFILE ?? process.env.HOME ?? process.cwd(), ".usb-mesh");
  let stateDir;
  if (flags["daemon-url"] !== undefined) {
    stateDir = null;
  } else {
    // Resolve the workspace the same way the CLI does: explicit workspace wins,
    // otherwise the single workspace under the root.
    const workspaceFlag = flags.workspace;
    if (workspaceFlag !== undefined) {
      stateDir = path.join(stateRoot, workspaceFlag);
    } else {
      const candidates = fs.existsSync(stateRoot)
        ? fs.readdirSync(stateRoot, { withFileTypes: true })
          .filter((entry) => entry.isDirectory() && entry.name.startsWith("ws_"))
          .map((entry) => path.join(stateRoot, entry.name))
          .filter((dir) => fs.existsSync(path.join(dir, "daemon.json")))
        : [];
      if (candidates.length !== 1) {
        throw new Error(`expected exactly one workspace with daemon.json under ${stateRoot}, found ${candidates.length}`);
      }
      stateDir = candidates[0];
    }
  }
  const info = stateDir === null ? null : readDaemonInfo(stateDir);
  let baseUrl = flags["daemon-url"] ?? `http://${info.host}:${info.port}`;
  let daemonInfo = info;
  if (daemonInfo === null) {
    const response = await fetch(`${baseUrl}/mesh/v1/status`);
    if (!response.ok) throw new Error(`daemon unreachable at ${baseUrl}`);
    daemonInfo = { workspace_id: flags.workspace };
  }

  const logFile = flags["log-file"] ?? null;
  const writeLog = (line) => {
    process.stderr.write(`${line}\n`);
    if (logFile !== null) {
      try {
        fs.appendFileSync(logFile, `${line}\n`);
      } catch {
        // Logging must never take the adapter down.
      }
    }
  };
  const log = (level, event, fields = {}) => {
    writeLog(JSON.stringify({
      ts: new Date().toISOString(),
      level,
      adapter: "custom-ws",
      agent: agentLabel,
      event,
      ...fields,
    }));
  };
  const reply = (type, fields = {}) => {
    process.stdout.write(`${JSON.stringify({ type, agent: agentLabel, ...fields })}\n`);
  };

  // Identity: reuse the mesh CLI/MCP identity file when present, so the adapter
  // is the same agent across processes and restarts.
  const { loadOrCreateAgentIdentity } = await import(pathToFileURL(path.join(here, "mesh-mcp.mjs")).href);
  const identityBundle = flags.identity !== undefined
    ? {
      identity: runtime.identityFromFile(readJson(flags.identity)),
      file: flags.identity,
      created: false,
    }
    : loadOrCreateAgentIdentity(runtime, stateRoot, agentLabel);
  const identity = identityBundle.identity;
  log("info", "identity.loaded", {
    agent_id: identity.agent_id,
    key_id: identity.key_id,
    file: identityBundle.file,
    created: identityBundle.created,
  });

  const transport = new WsTransport(log);
  const core = new AdapterCore({
    agentId: identity.agent_id,
    workspaceId: daemonInfo.workspace_id,
    transport,
    capabilities: DECLARED_CAPABILITIES,
    maxQueue: intFlag(flags["queue-max"], 256, "queue-max"),
    overflowPolicy: flags.overflow === "drop_new" ? "drop_new" : "drop_oldest",
    backoffBaseMs: intFlag(flags["backoff-base-ms"], 250, "backoff-base-ms"),
    backoffMaxMs: intFlag(flags["backoff-max-ms"], 15_000, "backoff-max-ms"),
    autoAck: true,
  });

  const heartbeatMs = intFlag(flags["heartbeat-ms"], 15_000, "heartbeat-ms");
  const sessionCheckMs = intFlag(flags["session-check-ms"], 30_000, "session-check-ms");
  const handlerDelayMs = intFlag(flags["handler-delay-ms"], 0, "handler-delay-ms");
  const subscribeScopes = (flags.subscribe ?? "PRESENCE,LOCK,TASK,DECISION,CHANNEL,AGENT")
    .split(",").map((entry) => entry.trim()).filter(Boolean)
    .map((kind) => ({ kind }));

  let sessionToken = null;
  let shuttingDown = false;
  let paused = false;
  let reconnecting = false;
  let reconnectRequested = false;
  let reconnectTimer = null;
  let heartbeatTimer = null;
  let sessionCheckTimer = null;
  let exitTimer = null;
  const receivedLog = [];
  let lockState = null;

  const refreshDaemonInfo = () => {
    if (stateDir === null) return;
    try {
      daemonInfo = readDaemonInfo(stateDir);
      if (flags["daemon-url"] === undefined) baseUrl = `http://${daemonInfo.host}:${daemonInfo.port}`;
    } catch {
      // Keep the last known address; a restart rewrites daemon.json.
    }
  };

  const httpJson = async (method, pathname, options = {}) => {
    const headers = { "content-type": "application/json" };
    if (options.token) headers.authorization = `Bearer ${options.token}`;
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    const text = await response.text();
    let body = null;
    try {
      body = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    return { status: response.status, body, text };
  };

  const register = async () => {
    const welcome = await registerAgent({
      runtime,
      identity,
      baseUrl,
      displayName: `usb mesh family-B adapter (${agentLabel})`,
    });
    sessionToken = welcome.session_token;
    log("info", "registered", {
      session_id: welcome.session_id,
      session_expires_at: welcome.session_expires_at ?? null,
      cursor: welcome.cursor,
      workspace_id: welcome.workspace_id,
      transport: "HTTP+WS",
    });
    return welcome;
  };

  const sendHeartbeat = async (state = "ONLINE") => {
    if (!transport.open) return;
    try {
      await core.sendControl({ frame: "heartbeat", presence_state: state });
    } catch (error) {
      log("warn", "heartbeat.ws_failed", { detail: error instanceof Error ? error.message : String(error) });
    }
  };

  /**
   * HTTP liveness probe. The WS handler keeps an already-open socket alive even
   * after the session TTL elapses, so the adapter must ask an authenticated HTTP
   * route: a 401 is the authoritative "session expired" signal.
   */
  const sessionCheck = async () => {
    if (shuttingDown || sessionToken === null) return;
    try {
      const response = await httpJson("POST", `/mesh/v1/agents/${encodeURIComponent(identity.agent_id)}/heartbeat`, {
        token: sessionToken,
        body: { presence_state: "ONLINE" },
      });
      if (response.status === 401 || response.status === 403) {
        log("warn", "session.expired", { status: response.status, session_id: core.currentSession?.session_id ?? null });
        core.sessionCheckFailed(response.status, `http_${response.status}`);
        sessionToken = null;
        void forceReconnect("session_expired");
      }
    } catch (error) {
      log("warn", "session_check.failed", { detail: error instanceof Error ? error.message : String(error) });
    }
  };

  const clearReconnectTimer = () => {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const scheduleReconnect = () => {
    if (shuttingDown || paused) return;
    if (reconnecting) {
      // A forced reconnect (session expiry, control `online`) arrived while an
      // attempt was in flight; run exactly one more attempt when it finishes.
      reconnectRequested = true;
      return;
    }
    refreshDaemonInfo();
    const plan = core.nextReconnectPlan();
    log("info", "reconnect.scheduled", { ...plan });
    reconnecting = true;
    const needRegister = plan.action === "reregister" || sessionToken === null;
    clearReconnectTimer();
    reconnectTimer = setTimeout(() => {
      void (async () => {
        try {
          let welcome = null;
          if (needRegister) {
            welcome = await register().catch((error) => {
              if (error.status === 401 || error.status === 403) {
                core.sessionCheckFailed(error.status, "registration_refused");
              }
              throw error;
            });
          }
          const workspaceId = welcome?.workspace_id
            ?? core.currentSession?.workspace_id
            ?? daemonInfo.workspace_id;
          await transport.connect(socketUrl(daemonInfo, workspaceId), sessionToken);
          await handshake(welcome);
          reconnecting = false;
          log("info", "reconnected", {
            session_id: core.currentSession?.session_id ?? null,
            cursor: core.cursor,
            registered: needRegister,
          });
          if (reconnectRequested) {
            reconnectRequested = false;
            scheduleReconnect();
          }
        } catch (error) {
          reconnecting = false;
          log("warn", "reconnect.failed", {
            detail: error instanceof Error ? error.message : String(error),
            cursor: core.cursor,
          });
          if (/ws_http_(401|403|404)/.test(String(error?.message))) {
            core.markSessionExpired("ws_upgrade_unauthorized");
            sessionToken = null;
          }
          if (reconnectRequested) reconnectRequested = false;
          scheduleReconnect();
        }
      })();
    }, plan.delayMs);
  };

  const forceReconnect = async (reason) => {
    if (shuttingDown) return;
    log("info", "reconnect.forced", { reason });
    clearReconnectTimer();
    try {
      await transport.close(reason);
    } catch {
      // ignore
    }
    scheduleReconnect();
  };

  const handshake = async (welcome) => {
    if (welcome !== null) core.applyWelcome(welcome);
    await core.sendControl({
      frame: "hello",
      protocol_version: runtime.MESH_PROTOCOL_VERSION,
      min_protocol_version: 1,
      max_protocol_version: 1,
      cursor: core.cursor,
    });
    const welcomeFrame = await core.waitForFrame((frame) => frame.frame === "welcome", 8_000);
    const session = core.applyWelcome(welcomeFrame);
    await core.sendControl({ frame: "subscribe", scopes: subscribeScopes });
    await core.sendControl(core.resumeFrame());
    core.markReconnected();
    log("info", "resume.sent", {
      cursor: core.cursor,
      session_id: session.session_id,
      scopes: subscribeScopes.map((scope) => scope.kind),
    });
    await sendHeartbeat("ONLINE");
    return session;
  };

  // Inbound handling: log, (optionally) slow down so backpressure is observable,
  // and let the core ACK. The handler never polls: delivery is the push frame.
  core.onEvent((event) => {
    if (event.type === "message") {
      const message = event.message;
      receivedLog.push({
        message_id: message.message_id,
        log_seq: message.log_seq,
        scope_seq: message.scope_seq,
        scope_key: message.scope_key,
        delivery: message.delivery,
      });
      if (receivedLog.length > 500) receivedLog.shift();
      log("info", "message.received", {
        message_id: message.message_id,
        sender_agent_id: message.envelope.sender_agent_id,
        recipient_agent_id: message.envelope.recipient_agent_id,
        message_type: message.envelope.message_type,
        log_seq: message.log_seq,
        scope_seq: message.scope_seq,
        scope_key: message.scope_key,
        delivery: message.delivery,
      });
      if (handlerDelayMs > 0) {
        // Synchronous busy-wait would block the event loop; this handler is
        // awaited by the core's drain loop, so a real delay is a real backlog.
        return sleep(handlerDelayMs);
      }
      return;
    }
    if (event.type === "ack") {
      log("info", "message.acked", { message_id: event.message_id, status: event.status });
      return;
    }
    if (event.type === "overflow") {
      log("warn", "queue.overflow", {
        policy: event.policy,
        dropped_message_id: event.dropped_message_id,
        queued: event.queued,
      });
      return;
    }
    if (event.type === "session") {
      log("info", "session.state", { state: event.state, reason: event.reason });
      return;
    }
    if (event.type === "error") {
      log("warn", "frame.error", { code: event.code, detail: event.detail });
      return;
    }
    if (event.type === "reconnect") {
      log("info", "reconnect.plan", { ...event.plan });
    }
  });

  // Raw frames the core does not consume: lock results, pong, presence echo.
  core.onRawFrame((frame) => {
    if (frame.frame === "presence") {
      log("debug", "presence.echo", { state: frame.state, lease_expires_at: frame.lease_expires_at });
    } else if (frame.frame === "pong") {
      log("debug", "pong", { now: frame.now });
    }
  });

  transport.onClose((info) => {
    if (shuttingDown) return;
    log("warn", "ws.closed", { code: info.code, reason: info.reason, cursor: core.cursor });
    scheduleReconnect();
  });

  core.start();

  // --- connect -------------------------------------------------------------
  const welcome = await register();
  if (flags.cursor !== undefined) core.setCursor(flags.cursor);
  await transport.connect(socketUrl(daemonInfo, welcome.workspace_id), sessionToken);
  const session = await handshake(welcome);
  reply("ready", {
    agent_id: identity.agent_id,
    session_id: session.session_id,
    workspace_id: session.workspace_id,
    cursor: core.cursor,
    capabilities: core.negotiatedCapabilities(),
  });
  log("info", "adapter.ready", {
    session_id: session.session_id,
    cursor: core.cursor,
    queue_max: intFlag(flags["queue-max"], 256, "queue-max"),
    overflow: flags.overflow === "drop_new" ? "drop_new" : "drop_oldest",
  });

  heartbeatTimer = setInterval(() => void sendHeartbeat("ONLINE"), heartbeatMs);
  if (sessionCheckMs > 0) {
    sessionCheckTimer = setInterval(() => void sessionCheck(), sessionCheckMs);
  }

  // --- control / shutdown --------------------------------------------------
  let rl = null;
  const shutdown = async (reason = "shutdown") => {
    if (shuttingDown) return;
    shuttingDown = true;
    log("info", "adapter.stopping", { reason, cursor: core.cursor });
    clearInterval(heartbeatTimer);
    clearInterval(sessionCheckTimer);
    clearTimeout(exitTimer);
    clearReconnectTimer();
    rl?.close();
    await core.stop(reason);
    reply("stopped", {
      agent_id: identity.agent_id,
      session_id: core.currentSession?.session_id ?? null,
      cursor: core.cursor,
      metrics: core.metrics(),
    });
    log("info", "adapter.stopped", { reason, metrics: core.metrics() });
    process.exitCode = 0;
    // Give stdout/stderr a tick to flush before the process ends.
    setTimeout(() => process.exit(0), 20);
  };

  if (flags["exit-after-ms"] !== undefined) {
    exitTimer = setTimeout(() => void shutdown("exit_after_ms"), intFlag(flags["exit-after-ms"], 0, "exit-after-ms"));
  }
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  const buildAndSend = async (input) => {
    const envelope = runtime.signEnvelope(runtime.createEnvelope({
      sender_agent_id: identity.agent_id,
      recipient_agent_id: input.to,
      workspace_id: session.workspace_id,
      message_type: input.type ?? "MESSAGE",
      payload: input.payload ?? { text: input.text ?? "" },
      acknowledgement_required: input.ack_required === true,
      correlation_id: input.correlation_id ?? null,
    }), identity);
    const receipt = await core.sendEnvelope(envelope);
    return { envelope, receipt };
  };

  if (flags.control) {
    rl = readline.createInterface({ input: process.stdin, terminal: false });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (trimmed.length === 0) return;
      let command;
      try {
        command = JSON.parse(trimmed);
      } catch {
        reply("control_error", { reason: "not_json" });
        return;
      }
      void (async () => {
        try {
          switch (command.cmd) {
            case "status":
              reply("status", { ...core.snapshot(), lock: lockState });
              return;
            case "metrics":
              reply("metrics", core.metrics());
              return;
            case "send": {
              const sent = await buildAndSend({
                to: command.to,
                text: command.text,
                type: command.type,
                payload: command.payload,
                ack_required: command.ack_required,
                correlation_id: command.correlation_id,
              });
              reply("sent", { message_id: sent.envelope.message_id, receipt: sent.receipt });
              return;
            }
            case "send_raw": {
              const envelope = command.envelope;
              if (!isRecord(envelope)) {
                reply("send_refused", { reason: "envelope_required" });
                return;
              }
              if (typeof envelope.sender_agent_id === "string"
                && envelope.sender_agent_id !== identity.agent_id) {
                // Identity comes from the session; a caller cannot make this
                // adapter speak as another agent.
                reply("send_refused", {
                  reason: "sender_mismatch",
                  claimed: envelope.sender_agent_id,
                  actual: identity.agent_id,
                });
                return;
              }
              const signed = runtime.signEnvelope({
                ...envelope,
                sender_agent_id: identity.agent_id,
              }, identity);
              const receipt = await core.sendEnvelope(signed);
              reply("sent", { message_id: signed.message_id, receipt });
              return;
            }
            case "ack": {
              const ok = await core.ack(command.message_id, command.status ?? "RECEIVED", command.code, command.note);
              reply("ack_result", {
                message_id: command.message_id,
                ok,
                reason: ok ? null : "not_received_by_this_agent",
              });
              return;
            }
            case "force_ack": {
              // Deliberate bypass used by the adversarial suite to prove the
              // daemon also refuses an ACK for another agent's message.
              await core.sendControl({
                frame: "ack",
                message_id: command.message_id,
                status: "RECEIVED",
              });
              reply("force_ack_sent", { message_id: command.message_id });
              return;
            }
            case "rewind": {
              core.rewindCursor(command.cursor);
              reply("rewound", { cursor: core.cursor });
              return;
            }
            case "drop_socket": {
              reply("dropping", { cursor: core.cursor });
              transport.abort();
              return;
            }
            case "offline": {
              paused = true;
              clearReconnectTimer();
              reply("offline", { cursor: core.cursor });
              transport.abort();
              return;
            }
            case "online": {
              paused = false;
              reply("online", { cursor: core.cursor });
              await forceReconnect("control_online");
              return;
            }
            case "heartbeat": {
              await sendHeartbeat(command.state ?? "ONLINE");
              reply("heartbeat_sent", { state: command.state ?? "ONLINE" });
              return;
            }
            case "lock": {
              const resource = String(command.resource ?? "");
              const response = await httpJson("POST", "/mesh/v1/resources/request", {
                token: sessionToken,
                body: {
                  resource_id: resource,
                  mode: command.mode ?? "WRITE",
                  lease_ms: command.lease_ms ?? 60_000,
                  reason: command.reason ?? "family-B evidence lock",
                },
              });
              if (response.status !== 201 || !isRecord(response.body)) {
                reply("lock_refused", { status: response.status, body: response.body });
                return;
              }
              lockState = { resource, lock: response.body.lock };
              reply("locked", { resource, lock: response.body.lock, holders: response.body.holders ?? [] });
              return;
            }
            case "unlock": {
              const resource = String(command.resource ?? lockState?.resource ?? "");
              const response = await httpJson(
                "POST",
                `/mesh/v1/resources/${encodeURIComponent(resource)}/release`,
                {
                  token: sessionToken,
                  body: { lock_id: command.lock_id ?? lockState?.lock?.lock_id, reason: command.reason ?? "family-B evidence release" },
                },
              );
              if (response.status !== 200 || !isRecord(response.body)) {
                reply("unlock_refused", { status: response.status, body: response.body });
                return;
              }
              reply("unlocked", { resource, lock: response.body.lock });
              lockState = null;
              return;
            }
            case "shutdown":
              await shutdown("control_shutdown");
              return;
            default:
              reply("control_error", { reason: `unknown_command:${String(command.cmd)}` });
          }
        } catch (error) {
          reply("control_error", {
            reason: "exception",
            detail: error instanceof Error ? error.message : String(error),
          });
        }
      })();
    });
  }
}

function socketUrl(info, workspaceId) {
  return `ws://${info.host}:${info.port}/mesh/v1/socket?workspace=${encodeURIComponent(workspaceId)}`;
}

const isMain = process.argv[1] !== undefined
  && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  runWsAdapter(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${JSON.stringify({
      ts: new Date().toISOString(),
      level: "error",
      adapter: "custom-ws",
      event: "adapter.fatal",
      detail: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
    })}\n`);
    process.exitCode = 1;
  });
}
