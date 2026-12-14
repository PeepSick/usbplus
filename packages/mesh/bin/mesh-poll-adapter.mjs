#!/usr/bin/env node
/**
 * `mesh-poll-adapter` — the real family-C (poll-only) adapter process.
 *
 * A long-lived process that plugs a custom MCP-style agent into the mesh over
 * HTTP only — no WebSocket, no server push:
 *
 *   register (HTTP, Ed25519 proof) -> persist/resume cursor
 *   -> poll GET /mesh/v1/messages?box=inbox&limit=N&cursor=<opaque> (paginate
 *      with `has_more` until caught up) -> replay each stored message into the
 *      AdapterCore -> ACK (POST) -> heartbeat (session + presence refresh)
 *   -> on 401/403 re-register and resume from the cursor; on a transport error
 *      back off and retry.
 *
 * The protocol behaviour lives in `AdapterCore` and the polling frame mapping in
 * `PollTransport` (`dist/adapters/sdk`); this file supplies the real `fetch`
 * request function, the real registration/lock HTTP calls, cursor persistence
 * and structured logging.
 *
 * Control channel (stdin JSON lines, `--control`): status, metrics, send,
 * send_raw, ack, force_ack, poll_now, replay_page, rewind, offline, online,
 * heartbeat, lock, unlock, expire_session, shutdown. Replies are JSON lines on
 * stdout so the behaviour suite and the evidence recorder drive one real
 * process, never a mock.
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.join(here, "..");

function parseArgs(argv) {
  const flags = { control: false, autoAck: true };
  const valueFlags = new Set([
    "agent", "root", "workspace", "identity", "daemon-url", "cursor", "queue-max",
    "overflow", "poll-ms", "limit", "max-pages", "ack-delay-ms", "duplicate-retry-ms",
    "heartbeat-ms", "session-check-ms", "backoff-base-ms", "backoff-max-ms",
    "handler-delay-ms", "exit-after-ms", "log-file",
  ]);
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--control") {
      flags.control = true;
    } else if (arg === "--json") {
      flags.json = true;
    } else if (arg === "--no-auto-ack") {
      flags.autoAck = false;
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

/**
 * Family-C capability declarations. Polling proves the pull path and nothing
 * else: `events.subscribe` stays `unsupported` (no server push), every other
 * live capability stays `degraded` with the exact limitation.
 */
const DECLARED_CAPABILITIES = {
  presence: { state: "degraded", reason: "heartbeat over HTTP every 15 s only while the adapter process lives; a dead process is detected at the presence TTL" },
  "messaging.direct": { state: "degraded", reason: "pull delivery over GET /mesh/v1/messages (inbox) with an HTTP ACK; latency is at least one poll interval and delivery is at-least-once (an unacked item is redelivered)" },
  "messaging.team": { state: "degraded", reason: "same inbox poll as DIRECT; TEAM traffic not exercised in the runtime bundle" },
  "events.publish": { state: "degraded", reason: "REPORT/ALERT can be sent over POST /mesh/v1/messages; not exercised in the runtime bundle" },
  "events.subscribe": { state: "unsupported", reason: "poll-only transport: the daemon cannot push a frame to this adapter, so there is no subscription cursor to keep live" },
  "resources.lock": { state: "degraded", reason: "advisory to non-mesh tooling; WRITE lock + explicit release observed over HTTP" },
  "tasks.claim": { state: "unsupported", reason: "not implemented by the family-C poll adapter" },
  "tasks.report": { state: "unsupported", reason: "not implemented by the family-C poll adapter" },
  "tasks.handoff": { state: "unsupported", reason: "not implemented by the family-C poll adapter" },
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

/** Cursor persistence: a small atomic JSON file under the (temp) state root. */
class CursorStore {
  constructor(file, agentId, log) {
    this.file = file;
    this.agentId = agentId;
    this.log = log;
  }

  read() {
    try {
      const stored = readJson(this.file);
      if (stored?.schema !== "usb-mesh-poll-cursor/v1" || stored.agent_id !== this.agentId) return null;
      return typeof stored.cursor === "string" && stored.cursor.length > 0 ? stored.cursor : null;
    } catch {
      return null;
    }
  }

  write(cursor) {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const temp = `${this.file}.tmp`;
      fs.writeFileSync(temp, `${JSON.stringify({
        schema: "usb-mesh-poll-cursor/v1",
        agent_id: this.agentId,
        cursor,
        updated_at: new Date().toISOString(),
      }, null, 2)}\n`, { mode: 0o600 });
      fs.renameSync(temp, this.file);
    } catch (error) {
      this.log("warn", "cursor.persist_failed", {
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }
}

export async function runPollAdapter(argv) {
  const flags = parseArgs(argv);
  if (flags.help) {
    process.stdout.write(`usage: mesh-poll-adapter --agent <id> [--root DIR] [--control]

  --agent <id>             identity label under <state-root>/agents/<id>.json
  --root DIR               state root (default $USB_MESH_HOME or ~/.usb-mesh)
  --workspace ws_...       expected workspace id (refused on mismatch)
  --identity FILE          explicit usb-mesh-identity/v1 file
  --daemon-url URL         daemon base URL (default: daemon.json)
  --cursor C               resume cursor before the first poll
  --queue-max N            bounded inbound queue (default 256)
  --overflow drop_oldest|drop_new  explicit overflow policy (default drop_oldest)
  --poll-ms N              poll interval (default 2000; latency floor per message)
  --limit N                inbox page size (default 20, daemon-capped)
  --max-pages N            max pages per catch-up cycle (default 20)
  --ack-delay-ms N         artificial ACK latency (makes overlap observable)
  --duplicate-retry-ms N   wait before retrying a page of already-seen items
  --heartbeat-ms N         HTTP presence heartbeat interval (default 15000)
  --session-check-ms N     HTTP session liveness probe interval (default 30000)
  --backoff-base-ms N      reconnect base delay (default 250)
  --backoff-max-ms N       reconnect max delay (default 15000)
  --handler-delay-ms N     test/controlled slow consumer (default 0)
  --no-auto-ack            do not auto-ACK; messages stay in the inbox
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
  const { AdapterCore, PollTransport } = runtime;
  if (typeof AdapterCore !== "function" || typeof PollTransport !== "function") {
    throw new Error("dist/adapters/sdk is missing from the build");
  }

  const stateRoot = flags.root ?? process.env.USB_MESH_HOME
    ?? path.join(process.env.USERPROFILE ?? process.env.HOME ?? process.cwd(), ".usb-mesh");
  let stateDir;
  if (flags["daemon-url"] !== undefined) {
    stateDir = null;
  } else if (flags.workspace !== undefined) {
    stateDir = path.join(stateRoot, flags.workspace);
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
  const info = stateDir === null ? null : readDaemonInfo(stateDir);
  let baseUrl = flags["daemon-url"] ?? `http://${info.host}:${info.port}`;
  let daemonInfo = info;
  if (daemonInfo === null) {
    // Reachability only: /status is operator-authenticated, so a 401 still
    // proves the daemon answered. The workspace comes from the registration
    // response, which is the authoritative answer.
    try {
      await fetch(`${baseUrl}/mesh/v1/status`);
    } catch (error) {
      throw new Error(`daemon unreachable at ${baseUrl}: ${error instanceof Error ? error.message : String(error)}`);
    }
    daemonInfo = { workspace_id: flags.workspace ?? null };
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
      adapter: "custom-mcp",
      transport: "poll",
      agent: agentLabel,
      event,
      ...fields,
    }));
  };
  const reply = (type, fields = {}) => {
    process.stdout.write(`${JSON.stringify({ type, agent: agentLabel, ...fields })}\n`);
  };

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

  const cursorStore = new CursorStore(
    path.join(stateRoot, "poll-adapters", `${agentLabel}.cursor.json`),
    identity.agent_id,
    log,
  );
  let sessionToken = null;

  const httpJson = async ({ method, path: pathname, token, body }) => {
    const headers = { "content-type": "application/json" };
    if (typeof token === "string" && token.length > 0) headers.authorization = `Bearer ${token}`;
    let response;
    try {
      response = await fetch(`${baseUrl}${pathname}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (error) {
      // A dead daemon is a transport failure, not a protocol error.
      const failure = new Error(`http_unreachable:${error instanceof Error ? error.message : String(error)}`);
      failure.status = 0;
      throw failure;
    }
    const text = await response.text();
    let parsed = null;
    try {
      parsed = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    return { status: response.status, body: parsed, text };
  };

  const pollIntervalMs = intFlag(flags["poll-ms"], 2_000, "poll-ms");
  const savedCursor = flags.cursor ?? cursorStore.read();
  const transport = new PollTransport({
    agentId: identity.agent_id,
    request: httpJson,
    getToken: () => sessionToken,
    initialCursor: savedCursor ?? runtime.encodeCursor(0),
    pageLimit: intFlag(flags.limit, 20, "limit"),
    maxPagesPerCycle: intFlag(flags["max-pages"], 20, "max-pages"),
    pollIntervalMs,
    ackDelayMs: intFlag(flags["ack-delay-ms"], 0, "ack-delay-ms"),
    duplicatePageRetryMs: intFlag(flags["duplicate-retry-ms"], 50, "duplicate-retry-ms"),
    onCursor: (cursor) => {
      cursorStore.write(cursor);
    },
    onLog: (level, event, fields) => log(level, event, fields),
  });

  const core = new AdapterCore({
    agentId: identity.agent_id,
    workspaceId: daemonInfo.workspace_id,
    transport,
    capabilities: DECLARED_CAPABILITIES,
    maxQueue: intFlag(flags["queue-max"], 256, "queue-max"),
    overflowPolicy: flags.overflow === "drop_new" ? "drop_new" : "drop_oldest",
    backoffBaseMs: intFlag(flags["backoff-base-ms"], 250, "backoff-base-ms"),
    backoffMaxMs: intFlag(flags["backoff-max-ms"], 15_000, "backoff-max-ms"),
    autoAck: flags.autoAck !== false,
  });

  const heartbeatMs = intFlag(flags["heartbeat-ms"], 15_000, "heartbeat-ms");
  const sessionCheckMs = intFlag(flags["session-check-ms"], 30_000, "session-check-ms");
  const handlerDelayMs = intFlag(flags["handler-delay-ms"], 0, "handler-delay-ms");

  let shuttingDown = false;
  let paused = false;
  let reconnecting = false;
  let reconnectRequested = false;
  let reconnectTimer = null;
  let heartbeatTimer = null;
  let sessionCheckTimer = null;
  let exitTimer = null;
  let lockState = null;
  const receivedLog = [];

  const refreshDaemonInfo = () => {
    if (stateDir === null) return;
    try {
      daemonInfo = readDaemonInfo(stateDir);
      if (flags["daemon-url"] === undefined) baseUrl = `http://${daemonInfo.host}:${daemonInfo.port}`;
    } catch {
      // Keep the last known address; a restart rewrites daemon.json.
    }
  };

  /** Real HTTP registration + workspace check; also (re)binds the transport. */
  const register = async () => {
    const welcome = await registerAgent({
      runtime,
      identity,
      baseUrl,
      displayName: `usb mesh family-C poll adapter (${agentLabel})`,
    });
    if (typeof welcome.agent_id === "string" && welcome.agent_id !== identity.agent_id) {
      throw new Error(`registration_identity_mismatch:${welcome.agent_id}`);
    }
    if (typeof flags.workspace === "string" && flags.workspace !== welcome.workspace_id) {
      // A session token is workspace-scoped; polling a foreign workspace with
      // this identity must be refused here, before a single message is read.
      const error = new Error(`workspace_mismatch:${welcome.workspace_id}`);
      error.workspace_mismatch = true;
      throw error;
    }
    sessionToken = welcome.session_token;
    transport.setSession({
      session_id: String(welcome.session_id ?? ""),
      workspace_id: String(welcome.workspace_id ?? ""),
    });
    // A fresh adapter is seeded with the saved cursor, so `welcome.cursor` (the
    // daemon's current head) can never move this consumer past a backlog.
    const resumeCursor = typeof savedCursor === "string" && savedCursor.length > 0
      ? savedCursor
      : runtime.encodeCursor(0);
    const session = core.applyWelcome({ ...welcome, cursor: resumeCursor });
    transport.setCursor(core.cursor);
    log("info", "registered", {
      session_id: session.session_id,
      session_expires_at: welcome.session_expires_at ?? null,
      workspace_id: session.workspace_id,
      cursor: core.cursor,
      resume_cursor: resumeCursor,
      transport: "HTTP-poll",
      poll_ms: pollIntervalMs,
    });
    return { welcome, session };
  };

  const scheduleReconnect = (why) => {
    if (shuttingDown || paused) return;
    if (reconnecting) {
      reconnectRequested = true;
      return;
    }
    refreshDaemonInfo();
    const plan = core.nextReconnectPlan();
    log("info", "reconnect.scheduled", { ...plan, why });
    reconnecting = true;
    if (reconnectTimer !== null) clearTimeout(reconnectTimer);
    reconnectTimer = setTimeout(() => {
      void (async () => {
        try {
          const needRegister = plan.action === "reregister" || sessionToken === null;
          if (needRegister) await register();
          // Only a real poll proves the reconnect: `resume()` alone would
          // announce a connection that never carried a frame.
          const ok = await transport.restartPolling("reconnect");
          reconnecting = false;
          if (!ok) {
            log("warn", "reconnect.probe_failed", { attempt: plan.attempt, cursor: core.cursor });
            if (reconnectRequested) reconnectRequested = false;
            scheduleReconnect("probe_failed");
            return;
          }
          core.markReconnected();
          log("info", "reconnected", {
            session_id: core.currentSession?.session_id ?? null,
            cursor: core.cursor,
            registered: needRegister,
            attempt: plan.attempt,
          });
          if (reconnectRequested) {
            reconnectRequested = false;
            scheduleReconnect("coalesced");
          }
        } catch (error) {
          reconnecting = false;
          log("warn", "reconnect.failed", {
            detail: error instanceof Error ? error.message : String(error),
            cursor: core.cursor,
          });
          if (error?.workspace_mismatch === true) return;
          if (error?.status === 401 || error?.status === 403) {
            core.markSessionExpired("registration_refused");
            sessionToken = null;
          }
          if (reconnectRequested) reconnectRequested = false;
          scheduleReconnect("retry");
        }
      })();
    }, plan.delayMs);
  };

  const sendHeartbeat = async (state = "ONLINE") => {
    try {
      const response = await transport.heartbeat(state);
      if (response.status === 401 || response.status === 403) {
        sessionToken = null;
        scheduleReconnect("heartbeat_refused");
      }
    } catch (error) {
      log("warn", "heartbeat.failed", {
        detail: error instanceof Error ? error.message : String(error),
      });
      scheduleReconnect("heartbeat_failed");
    }
  };

  const sessionCheck = async () => {
    if (shuttingDown || sessionToken === null) return;
    try {
      const response = await httpJson({
        method: "POST",
        path: `/mesh/v1/agents/${encodeURIComponent(identity.agent_id)}/heartbeat`,
        token: sessionToken,
        body: { presence_state: "ONLINE" },
      });
      if (response.status === 401 || response.status === 403) {
        log("warn", "session.expired", {
          status: response.status,
          session_id: core.currentSession?.session_id ?? null,
        });
        core.sessionCheckFailed(response.status, `http_${response.status}`);
        sessionToken = null;
        scheduleReconnect("session_expired");
      }
    } catch (error) {
      log("warn", "session_check.failed", {
        detail: error instanceof Error ? error.message : String(error),
      });
      scheduleReconnect("session_check_failed");
    }
  };

  // Inbound handling: every message here arrived by polling the inbox, so the
  // core labels it `replay`. ACKing is the core's job (`autoAck`, unless the
  // operator disabled it to observe overlapping pages).
  core.onEvent((event) => {
    if (event.type === "message") {
      const message = event.message;
      receivedLog.push({
        message_id: message.message_id,
        log_seq: message.log_seq,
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
      if (handlerDelayMs > 0) return sleep(handlerDelayMs);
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

  core.onRawFrame((frame) => {
    if (frame.frame === "presence") {
      log("debug", "presence.echo", { state: frame.state, lease_expires_at: frame.lease_expires_at });
    }
  });

  // A transport failure (poll 401/403, network error) closes the polling loop;
  // the core marks the session expired and this handler plans the reconnect.
  transport.onClose((info) => {
    if (shuttingDown || paused) return;
    log("warn", "poll.closed", { code: info.code, reason: info.reason, cursor: core.cursor });
    scheduleReconnect(`poll_close_${info.code}`);
  });

  core.start();

  // --- first registration + first poll -------------------------------------
  let firstSession;
  try {
    const registered = await register();
    firstSession = registered.session;
  } catch (error) {
    log("error", "adapter.fatal", {
      detail: error instanceof Error ? error.message : String(error),
      workspace_mismatch: error?.workspace_mismatch === true,
    });
    reply("fatal", {
      reason: error?.workspace_mismatch === true ? "workspace_mismatch" : "registration_failed",
      detail: error instanceof Error ? error.message : String(error),
    });
    process.exitCode = error?.workspace_mismatch === true ? 2 : 1;
    return;
  }
  transport.startPolling();
  reply("ready", {
    agent_id: identity.agent_id,
    session_id: firstSession.session_id,
    workspace_id: firstSession.workspace_id,
    cursor: core.cursor,
    transport: "poll",
    poll_ms: pollIntervalMs,
    limit: intFlag(flags.limit, 20, "limit"),
    auto_ack: flags.autoAck !== false,
    capabilities: core.negotiatedCapabilities(),
  });
  log("info", "adapter.ready", {
    session_id: firstSession.session_id,
    cursor: core.cursor,
    poll_ms: pollIntervalMs,
    queue_max: intFlag(flags["queue-max"], 256, "queue-max"),
    overflow: flags.overflow === "drop_new" ? "drop_new" : "drop_oldest",
    auto_ack: flags.autoAck !== false,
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
    if (reconnectTimer !== null) clearTimeout(reconnectTimer);
    rl?.close();
    await core.stop(reason);
    reply("stopped", {
      agent_id: identity.agent_id,
      session_id: core.currentSession?.session_id ?? null,
      cursor: core.cursor,
      metrics: core.metrics(),
      poll: transport.metrics(),
    });
    log("info", "adapter.stopped", {
      reason,
      cursor: core.cursor,
      metrics: core.metrics(),
      poll: transport.metrics(),
    });
    process.exitCode = 0;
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
      workspace_id: firstSession.workspace_id,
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
              reply("status", {
                ...core.snapshot(),
                poll: transport.metrics(),
                lock: lockState,
                cursor_file: cursorStore.file,
                paused,
              });
              return;
            case "metrics":
              reply("metrics", { core: core.metrics(), poll: transport.metrics() });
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
            case "poll_now": {
              await transport.pollNow("control");
              reply("polled", { cursor: core.cursor, poll: transport.metrics() });
              return;
            }
            case "replay_page": {
              const replayed = transport.replayLastPage();
              reply("replayed", { items: replayed, cursor: core.cursor, poll: transport.metrics() });
              return;
            }
            case "rewind": {
              core.rewindCursor(command.cursor);
              transport.setCursor(command.cursor);
              reply("rewound", { cursor: core.cursor });
              return;
            }
            case "offline": {
              paused = true;
              transport.pause();
              reply("offline", { cursor: core.cursor });
              return;
            }
            case "online": {
              paused = false;
              transport.setCursor(core.cursor);
              transport.resume();
              reply("online", { cursor: core.cursor });
              return;
            }
            case "heartbeat": {
              const response = await transport.heartbeat(command.state ?? "ONLINE");
              reply("heartbeat_sent", {
                state: command.state ?? "ONLINE",
                status: response.status,
                body: response.body,
              });
              return;
            }
            case "expire_session": {
              // Force the expiry path (the daemon also expires on its TTL).
              sessionToken = null;
              core.markSessionExpired("control_expire");
              transport.pause();
              reply("expired", { session_id: core.currentSession?.session_id ?? null });
              scheduleReconnect("control_expire");
              return;
            }
            case "lock": {
              const resource = String(command.resource ?? "");
              const result = await transport.lock(resource, {
                mode: command.mode ?? "WRITE",
                leaseMs: command.lease_ms ?? 60_000,
                reason: command.reason ?? "family-C evidence lock",
              });
              if (result.status !== 201 || !isRecord(result.body)) {
                reply("lock_refused", { status: result.status, body: result.body });
                return;
              }
              lockState = { resource, lock: result.body.lock };
              reply("locked", {
                resource,
                lock: result.body.lock,
                holders: result.body.holders ?? [],
              });
              return;
            }
            case "unlock": {
              const resource = String(command.resource ?? lockState?.resource ?? "");
              const result = await transport.unlock(
                resource,
                command.lock_id ?? lockState?.lock?.lock_id,
                command.reason ?? "family-C evidence release",
              );
              if (result.status !== 200 || !isRecord(result.body)) {
                reply("unlock_refused", { status: result.status, body: result.body });
                return;
              }
              reply("unlocked", { resource, lock: result.body.lock });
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

const isMain = process.argv[1] !== undefined
  && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  runPollAdapter(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${JSON.stringify({
      ts: new Date().toISOString(),
      level: "error",
      adapter: "custom-mcp",
      transport: "poll",
      event: "adapter.fatal",
      detail: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
    })}\n`);
    process.exitCode = 1;
  });
}
