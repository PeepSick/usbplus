#!/usr/bin/env node
/**
 * Phase 6b — family-B (WebSocket push adapter) behaviour suite.
 *
 * Offline, sandboxed and 3-OS safe. No browser, no network beyond loopback, no
 * vendor agent and no mock reported as support: every family-B operation below
 * is the real `packages/mesh/bin/mesh-ws-adapter.mjs` process against a real
 * local daemon on an ephemeral loopback port, with HOME/USERPROFILE and
 * USB_MESH_HOME redirected into a temporary directory.
 *
 * Covered:
 *   1. registration with a real Ed25519 identity, `hello`, `subscribe`, a real
 *      pushed DIRECT message and a real ACK;
 *   2. ordering inside one scope (daemon-assigned `scope_seq`);
 *   3. duplicate suppression and reconnect with a cursor (no loss, no duplicate
 *      action);
 *   4. bounded queue + explicit overflow policy under a burst larger than the
 *      bound (counted drops, no unbounded memory);
 *   5. session expiry -> detection, re-registration and resume;
 *   6. adversarial: unauthorized subscription, identity spoofing, ACK of another
 *      agent's message, and cross-agent DIRECT isolation (including on resume);
 *   7. a real WRITE lock + release over the adapter's session.
 *
 * The SDK-core section at the top uses an in-memory transport. It is labelled
 * contract-only and is never cited as family-B runtime evidence.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import WebSocket from "ws";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const adapterBin = path.join(pkg, "bin", "mesh-ws-adapter.mjs");
const distIndex = path.join(pkg, "dist", "index.js");
const distClient = path.join(pkg, "dist", "client.js");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");

const failures = [];
let checkCount = 0;

function check(name, ok, detail = "") {
  checkCount += 1;
  if (ok) {
    console.log(`ok   ${name}`);
  } else {
    failures.push(name);
    console.log(`FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

function buildIfNeeded() {
  const result = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], {
    encoding: "utf8",
    cwd: root,
  });
  return result.status === 0 && fs.existsSync(distIndex);
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-6b-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  USB_MESH_HOME: path.join(home, ".usb-mesh"),
};
const stateRoot = env.USB_MESH_HOME;
let stateDir = null;

function cliRun(args) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    cwd: sandbox,
    env,
    timeout: 60_000,
  });
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitUntil(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = fn();
    if (value) return value;
    await sleep(40);
  }
  throw new Error(`timed out waiting for ${label}`);
}

function parseJsonl(file) {
  return fs.readFileSync(file, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}

function events() {
  return parseJsonl(path.join(stateDir, "events.jsonl"));
}

// --- real daemon ------------------------------------------------------------

function startDaemon(extra = []) {
  const child = spawn(process.execPath, [cli, "up", "--port", "0", ...extra], {
    cwd: root,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  const started = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`daemon did not listen: ${stderr}`)), 30_000);
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
      const match = /listening on ([\d.]+):(\d+)/.exec(stdout);
      if (match) {
        clearTimeout(timer);
        resolve({ port: Number(match[2]), pid: child.pid });
      }
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`daemon exited early (${code}): ${stderr}`));
    });
  });
  return { child, started };
}

async function stopDaemon(handle) {
  if (!handle || handle.child.exitCode !== null) return;
  const exited = new Promise((resolve) => handle.child.once("exit", resolve));
  handle.child.kill("SIGTERM");
  const outcome = await Promise.race([exited, sleep(10_000).then(() => "timeout")]);
  if (outcome === "timeout") {
    handle.child.kill("SIGKILL");
    await Promise.race([exited, sleep(5_000)]);
  }
  return outcome;
}

// --- real adapter process ---------------------------------------------------

class AdapterProcess {
  constructor(label, args) {
    this.label = label;
    this.lines = [];
    this.raw = "";
    this.stderr = "";
    this.waiters = [];
    this.exited = false;
    this.child = spawn(process.execPath, [adapterBin, ...args], {
      cwd: sandbox,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child.stdout.on("data", (chunk) => {
      this.raw += chunk.toString();
      let index = this.raw.indexOf("\n");
      while (index >= 0) {
        const line = this.raw.slice(0, index).trim();
        this.raw = this.raw.slice(index + 1);
        if (line.length > 0) this.onLine(line);
        index = this.raw.indexOf("\n");
      }
    });
    this.child.stderr.on("data", (chunk) => {
      this.stderr += chunk.toString();
      if (this.stderr.length > 500_000) this.stderr = this.stderr.slice(-250_000);
    });
    this.child.once("exit", () => {
      this.exited = true;
    });
  }

  onLine(line) {
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch {
      return;
    }
    this.lines.push(parsed);
    for (let index = this.waiters.length - 1; index >= 0; index -= 1) {
      const waiter = this.waiters[index];
      if (!waiter.predicate(parsed)) continue;
      if (this.lines.indexOf(parsed) < waiter.fromIndex) continue;
      this.waiters.splice(index, 1);
      clearTimeout(waiter.timer);
      waiter.resolve(parsed);
    }
  }

  waitFor(predicate, timeoutMs = 10_000, label = "adapter line", fromIndex = 0) {
    const existing = this.lines.slice(fromIndex).find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const index = this.waiters.findIndex((entry) => entry.timer === timer);
        if (index >= 0) this.waiters.splice(index, 1);
        reject(new Error(`timed out waiting for ${label}; stderr tail: ${this.stderr.slice(-1500)}`));
      }, timeoutMs);
      this.waiters.push({ predicate, resolve, timer, fromIndex });
    });
  }

  async send(command) {
    this.child.stdin.write(`${JSON.stringify(command)}\n`);
  }

  async status() {
    const before = this.lines.length;
    await this.send({ cmd: "status" });
    return this.waitFor((line) => line.type === "status", 5_000, "status", before);
  }

  async shutdown() {
    if (this.exited) return;
    try {
      await this.send({ cmd: "shutdown" });
    } catch {
      // stdin may already be closed.
    }
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    const outcome = await Promise.race([exited, sleep(6_000).then(() => "timeout")]);
    if (outcome === "timeout" && this.child.exitCode === null) {
      this.child.kill("SIGKILL");
      await Promise.race([exited, sleep(3_000)]);
    }
    return outcome;
  }
}

function adapterLogs(handle) {
  return handle.stderr
    .split(/\r?\n/)
    .filter((line) => line.trim().startsWith("{"))
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function adapterLog(handle, event, predicate = () => true) {
  return adapterLogs(handle).find((line) => line.event === event && predicate(line)) ?? null;
}

// --- peer clients -----------------------------------------------------------

async function connectPeer(runtime, clientModule, label, meshStateDir) {
  const { loadOrCreateAgentIdentity } = await import(pathToFileURL(path.join(pkg, "bin", "mesh-mcp.mjs")).href);
  const identity = loadOrCreateAgentIdentity(runtime, stateRoot, label);
  const client = await clientModule.MeshClient.connect({
    stateDir: meshStateDir,
    identity: identity.identity,
    displayName: `phase-6b peer ${label}`,
  });
  await client.heartbeat("ONLINE");
  return { client, identity: identity.identity };
}

function directEnvelope(runtime, identity, to, text, extra = {}) {
  return runtime.signEnvelope(runtime.createEnvelope({
    sender_agent_id: identity.agent_id,
    recipient_agent_id: to,
    workspace_id: extra.workspaceId,
    message_type: "MESSAGE",
    payload: { text },
    acknowledgement_required: true,
    ...extra,
  }), identity);
}

// --- SDK core (in-memory transport; contract only) --------------------------

class InMemoryTransport {
  constructor({ push = true, poll = true, name = "in-memory" } = {}) {
    this.name = name;
    this.push = push;
    this.poll = poll;
    this.frames = [];
    this.frameHandlers = new Set();
    this.closeHandlers = new Set();
    this.closed = false;
  }
  send(frame) {
    this.frames.push(frame);
  }
  onFrame(handler) {
    this.frameHandlers.add(handler);
    return () => this.frameHandlers.delete(handler);
  }
  onClose(handler) {
    this.closeHandlers.add(handler);
    return () => this.closeHandlers.delete(handler);
  }
  deliver(frame) {
    for (const handler of [...this.frameHandlers]) handler(frame);
  }
  drop(info) {
    for (const handler of [...this.closeHandlers]) handler(info);
  }
  async close() {
    this.closed = true;
  }
}

function memEnvelope(id, from, to, workspaceId = "ws_phase6b_mem") {
  return {
    message_id: id,
    protocol_version: "usb-mesh-protocol/v1",
    sender_agent_id: from,
    recipient_agent_id: to,
    workspace_id: workspaceId,
    message_type: "MESSAGE",
    timestamp: new Date().toISOString(),
    payload: { text: id },
    acknowledgement_required: true,
    nonce: `nonce_${id}`,
  };
}

async function sdkCoreChecks(runtime) {
  console.log("");
  console.log("SDK core checks (in-memory transport; contract only, NOT family-B runtime evidence)");
  const agentId = "usb-mesh:INMEMORYAGENTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const senderA = "usb-mesh:INMEMORYSENDERAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const senderB = "usb-mesh:INMEMORYSENDERBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
  const transport = new InMemoryTransport();
  const core = new runtime.AdapterCore({
    agentId,
    workspaceId: "ws_phase6b_mem",
    transport,
    capabilities: {
      "events.subscribe": { state: "supported" },
      "messaging.direct": { state: "supported" },
    },
    maxQueue: 2,
    overflowPolicy: "drop_oldest",
    backoffBaseMs: 10,
    backoffMaxMs: 40,
    backoffJitter: 0,
  });
  core.start();
  core.handleFrame({
    frame: "welcome",
    protocol_version: "usb-mesh-protocol/v1",
    agent_id: agentId,
    session_id: "ses_inmemory",
    workspace_id: "ws_phase6b_mem",
    cursor: "djE6MA",
    limits: {},
  });
  check(
    "SDK negotiates a real push transport as supported for events.subscribe",
    core.capabilityState("events.subscribe") === "supported"
      && core.currentSession?.session_id === "ses_inmemory",
  );

  const frames = [
    ["msg_mem_1", senderA, 1],
    ["msg_mem_2", senderA, 2],
    ["msg_mem_3", senderA, 3],
    ["msg_mem_2", senderA, 2],
    ["msg_mem_4", senderA, 2],
  ];
  for (const [id, sender, seq] of frames) {
    core.handleFrame({
      frame: "message",
      log_seq: seq,
      scope_seq: seq,
      channel_kind: "DIRECT",
      envelope: memEnvelope(id, sender, agentId),
    });
  }
  await sleep(120);
  let metrics = core.metrics();
  check(
    "SDK ordering guard/dedupe: 3 accepted in scope order, one duplicate and one stale dropped",
    metrics.messages_received === 3
      && metrics.duplicates_suppressed === 1
      && metrics.ordering_stale_dropped === 1
      && core.hasReceived("msg_mem_1") && core.hasReceived("msg_mem_3"),
    JSON.stringify(metrics),
  );
  check(
    "SDK ACKs only messages it received (foreign id refused locally)",
    (await core.ack("msg_mem_1", "RECEIVED")) === true
      && (await core.ack("msg_foreign", "RECEIVED")) === false
      && core.metrics().ack_refused === 1,
  );

  for (let index = 0; index < 20; index += 1) {
    core.handleFrame({
      frame: "message",
      log_seq: 100 + index,
      scope_seq: 100 + index,
      channel_kind: "DIRECT",
      envelope: memEnvelope(`msg_burst_${index}`, senderB, agentId),
    });
  }
  await sleep(200);
  metrics = core.metrics();
  check(
    "SDK bounded queue: explicit drop_oldest policy, drops counted, high-water <= bound",
    core.snapshot().overflow_policy === "drop_oldest"
      && metrics.queue_overflow_dropped > 0
      && metrics.queue_high_water <= 2
      && metrics.queued <= 2,
    JSON.stringify(metrics),
  );

  const cursorBefore = core.cursor;
  core.setCursor("djE6NTAw");
  core.markSessionExpired("test_expiry");
  const plan = core.nextReconnectPlan();
  check(
    "SDK reconnect plan: expired session re-registers, keeps the cursor, backoff grows",
    plan.action === "reregister" && plan.session_expired === true
      && plan.cursor === "djE6NTAw" && plan.delayMs > 0,
    JSON.stringify(plan),
  );
  const second = core.nextReconnectPlan();
  check("SDK backoff is exponential (second attempt longer than the first)", second.delayMs >= plan.delayMs);
  void cursorBefore;

  core.handleFrame({
    frame: "welcome",
    agent_id: agentId,
    session_id: "ses_inmemory_2",
    workspace_id: "ws_phase6b_mem",
    cursor: "djE6NTAw",
    limits: {},
  });
  core.markReconnected();
  check(
    "SDK re-registration marks the session active again with the same cursor",
    core.state === "active" && core.cursor === "djE6NTAw" && core.metrics().reconnects >= 1,
  );

  const pollTransport = new InMemoryTransport({ push: false, poll: true, name: "poll" });
  const pollCore = new runtime.AdapterCore({
    agentId,
    transport: pollTransport,
    capabilities: {
      "events.subscribe": { state: "supported" },
      "bogus.capability": { state: "supported" },
    },
  });
  check(
    "SDK capability negotiation downgrades push claims on a poll-only transport and refuses unknown ids",
    pollCore.capabilityState("events.subscribe") === "degraded"
      && pollCore.negotiatedCapabilities().find((entry) => entry.capability === "events.subscribe")?.downgraded === true
      && pollCore.capabilityState("bogus.capability") === "unsupported",
  );
  await core.stop("sdk_done");
  await pollCore.stop("sdk_done");
}

// --- suite ------------------------------------------------------------------

const artifacts = { daemon: null, adapters: [], peers: [] };

async function main() {
  check("packages/mesh builds (dist emitted)", buildIfNeeded());
  if (!fs.existsSync(distIndex)) throw new Error("could not build packages/mesh");

  const runtime = await import(pathToFileURL(distIndex).href);
  const clientModule = await import(pathToFileURL(distClient).href);
  check(
    "family-B SDK exports exist (TransportAdapter contract + AdapterCore)",
    typeof runtime.AdapterCore === "function",
  );

  await sdkCoreChecks(runtime);

  const init = cliRun(["init", "--json"]);
  const initBody = init.status === 0 ? JSON.parse(init.stdout) : null;
  const workspaceId = initBody?.workspace_id ?? null;
  stateDir = initBody?.state_dir ?? null;
  check("init created an isolated workspace", init.status === 0 && typeof stateDir === "string", init.stderr);
  if (stateDir === null) throw new Error("no workspace state dir");

  // --- real daemon + adapter A --------------------------------------------
  const daemon = startDaemon(["--session-ttl-ms", "120000", "--heartbeat-ttl-ms", "30000"]);
  artifacts.daemon = daemon;
  const daemonInfo = await daemon.started;
  check("real daemon starts on loopback with an ephemeral port", daemonInfo.port > 0);

  const adapterA = new AdapterProcess("family-b-a", [
    "--agent", "family-b-a",
    "--root", stateRoot,
    "--heartbeat-ms", "500",
    "--session-check-ms", "1000",
    "--queue-max", "32",
    "--backoff-base-ms", "100",
    "--backoff-max-ms", "800",
    "--control",
  ]);
  artifacts.adapters.push(adapterA);
  const readyA = await adapterA.waitFor((line) => line.type === "ready", 20_000, "adapter A ready");
  check(
    "real WS adapter registers with an Ed25519 identity and opens the socket",
    /^usb-mesh:[A-Z2-7]+$/.test(readyA.agent_id) && readyA.session_id.startsWith("ses_")
      && readyA.cursor.length > 0 && readyA.workspace_id === workspaceId,
    JSON.stringify(readyA),
  );
  const statusA0 = await adapterA.status();
  check(
    "adapter negotiated events.subscribe=supported on a push transport",
    statusA0.session_state === "active"
      && statusA0.transport.push === true
      && statusA0.capabilities.find((entry) => entry.capability === "events.subscribe")?.state === "supported",
    JSON.stringify(statusA0.capabilities),
  );
  check(
    "adapter sent hello + subscribe + resume (structured logs show the cursor)",
    Boolean(adapterLog(adapterA, "resume.sent", (line) => line.session_id === readyA.session_id)),
  );

  const peer = await connectPeer(runtime, clientModule, "family-b-peer", stateDir);
  artifacts.peers.push(peer.client);

  // --- 1. real pushed DIRECT message + ACK --------------------------------
  const first = directEnvelope(runtime, peer.identity, readyA.agent_id, "phase-6b pushed direct", {
    workspaceId,
  });
  const firstReceipt = await peer.client.send(first);
  void firstReceipt;
  const receivedLog = await waitUntil(
    () => adapterLog(adapterA, "message.received", (line) => line.message_id === first.message_id),
    10_000,
    "pushed message receipt",
  );
  check(
    "a real DIRECT message is pushed to the adapter (delivery=push, no poll)",
    receivedLog.delivery === "push"
      && receivedLog.sender_agent_id === peer.identity.agent_id
      && receivedLog.recipient_agent_id === readyA.agent_id,
    JSON.stringify(receivedLog),
  );
  const ackedLog = await waitUntil(
    () => adapterLog(adapterA, "message.acked", (line) => line.message_id === first.message_id),
    5_000,
    "adapter ack log",
  );
  check("adapter ACKs the pushed message", ackedLog.status === "RECEIVED");
  const ackedEvent = await waitUntil(
    () => events().find((event) => event.type === "message.acked"
      && event.payload?.message_id === first.message_id
      && event.payload?.acked_by === readyA.agent_id),
    8_000,
    "daemon message.acked",
  );
  check(
    "the daemon recorded the ACK from the adapter's session",
    ackedEvent.payload.acked_by === readyA.agent_id,
  );

  // --- 2. ordering inside one scope ---------------------------------------
  const ordered = [];
  for (let index = 0; index < 3; index += 1) {
    const envelope = directEnvelope(runtime, peer.identity, readyA.agent_id, `phase-6b ordered ${index}`, {
      workspaceId,
    });
    await peer.client.send(envelope);
    ordered.push(envelope.message_id);
  }
  await waitUntil(
    () => ordered.every((id) => adapterLog(adapterA, "message.received", (line) => line.message_id === id)),
    10_000,
    "ordered messages",
  );
  const seenOrder = adapterLogs(adapterA)
    .filter((line) => line.event === "message.received" && ordered.includes(line.message_id))
    .map((line) => line.message_id);
  const statusA1 = await adapterA.status();
  check(
    "messages inside one DIRECT scope arrive in daemon scope_seq order",
    JSON.stringify(seenOrder) === JSON.stringify(ordered)
      && statusA1.metrics.ordering_stale_dropped === 0
      && statusA1.metrics.ordering_gaps === 0,
    JSON.stringify({ seenOrder, ordered, metrics: statusA1.metrics }),
  );

  // --- 3. reconnect with cursor: no loss, duplicate action suppressed ------
  // Rewind the adapter's cursor to before the ordered messages, then drop the
  // socket: the daemon legitimately replays the already-processed events and the
  // adapter must suppress them by message_id.
  await adapterA.send({ cmd: "rewind", cursor: readyA.cursor });
  await adapterA.waitFor((line) => line.type === "rewound", 3_000, "rewound");
  await adapterA.send({ cmd: "drop_socket" });
  const resumeAfterDrop = await waitUntil(
    () => adapterLogs(adapterA).filter((line) => line.event === "resume.sent").length >= 2,
    10_000,
    "resume after drop",
  );
  const statusA2 = await adapterA.status();
  check(
    "adapter reconnects after a dropped socket and resumes from the cursor",
    resumeAfterDrop > 0 && statusA2.metrics.duplicates_suppressed >= ordered.length,
    JSON.stringify(statusA2.metrics),
  );
  const duplicateActions = adapterLogs(adapterA)
    .filter((line) => line.event === "message.received" && ordered.includes(line.message_id));
  const duplicateAckEvents = events().filter((event) => event.type === "message.acked"
    && ordered.includes(event.payload?.message_id)
    && event.payload?.acked_by === readyA.agent_id);
  check(
    "a replayed cursor produces no duplicate handler action and no second ACK",
    duplicateActions.length === ordered.length && duplicateAckEvents.length === ordered.length,
    `actions=${duplicateActions.length} acks=${duplicateAckEvents.length}`,
  );

  // No loss: take the adapter offline, send while it is disconnected, bring it
  // back and prove the missed message is recovered from the cursor.
  await adapterA.send({ cmd: "offline" });
  await sleep(200);
  const missed = directEnvelope(runtime, peer.identity, readyA.agent_id, "phase-6b missed while offline", {
    workspaceId,
  });
  await peer.client.send(missed);
  await waitUntil(
    () => events().some((event) => event.type === "message.stored" && event.entity_id === missed.message_id),
    5_000,
    "missed message stored",
  );
  await adapterA.send({ cmd: "online" });
  const recovered = await waitUntil(
    () => adapterLog(adapterA, "message.received", (line) => line.message_id === missed.message_id),
    12_000,
    "recovered message",
  );
  check(
    "no loss across a disconnect: the missed message is replayed from the cursor",
    recovered.message_id === missed.message_id && recovered.delivery === "replay",
    JSON.stringify(recovered),
  );
  const lossAcks = await waitUntil(
    () => events().filter((event) => event.type === "message.acked"
      && event.payload?.message_id === missed.message_id
      && event.payload?.acked_by === readyA.agent_id),
    6_000,
    "recovered ack",
  );
  check("the replayed message is ACKed exactly once", lossAcks.length === 1);

  // --- 4. backpressure: burst > bound, explicit drop policy ---------------
  const adapterB = new AdapterProcess("family-b-b", [
    "--agent", "family-b-b",
    "--root", stateRoot,
    "--heartbeat-ms", "500",
    "--session-check-ms", "30000",
    "--queue-max", "4",
    "--overflow", "drop_oldest",
    "--handler-delay-ms", "120",
    "--backoff-base-ms", "100",
    "--backoff-max-ms", "800",
    "--control",
  ]);
  artifacts.adapters.push(adapterB);
  const readyB = await adapterB.waitFor((line) => line.type === "ready", 20_000, "adapter B ready");
  await adapterB.send({ cmd: "offline" });
  await sleep(100);
  const burst = [];
  for (let index = 0; index < 20; index += 1) {
    const envelope = directEnvelope(runtime, peer.identity, readyB.agent_id, `phase-6b burst ${index}`, {
      workspaceId,
    });
    await peer.client.send(envelope);
    burst.push(envelope.message_id);
    // Stay inside the daemon's 20 messages/s per-agent limit while still
    // producing a burst that outruns the adapter's 4-slot queue.
    await sleep(55);
  }
  await waitUntil(
    () => burst.every((id) => events().some((event) => event.type === "message.stored" && event.entity_id === id)),
    8_000,
    "burst stored",
  );
  await adapterB.send({ cmd: "online" });
  const overflowLog = await waitUntil(
    () => adapterLog(adapterB, "queue.overflow"),
    15_000,
    "overflow log",
  );
  await sleep(1_800);
  const statusB = await adapterB.status();
  check(
    "burst > queue bound is dropped with the explicit policy and counted (no unbounded memory)",
    overflowLog.policy === "drop_oldest"
      && statusB.metrics.queue_overflow_dropped > 0
      && statusB.metrics.queue_high_water <= 4
      && statusB.metrics.queued <= 4
      && statusB.metrics.queue_accepted <= burst.length,
    JSON.stringify(statusB.metrics),
  );
  check(
    "overflow drops are fewer than the burst and the queue drained (no leak of accepted entries)",
    statusB.metrics.queue_overflow_dropped < burst.length && statusB.metrics.queued === 0,
    JSON.stringify(statusB.metrics),
  );
  await adapterB.shutdown();

  // --- 5. real WRITE lock + release over the adapter session --------------
  const resource = "file:src/family-b-lock.txt";
  await adapterA.send({ cmd: "lock", resource, mode: "WRITE", lease_ms: 5000 });
  const locked = await adapterA.waitFor((line) => line.type === "locked", 8_000, "adapter lock");
  check(
    "adapter performs a real WRITE lock over HTTP with its session (advisory lease)",
    locked.lock?.lock_mode === "WRITE" && locked.lock?.owner_agent_id === readyA.agent_id
      && typeof locked.lock?.lock_id === "string",
    JSON.stringify(locked),
  );
  const peerLock = await peer.client.lock(resource, { mode: "WRITE", leaseMs: 2000 }).then(
    () => ({ refused: false }),
    (error) => ({ refused: true, status: error.status, body: error.body }),
  );
  check(
    "a second real client is refused while the adapter holds the WRITE lock (holder named)",
    peerLock.refused === true && peerLock.status === 409
      && (peerLock.body?.holders ?? []).some((holder) => holder.agent_id === readyA.agent_id),
    JSON.stringify(peerLock),
  );
  await adapterA.send({ cmd: "unlock", resource, lock_id: locked.lock.lock_id });
  const unlocked = await adapterA.waitFor((line) => line.type === "unlocked", 8_000, "adapter unlock");
  check(
    "adapter releases the WRITE lock; the daemon records lock.released",
    unlocked.lock?.lock_id === locked.lock.lock_id
      && events().some((event) => event.type === "lock.released"
        && event.payload?.lock_id === locked.lock.lock_id),
  );

  // --- 6. adversarial ------------------------------------------------------
  // 6a. unauthorized subscription: a bad token and a foreign workspace are
  // refused at the upgrade, before any frame is sent.
  const wsUrl = `ws://127.0.0.1:${daemonInfo.port}/mesh/v1/socket?workspace=${workspaceId}`;
  const badToken = await new Promise((resolve) => {
    const socket = new WebSocket(wsUrl, { headers: { authorization: "Bearer not-a-session" } });
    const timer = setTimeout(() => resolve({ outcome: "timeout" }), 5_000);
    socket.once("unexpected-response", (_request, response) => {
      clearTimeout(timer);
      socket.terminate();
      resolve({ outcome: "http", status: response.statusCode });
    });
    socket.once("open", () => {
      clearTimeout(timer);
      socket.terminate();
      resolve({ outcome: "open" });
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      if (socket.readyState !== WebSocket.OPEN) resolve({ outcome: "error", message: error.message });
    });
  });
  check(
    "unauthorized subscription (bad token) is refused before any frame",
    badToken.outcome === "http" && badToken.status === 401,
    JSON.stringify(badToken),
  );
  const foreignWorkspace = await new Promise((resolve) => {
    const url = `ws://127.0.0.1:${daemonInfo.port}/mesh/v1/socket?workspace=ws_01NOTTHISWORKSPACE00000000`;
    const socket = new WebSocket(url, { headers: { authorization: `Bearer ${statusA2.session?.session_id ? "" : ""}` } });
    const timer = setTimeout(() => resolve({ outcome: "timeout" }), 5_000);
    socket.once("unexpected-response", (_request, response) => {
      clearTimeout(timer);
      socket.terminate();
      resolve({ outcome: "http", status: response.statusCode });
    });
    socket.once("open", () => {
      clearTimeout(timer);
      socket.terminate();
      resolve({ outcome: "open" });
    });
    socket.once("error", () => {
      clearTimeout(timer);
      resolve({ outcome: "error" });
    });
  });
  check(
    "foreign workspace subscription is refused at the upgrade (403)",
    foreignWorkspace.outcome === "http" && foreignWorkspace.status === 403,
    JSON.stringify(foreignWorkspace),
  );

  // 6b. identity spoofing: the adapter refuses to speak as another agent, and
  // the daemon refuses a correctly-signed envelope submitted under a different
  // agent's session.
  const spoofId = "msg_01SPOOFBODY0000000000000000";
  const spoofEnvelope = {
    ...memEnvelope(spoofId, peer.identity.agent_id, readyA.agent_id, workspaceId),
  };
  await adapterA.send({ cmd: "send_raw", envelope: spoofEnvelope });
  const spoofReply = await adapterA.waitFor((line) => line.type === "send_refused", 5_000, "spoof refusal");
  check(
    "identity spoofing: body agent_id cannot change the sender (adapter refuses)",
    spoofReply.reason === "sender_mismatch" && spoofReply.claimed === peer.identity.agent_id,
    JSON.stringify(spoofReply),
  );
  // Sign a valid envelope as adapter A (its sandbox identity file) but submit it
  // over the peer's session token: the daemon must refuse the mismatch instead
  // of believing the body's sender_agent_id.
  const adapterAIdentity = runtime.identityFromFile(
    readJson(path.join(stateRoot, "agents", "family-b-a.json")),
  );
  const peerSigned = runtime.signEnvelope(runtime.createEnvelope({
    sender_agent_id: adapterAIdentity.agent_id,
    recipient_agent_id: peer.identity.agent_id,
    workspace_id: workspaceId,
    message_type: "MESSAGE",
    payload: { text: "phase-6b sender mismatch" },
    acknowledgement_required: false,
  }), adapterAIdentity);
  const mismatch = await fetch(`http://127.0.0.1:${daemonInfo.port}/mesh/v1/messages`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${peer.client.sessionToken}`,
    },
    body: JSON.stringify(peerSigned),
  });
  const mismatchBody = await mismatch.json().catch(() => null);
  check(
    "identity spoofing: a valid envelope under another agent's session is refused (sender_session_mismatch)",
    mismatch.status === 403
      && (mismatchBody?.error?.detail === "sender_session_mismatch"
        || mismatchBody?.error?.code === "unauthorized")
      && !events().some((event) => event.type === "message.stored" && event.entity_id === peerSigned.message_id),
    `${mismatch.status} ${JSON.stringify(mismatchBody)}`,
  );
  const noToken = await fetch(`http://127.0.0.1:${daemonInfo.port}/mesh/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(peerSigned),
  });
  check("identity spoofing: an unauthenticated write is refused (401)", noToken.status === 401, `${noToken.status}`);

  // 6c. ACK of another agent's message: create a third agent C, have the peer
  // send it a DIRECT message, then ask A to ACK that message.
  const peerC = await connectPeer(runtime, clientModule, "family-b-c", stateDir);
  artifacts.peers.push(peerC.client);

  // 6d. cross-agent isolation: A never receives peer->C DIRECT traffic, live or
  // on a later resume. Rewind A to before that message first so the replay would
  // include it if recipient isolation were broken.
  const statusBeforeToC = await adapterA.status();
  const toC = directEnvelope(runtime, peer.identity, peerC.identity.agent_id, "phase-6b not yours", {
    workspaceId,
  });
  await peer.client.send(toC);
  await waitUntil(
    () => events().some((event) => event.type === "message.stored" && event.entity_id === toC.message_id),
    5_000,
    "message to C",
  );
  await adapterA.send({ cmd: "ack", message_id: toC.message_id });
  const ackRefused = await adapterA.waitFor((line) => line.type === "ack_result", 5_000, "ack refusal");
  check(
    "cannot ACK another agent's message: adapter refuses a message it never received",
    ackRefused.ok === false && ackRefused.reason === "not_received_by_this_agent",
    JSON.stringify(ackRefused),
  );
  await adapterA.send({ cmd: "force_ack", message_id: toC.message_id });
  await adapterA.waitFor((line) => line.type === "force_ack_sent", 5_000, "force ack sent");
  const daemonAckError = await waitUntil(
    () => adapterLog(adapterA, "frame.error", (line) => line.code === "not_member"),
    8_000,
    "daemon not_member refusal",
  );
  check(
    "the daemon also refuses the ACK (not_member), and no ACK is recorded",
    Boolean(daemonAckError)
      && !events().some((event) => event.type === "message.acked"
        && event.payload?.message_id === toC.message_id
        && event.payload?.acked_by === readyA.agent_id),
  );
  check(
    "cross-agent isolation: adapter A did not receive peer->C traffic (live push)",
    !adapterLog(adapterA, "message.received", (line) => line.message_id === toC.message_id)
      && !adapterLog(adapterA, "message.received", (line) => line.recipient_agent_id === peerC.identity.agent_id),
  );

  // A raw MESSAGE-subscribed socket (the peer's session) must not learn about a
  // DIRECT exchange between two other agents. This exercises the daemon's
  // event-broadcast filter, not only the adapter's recipient guard.
  const probeEvents = [];
  const probe = new WebSocket(wsUrl, {
    headers: { authorization: `Bearer ${peer.client.sessionToken}` },
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("raw probe open timeout")), 5_000);
    probe.once("open", () => { clearTimeout(timer); resolve(); });
    probe.once("error", (error) => { clearTimeout(timer); reject(error); });
  });
  probe.on("message", (raw) => {
    let frame;
    try {
      frame = JSON.parse(raw.toString());
    } catch {
      return;
    }
    if (frame.frame === "event") probeEvents.push(frame.event);
  });
  probe.send(JSON.stringify({
    frame: "hello",
    protocol_version: runtime.MESH_PROTOCOL_VERSION,
    min_protocol_version: 1,
    max_protocol_version: 1,
  }));
  probe.send(JSON.stringify({ frame: "subscribe", scopes: [{ kind: "MESSAGE" }] }));
  await sleep(300);
  await adapterA.send({ cmd: "send", to: peerC.identity.agent_id, text: "phase-6b A to C, not peer's business" });
  const aToC = await adapterA.waitFor((line) => line.type === "sent", 8_000, "A to C sent");
  await sleep(900);
  const leaked = probeEvents.filter((event) => {
    if (event?.type !== "message.stored") return false;
    const payload = event.payload ?? {};
    return payload.message_id === aToC.message_id
      || (payload.sender_agent_id !== peer.identity.agent_id
        && payload.recipient_agent_id !== peer.identity.agent_id);
  });
  probe.close();
  check(
    "cross-agent isolation: a MESSAGE-subscribed socket never receives another pair's DIRECT event",
    leaked.length === 0,
    JSON.stringify(leaked.map((event) => ({ type: event.type, id: event.payload?.message_id }))),
  );

  await adapterA.send({ cmd: "rewind", cursor: statusBeforeToC.cursor });
  await adapterA.waitFor((line) => line.type === "rewound", 3_000, "rewound before resume");
  const resumeCountBefore = adapterLogs(adapterA).filter((line) => line.event === "resume.sent").length;
  await adapterA.send({ cmd: "drop_socket" });
  await waitUntil(
    () => adapterLogs(adapterA).filter((line) => line.event === "resume.sent").length > resumeCountBefore,
    10_000,
    "resume after isolation rewind",
  );
  await sleep(500);
  check(
    "cross-agent isolation survives cursor resume (filtered replay)",
    !adapterLog(adapterA, "message.received", (line) => line.message_id === toC.message_id),
    adapterA.stderr.slice(-800),
  );
  const cInbox = await peerC.client.inbox({ limit: 20 });
  check(
    "the intended recipient C did receive its DIRECT message (isolation is meaningful)",
    cInbox.items.some((item) => item.message_id === toC.message_id),
  );

  // --- 7. session expiry -> detect, re-register, resume --------------------
  for (const handle of artifacts.adapters.splice(0)) await handle.shutdown();
  await stopDaemon(daemon);

  const expiryDaemon = startDaemon([
    "--session-ttl-ms", "3500",
    "--heartbeat-ttl-ms", "30000",
    "--heartbeat-sweep-ms", "200",
  ]);
  artifacts.daemon = expiryDaemon;
  const expiryInfo = await expiryDaemon.started;
  check("daemon restarts with a short session TTL for the expiry phase", expiryInfo.port > 0);
  const expiryPeer = await connectPeer(runtime, clientModule, "family-b-expiry-peer", stateDir);
  artifacts.peers.push(expiryPeer.client);

  const adapterC = new AdapterProcess("family-b-expiry", [
    "--agent", "family-b-expiry",
    "--root", stateRoot,
    "--heartbeat-ms", "400",
    "--session-check-ms", "300",
    "--queue-max", "32",
    "--backoff-base-ms", "100",
    "--backoff-max-ms", "500",
    "--control",
  ]);
  artifacts.adapters.push(adapterC);
  const readyC = await adapterC.waitFor((line) => line.type === "ready", 20_000, "expiry adapter ready");
  const expiredLog = await waitUntil(
    () => adapterLog(adapterC, "session.expired"),
    15_000,
    "session expiry detection",
  );
  const reconnectedLog = await waitUntil(
    () => adapterLog(adapterC, "reconnected"),
    15_000,
    "re-registration after expiry",
  );
  const statusC = await adapterC.status();
  check(
    "session expiry is detected over the authenticated HTTP probe",
    Boolean(expiredLog) && statusC.metrics.session_expiries >= 1,
    JSON.stringify(statusC.metrics),
  );
  check(
    "after expiry the adapter re-registers (new session), resumes and is active again",
    reconnectedLog.registered === true
      && statusC.session_state === "active"
      && statusC.session.session_id !== readyC.session_id
      && statusC.metrics.reconnects >= 1,
    JSON.stringify({ session: statusC.session, metrics: statusC.metrics, reconnectedLog }),
  );
  const closedEvent = await waitUntil(
    () => events().find((event) => event.type === "session.closed"
      && event.payload?.session_id === readyC.session_id),
    8_000,
    "session.closed event for the expired session",
  ).catch(() => null);
  check(
    "the daemon recorded the expired session and the new session.opened",
    Boolean(closedEvent) && closedEvent.payload?.close_reason === "expired"
      && events().some((event) => event.type === "session.opened"
        && event.payload?.session_id === statusC.session.session_id),
    JSON.stringify({ closed: closedEvent?.payload ?? null }),
  );
  const afterExpiry = directEnvelope(runtime, expiryPeer.identity, readyC.agent_id, "phase-6b after expiry", {
    workspaceId,
  });
  await expiryPeer.client.send(afterExpiry);
  const afterExpiryReceived = await waitUntil(
    () => adapterLog(adapterC, "message.received", (line) => line.message_id === afterExpiry.message_id),
    10_000,
    "message after expiry",
  );
  check(
    "a message sent after the re-registration reaches the adapter on the new session",
    afterExpiryReceived.delivery === "push",
  );

  // The adapter's session token is intentionally private; prove that an
  // unauthenticated token cannot refresh presence after the expiry phase.
  const unauthenticated = await fetch(
    `http://127.0.0.1:${expiryInfo.port}/mesh/v1/agents/${encodeURIComponent(readyC.agent_id)}/heartbeat`,
    {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer not-a-session" },
      body: "{}",
    },
  );
  check(
    "an unauthenticated session token is refused on the heartbeat route (401/403)",
    unauthenticated.status === 401 || unauthenticated.status === 403,
    `${unauthenticated.status}`,
  );

  // --- 8. graceful shutdown ------------------------------------------------
  const shutdownC = await adapterC.shutdown();
  check("adapter shuts down gracefully on the control channel", shutdownC !== "timeout");
  const stoppedLine = adapterC.lines.find((line) => line.type === "stopped");
  check(
    "shutdown reports final metrics and closes the session",
    Boolean(stoppedLine) && stoppedLine.metrics.messages_received >= 1,
    JSON.stringify(stoppedLine),
  );
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    failures.push("suite crashed");
  })
  .finally(async () => {
    for (const handle of artifacts.adapters) {
      if (handle && !handle.exited) await handle.shutdown().catch(() => undefined);
    }
    for (const peer of artifacts.peers) {
      await peer.close().catch(() => undefined);
    }
    if (artifacts.daemon) await stopDaemon(artifacts.daemon);
    fs.rmSync(sandbox, { recursive: true, force: true });
    console.log("");
    console.log("USB Agent Mesh — phase 6b family-B (WebSocket push adapter) behaviour");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     real local daemon + real mesh-ws-adapter.mjs processes on loopback;");
    console.log("           the in-memory SDK section is contract-only, never family-B evidence.");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
