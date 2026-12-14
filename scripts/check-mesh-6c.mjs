#!/usr/bin/env node
/**
 * Phase 6c — family-C (HTTP poll-only adapter) behaviour suite.
 *
 * Offline, sandboxed and 3-OS safe. No browser, no vendor agent, no network
 * beyond loopback and no mock reported as support: every family-C operation
 * below is the real `packages/mesh/bin/mesh-poll-adapter.mjs` process against a
 * real local daemon on an ephemeral loopback port, with HOME/USERPROFILE and
 * USB_MESH_HOME redirected into a temporary directory.
 *
 * Covered:
 *   1. registration with a real Ed25519 identity over HTTP and a real heartbeat;
 *   2. a DIRECT message delivered by polling (delivery=replay), ACKed, plus the
 *      adapter's signed reply ACKed by the peer;
 *   3. cursor/pagination: five messages queued while the adapter is offline are
 *      caught up across multiple `has_more` pages, each delivered exactly once;
 *   4. cursor persistence: a restarted adapter process resumes from the cursor
 *      file and does not replay what it already ACKed;
 *   5. duplicate suppression across overlapping/duplicate pages: for an adapter
 *      that does not ACK, the daemon legitimately serves the same inbox page
 *      again on every poll (and `replay_page` re-serves it verbatim) — the core
 *      suppresses every duplicate and the handler runs once;
 *   6. missed events after adapter downtime resume exactly once (an item read
 *      and not ACKed is redelivered; an item ACKed while offline is not);
 *   7. reconnect/backoff: the daemon dies, the adapter schedules growing
 *      backoff, re-registers against the new port and delivers again;
 *   8. session expiry (short TTL) -> detect, re-register, resume, keep working;
 *   9. ACK semantics: own messages ACKed; a foreign message cannot be ACKed
 *      locally (guard) or at the daemon (`not_member`);
 *  10. cross-agent isolation: the poll adapter never sees another pair's DIRECT
 *      traffic, live or on a replayed page;
 *  11. adversarial: an unauthenticated inbox read, a foreign-workspace adapter
 *      (refused before it polls), identity spoofing on send;
 *  12. a real WRITE lock + release over the adapter's HTTP session;
 *  13. `usb mesh poll-adapter` CLI wiring and graceful shutdown.
 *
 * Nothing here is cited as adapter support; the support claim comes from
 * `evidence/custom-mcp/2026-12-14/` (a real process run recorded separately).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const adapterBin = path.join(pkg, "bin", "mesh-poll-adapter.mjs");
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

function build() {
  const result = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], {
    encoding: "utf8",
    cwd: root,
  });
  if (result.status !== 0) console.error(result.stdout || "", result.stderr || "");
  return result.status === 0 && fs.existsSync(distIndex);
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-6c-"));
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
let workspaceId = null;

function cliRun(args, timeout = 90_000) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    cwd: sandbox,
    env,
    timeout,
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
  let last = null;
  while (Date.now() < deadline) {
    last = await fn();
    if (last) return last;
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
  if (!handle || handle.child.exitCode !== null) return "already-stopped";
  const exited = new Promise((resolve) => handle.child.once("exit", resolve));
  handle.child.kill("SIGTERM");
  const outcome = await Promise.race([exited, sleep(10_000).then(() => "timeout")]);
  if (outcome === "timeout") {
    handle.child.kill("SIGKILL");
    await Promise.race([exited, sleep(5_000)]);
  }
  return outcome;
}

// --- real poll-adapter process ---------------------------------------------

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
      this.waiters.push({ predicate, resolve, timer });
    });
  }

  found(predicate) {
    return this.lines.find(predicate) ?? null;
  }

  send(command) {
    this.child.stdin.write(`${JSON.stringify(command)}\n`);
  }

  async command(command, predicate, timeoutMs = 8_000, label = command.cmd) {
    const before = this.lines.length;
    this.send(command);
    return this.waitFor(predicate, timeoutMs, label, before);
  }

  async status() {
    return this.command({ cmd: "status" }, (line) => line.type === "status", 6_000, "status");
  }

  async shutdown() {
    if (this.exited) return "exited";
    try {
      this.send({ cmd: "shutdown" });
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

function adapterLogsOf(handle, event, predicate = () => true) {
  return adapterLogs(handle).filter((line) => line.event === event && predicate(line));
}

function adapterLog(handle, event, predicate = () => true) {
  return adapterLogsOf(handle, event, predicate)[0] ?? null;
}

function receivedCount(handle, messageId) {
  return adapterLogsOf(handle, "message.received", (line) => line.message_id === messageId).length;
}

// --- peers ------------------------------------------------------------------

async function connectPeer(runtime, clientModule, label) {
  const { loadOrCreateAgentIdentity } = await import(pathToFileURL(path.join(pkg, "bin", "mesh-mcp.mjs")).href);
  const identity = loadOrCreateAgentIdentity(runtime, stateRoot, label);
  const client = await clientModule.MeshClient.connect({
    stateDir,
    identity: identity.identity,
    displayName: `phase-6c peer ${label}`,
  });
  await client.heartbeat("ONLINE");
  return { client, identity: identity.identity };
}

function directEnvelope(runtime, identity, to, text, extra = {}) {
  return runtime.signEnvelope(runtime.createEnvelope({
    sender_agent_id: identity.agent_id,
    recipient_agent_id: to,
    workspace_id: workspaceId,
    message_type: "MESSAGE",
    payload: { text },
    acknowledgement_required: true,
    ...extra,
  }), identity);
}

async function sendWithFreshPeer(runtime, clientModule, label, makeEnvelope) {
  // A short-TTL daemon expires the peer's session too; a fresh registration is
  // the honest way to send one more real message.
  const peer = await connectPeer(runtime, clientModule, label);
  const envelope = makeEnvelope(peer.identity);
  await peer.client.send(envelope);
  return { peer, envelope };
}

// --- suite ------------------------------------------------------------------

const artifacts = { daemons: [], adapters: [], peers: [] };

async function main() {
  check("packages/mesh builds (dist emitted)", build());
  if (!fs.existsSync(distIndex)) throw new Error("could not build packages/mesh");

  const runtime = await import(pathToFileURL(distIndex).href);
  const clientModule = await import(pathToFileURL(distClient).href);
  check(
    "family-C SDK exports exist (PollTransport + AdapterCore)",
    typeof runtime.PollTransport === "function" && typeof runtime.AdapterCore === "function",
  );

  const init = cliRun(["init", "--json"]);
  const initBody = init.status === 0 ? JSON.parse(init.stdout) : null;
  workspaceId = initBody?.workspace_id ?? null;
  stateDir = initBody?.state_dir ?? null;
  check("init created an isolated workspace", init.status === 0 && typeof stateDir === "string", init.stderr);
  if (stateDir === null) throw new Error("no workspace state dir");

  // --- real daemon + poll adapter A ---------------------------------------
  const daemonA = startDaemon(["--session-ttl-ms", "120000", "--heartbeat-ttl-ms", "30000"]);
  artifacts.daemons.push(daemonA);
  const infoA = await daemonA.started;
  check("real daemon starts on loopback with an ephemeral port", infoA.port > 0);

  const adapterArgs = (label, extra = []) => [
    "--agent", label,
    "--root", stateRoot,
    "--poll-ms", "250",
    "--limit", "2",
    "--heartbeat-ms", "500",
    "--session-check-ms", "1000",
    "--backoff-base-ms", "100",
    "--backoff-max-ms", "800",
    "--control",
    ...extra,
  ];
  let adapterA = new AdapterProcess("family-c-a", adapterArgs("family-c-a"));
  artifacts.adapters.push(adapterA);
  const readyA = await adapterA.waitFor((line) => line.type === "ready", 25_000, "adapter A ready");
  check(
    "real poll adapter registers over HTTP with an Ed25519 identity and starts polling",
    /^usb-mesh:[A-Z2-7]+$/.test(readyA.agent_id)
      && String(readyA.session_id).startsWith("ses_")
      && readyA.workspace_id === workspaceId
      && readyA.transport === "poll"
      && readyA.auto_ack === true,
    JSON.stringify(readyA),
  );
  const statusA0 = await adapterA.status();
  check(
    "the transport is poll-only (push=false) and events.subscribe stays unsupported",
    statusA0.transport.name === "poll"
      && statusA0.transport.push === false
      && statusA0.transport.poll === true
      && statusA0.capabilities.find((entry) => entry.capability === "events.subscribe")?.state === "unsupported"
      && statusA0.capabilities.find((entry) => entry.capability === "messaging.direct")?.state === "degraded",
    JSON.stringify(statusA0.capabilities),
  );
  const heartbeatEvent = await waitUntil(
    () => events().find((event) => event.type === "heartbeat.recorded" && event.actor === readyA.agent_id),
    10_000,
    "adapter heartbeat",
  );
  check(
    "the adapter refreshes presence over HTTP (daemon recorded heartbeat.recorded)",
    heartbeatEvent.actor === readyA.agent_id,
    JSON.stringify(heartbeatEvent),
  );

  const peer = await connectPeer(runtime, clientModule, "family-c-peer");
  artifacts.peers.push(peer.client);

  // --- 1. polled DIRECT message + ACK -------------------------------------
  const first = directEnvelope(runtime, peer.identity, readyA.agent_id, "phase-6c polled direct");
  await peer.client.send(first);
  const firstReceived = await waitUntil(
    () => adapterLog(adapterA, "message.received", (line) => line.message_id === first.message_id),
    15_000,
    "polled message receipt",
  );
  check(
    "a real DIRECT message arrives by polling the inbox (delivery=replay, never push)",
    firstReceived.delivery === "replay"
      && firstReceived.sender_agent_id === peer.identity.agent_id
      && firstReceived.recipient_agent_id === readyA.agent_id,
    JSON.stringify(firstReceived),
  );
  // The page log and the delivered frame can arrive on different pipes; wait
  // for the recorded page instead of assuming they are already ordered.
  const firstPage = await waitUntil(
    () => adapterLog(adapterA, "poll.page", (line) => (line.items ?? 0) > 0),
    10_000,
    "poll.page log with items",
  ).catch(() => null);
  check(
    "the page carried a real `has_more`/cursor contract (poll.page logged with the cursor)",
    Boolean(firstPage) && typeof firstPage.cursor === "string" && firstPage.cursor.length > 0
      && typeof firstPage.has_more === "boolean",
    JSON.stringify(firstPage),
  );
  const firstAck = await waitUntil(
    () => events().find((event) => event.type === "message.acked"
      && event.payload?.message_id === first.message_id
      && event.payload?.acked_by === readyA.agent_id),
    10_000,
    "daemon ack",
  );
  check(
    "the adapter ACKs the polled message over HTTP and the daemon records it",
    firstAck.payload.acked_by === readyA.agent_id,
  );
  const ackLog = await waitUntil(
    () => adapterLog(adapterA, "ack.posted", (line) => line.message_id === first.message_id),
    8_000,
    "ack.posted log",
  );
  check("the ACK was a real POST (ack.posted logged, not a local flag)", Boolean(ackLog), JSON.stringify(ackLog));

  // --- 2. reply + peer ACK -------------------------------------------------
  await adapterA.send({ cmd: "send", to: peer.identity.agent_id, text: "phase-6c adapter reply", type: "RESPONSE" });
  const sentLine = await adapterA.waitFor((line) => line.type === "sent", 10_000, "adapter reply");
  const peerInbox = await waitUntil(async () => {
    const page = await peer.client.inbox({ limit: 20 });
    const item = page.items.find((entry) => entry.message_id === sentLine.message_id);
    if (!item) return null;
    await peer.client.ack(sentLine.message_id, "RECEIVED");
    return item;
  }, 15_000, "peer inbox reply");
  check(
    "the adapter sends a signed reply over HTTP and a real peer receives and ACKs it",
    peerInbox.sender_agent_id === readyA.agent_id,
  );
  check(
    "the daemon records the peer's ACK of the adapter's reply",
    Boolean(await waitUntil(
      () => events().some((event) => event.type === "message.acked"
        && event.payload?.message_id === sentLine.message_id
        && event.payload?.acked_by === peer.identity.agent_id),
      8_000,
      "peer ack of reply",
    )),
  );

  // --- 3. cursor/pagination: multi-page catch-up --------------------------
  await adapterA.send({ cmd: "offline" });
  await adapterA.waitFor((line) => line.type === "offline", 5_000, "offline");
  const backlog = [];
  for (let index = 0; index < 5; index += 1) {
    const envelope = directEnvelope(runtime, peer.identity, readyA.agent_id, `phase-6c backlog ${index}`);
    await peer.client.send(envelope);
    backlog.push(envelope.message_id);
    await sleep(60);
  }
  await waitUntil(
    () => backlog.every((id) => events().some((event) => event.type === "message.stored" && event.entity_id === id)),
    8_000,
    "backlog stored",
  );
  const pagesBefore = statusA0.poll.pages;
  await adapterA.send({ cmd: "online" });
  await waitUntil(
    () => backlog.every((id) => adapterLog(adapterA, "message.received", (line) => line.message_id === id)),
    25_000,
    "backlog caught up",
  );
  const statusAfterCatchUp = await adapterA.status();
  const pagesUsed = statusAfterCatchUp.poll.pages - pagesBefore;
  check(
    "the backlog is caught up across multiple pages (limit=2, has_more followed to the end)",
    pagesUsed >= 3,
    `pages=${pagesUsed} poll=${JSON.stringify(statusAfterCatchUp.poll)}`,
  );
  check(
    "every backlog message is delivered to the handler exactly once",
    backlog.every((id) => receivedCount(adapterA, id) === 1),
    JSON.stringify(backlog.map((id) => receivedCount(adapterA, id))),
  );
  const backlogAcks = events().filter((event) => event.type === "message.acked"
    && backlog.includes(event.payload?.message_id)
    && event.payload?.acked_by === readyA.agent_id);
  check(
    "every backlog message is ACKed exactly once",
    backlogAcks.length === backlog.length,
    `acks=${backlogAcks.length}/${backlog.length}`,
  );
  const backlogSeq = Math.max(...backlog.map((id) => events()
    .find((event) => event.type === "message.stored" && event.entity_id === id)?.seq ?? 0));
  check(
    "the cursor advanced past the whole backlog (monotonic, opaque)",
    statusAfterCatchUp.cursor !== statusA0.cursor
      && runtime.decodeCursor(statusAfterCatchUp.cursor) >= backlogSeq,
    JSON.stringify({ cursor: statusAfterCatchUp.cursor, backlogSeq }),
  );

  // --- 4. cursor persistence across a process restart ---------------------
  const cursorFile = path.join(stateRoot, "poll-adapters", "family-c-a.cursor.json");
  const persisted = readJson(cursorFile);
  check(
    "the adapter persists its cursor to a file under the state root",
    persisted.schema === "usb-mesh-poll-cursor/v1"
      && persisted.agent_id === readyA.agent_id
      && persisted.cursor === statusAfterCatchUp.cursor,
    JSON.stringify(persisted),
  );
  await adapterA.shutdown();
  adapterA = new AdapterProcess("family-c-a2", adapterArgs("family-c-a"));
  artifacts.adapters.push(adapterA);
  const readyA2 = await adapterA.waitFor((line) => line.type === "ready", 25_000, "adapter A2 ready");
  const registeredA2 = adapterLog(adapterA, "registered", (line) => line.session_id === readyA2.session_id);
  check(
    "a restarted adapter process resumes from the persisted cursor (no rewind to 0)",
    readyA2.agent_id === readyA.agent_id
      && readyA2.cursor === persisted.cursor
      && registeredA2?.resume_cursor === persisted.cursor,
    JSON.stringify({ ready: readyA2.cursor, persisted: persisted.cursor, registered: registeredA2 }),
  );
  const afterRestart = directEnvelope(runtime, peer.identity, readyA.agent_id, "phase-6c after restart");
  await peer.client.send(afterRestart);
  const restartReceived = await waitUntil(
    () => adapterLog(adapterA, "message.received", (line) => line.message_id === afterRestart.message_id),
    15_000,
    "message after restart",
  );
  check(
    "the restarted adapter keeps delivering, and does not replay what it already ACKed",
    restartReceived.delivery === "replay"
      && receivedCount(adapterA, first.message_id) === 0
      && backlog.every((id) => receivedCount(adapterA, id) === 0),
    JSON.stringify({ first: receivedCount(adapterA, first.message_id) }),
  );

  // --- 5. duplicate suppression across overlapping/duplicate pages --------
  // No auto-ACK: the daemon keeps serving the same unacknowledged inbox page on
  // every poll. That is a real duplicate page, not a fixture.
  const adapterB = new AdapterProcess("family-c-b", adapterArgs("family-c-b", ["--no-auto-ack", "--poll-ms", "700"]));
  artifacts.adapters.push(adapterB);
  const readyB = await adapterB.waitFor((line) => line.type === "ready", 25_000, "adapter B ready");
  const dup = [
    directEnvelope(runtime, peer.identity, readyB.agent_id, "phase-6c duplicate page 0"),
    directEnvelope(runtime, peer.identity, readyB.agent_id, "phase-6c duplicate page 1"),
  ];
  for (const envelope of dup) {
    await peer.client.send(envelope);
    await sleep(60);
  }
  await waitUntil(
    () => dup.every((envelope) => adapterLog(adapterB, "message.received", (line) => line.message_id === envelope.message_id)),
    20_000,
    "first delivery to B",
  );
  const overlap = await waitUntil(
    () => (adapterLogsOf(adapterB, "poll.page", (line) => line.new_items === 0).length >= 1 ? true : null),
    15_000,
    "an overlapping page",
  );
  const statusB1 = await adapterB.status();
  check(
    "an unacknowledged page is served again (real overlap) and the core suppresses duplicates",
    Boolean(overlap)
      && statusB1.poll.duplicate_items >= 2
      && statusB1.metrics.duplicates_suppressed >= 2
      && statusB1.metrics.messages_received === 2
      && statusB1.poll.ack_posts === 0,
    JSON.stringify({ core: statusB1.metrics, poll: statusB1.poll }),
  );
  check(
    "a duplicate page never re-runs the handler (one action per message_id)",
    dup.every((envelope) => receivedCount(adapterB, envelope.message_id) === 1),
    JSON.stringify(dup.map((envelope) => receivedCount(adapterB, envelope.message_id))),
  );
  const replayed = await adapterB.command({ cmd: "replay_page" }, (line) => line.type === "replayed", 8_000, "replay_page");
  const statusB2 = await adapterB.status();
  check(
    "re-serving the identical page verbatim is suppressed again (dedupe is not a one-shot)",
    replayed.items >= 2
      && statusB2.metrics.duplicates_suppressed > statusB1.metrics.duplicates_suppressed
      && statusB2.metrics.messages_received === 2,
    JSON.stringify({ replayed, before: statusB1.metrics.duplicates_suppressed, after: statusB2.metrics.duplicates_suppressed }),
  );
  const ackOne = await adapterB.command({ cmd: "ack", message_id: dup[0].message_id }, (line) => line.type === "ack_result", 8_000, "ack 0");
  const ackTwo = await adapterB.command({ cmd: "ack", message_id: dup[1].message_id }, (line) => line.type === "ack_result", 8_000, "ack 1");
  const polledEmpty = await adapterB.command({ cmd: "poll_now" }, (line) => line.type === "polled", 10_000, "poll_now");
  check(
    "an explicit ACK removes both items from the inbox (nothing is redelivered after ACK)",
    ackOne.ok === true && ackTwo.ok === true
      && polledEmpty.poll.ack_posts === 2
      && dup.every((envelope) => receivedCount(adapterB, envelope.message_id) === 1),
    JSON.stringify({ ackOne, ackTwo, poll: polledEmpty.poll }),
  );

  // --- 6. downtime -> exactly one delivery, ACK governs redelivery ---------
  const offlineMsg = directEnvelope(runtime, peer.identity, readyB.agent_id, "phase-6c ack before resume");
  await peer.client.send(offlineMsg);
  await waitUntil(
    () => adapterLog(adapterB, "message.received", (line) => line.message_id === offlineMsg.message_id),
    15_000,
    "offline message read",
  );
  await adapterB.send({ cmd: "offline" });
  await adapterB.waitFor((line) => line.type === "offline", 5_000, "offline B");
  const ackWhileOffline = await adapterB.command(
    { cmd: "ack", message_id: offlineMsg.message_id },
    (line) => line.type === "ack_result",
    8_000,
    "ack while offline",
  );
  await adapterB.send({ cmd: "online" });
  await adapterB.waitFor((line) => line.type === "online", 5_000, "online B");
  const missed = directEnvelope(runtime, peer.identity, readyB.agent_id, "phase-6c missed while down");
  await peer.client.send(missed);
  await adapterB.command({ cmd: "poll_now" }, (line) => line.type === "polled", 10_000, "poll after online");
  await waitUntil(
    () => adapterLog(adapterB, "message.received", (line) => line.message_id === missed.message_id),
    20_000,
    "missed message recovered",
  );
  const missedAck = await adapterB.command(
    { cmd: "ack", message_id: missed.message_id },
    (line) => line.type === "ack_result",
    8_000,
    "ack the recovered message",
  );
  await sleep(1_200);
  check(
    "a message ACKed while the adapter was down is not redelivered (ACK governs the inbox)",
    ackWhileOffline.ok === true && receivedCount(adapterB, offlineMsg.message_id) === 1,
    JSON.stringify({ ackWhileOffline, received: receivedCount(adapterB, offlineMsg.message_id) }),
  );
  check(
    "a message sent while the adapter was down is recovered after resume exactly once",
    missedAck.ok === true
      && receivedCount(adapterB, missed.message_id) === 1
      && events().filter((event) => event.type === "message.acked"
        && event.payload?.message_id === missed.message_id
        && event.payload?.acked_by === readyB.agent_id).length === 1,
    JSON.stringify({ received: receivedCount(adapterB, missed.message_id), missedAck }),
  );

  // --- 7. ACK semantics: foreign message refused locally and at the daemon -
  const peerC = await connectPeer(runtime, clientModule, "family-c-c");
  artifacts.peers.push(peerC.client);
  const toC = directEnvelope(runtime, peer.identity, peerC.identity.agent_id, "phase-6c not yours");
  await peer.client.send(toC);
  await waitUntil(
    () => events().some((event) => event.type === "message.stored" && event.entity_id === toC.message_id),
    8_000,
    "message to C stored",
  );
  const localRefusal = await adapterA.command(
    { cmd: "ack", message_id: toC.message_id },
    (line) => line.type === "ack_result",
    8_000,
    "local ack refusal",
  );
  check(
    "the adapter refuses to ACK a message it never received (local guard)",
    localRefusal.ok === false && localRefusal.reason === "not_received_by_this_agent",
    JSON.stringify(localRefusal),
  );
  await adapterA.command({ cmd: "force_ack", message_id: toC.message_id }, (line) => line.type === "force_ack_sent", 8_000, "force ack");
  const daemonAckRefusal = await waitUntil(
    () => adapterLog(adapterA, "ack.refused", (line) => line.message_id === toC.message_id),
    10_000,
    "daemon not_member refusal",
  );
  check(
    "the daemon also refuses that ACK (not_member) and no ACK is recorded",
    daemonAckRefusal.code === "not_member"
      && daemonAckRefusal.status === 403
      && !events().some((event) => event.type === "message.acked"
        && event.payload?.message_id === toC.message_id
        && event.payload?.acked_by === readyA.agent_id),
    JSON.stringify(daemonAckRefusal),
  );

  // --- 8. cross-agent isolation -------------------------------------------
  await adapterA.command({ cmd: "poll_now" }, (line) => line.type === "polled", 10_000, "poll for isolation");
  await adapterA.command({ cmd: "rewind", cursor: runtime.encodeCursor(0) }, (line) => line.type === "rewound", 5_000, "rewind");
  await adapterA.command({ cmd: "poll_now" }, (line) => line.type === "polled", 10_000, "poll after rewind");
  check(
    "cross-agent isolation: the adapter never sees another pair's DIRECT traffic (even on a replayed page)",
    receivedCount(adapterA, toC.message_id) === 0
      && !adapterLog(adapterA, "message.received", (line) => line.recipient_agent_id === peerC.identity.agent_id),
    adapterA.stderr.slice(-600),
  );
  const cInbox = await peerC.client.inbox({ limit: 20 });
  check(
    "the intended recipient C did receive its message (isolation is meaningful)",
    cInbox.items.some((item) => item.message_id === toC.message_id),
  );

  // --- 9. adversarial: unauthenticated read, foreign workspace, spoofing ---
  const daemonBase = `http://127.0.0.1:${infoA.port}`;
  const noToken = await fetch(`${daemonBase}/mesh/v1/messages?box=inbox&limit=2`);
  check("an unauthenticated inbox read is refused (401)", noToken.status === 401, `${noToken.status}`);
  const badToken = await fetch(`${daemonBase}/mesh/v1/messages?box=inbox&limit=2`, {
    headers: { authorization: "Bearer not-a-session" },
  });
  check("an invalid session token on the inbox read is refused (403)", badToken.status === 403, `${badToken.status}`);

  const foreign = spawnSync(process.execPath, [
    adapterBin, "--agent", "family-c-foreign", "--root", stateRoot,
    "--daemon-url", daemonBase, "--workspace", "ws_01NOTTHISWORKSPACE00000000",
    "--poll-ms", "200", "--control", "--exit-after-ms", "4000",
  ], { cwd: sandbox, env, encoding: "utf8", timeout: 30_000 });
  check(
    "an adapter pointed at a foreign workspace is refused before it polls (exit 2, no poll.page)",
    foreign.status === 2
      && /workspace_mismatch/.test(foreign.stdout)
      && !/\{"event":"poll\.page"/.test(foreign.stderr),
    `${foreign.status} ${foreign.stdout.slice(0, 300)} ${foreign.stderr.slice(-400)}`,
  );
  const unauthenticated = await fetch(
    `${daemonBase}/mesh/v1/agents/${encodeURIComponent(readyA.agent_id)}/heartbeat`,
    { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer not-a-session" }, body: "{}" },
  );
  check(
    "an unauthenticated heartbeat/session refresh is refused (401/403)",
    unauthenticated.status === 401 || unauthenticated.status === 403,
    `${unauthenticated.status}`,
  );

  const spoofId = "msg_01SPOOFC0000000000000000000";
  const spoofEnvelope = runtime.createEnvelope({
    sender_agent_id: peer.identity.agent_id,
    recipient_agent_id: readyA.agent_id,
    workspace_id: workspaceId,
    message_type: "MESSAGE",
    payload: { text: "phase-6c spoof" },
    acknowledgement_required: false,
  });
  void spoofId;
  const spoofReply = await adapterA.command(
    { cmd: "send_raw", envelope: spoofEnvelope },
    (line) => line.type === "send_refused",
    8_000,
    "spoof refusal",
  );
  check(
    "identity spoofing: the adapter refuses to speak as another agent",
    spoofReply.reason === "sender_mismatch" && spoofReply.claimed === peer.identity.agent_id,
    JSON.stringify(spoofReply),
  );
  const adapterAIdentity = runtime.identityFromFile(readJson(path.join(stateRoot, "agents", "family-c-a.json")));
  const mismatched = runtime.signEnvelope(runtime.createEnvelope({
    sender_agent_id: adapterAIdentity.agent_id,
    recipient_agent_id: peer.identity.agent_id,
    workspace_id: workspaceId,
    message_type: "MESSAGE",
    payload: { text: "phase-6c sender mismatch" },
    acknowledgement_required: false,
  }), adapterAIdentity);
  const mismatch = await fetch(`${daemonBase}/mesh/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${peer.client.sessionToken}` },
    body: JSON.stringify(mismatched),
  });
  const mismatchBody = await mismatch.json().catch(() => null);
  check(
    "identity spoofing: a valid envelope under another agent's session is refused (403)",
    mismatch.status === 403
      && !events().some((event) => event.type === "message.stored" && event.entity_id === mismatched.message_id),
    `${mismatch.status} ${JSON.stringify(mismatchBody)}`,
  );

  // --- 10. real WRITE lock + release over the poll session ----------------
  const resource = "file:src/family-c-lock.txt";
  const locked = await adapterA.command(
    { cmd: "lock", resource, mode: "WRITE", lease_ms: 30_000 },
    (line) => line.type === "locked",
    10_000,
    "adapter lock",
  );
  check(
    "the poll adapter performs a real WRITE lock over HTTP with its session",
    locked.lock?.lock_mode === "WRITE"
      && locked.lock?.owner_agent_id === readyA.agent_id
      && typeof locked.lock?.lock_id === "string",
    JSON.stringify(locked),
  );
  const peerLock = await peer.client.lock(resource, { mode: "WRITE", leaseMs: 2_000 }).then(
    () => ({ refused: false }),
    (error) => ({ refused: true, status: error.status, body: error.body }),
  );
  check(
    "a second real client is refused while the adapter holds the WRITE lock (holder named)",
    peerLock.refused === true && peerLock.status === 409
      && (peerLock.body?.holders ?? []).some((holder) => holder.agent_id === readyA.agent_id),
    JSON.stringify(peerLock),
  );
  const unlocked = await adapterA.command(
    { cmd: "unlock", resource, lock_id: locked.lock.lock_id },
    (line) => line.type === "unlocked",
    10_000,
    "adapter unlock",
  );
  check(
    "the adapter releases the WRITE lock and the daemon records lock.released",
    unlocked.lock?.lock_id === locked.lock.lock_id
      && events().some((event) => event.type === "lock.released" && event.payload?.lock_id === locked.lock.lock_id),
  );

  // --- 11. reconnect/backoff after a real daemon outage -------------------
  await adapterB.shutdown();
  const schedulesBefore = adapterLogsOf(adapterA, "reconnect.scheduled").length;
  await stopDaemon(daemonA);
  const schedules = await waitUntil(
    () => {
      const lines = adapterLogsOf(adapterA, "reconnect.scheduled").slice(schedulesBefore);
      return lines.length >= 3 ? lines : null;
    },
    20_000,
    "three backoff attempts",
  );
  check(
    "a dead daemon closes the poll loop and the adapter schedules retries",
    adapterLogsOf(adapterA, "poll.closed").length >= 1
      && schedules.length >= 3
      && schedules[0].action === "resume",
    JSON.stringify(schedules.map((line) => ({ attempt: line.attempt, delay: line.delayMs }))),
  );
  const firstDelay = schedules[0].delayMs;
  const lastDelay = schedules[schedules.length - 1].delayMs;
  check(
    "the reconnect backoff grows (attempt n+1 waits longer than attempt 1, cursor preserved)",
    schedules[schedules.length - 1].attempt > schedules[0].attempt
      && lastDelay > firstDelay
      && schedules.every((line) => typeof line.cursor === "string" && line.cursor.length > 0),
    JSON.stringify({ firstDelay, lastDelay, attempts: schedules.map((line) => line.attempt) }),
  );

  const daemonB = startDaemon(["--session-ttl-ms", "120000", "--heartbeat-ttl-ms", "30000"]);
  artifacts.daemons.push(daemonB);
  const infoB = await daemonB.started;
  const reconnected = await waitUntil(
    () => adapterLog(adapterA, "reconnected"),
    60_000,
    "reconnect after daemon restart",
  );
  const statusA3 = await adapterA.status();
  check(
    "after the daemon restarts on a new port the adapter re-registers and resumes polling",
    reconnected.registered === true
      && statusA3.session_state === "active"
      && statusA3.session.session_id !== readyA2.session_id
      && events().some((event) => event.type === "session.opened"
        && event.payload?.session_id === statusA3.session.session_id)
      && infoB.port > 0,
    JSON.stringify({ reconnected, old: readyA2.session_id, now: statusA3.session.session_id }),
  );
  const peerB = await connectPeer(runtime, clientModule, "family-c-peer-restart");
  artifacts.peers.push(peerB.client);
  const afterOutage = directEnvelope(runtime, peerB.identity, readyA.agent_id, "phase-6c after outage");
  await peerB.client.send(afterOutage);
  const outageReceived = await waitUntil(
    () => adapterLog(adapterA, "message.received", (line) => line.message_id === afterOutage.message_id),
    20_000,
    "message after outage",
  );
  check(
    "the adapter delivers again on the new session after the outage",
    outageReceived.delivery === "replay"
      && receivedCount(adapterA, afterOutage.message_id) === 1,
    JSON.stringify(outageReceived),
  );

  // --- 12. session expiry -> re-register -> resume ------------------------
  await adapterA.shutdown();
  await stopDaemon(daemonB);
  const daemonC = startDaemon([
    "--session-ttl-ms", "3500",
    "--heartbeat-ttl-ms", "30000",
    "--heartbeat-sweep-ms", "200",
  ]);
  artifacts.daemons.push(daemonC);
  await daemonC.started;
  check("daemon restarts with a short session TTL for the expiry phase", true);
  const adapterC = new AdapterProcess("family-c-expiry", adapterArgs("family-c-expiry", ["--poll-ms", "200", "--session-check-ms", "300"]));
  artifacts.adapters.push(adapterC);
  const readyC = await adapterC.waitFor((line) => line.type === "ready", 25_000, "expiry adapter ready");
  const expired = await waitUntil(
    () => adapterLog(adapterC, "session.expired"),
    40_000,
    "session expiry detection",
  );
  const reRegistered = await waitUntil(
    () => adapterLog(adapterC, "reconnected", (line) => line.registered === true),
    40_000,
    "re-registration after expiry",
  );
  const statusC = await adapterC.status();
  check(
    "session expiry is detected on the poll/heartbeat path and the adapter re-registers",
    Boolean(expired)
      && reRegistered.registered === true
      && statusC.session_state === "active"
      && statusC.session.session_id !== readyC.session_id
      && statusC.metrics.session_expiries >= 1,
    JSON.stringify({ expired: Boolean(expired), session: statusC.session, metrics: statusC.metrics }),
  );
  // The daemon records `session.closed(expired)` on its own schedule; the adapter
  // can observe the 401 and re-register before that event is flushed. Wait for
  // the recorded events instead of racing them (the assertion is unchanged).
  const expiredSessionEvent = await waitUntil(
    () => events().find((event) => event.type === "session.closed"
      && event.payload?.session_id === readyC.session_id),
    10_000,
    "daemon recorded expired session",
  ).catch(() => null);
  const openedSessionEvent = await waitUntil(
    () => events().find((event) => event.type === "session.opened"
      && event.payload?.session_id === statusC.session.session_id),
    10_000,
    "daemon recorded new session",
  ).catch(() => null);
  check(
    "the daemon recorded the expired session as closed (expired) and the new session.opened",
    Boolean(expiredSessionEvent)
      && expiredSessionEvent.payload?.close_reason === "expired"
      && Boolean(openedSessionEvent),
    JSON.stringify(expiredSessionEvent?.payload ?? null),
  );
  const afterExpiry = await sendWithFreshPeer(
    runtime,
    clientModule,
    "family-c-expiry-peer",
    (identity) => directEnvelope(runtime, identity, readyC.agent_id, "phase-6c after expiry"),
  );
  artifacts.peers.push(afterExpiry.peer.client);
  const expiryReceived = await waitUntil(
    () => adapterLog(adapterC, "message.received", (line) => line.message_id === afterExpiry.envelope.message_id),
    20_000,
    "message after expiry",
  );
  check(
    "a message sent to the re-registered session reaches the adapter by polling",
    expiryReceived.delivery === "replay",
    JSON.stringify(expiryReceived),
  );

  // --- 13. CLI wiring (`usb mesh poll-adapter`) ---------------------------
  const cliAdapter = cliRun([
    "poll-adapter", "--agent", "family-c-cli", "--root", stateRoot,
    "--poll-ms", "200", "--heartbeat-ms", "500", "--exit-after-ms", "1200",
  ], 40_000);
  check(
    "`usb mesh poll-adapter` runs the same real process and exits cleanly",
    cliAdapter.status === 0 && /"type":"stopped"|"type": "stopped"/.test(cliAdapter.stdout),
    `${cliAdapter.status} ${cliAdapter.stdout.slice(-400)} ${cliAdapter.stderr.slice(-400)}`,
  );

  // --- 14. graceful shutdown ----------------------------------------------
  const shutdownC = await adapterC.shutdown();
  const stopped = adapterC.lines.find((line) => line.type === "stopped");
  check(
    "the adapter shuts down gracefully, reports final metrics and leaves the cursor on disk",
    shutdownC !== "timeout"
      && Boolean(stopped)
      && stopped.metrics.messages_received >= 1
      && typeof stopped.poll?.polls === "number"
      && fs.existsSync(path.join(stateRoot, "poll-adapters", "family-c-expiry.cursor.json")),
    JSON.stringify(stopped),
  );
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    for (const handle of artifacts.adapters) {
      if (handle) {
        console.error(`[${handle.label}] recent adapter stderr:\n${String(handle.stderr).slice(-3000)}`);
      }
    }
    failures.push("suite crashed");
  })
  .finally(async () => {
    for (const handle of artifacts.adapters) {
      if (handle && !handle.exited) await handle.shutdown().catch(() => undefined);
    }
    for (const daemon of artifacts.daemons) {
      await stopDaemon(daemon).catch(() => undefined);
    }
    for (const peer of artifacts.peers) {
      await peer.close().catch(() => undefined);
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
    console.log("");
    console.log("USB Agent Mesh — phase 6c family-C (HTTP poll-only adapter) behaviour");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     real local daemon + real mesh-poll-adapter.mjs processes on loopback;");
    console.log("           no push is claimed: delivery=replay, latency >= the poll interval.");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
