#!/usr/bin/env node
/**
 * Record the family-C (`custom-mcp`) runtime-observed evidence bundle.
 *
 * This script performs a real run: a real local daemon, the real
 * `packages/mesh/bin/mesh-poll-adapter.mjs` process with a real Ed25519 identity,
 * and a second real mesh client as the peer. It records exactly what happened,
 * all of it over HTTP polling (no WebSocket anywhere in the adapter):
 *
 *   - HTTP registration of the adapter identity (session id);
 *   - a presence heartbeat;
 *   - DIRECT messages delivered by polling the inbox (delivery=replay) and ACKed
 *     by the adapter, with the measured poll latency of each one;
 *   - the adapter's signed reply, which the peer ACKs (a round trip);
 *   - a cursor resume: the adapter process is stopped and restarted, resumes from
 *     the persisted cursor, and polls one more message;
 *   - a WRITE lock taken and released over the adapter's HTTP session.
 *
 * It then copies the daemon's event log and audit chain, writes `evidence.json`
 * with the observed ids/timestamps, signs the manifest with a temporary publisher
 * key and stores the public pin next to the bundle (`publisher-key.json`).
 *
 * The private key stays in the operating system's temp directory and is removed
 * by the caller/OS; it is never written into the repository.
 *
 * Run: node scripts/record-mesh-poll-evidence.mjs [--bundle DIR]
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

const args = process.argv.slice(2);
const bundleArgIndex = args.indexOf("--bundle");
const bundleDir = bundleArgIndex >= 0
  ? path.resolve(args[bundleArgIndex + 1])
  : path.join(root, "evidence", "custom-mcp", "2026-12-14");
const adapterId = "custom-mcp";
const pollIntervalMs = 300;

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-poll-evidence-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  USB_MESH_HOME: path.join(home, ".usb-mesh"),
};
const stateRoot = env.USB_MESH_HOME;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function runCli(cliArgs) {
  return spawnSync(process.execPath, [cli, ...cliArgs], {
    encoding: "utf8",
    cwd: sandbox,
    env,
    timeout: 120_000,
  });
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function parseJsonl(file) {
  return fs.readFileSync(file, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}

async function waitUntil(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await fn();
    if (value) return value;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${label}`);
}

class Adapter {
  constructor(label) {
    this.lines = [];
    this.raw = "";
    this.stderr = "";
    this.waiters = [];
    this.child = spawn(process.execPath, [
      adapterBin,
      "--agent", label,
      "--root", stateRoot,
      "--poll-ms", String(pollIntervalMs),
      "--limit", "2",
      "--heartbeat-ms", "500",
      "--session-check-ms", "5000",
      "--backoff-base-ms", "100",
      "--backoff-max-ms", "800",
      "--control",
    ], { cwd: sandbox, env, stdio: ["pipe", "pipe", "pipe"] });
    this.child.stdout.on("data", (chunk) => {
      this.raw += chunk.toString();
      let index = this.raw.indexOf("\n");
      while (index >= 0) {
        const line = this.raw.slice(0, index).trim();
        this.raw = this.raw.slice(index + 1);
        if (line) {
          try {
            const parsed = JSON.parse(line);
            this.lines.push(parsed);
            for (const waiter of [...this.waiters]) {
              if (!waiter.predicate(parsed)) continue;
              this.waiters.splice(this.waiters.indexOf(waiter), 1);
              clearTimeout(waiter.timer);
              waiter.resolve(parsed);
            }
          } catch {
            // ignore non-JSON
          }
        }
        index = this.raw.indexOf("\n");
      }
    });
    this.child.stderr.on("data", (chunk) => {
      this.stderr += chunk.toString();
      if (this.stderr.length > 400_000) this.stderr = this.stderr.slice(-200_000);
    });
  }

  waitFor(predicate, timeoutMs = 20_000, label = "adapter line") {
    const existing = this.lines.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out waiting for ${label}: ${this.stderr.slice(-1200)}`)), timeoutMs);
      this.waiters.push({ predicate, resolve, timer });
    });
  }

  logs(event, predicate = () => true) {
    return this.stderr
      .split(/\r?\n/)
      .filter((line) => line.trim().startsWith("{"))
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return null;
        }
      })
      .filter((line) => line && line.event === event && predicate(line));
  }

  send(command) {
    this.child.stdin.write(`${JSON.stringify(command)}\n`);
  }

  async shutdown() {
    if (this.child.exitCode !== null) return;
    try {
      this.send({ cmd: "shutdown" });
    } catch {
      // ignore
    }
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    await Promise.race([exited, sleep(6_000)]);
    if (this.child.exitCode === null) this.child.kill("SIGKILL");
  }
}

function startDaemon() {
  const child = spawn(process.execPath, [cli, "up", "--port", "0"], {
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
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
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
}

async function main() {
  const build = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], {
    encoding: "utf8",
    cwd: root,
  });
  if (build.status !== 0) throw new Error(`build failed: ${build.stdout || build.stderr}`);

  const init = runCli(["init", "--json"]);
  if (init.status !== 0) throw new Error(`init failed: ${init.stderr}`);
  const initBody = JSON.parse(init.stdout);
  const workspaceId = initBody.workspace_id;
  const stateDir = initBody.state_dir;

  const daemon = startDaemon();
  const daemonInfo = await daemon.started;
  let adapter = new Adapter("custom-mcp");
  let peerClient = null;
  try {
    const ready = await adapter.waitFor((line) => line.type === "ready", 25_000, "adapter ready");
    const agentId = ready.agent_id;
    console.log(`poll adapter ready: ${agentId} session ${ready.session_id} cursor ${ready.cursor}`);

    const runtime = await import(pathToFileURL(distIndex).href);
    const clientModule = await import(pathToFileURL(distClient).href);
    const { loadOrCreateAgentIdentity } = await import(pathToFileURL(path.join(pkg, "bin", "mesh-mcp.mjs")).href);
    const peerIdentity = loadOrCreateAgentIdentity(runtime, stateRoot, "custom-mcp-peer");
    peerClient = await clientModule.MeshClient.connect({
      stateDir,
      identity: peerIdentity.identity,
      displayName: "custom-mcp evidence peer",
    });
    await peerClient.heartbeat("ONLINE");

    const heartbeatEvent = await waitUntil(
      () => parseJsonl(path.join(stateDir, "events.jsonl"))
        .find((event) => event.type === "heartbeat.recorded" && event.actor === agentId),
      10_000,
      "adapter heartbeat",
    );

    const sendDirect = async (text) => {
      const envelope = runtime.signEnvelope(runtime.createEnvelope({
        sender_agent_id: peerIdentity.identity.agent_id,
        recipient_agent_id: agentId,
        workspace_id: workspaceId,
        message_type: "MESSAGE",
        payload: { text },
        acknowledgement_required: true,
      }), peerIdentity.identity);
      const sentAt = Date.now();
      await peerClient.send(envelope);
      return { envelope, sentAt };
    };

    // Three polled messages, each measured from send to the adapter's ACK, so the
    // bundle carries a real poll-latency distribution (the number that justifies
    // `degraded` for messaging.direct).
    const polled = [];
    for (let index = 0; index < 3; index += 1) {
      const sent = await sendDirect(`family-C evidence: polled message ${index}`);
      const ackEvent = await waitUntil(
        () => parseJsonl(path.join(stateDir, "events.jsonl"))
          .find((event) => event.type === "message.acked"
            && event.payload?.message_id === sent.envelope.message_id
            && event.payload?.acked_by === agentId),
        15_000,
        `adapter ACK ${index}`,
      );
      polled.push({
        message_id: sent.envelope.message_id,
        sent_at_ms: sent.sentAt,
        acked_at: ackEvent.payload.acked_at,
        ack_event_seq: ackEvent.seq,
        latency_ms: Date.parse(ackEvent.payload.acked_at) - sent.sentAt,
      });
      await sleep(120);
    }
    const inboundMessageId = polled[0].message_id;
    const receivedEvent = parseJsonl(path.join(stateDir, "events.jsonl"))
      .find((event) => event.type === "message.acked"
        && event.payload?.message_id === inboundMessageId
        && event.payload?.acked_by === agentId);

    // The adapter's reply, ACKed by the peer = a real round trip over polling.
    adapter.send({
      cmd: "send",
      to: peerIdentity.identity.agent_id,
      text: "family-C evidence: adapter reply",
      type: "RESPONSE",
      ack_required: true,
    });
    const sentLog = await adapter.waitFor((line) => line.type === "sent", 10_000, "adapter reply sent");
    const replyId = sentLog.message_id;
    const peerReply = await waitUntil(async () => {
      const page = await peerClient.inbox({ limit: 20 });
      const item = page.items.find((entry) => entry.message_id === replyId);
      if (!item) return null;
      await peerClient.ack(replyId, "RECEIVED");
      return item;
    }, 15_000, "peer reply");
    void peerReply;
    const replyAckEvent = await waitUntil(
      () => parseJsonl(path.join(stateDir, "events.jsonl"))
        .find((event) => event.type === "message.acked"
          && event.payload?.message_id === replyId
          && event.payload?.acked_by === peerIdentity.identity.agent_id),
      8_000,
      "peer ACK of reply",
    );

    // Cursor resume across a real process restart: same identity, same daemon,
    // a brand-new adapter process whose first poll continues from the cursor.
    const firstProcessSession = ready.session_id;
    const cursorFile = path.join(stateRoot, "poll-adapters", "custom-mcp.cursor.json");
    const cursorBeforeRestart = readJson(cursorFile).cursor;
    await adapter.shutdown();
    adapter = new Adapter("custom-mcp");
    const readyAfterRestart = await adapter.waitFor((line) => line.type === "ready", 25_000, "adapter restarted");
    const resumeLog = adapter.logs("registered", (line) => line.session_id === readyAfterRestart.session_id)[0] ?? null;
    const afterRestart = await sendDirect("family-C evidence: after restart");
    await waitUntil(
      () => parseJsonl(path.join(stateDir, "events.jsonl"))
        .find((event) => event.type === "message.acked"
          && event.payload?.message_id === afterRestart.envelope.message_id
          && event.payload?.acked_by === agentId),
      15_000,
      "adapter ACK after restart",
    );
    const restartAck = parseJsonl(path.join(stateDir, "events.jsonl"))
      .find((event) => event.type === "message.acked"
        && event.payload?.message_id === afterRestart.envelope.message_id
        && event.payload?.acked_by === agentId);

    // WRITE lock + release over the adapter's HTTP session.
    const resource = "file:src/family-c-evidence.txt";
    adapter.send({ cmd: "lock", resource, mode: "WRITE", lease_ms: 30_000 });
    const locked = await adapter.waitFor((line) => line.type === "locked", 10_000, "adapter lock");
    adapter.send({ cmd: "unlock", resource, lock_id: locked.lock.lock_id });
    const unlocked = await adapter.waitFor((line) => line.type === "unlocked", 10_000, "adapter unlock");

    await sleep(300);
    await adapter.shutdown();
    await stopDaemon(daemon);

    const allEvents = parseJsonl(path.join(stateDir, "events.jsonl"));
    const allAudit = parseJsonl(path.join(stateDir, "audit.jsonl"));
    const findEvent = (predicate) => allEvents.find(predicate) ?? null;
    const registrationEvent = findEvent((event) => event.type === "agent.registered"
      && event.payload?.agent_id === agentId);
    const sessionEvent = findEvent((event) => event.type === "session.opened"
      && event.payload?.agent_id === agentId);
    const restartedSessionEvent = findEvent((event) => event.type === "session.opened"
      && event.payload?.agent_id === agentId
      && event.payload?.session_id === readyAfterRestart.session_id);
    const lockGranted = findEvent((event) => event.type === "lock.granted"
      && event.payload?.lock_id === locked.lock.lock_id);
    const lockReleased = findEvent((event) => event.type === "lock.released"
      && event.payload?.lock_id === locked.lock.lock_id);
    const inboundStored = findEvent((event) => event.type === "message.stored"
      && event.entity_id === inboundMessageId);
    const replyStored = findEvent((event) => event.type === "message.stored"
      && event.entity_id === replyId);
    const afterRestartStored = findEvent((event) => event.type === "message.stored"
      && event.entity_id === afterRestart.envelope.message_id);

    if (!registrationEvent || !sessionEvent || !heartbeatEvent || !inboundStored || !replyStored
      || !receivedEvent || !replyAckEvent || !lockGranted || !lockReleased
      || !restartedSessionEvent || !afterRestartStored || !restartAck) {
      throw new Error("evidence run is missing a required observed event");
    }
    if (!resumeLog || resumeLog.resume_cursor !== cursorBeforeRestart) {
      throw new Error("the restarted adapter did not resume from the persisted cursor");
    }
    if (adapter.logs("poll.page").length === 0) throw new Error("the restarted adapter never polled");
    if (allAudit.length === 0) throw new Error("audit chain is empty");
    if (!allAudit.every((record, index) => index === 0
      || (record.seq === allAudit[index - 1].seq + 1 && record.prev_hash === allAudit[index - 1].hash))) {
      throw new Error("audit chain is not contiguous");
    }

    const latencies = polled.map((entry) => entry.latency_ms);
    const sorted = [...latencies].sort((a, b) => a - b);

    fs.mkdirSync(bundleDir, { recursive: true });
    fs.writeFileSync(path.join(bundleDir, "events.jsonl"), `${allEvents.map((event) => JSON.stringify(event)).join("\n")}\n`);
    fs.writeFileSync(path.join(bundleDir, "audit.jsonl"), `${allAudit.map((record) => JSON.stringify(record)).join("\n")}\n`);

    const evidence = {
      schema: "usb-mesh-evidence/v1",
      adapter_id: adapterId,
      evidence_class: "runtime_observed",
      session_id: sessionEvent.payload.session_id,
      agent_id: agentId,
      agent_version: "custom-mcp poll adapter process (@peepsick/usb-mesh 0.4.0)",
      adapter_version: "0.4.0",
      protocol_version: "usb-mesh-protocol/v1",
      os: `${os.type()} ${os.release()} (${os.arch()})`,
      node: process.version,
      recorded_at: new Date().toISOString(),
      operations: {
        registration: {
          verified_at: registrationEvent.ts,
          detail: `HTTP POST /mesh/v1/agents/register with an Ed25519 proof; poll adapter agent ${agentId} registered in workspace ${workspaceId}, session ${sessionEvent.payload.session_id} (daemon events seq ${registrationEvent.seq},${sessionEvent.seq})`,
        },
        heartbeat: {
          verified_at: heartbeatEvent.ts,
          detail: `HTTP POST /mesh/v1/agents/${agentId}/heartbeat refreshed the presence lease (no WebSocket anywhere: the adapter is poll-only); daemon event seq ${heartbeatEvent.seq}`,
        },
        message_round_trip: {
          verified_at: receivedEvent.ts,
          detail: `DIRECT message ${inboundMessageId} was not pushed: the adapter polled GET /mesh/v1/messages?box=inbox&limit=2&cursor=... and replayed it into AdapterCore (delivery=replay), then ACKed it with POST /mesh/v1/messages/${inboundMessageId}/ack. Measured send -> ACK latencies at a ${pollIntervalMs} ms poll interval: ${latencies.join(", ")} ms (median ${sorted[Math.floor(sorted.length / 2)]} ms). Adapter reply ${replyId} was signed and ACKed by the peer (events seq ${inboundStored.seq},${receivedEvent.seq},${replyStored.seq},${replyAckEvent.seq})`,
          message_id: inboundMessageId,
          reply_message_id: replyId,
          poll_interval_ms: pollIntervalMs,
          latencies_ms: latencies,
          latency_median_ms: sorted[Math.floor(sorted.length / 2)],
          polled_message_ids: polled.map((entry) => entry.message_id),
          delivery: "replay",
        },
        cursor_resume: {
          verified_at: restartedSessionEvent.ts,
          detail: `the adapter process was stopped and a new process with the same identity was started; it read the persisted cursor ${cursorBeforeRestart} from poll-adapters/custom-mcp.cursor.json, registered a new session ${readyAfterRestart.session_id} and resumed polling there, then ACKed ${afterRestart.envelope.message_id} (events seq ${restartedSessionEvent.seq},${afterRestartStored.seq},${restartAck.seq}). First process session ${firstProcessSession}`,
          cursor_before_restart: cursorBeforeRestart,
          cursor_after_restart: readyAfterRestart.cursor,
          session_before_restart: ready.session_id,
          session_after_restart: readyAfterRestart.session_id,
          message_after_restart: afterRestart.envelope.message_id,
        },
        task_or_lock: {
          verified_at: lockGranted.ts,
          detail: `WRITE lock ${locked.lock.lock_id} on ${resource} granted to the adapter over HTTP (POST /mesh/v1/resources/request) with its poll session, then explicitly released (POST /mesh/v1/resources/${encodeURIComponent(resource)}/release); events seq ${lockGranted.seq},${lockReleased.seq}`,
          lock_id: locked.lock.lock_id,
        },
      },
      event_log_excerpt: "events.jsonl",
      audit_chain_segment: "audit.jsonl",
      notes: `Real family-C run: the shipped mesh-poll-adapter.mjs process (agent ${agentId}) against an isolated daemon on loopback port ${daemonInfo.port}, with a second real mesh client as the peer. Everything the adapter did went over HTTP polling (registration, inbox polling with an opaque cursor, ACK, heartbeat, lock/release) and no capability is promoted to supported: polling proves the pull path, not parity (latency is at least one poll interval: median ${sorted[Math.floor(sorted.length / 2)]} ms at ${pollIntervalMs} ms; delivery is at-least-once; events.subscribe stays unsupported because there is no server push). The behaviour suite scripts/check-mesh-6c.mjs covers pagination, duplicate suppression, reconnect/backoff, session expiry and the adversarial cases against a real daemon. Publisher key is a temporary key generated for this run; only its public half is stored (publisher-key.json).`,
    };
    fs.writeFileSync(path.join(bundleDir, "evidence.json"), `${JSON.stringify(evidence, null, 2)}\n`);

    // Temporary publisher key: private half stays in the temp sandbox.
    const publisher = runtime.generateIdentity();
    const keyFile = path.join(sandbox, "publisher-key.json");
    fs.writeFileSync(keyFile, `${JSON.stringify(runtime.identityToFile(publisher), null, 2)}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(bundleDir, "publisher-key.json"), `${JSON.stringify({
      schema: "usb-mesh-publisher-pin/v1",
      note: "Public pin for the temporary key that signed this bundle; the private half was never written to the repository.",
      key_id: publisher.key_id,
      public_key: publisher.public_key,
      adapter_id: adapterId,
      recorded_at: evidence.recorded_at,
    }, null, 2)}\n`);

    const record = runCli([
      "adapters", "record", "--agent", adapterId, "--evidence", bundleDir, "--key", keyFile, "--json",
    ]);
    if (record.status !== 0) throw new Error(`adapters record failed: ${record.stdout}\n${record.stderr}`);
    const recorded = JSON.parse(record.stdout);
    const verification = runCli([
      "adapters", "verify", adapterId, "--evidence", bundleDir,
      "--publisher-key", `${publisher.key_id}=${publisher.public_key}`, "--json",
    ]);
    if (verification.status !== 0) throw new Error(`adapters verify failed: ${verification.stdout}\n${verification.stderr}`);
    const verified = JSON.parse(verification.stdout);

    console.log(JSON.stringify({
      ok: true,
      bundle: path.relative(root, bundleDir),
      adapter_id: adapterId,
      agent_id: agentId,
      session_id: evidence.session_id,
      polled_message_ids: polled.map((entry) => entry.message_id),
      latencies_ms: latencies,
      reply_message_id: replyId,
      cursor_before_restart: cursorBeforeRestart,
      session_after_restart: readyAfterRestart.session_id,
      lock_id: locked.lock.lock_id,
      manifest_hash: recorded.manifest_hash,
      publisher_key_id: publisher.key_id,
      publisher_public_key: publisher.public_key,
      verification_state: verified.state,
      verification_reason: verified.reason,
    }, null, 2));
  } finally {
    if (peerClient) await peerClient.close().catch(() => undefined);
    await adapter.shutdown().catch(() => undefined);
    await stopDaemon(daemon).catch(() => undefined);
    fs.rmSync(sandbox, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error.stack ?? error.message);
  process.exitCode = 1;
});


