#!/usr/bin/env node
/**
 * Record the family-B (`custom-ws`) runtime-observed evidence bundle.
 *
 * This script performs a real run: a real local daemon, the real
 * `packages/mesh/bin/mesh-ws-adapter.mjs` process with a real Ed25519 identity,
 * and a second real mesh client as the peer. It records exactly what happened:
 *
 *   - HTTP registration of the adapter identity (session id);
 *   - a presence heartbeat;
 *   - a DIRECT message pushed to the adapter and ACKed by it, plus the adapter's
 *     signed reply, which the peer ACKs (a round trip);
 *   - a WRITE lock taken and released over the adapter's session.
 *
 * It then copies the daemon's event log and audit chain, writes `evidence.json`
 * with the observed ids/timestamps, signs the manifest with a temporary publisher
 * key and stores the public pin next to the bundle (`publisher-key.json`).
 *
 * The private key stays in the operating system's temp directory and is removed
 * by the caller/OS; it is never written into the repository.
 *
 * Run: node scripts/record-mesh-ws-evidence.mjs [--bundle DIR]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const adapterBin = path.join(pkg, "bin", "mesh-ws-adapter.mjs");
const distIndex = path.join(pkg, "dist", "index.js");
const distClient = path.join(pkg, "dist", "client.js");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");

const args = process.argv.slice(2);
const bundleArgIndex = args.indexOf("--bundle");
const bundleDir = bundleArgIndex >= 0
  ? path.resolve(args[bundleArgIndex + 1])
  : path.join(root, "evidence", "custom-ws", "2026-12-14");
const adapterId = "custom-ws";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-ws-evidence-"));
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

function findEvent(events, predicate) {
  return events.find(predicate) ?? null;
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
  const adapter = new Adapter("custom-ws");
  let peerClient = null;
  try {
    const ready = await adapter.waitFor((line) => line.type === "ready", 25_000, "adapter ready");
    const agentId = ready.agent_id;
    console.log(`adapter ready: ${agentId} session ${ready.session_id}`);

    const runtime = await import(pathToFileURL(distIndex).href);
    const clientModule = await import(pathToFileURL(distClient).href);
    const { loadOrCreateAgentIdentity } = await import(pathToFileURL(path.join(pkg, "bin", "mesh-mcp.mjs")).href);
    const peerIdentity = loadOrCreateAgentIdentity(runtime, stateRoot, "custom-ws-peer");
    peerClient = await clientModule.MeshClient.connect({
      stateDir,
      identity: peerIdentity.identity,
      displayName: "custom-ws evidence peer",
    });
    await peerClient.heartbeat("ONLINE");

    const heartbeatEvent = await waitUntil(
      () => parseJsonl(path.join(stateDir, "events.jsonl"))
        .find((event) => event.type === "heartbeat.recorded" && event.actor === agentId),
      10_000,
      "adapter heartbeat",
    );

    // Message 1: peer -> adapter (push + ACK).
    const inbound = runtime.signEnvelope(runtime.createEnvelope({
      sender_agent_id: peerIdentity.identity.agent_id,
      recipient_agent_id: agentId,
      workspace_id: workspaceId,
      message_type: "MESSAGE",
      payload: { text: "family-B evidence: push and ACK" },
      acknowledgement_required: true,
    }), peerIdentity.identity);
    await peerClient.send(inbound);
    const receivedEvent = await waitUntil(
      () => parseJsonl(path.join(stateDir, "events.jsonl"))
        .find((event) => event.type === "message.acked"
          && event.payload?.message_id === inbound.message_id
          && event.payload?.acked_by === agentId),
      15_000,
      "adapter ACK",
    );

    // Message 2: adapter -> peer (a signed reply the peer ACKs) = round trip.
    adapter.send({
      cmd: "send",
      to: peerIdentity.identity.agent_id,
      text: "family-B evidence: adapter reply",
      type: "RESPONSE",
      correlation_id: inbound.message_id,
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
    const replyAckEvent = await waitUntil(
      () => parseJsonl(path.join(stateDir, "events.jsonl"))
        .find((event) => event.type === "message.acked"
          && event.payload?.message_id === replyId
          && event.payload?.acked_by === peerIdentity.identity.agent_id),
      8_000,
      "peer ACK of reply",
    );

    // WRITE lock + release over the adapter's session.
    const resource = "file:src/family-b-evidence.txt";
    adapter.send({ cmd: "lock", resource, mode: "WRITE", lease_ms: 30_000 });
    const locked = await adapter.waitFor((line) => line.type === "locked", 10_000, "adapter lock");
    adapter.send({ cmd: "unlock", resource, lock_id: locked.lock.lock_id });
    const unlocked = await adapter.waitFor((line) => line.type === "unlocked", 10_000, "adapter unlock");

    await sleep(300);
    await adapter.shutdown();
    await stopDaemon(daemon);

    const allEvents = parseJsonl(path.join(stateDir, "events.jsonl"));
    const allAudit = parseJsonl(path.join(stateDir, "audit.jsonl"));
    const registrationEvent = findEvent(allEvents, (event) => event.type === "agent.registered"
      && event.payload?.agent_id === agentId);
    const sessionEvent = findEvent(allEvents, (event) => event.type === "session.opened"
      && event.payload?.agent_id === agentId);
    const lockGranted = findEvent(allEvents, (event) => event.type === "lock.granted"
      && event.payload?.lock_id === locked.lock.lock_id);
    const lockReleased = findEvent(allEvents, (event) => event.type === "lock.released"
      && event.payload?.lock_id === locked.lock.lock_id);
    const inboundStored = findEvent(allEvents, (event) => event.type === "message.stored"
      && event.entity_id === inbound.message_id);
    const replyStored = findEvent(allEvents, (event) => event.type === "message.stored"
      && event.entity_id === replyId);

    if (!registrationEvent || !sessionEvent || !heartbeatEvent || !inboundStored || !replyStored
      || !receivedEvent || !replyAckEvent || !lockGranted || !lockReleased) {
      throw new Error("evidence run is missing a required observed event");
    }
    if (allAudit.length === 0) throw new Error("audit chain is empty");
    if (!allAudit.every((record, index) => index === 0
      || (record.seq === allAudit[index - 1].seq + 1 && record.prev_hash === allAudit[index - 1].hash))) {
      throw new Error("audit chain is not contiguous");
    }

    fs.mkdirSync(bundleDir, { recursive: true });
    fs.writeFileSync(path.join(bundleDir, "events.jsonl"), `${allEvents.map((event) => JSON.stringify(event)).join("\n")}\n`);
    fs.writeFileSync(path.join(bundleDir, "audit.jsonl"), `${allAudit.map((record) => JSON.stringify(record)).join("\n")}\n`);

    const evidence = {
      schema: "usb-mesh-evidence/v1",
      adapter_id: adapterId,
      evidence_class: "runtime_observed",
      session_id: sessionEvent.payload.session_id,
      agent_id: agentId,
      agent_version: `custom-ws adapter process (@peepsick/usb-mesh 0.4.0)`,
      adapter_version: "0.4.0",
      protocol_version: "usb-mesh-protocol/v1",
      os: `${os.type()} ${os.release()} (${os.arch()})`,
      node: process.version,
      recorded_at: new Date().toISOString(),
      operations: {
        registration: {
          verified_at: registrationEvent.ts,
          detail: `HTTP POST /mesh/v1/agents/register with an Ed25519 proof; adapter agent ${agentId} registered in workspace ${workspaceId}, session ${sessionEvent.payload.session_id} (daemon events seq ${registrationEvent.seq},${sessionEvent.seq})`,
        },
        heartbeat: {
          verified_at: heartbeatEvent.ts,
          detail: `WebSocket heartbeat PRESENCE{HEARTBEAT,ONLINE} over the session socket; presence lease recorded (daemon event seq ${heartbeatEvent.seq})`,
        },
        message_round_trip: {
          verified_at: receivedEvent.ts,
          detail: `real pushed DIRECT message ${inbound.message_id} delivered over the WebSocket (push frame), ACKed by the adapter; adapter reply ${replyId} signed and ACKed by the peer (events seq ${inboundStored.seq},${receivedEvent.seq},${replyStored.seq},${replyAckEvent.seq})`,
          message_id: inbound.message_id,
          reply_message_id: replyId,
        },
        task_or_lock: {
          verified_at: lockGranted.ts,
          detail: `WRITE lock ${locked.lock.lock_id} on ${resource} granted to the adapter over HTTP with its session, then explicitly released (events seq ${lockGranted.seq},${lockReleased.seq})`,
          lock_id: locked.lock.lock_id,
        },
      },
      event_log_excerpt: "events.jsonl",
      audit_chain_segment: "audit.jsonl",
      notes: `Real family-B run: the shipped mesh-ws-adapter.mjs process (agent ${agentId}) against an isolated daemon on loopback port ${daemonInfo.port}, with a second real mesh client as the peer. Covers registration, heartbeat, a pushed DIRECT message + ACK, a signed reply ACKed by the peer, and a WRITE lock + release. The adapter's SDK (TransportAdapter/AdapterCore) is also exercised by scripts/check-mesh-6b.mjs, but the SDK's in-memory transport is contract-only and is never cited as evidence. Publisher key is a temporary key generated for this run; only its public half is stored (publisher-key.json).`,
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
      message_id: inbound.message_id,
      reply_message_id: replyId,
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
