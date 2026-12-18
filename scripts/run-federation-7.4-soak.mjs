#!/usr/bin/env node
/**
 * Phase 7.4 durability/soak harness (same-host loopback, NOT physical
 * multi-machine evidence).
 *
 * Keeps a real self-hosted relay, an authority ledger/coordinator and two
 * clients alive in one process, then exercises replication, advisory locks and
 * tasks over the real WSS relay. It samples RSS/disk/queue/replica growth,
 * records operation latency and performs controlled relay/authority/node
 * restarts and a client partition. The authority designation is renewed before
 * its operator scope TTL expires.
 *
 * This is a soak/durability exercise, not the three-host qualification and not
 * a final release gate.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import v8 from "node:v8";
import { PerformanceObserver } from "node:perf_hooks";
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const relayPkg = path.join(root, "packages", "mesh-relay");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const relayBin = path.join(relayPkg, "bin", "usb-mesh-relay.mjs");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
const tlsDir = path.join(pkg, "tests", "fixtures", "tls");
const certPath = path.join(tlsDir, "relay.test.crt.pem");
const keyPath = path.join(tlsDir, "relay.test.key.pem");
const WORKSPACE = "ws_01J0000000000000000000000C";

const argv = process.argv.slice(2);
function arg(name, fallback) {
  const index = argv.indexOf(`--${name}`);
  return index >= 0 && argv[index + 1] !== undefined ? argv[index + 1] : fallback;
}
const durationMs = Number(arg("duration-ms", String(60 * 60_000)));
const intervalMs = Number(arg("interval-ms", "1000"));
const taskEveryMs = Number(arg("task-every-ms", "30000"));
const renewEveryMs = Number(arg("renew-every-ms", String(8 * 60_000)));
const restartEveryMs = Number(arg("restart-every-ms", String(30 * 60_000)));
const authorityRestartEveryMs = Number(arg("authority-restart-every-ms", String(20 * 60_000)));
const partitionEveryMs = Number(arg("partition-every-ms", String(25 * 60_000)));
const partitionMs = Number(arg("partition-ms", "5000"));
const sampleEveryMs = Number(arg("sample-every-ms", "30000"));
const outFile = path.resolve(arg("out", path.join(root, "artifacts", `federation-soak-${Date.now()}.json`)));
const label = arg("label", "same-host-loopback-soak");
const noRestarts = argv.includes("--no-restarts");
const startedAt = Date.now();
const endAt = startedAt + durationMs;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const metrics = {
  schema: "usb-mesh-federation-soak/v1",
  label,
  topology: "same-host-loopback (NOT physical multi-machine)",
  protocol_version: "usb-mesh-federation/v1",
  started_at: new Date(startedAt).toISOString(),
  planned_duration_ms: durationMs,
  interval_ms: intervalMs,
  iterations: 0,
  events_replicated: 0,
  locks_attempted: 0,
  locks_acquired: 0,
  lock_conflicts: 0,
  tasks_completed: 0,
  restarts: { relay: 0, authority: 0, node: 0, partition: 0, designation_renewals: 0 },
  errors: [],
  latencies_ms: { lock: [], task: [], replication: [] },
  samples: [],
  finished_at: null,
  completed_duration: false,
};
const gcStats = { cycles: 0, major_cycles: 0, total_ms: 0 };
let gcObserver = null;
try {
  gcObserver = new PerformanceObserver((list) => {
    for (const entry of list.getEntries()) {
      gcStats.cycles += 1;
      if (entry.detail?.kind === 2) gcStats.major_cycles += 1;
      gcStats.total_ms += Number(entry.duration) || 0;
    }
  });
  gcObserver.observe({ entryTypes: ["gc"] });
} catch {
  gcObserver = null;
}
const metricsDir = path.dirname(outFile);
let mesh;
let relay;
const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-soak-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = { ...process.env, HOME: home, USERPROFILE: home, USB_MESH_HOME: path.join(home, ".usb-mesh") };
const nodeRoots = {
  A: path.join(sandbox, "node-a"),
  B: path.join(sandbox, "node-b"),
  C: path.join(sandbox, "node-c"),
};
let identities;
let operatorA;
let designation;
let designationGeneration = 0;
let authority;
let coordinators = {};
let runtimes = {};
let nodes = {};
let storeA;
let relayPort = 0;
let relayId = null;
let stopped = false;

function persistMetrics() {
  try {
    fs.mkdirSync(metricsDir, { recursive: true });
    metrics.finished_at = new Date().toISOString();
    fs.writeFileSync(outFile, `${JSON.stringify(metrics, null, 2)}\n`);
  } catch {
    // A failed metrics write must not mask the soak's own health.
  }
}

function runCli(args, timeout = 120_000) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", cwd: sandbox, env, timeout });
}

function startChild(args, childLabel) {
  const child = spawn(process.execPath, args, { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  child.label = childLabel;
  child.stdoutText = "";
  child.stderrText = "";
  child.stdout.on("data", (chunk) => { child.stdoutText += chunk.toString(); });
  child.stderr.on("data", (chunk) => { child.stderrText += chunk.toString(); });
  return child;
}

async function waitFor(fn, timeoutMs, waitLabel) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
      last = value;
    } catch (error) {
      last = error?.message ?? String(error);
    }
    await sleep(80);
  }
  throw new Error(`timed out waiting for ${waitLabel} (last: ${typeof last === "string" ? last : JSON.stringify(last)})`);
}

async function waitExit(child, timeoutMs = 8_000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  await Promise.race([
    new Promise((resolve) => child.once("exit", resolve)),
    sleep(timeoutMs),
  ]);
}

async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await waitExit(child, 6_000);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await waitExit(child, 3_000);
  }
}

function lines(text) {
  return text.split(/\r?\n/).filter((line) => line.trim().length > 0);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

/** Count-only fallback used outside hot sampling when the runtime is absent. */
function replicaFileCount(name) {
  const file = path.join(nodeRoots[name], "federation", "replica", "events.jsonl");
  try {
    return lines(fs.readFileSync(file, "utf8")).length;
  } catch {
    return 0;
  }
}

function replicaEventCount(name) {
  try {
    const diagnostic = runtimes[name]?.diagnostics();
    if (diagnostic) return diagnostic.replica_events;
  } catch {
    // A restart can make the runtime temporarily unavailable.
  }
  return replicaFileCount(name);
}

function safeDiagnostics(instance) {
  try { return instance?.diagnostics?.() ?? null; } catch { return null; }
}

function retentionSnapshot() {
  const ledger = authority?.ledger;
  return {
    authority: ledger ? {
      locks: Object.keys(ledger.locks ?? {}).length,
      tasks: Object.keys(ledger.tasks ?? {}).length,
      fences: Object.keys(ledger.fences ?? {}).length,
      seen_requests: ledger.seen_requests?.length ?? null,
      events: ledger.events?.length ?? null,
      seen_operator_nonces: ledger.seen_operator_nonces?.length ?? null,
    } : null,
    source_a: storeA ? { events: storeA.eventCount, event_index: storeA.eventByIdCount } : null,
    replication: Object.fromEntries(Object.entries(runtimes).map(([name, runtime]) => [name, safeDiagnostics(runtime)])),
    coordinator: Object.fromEntries(Object.entries(coordinators).map(([name, coordinator]) => [name, safeDiagnostics(coordinator)])),
  };
}

function directoryBytes(dir) {
  let total = 0;
  try {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) total += directoryBytes(full);
      else if (entry.isFile()) total += fs.statSync(full).size;
    }
  } catch {
    // A concurrent restart can make a path disappear during sampling.
  }
  return total;
}

function childRss(pid) {
  if (!pid) return null;
  try {
    if (process.platform === "win32") {
      const out = execFileSync("powershell", ["-NoProfile", "-Command", `(Get-Process -Id ${Number(pid)}).WorkingSet64`], { encoding: "utf8", timeout: 5_000 }).trim();
      const value = Number(out);
      return Number.isFinite(value) ? value : null;
    }
    const out = execFileSync("ps", ["-o", "rss=", "-p", String(pid)], { encoding: "utf8", timeout: 5_000 }).trim();
    const value = Number(out);
    return Number.isFinite(value) ? value * 1024 : null;
  } catch {
    return null;
  }
}

function childFds(pid) {
  if (!pid || process.platform === "win32") return null;
  try {
    return fs.readdirSync(`/proc/${pid}/fd`).length;
  } catch {
    return null;
  }
}

function percentile(values, p) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[index].toFixed(3));
}

async function startRelay(port = 0) {
  const child = startChild([
    relayBin,
    "--port", String(port),
    "--tls-cert", certPath,
    "--tls-key", keyPath,
    "--state", path.join(sandbox, "relay"),
    "--max-messages-per-minute", "12000",
    "--json",
  ], "relay");
  const info = await waitFor(() => {
    const line = lines(child.stdoutText).find((entry) => entry.startsWith("{"));
    return line ? JSON.parse(line) : null;
  }, 20_000, "relay startup");
  return { child, id: info.relay_id, port: info.port, url: info.url, stateDir: path.join(sandbox, "relay") };
}

function initNode(name, withLocalMesh) {
  const fed = runCli([
    "federation", "init", "--root", nodeRoots[name], "--workspace", WORKSPACE,
    "--relay", relay.url, "--relay-key", relay.id, "--tls-ca", certPath, "--json",
  ]);
  if (fed.status !== 0) throw new Error(`federation init failed for ${name}: ${fed.stderr || fed.stdout}`);
  if (withLocalMesh) {
    const init = runCli(["init", "--root", nodeRoots[name], "--workspace", WORKSPACE, "--json"]);
    if (init.status !== 0) throw new Error(`local mesh init failed for ${name}: ${init.stderr || init.stdout}`);
  }
  return JSON.parse(fed.stdout);
}

function status(nodeRoot) {
  const result = runCli(["federation", "status", "--root", nodeRoot, "--json"]);
  return result.status === 0 ? JSON.parse(result.stdout) : null;
}

async function pairNodes(aRoot, bRoot) {
  const aId = status(aRoot)?.node_id;
  const bId = status(bRoot)?.node_id;
  const pair = startChild([
    cli, "federation", "pair", "--root", aRoot, "--workspace", WORKSPACE, "--peer", bId,
    "--tls-ca", certPath, "--json",
  ], `pair:${path.basename(aRoot)}`);
  const code = await waitFor(() => {
    const line = lines(pair.stdoutText).find((entry) => entry.includes("pairing_code"));
    return line ? JSON.parse(line).code : null;
  }, 25_000, "pairing code");
  await waitFor(() => (status(bRoot)?.pending_pairings ?? 0) > 0, 15_000, "pending pairing");
  const approved = runCli(["federation", "approve", "--root", bRoot, "--code", code, "--tls-ca", certPath, "--json"]);
  if (approved.status !== 0) throw new Error(`approve failed: ${approved.stderr || approved.stdout}`);
  const exit = await waitExit(pair, 30_000);
  if (pair.exitCode !== 0) throw new Error(`pair failed: ${pair.stderrText}`);
  await waitFor(() => status(aRoot)?.peers?.some((peer) => peer.node_id === bId)
    && status(bRoot)?.peers?.some((peer) => peer.node_id === aId), 20_000, "paired state");
  return { aId, bId };
}

async function openNode(name) {
  const node = mesh.FederationNode.open({ stateRoot: nodeRoots[name], tls: { ca: fs.readFileSync(certPath) } });
  await node.connect();
  return node;
}

function makeDesignation() {
  designationGeneration += 1;
  const e2e = nodes.A.coordinationE2ePublicKey();
  return mesh.createCoordinationAuthorityDesignation({
    operator: operatorA,
    workspaceId: WORKSPACE,
    authorityNodeId: identities.A.node_id,
    authorityPublicKey: identities.A.public_key,
    authorityE2ePublicKey: e2e.public_key,
    authorityE2eKeyId: e2e.key_id,
    epoch: 1,
    generation: designationGeneration,
    now: Date.now(),
    ttlMs: 10 * 60_000,
  });
}

function makeAuthority() {
  const revocations = new Set();
  return new mesh.CoordinationAuthority({
    workspaceId: WORKSPACE,
    authorityNodeId: identities.A.node_id,
    identity: identities.A,
    authorityEpoch: designation.epoch,
    ledgerPath: path.join(nodeRoots.A, "federation", "coordination", "authority-ledger.json"),
    coordinationE2eKey: mesh.ensureCoordinationE2eKeyEntry(nodeRoots.A, identities.A.node_id),
    now: () => Date.now(),
    resolveRequester: (nodeId) => {
      if (revocations.has(nodeId)) return { ok: false, code: "federation_revoked", detail: "revoked", publicKey: null };
      const identity = Object.values(identities).find((entry) => entry.node_id === nodeId);
      return identity ? { ok: true, publicKey: identity.public_key } : { ok: false, code: "federation_not_paired", detail: "unknown requester", publicKey: null };
    },
    isOperatorAuthorized: (publicKey) => publicKey === operatorA.public_key,
  });
}

function createCoordinator(name) {
  const base = {
    workspaceId: WORKSPACE,
    designation,
    now: () => Date.now(),
    timeoutMs: 15_000,
    authorizeLocalAgent: () => ({ ok: true }),
  };
  return new mesh.FederationCoordinator({ ...base, node: nodes[name], ...(name === "A" ? { localAuthority: authority } : {}) });
}

function makeCoordinators() {
  return {
    A: createCoordinator("A"),
    B: createCoordinator("B"),
    C: createCoordinator("C"),
  };
}

function makeRuntimes() {
  return {
    A: new mesh.FederationReplicationRuntime({
      node: nodes.A, stateRoot: nodeRoots.A, workspaceId: WORKSPACE,
      sourceStateDir: path.join(nodeRoots.A, WORKSPACE), pollMs: 100, now: () => Date.now(),
    }),
    B: new mesh.FederationReplicationRuntime({
      node: nodes.B, stateRoot: nodeRoots.B, workspaceId: WORKSPACE, sourceStateDir: null,
      pollMs: 100, now: () => Date.now(),
    }),
    C: new mesh.FederationReplicationRuntime({
      node: nodes.C, stateRoot: nodeRoots.C, workspaceId: WORKSPACE, sourceStateDir: null,
      pollMs: 100, now: () => Date.now(),
    }),
  };
}

function closeCoordinators() {
  for (const coordinator of Object.values(coordinators)) {
    try { coordinator.close(); } catch { /* best effort */ }
  }
  coordinators = {};
}

function closeRuntimes() {
  for (const runtime of Object.values(runtimes)) {
    try { runtime.close(); } catch { /* best effort */ }
  }
  runtimes = {};
}

async function closeNodes() {
  for (const node of Object.values(nodes)) {
    try { await node.disconnect(); } catch { /* best effort */ }
  }
  nodes = {};
}

async function openNodes() {
  nodes = {
    A: await openNode("A"),
    B: await openNode("B"),
    C: await openNode("C"),
  };
}

async function closeTopology() {
  closeCoordinators();
  closeRuntimes();
  await closeNodes();
}

async function openCoordinatorsAndRuntimes() {
  designation = makeDesignation();
  for (const name of Object.keys(nodeRoots)) {
    mesh.writeCoordinationAuthorityConfig(nodeRoots[name], designation);
  }
  authority = makeAuthority();
  coordinators = makeCoordinators();
  runtimes = makeRuntimes();
  if (storeA) {
    try { storeA.close(); } catch { /* best effort */ }
  }
  storeA = new mesh.FileStore({ stateDir: path.join(nodeRoots.A, WORKSPACE), workspaceId: WORKSPACE });
}

async function renewDesignation() {
  closeCoordinators();
  designation = makeDesignation();
  for (const name of Object.keys(nodeRoots)) {
    mesh.writeCoordinationAuthorityConfig(nodeRoots[name], designation);
  }
  coordinators = makeCoordinators();
  metrics.restarts.designation_renewals += 1;
}

async function restartAuthority() {
  closeCoordinators();
  await sleep(150);
  authority = makeAuthority();
  coordinators = makeCoordinators();
  metrics.restarts.authority += 1;
}

async function fullTopologyRestart() {
  closeCoordinators();
  closeRuntimes();
  await closeNodes();
  await stopChild(relay.child);
  relay = await startRelay(relayPort);
  relayId = relay.id;
  relayPort = relay.port;
  await openNodes();
  await openCoordinatorsAndRuntimes();
  metrics.restarts.relay += 1;
  metrics.restarts.authority += 1;
  metrics.restarts.node += 1;
}

async function partitionClientB() {
  const beforeB = runtimes.B?.diagnostics().replica_events ?? replicaFileCount("B");
  closeCoordinators();
  try { runtimes.B?.close(); } catch { /* best effort */ }
  delete runtimes.B;
  try { await nodes.B?.disconnect(); } catch { /* best effort */ }
  delete nodes.B;
  // A and C stay live; B is intentionally absent while A queues two events.
  coordinators = { A: createCoordinator("A"), C: createCoordinator("C") };
  const partitionStarted = Date.now();
  const queuedEvents = [];
  for (let index = 0; index < 2; index += 1) {
    const id = `partition-${Date.now()}-${index}`;
    storeA.append({
      type: "message.stored", actor: "usb-mesh:soak", entity_id: id, scope: {},
      payload: { message_id: id, text: "queued during partition" },
    });
    queuedEvents.push(id);
  }
  runtimes.A.tick();
  runtimes.C.tick();
  await waitFor(() => {
    try {
      const state = readJson(path.join(relay.stateDir, "relay.json"));
      return state.queue?.some((entry) => entry.recipient_node_id === identities.B.node_id) ? state : null;
    } catch { return null; }
  }, 15_000, "queued batches during partition");
  while (Date.now() - partitionStarted < partitionMs) await sleep(100);
  // Restore B and let the relay flush its durable queue.
  const b = await openNode("B");
  nodes.B = b;
  runtimes.B = new mesh.FederationReplicationRuntime({
    node: b, stateRoot: nodeRoots.B, workspaceId: WORKSPACE, sourceStateDir: null,
    pollMs: 100, now: () => Date.now(),
  });
  coordinators.B = createCoordinator("B");
  await waitFor(() => runtimes.B.diagnostics().replica_events >= beforeB + queuedEvents.length, 20_000, "B catch-up after partition");
  metrics.restarts.partition += 1;
  metrics.restarts.node += 1;
}

function sample() {
  const usage = process.memoryUsage();
  const heapStats = v8.getHeapStatistics();
  const heapSpaces = Object.fromEntries(v8.getHeapSpaceStatistics().map((space) => [space.space_name, space.space_used_size]));
  const retention = retentionSnapshot();
  metrics.samples.push({
    at: new Date().toISOString(),
    elapsed_ms: Date.now() - startedAt,
    process_rss_bytes: usage.rss,
    heap_used_bytes: usage.heapUsed,
    heap_total_bytes: usage.heapTotal,
    external_bytes: usage.external,
    array_buffers_bytes: usage.arrayBuffers,
    heap_size_limit_bytes: heapStats.heap_size_limit,
    malloced_memory_bytes: heapStats.malloced_memory,
    peak_malloced_memory_bytes: heapStats.peak_malloced_memory,
    native_contexts: heapStats.number_of_native_contexts,
    detached_contexts: heapStats.number_of_detached_contexts,
    heap_spaces: {
      old_space: heapSpaces.old_space ?? null,
      large_object_space: heapSpaces.large_object_space ?? null,
      code_space: heapSpaces.code_space ?? null,
      new_space: heapSpaces.new_space ?? null,
    },
    gc_cycles: gcStats.cycles,
    gc_major_cycles: gcStats.major_cycles,
    gc_total_ms: Number(gcStats.total_ms.toFixed(3)),
    relay_rss_bytes: childRss(relay?.child?.pid),
    relay_fds: childFds(relay?.child?.pid),
    disk_bytes: directoryBytes(sandbox),
    relay_queue: (() => { try { return readJson(path.join(relay.stateDir, "relay.json")).queue?.length ?? 0; } catch { return null; } })(),
    outbound_queued_a: safeDiagnostics(runtimes.A)?.outbound_queued
      ?? (() => { try { return readJson(path.join(nodeRoots.A, "federation", "replication", "outbound.json")).queued?.length ?? 0; } catch { return null; } })(),
    replica_b_events: replicaEventCount("B"),
    replica_c_events: replicaEventCount("C"),
    connected: Object.fromEntries(Object.entries(nodes).map(([name, node]) => [name, node.connected])),
    retention,
  });
}

function summarizeLatency(values) {
  if (values.length === 0) return { count: 0, p50: null, p95: null, max: null };
  return {
    count: values.length,
    p50: percentile(values, 50),
    p95: percentile(values, 95),
    max: Number(Math.max(...values).toFixed(3)),
  };
}

async function runTaskCycle(iteration) {
  const started = Date.now();
  const created = await coordinators.B.createTask({ title: `soak task ${iteration}`, description: "soak durability workload", agentId: "agent-b" });
  const taskId = created.task.task_id;
  const assigned = await coordinators.B.assignTask({
    taskId, assigneeNodeId: identities.C.node_id, assigneeAgentId: "agent-c", expectedVersion: created.task.version,
  });
  const claimed = await coordinators.C.claimTask({ taskId, agentId: "agent-c", expectedVersion: assigned.task.version });
  const acked = await coordinators.C.acknowledgeTask({
    taskId, agentId: "agent-c", attemptId: claimed.attempt.attempt_id,
    claimFence: claimed.attempt.claim_fence, expectedVersion: claimed.task.version,
  });
  const progressed = await coordinators.C.progressTask({
    taskId, agentId: "agent-c", attemptId: claimed.attempt.attempt_id,
    claimFence: claimed.attempt.claim_fence, expectedVersion: acked.task.version,
  });
  const completed = await coordinators.C.completeTask({
    taskId, agentId: "agent-c", attemptId: claimed.attempt.attempt_id,
    claimFence: claimed.attempt.claim_fence, expectedVersion: progressed.task.version, result: { ok: true, iteration },
  });
  if (completed.task.state !== "COMPLETED") throw new Error(`task ${taskId} did not complete`);
  metrics.tasks_completed += 1;
  metrics.latencies_ms.task.push(Date.now() - started);
}

async function main() {
  for (const [project, target] of [[pkg, "packages/mesh"], [relayPkg, "packages/mesh-relay"]]) {
    const build = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8", cwd: root });
    if (build.status !== 0) throw new Error(`${target} build failed: ${build.stderr || build.stdout}`);
  }
  mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  relay = await startRelay();
  relayPort = relay.port;
  relayId = relay.id;
  initNode("A", true);
  initNode("B", false);
  initNode("C", false);
  await openNodes();
  await pairNodes(nodeRoots.A, nodeRoots.B);
  await pairNodes(nodeRoots.A, nodeRoots.C);
  identities = {
    A: mesh.loadNodeIdentity(nodeRoots.A),
    B: mesh.loadNodeIdentity(nodeRoots.B),
    C: mesh.loadNodeIdentity(nodeRoots.C),
  };
  for (const identity of Object.values(identities)) {
    if (!identity) throw new Error("federation identity missing after init");
  }
  operatorA = mesh.loadOperatorIdentity(nodeRoots.A);
  designation = makeDesignation();
  authority = makeAuthority();
  for (const name of Object.keys(nodeRoots)) {
    mesh.writeCoordinationAuthorityConfig(nodeRoots[name], designation);
  }
  for (const name of ["A", "B", "C"]) {
    mesh.writeCoordinationCheckpointConfig(nodeRoots[name], mesh.createCoordinationCheckpointFromLedger({
      ledger: authority.ledger,
      authorityPublicKey: identities.A.public_key,
      operator: operatorA,
      checkpointSeq: 1,
      previousCheckpointHash: null,
      now: Date.now(),
    }));
  }
  // Recreate after designation/checkpoint because the first authority
  // instance was used only to obtain the initial ledger.
  authority = makeAuthority();
  coordinators = makeCoordinators();
  runtimes = makeRuntimes();
  storeA = new mesh.FileStore({ stateDir: path.join(nodeRoots.A, WORKSPACE), workspaceId: WORKSPACE });

  let nextTaskAt = Date.now();
  let nextRenewAt = Date.now() + renewEveryMs;
  let nextRestartAt = Date.now() + restartEveryMs;
  let nextAuthorityRestartAt = Date.now() + authorityRestartEveryMs;
  let nextPartitionAt = Date.now() + partitionEveryMs;
  let nextSampleAt = Date.now();
  sample();

  let iteration = 0;
  while (Date.now() < endAt && !stopped) {
    if (!noRestarts && Date.now() >= nextRenewAt) {
      await renewDesignation();
      nextRenewAt = Date.now() + renewEveryMs;
    }
    if (!noRestarts && Date.now() >= nextAuthorityRestartAt) {
      await restartAuthority();
      nextAuthorityRestartAt = Date.now() + authorityRestartEveryMs;
    }
    if (!noRestarts && Date.now() >= nextPartitionAt) {
      await partitionClientB();
      nextPartitionAt = Date.now() + partitionEveryMs;
    }
    if (!noRestarts && Date.now() >= nextRestartAt) {
      await fullTopologyRestart();
      nextRestartAt = Date.now() + restartEveryMs;
    }

    const loopStarted = Date.now();
    try {
      const eventLabel = `soak-${Date.now()}-${iteration}`;
      const replicateStarted = Date.now();
      const appended = storeA.append({
        type: "message.stored", actor: "usb-mesh:soak", entity_id: eventLabel, scope: {},
        payload: { message_id: eventLabel, text: "soak event" },
      });
      const eventId = appended.id;
      void eventId;
      const targetEvents = storeA.eventCount;
      runtimes.A.tick();
      runtimes.B.tick();
      runtimes.C.tick();
      await waitFor(() => replicaEventCount("B") >= targetEvents
        && replicaEventCount("C") >= targetEvents, 20_000, "replica catch-up");
      metrics.latencies_ms.replication.push(Date.now() - replicateStarted);
      metrics.events_replicated += 1;

      const resource = `custom:soak/lock-${iteration % 4}`;
      const lockStarted = Date.now();
      const attempts = await Promise.allSettled([
        coordinators.B.acquireLock({ resource, mode: "WRITE", agentId: "agent-b", leaseMs: 20_000 }),
        coordinators.C.acquireLock({ resource, mode: "WRITE", agentId: "agent-c", leaseMs: 20_000 }),
      ]);
      const winners = [];
      for (let index = 0; index < attempts.length; index += 1) {
        const attempt = attempts[index];
        metrics.locks_attempted += 1;
        if (attempt.status === "fulfilled") {
          metrics.locks_acquired += 1;
          winners.push({ coordinator: index === 0 ? coordinators.B : coordinators.C, lock: attempt.value.lock, agentId: index === 0 ? "agent-b" : "agent-c" });
        } else if (attempt.reason?.code === "federation_lock_conflict") {
          metrics.lock_conflicts += 1;
        } else {
          throw attempt.reason;
        }
      }
      if (winners.length !== 1) throw new Error(`expected exactly one lock winner, got ${winners.length}`);
      metrics.latencies_ms.lock.push(Date.now() - lockStarted);
      await winners[0].coordinator.releaseLock({ resource, lockId: winners[0].lock.lock_id, agentId: winners[0].agentId });

      if (Date.now() >= nextTaskAt) {
        await runTaskCycle(iteration);
        nextTaskAt = Date.now() + taskEveryMs;
      }
      metrics.iterations += 1;
    } catch (error) {
      metrics.errors.push({ at: new Date().toISOString(), iteration, message: error?.message ?? String(error), code: error?.code ?? null });
      if (metrics.errors.length >= 10) break;
    }
    if (Date.now() >= nextSampleAt) {
      sample();
      persistMetrics();
      nextSampleAt = Date.now() + sampleEveryMs;
    }
    const elapsed = Date.now() - loopStarted;
    if (elapsed < intervalMs) await sleep(intervalMs - elapsed);
    iteration += 1;
  }
  metrics.completed_duration = Date.now() >= endAt && metrics.errors.length === 0;
  sample();
  metrics.summary = {
    events_replicated: metrics.events_replicated,
    iterations: metrics.iterations,
    locks_attempted: metrics.locks_attempted,
    locks_acquired: metrics.locks_acquired,
    lock_conflicts: metrics.lock_conflicts,
    tasks_completed: metrics.tasks_completed,
    lock_latency: summarizeLatency(metrics.latencies_ms.lock),
    task_latency: summarizeLatency(metrics.latencies_ms.task),
    replication_latency: summarizeLatency(metrics.latencies_ms.replication),
    errors: metrics.errors.length,
    samples: metrics.samples.length,
    final_rss_bytes: process.memoryUsage().rss,
    final_heap_used_bytes: process.memoryUsage().heapUsed,
    final_heap_total_bytes: process.memoryUsage().heapTotal,
    final_external_bytes: process.memoryUsage().external,
    final_array_buffers_bytes: process.memoryUsage().arrayBuffers,
    final_gc_cycles: gcStats.cycles,
    final_gc_major_cycles: gcStats.major_cycles,
    final_gc_total_ms: Number(gcStats.total_ms.toFixed(3)),
    final_retention: retentionSnapshot(),
    final_relay_rss_bytes: childRss(relay?.child?.pid),
    final_disk_bytes: directoryBytes(sandbox),
    final_relay_queue: (() => { try { return readJson(path.join(relay.stateDir, "relay.json")).queue?.length ?? 0; } catch { return null; } })(),
    restarts: metrics.restarts,
  };
  metrics.finished_at = new Date().toISOString();
  persistMetrics();
  process.stdout.write(`${JSON.stringify(metrics.summary, null, 2)}\n`);
  process.stdout.write(`soak metrics: ${outFile}\n`);
  gcObserver?.disconnect();
  process.exitCode = metrics.completed_duration ? 0 : 1;
}

main()
  .catch((error) => {
    gcObserver?.disconnect();
    metrics.errors.push({ at: new Date().toISOString(), fatal: true, message: error?.stack ?? error?.message ?? String(error) });
    process.stderr.write(`${error?.stack ?? error}\n`);
  })
  .finally(async () => {
    closeCoordinators();
    closeRuntimes();
    await closeNodes();
    if (relay?.child) await stopChild(relay.child);
    process.exitCode = process.exitCode ?? 1;
  });
