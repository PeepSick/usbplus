#!/usr/bin/env node
/**
 * Phase 6d — family-D (one-shot `usb mesh` CLI) behaviour suite.
 *
 * Offline, sandboxed and 3-OS safe. It does not touch a browser, the network,
 * a fixture transport or a vendor agent: every operation below is the shipped
 * `packages/mesh/bin/usb-mesh.mjs` CLI against a real local daemon on an
 * ephemeral loopback port, with HOME/USERPROFILE and USB_MESH_HOME redirected
 * into a temporary directory.
 *
 * Covered:
 *   1. one-shot processes exit with the documented codes;
 *   2. identity continuity across separate processes;
 *   3. a daemon restart keeps the same identity and the CLI still works;
 *   4. a WRITE lock held by a dead one-shot process is not double-granted and
 *      becomes reclaimable through lease expiry (holder killed by PID too);
 *   5. an evidence bundle signed with a test key records and verifies.
 *
 * The evidence bundle written here lives in the sandbox and is labelled as a
 * test-run bundle; it is never cited as agent support.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const mcp = path.join(pkg, "bin", "mesh-mcp.mjs");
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

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-6d-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  USB_MESH_HOME: path.join(home, ".usb-mesh"),
};
const stateRoot = env.USB_MESH_HOME;

function cliRun(args) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    cwd: sandbox,
    env,
    timeout: 60_000,
  });
  return result;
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
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${label}`);
}

function parseJsonl(file) {
  return fs.readFileSync(file, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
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
    const timer = setTimeout(() => reject(new Error(`daemon did not listen: ${stderr}`)), 25_000);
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

/** Write the peer/holder helper. Run in a child, imports the built client. */
function writeHelper(name, body) {
  const file = path.join(sandbox, name);
  fs.writeFileSync(file, `import fs from "node:fs";
import { pathToFileURL } from "node:url";
const [distUrl, clientUrl, identityFile, stateDir, ...rest] = process.argv.slice(2);
const runtime = await import(distUrl);
const clientModule = await import(clientUrl);
const identity = runtime.identityFromFile(JSON.parse(fs.readFileSync(identityFile, "utf8")));
${body}
`);
  return file;
}

const artifacts = { daemon: null, peer: null, holder: null };

async function main() {
  check("packages/mesh is built (dist emitted)", buildIfNeeded());
  if (!fs.existsSync(distIndex)) throw new Error("could not build packages/mesh");

  // --- 1. init is a one-shot process and creates the identity -------------
  const init = cliRun(["init", "--json"]);
  const initBody = init.status === 0 ? JSON.parse(init.stdout) : null;
  const agentId = initBody?.identity?.agent_id ?? null;
  const identityFile = initBody?.identity?.file ?? null;
  const workspaceId = initBody?.workspace_id ?? null;
  const stateDir = initBody?.state_dir ?? null;
  check("init exits 0 in a separate process", init.status === 0, init.stderr);
  check(
    "init created a usb-mesh-identity/v1 file and a workspace",
    typeof agentId === "string" && /^usb-mesh:[A-Z2-7]+$/.test(agentId)
      && typeof identityFile === "string" && fs.existsSync(identityFile)
      && typeof workspaceId === "string" && fs.existsSync(stateDir),
    `${agentId} ${identityFile} ${workspaceId}`,
  );
  const identityBytes = fs.readFileSync(identityFile);

  const daemon = startDaemon();
  artifacts.daemon = daemon;
  const firstDaemon = await daemon.started;
  check("real daemon starts on loopback with an ephemeral port", firstDaemon.port > 0);

  // --- 2. documented exit codes -------------------------------------------
  const status = cliRun(["status", "--json"]);
  check("status exits 0", status.status === 0, status.stderr);
  const unknown = cliRun(["no-such-command"]);
  check("unknown command exits 2 (usage)", unknown.status === 2, `exit ${unknown.status}`);
  const sendNoTo = cliRun(["send", "--text", "x"]);
  check("send without --to exits 2", sendNoTo.status === 2, `exit ${sendNoTo.status}`);
  const verifyMissing = cliRun(["adapters", "verify", "usb-mesh-cli", "--evidence", path.join(sandbox, "nope")]);
  check("adapters verify on a missing bundle exits 2 (never silently ok)", verifyMissing.status === 2);

  const emptyRoster = cliRun(["agents", "--json"]);
  const emptyBody = emptyRoster.status === 0 ? JSON.parse(emptyRoster.stdout) : null;
  check("roster is empty before the CLI registers", emptyBody?.agents?.length === 0, emptyRoster.stderr);

  // --- 3. registration/presence + identity continuity across processes ----
  const heartbeat = cliRun(["heartbeat", "--state", "ONLINE", "--json"]);
  const heartbeatBody = heartbeat.status === 0 ? JSON.parse(heartbeat.stdout) : null;
  check(
    "heartbeat exits 0 and reports ONLINE + a lease",
    heartbeat.status === 0 && heartbeatBody?.state === "ONLINE"
      && typeof heartbeatBody?.lease_expires_at === "string" && heartbeatBody.ttl_s === 45,
    heartbeat.stderr,
  );
  const roster = JSON.parse(cliRun(["agents", "--json"]).stdout);
  const self = roster.agents.find((agent) => agent.agent_id === agentId);
  check(
    "the CLI identity is registered and observed with a heartbeat",
    Boolean(self) && self.presence_state === "ONLINE" && typeof self.last_heartbeat_at === "string",
    JSON.stringify(roster.agents),
  );

  const workspace = cliRun(["workspace", "--json"]);
  const workspaceBody = workspace.status === 0 ? JSON.parse(workspace.stdout) : null;
  check(
    "a later process reuses the same identity (workspace agent_id matches init)",
    workspace.status === 0 && workspaceBody?.agent_id === agentId,
    `${workspace.status} ${workspaceBody?.agent_id} != ${agentId}`,
  );
  // Distinct pids prove these are separate processes, not one long-lived agent.
  const pids = new Set([
    init.pid, status.pid, heartbeat.pid, workspace.pid,
  ].filter((value) => typeof value === "number"));
  check("each command ran as its own process", pids.size >= 4, JSON.stringify([...pids]));

  // --- 4. one real DIRECT round trip through the CLI ----------------------
  const runtime = await import(pathToFileURL(distIndex).href);
  const { loadOrCreateAgentIdentity } = await import(pathToFileURL(mcp).href);
  const peer = loadOrCreateAgentIdentity(runtime, stateRoot, "mesh-6d-peer");
  const peerReady = path.join(sandbox, "peer-ready.json");
  const peerResult = path.join(sandbox, "peer-result.json");
  const peerHelper = writeHelper("peer.mjs", `const [readyFile, resultFile] = rest;
const connection = await clientModule.MeshClient.connect({ stateDir, identity, displayName: "phase-6d peer" });
await connection.heartbeat("ONLINE");
fs.writeFileSync(readyFile, JSON.stringify({ agent_id: identity.agent_id }));
const deadline = Date.now() + 40000;
let handled = null;
while (Date.now() < deadline && !handled) {
  const page = await connection.inbox({ limit: 20 });
  for (const item of page.items) {
    if (item.sender_agent_id === identity.agent_id) continue;
    await connection.ack(item.message_id, "RECEIVED");
    const reply = await connection.sendMessage({
      recipient_agent_id: item.sender_agent_id,
      message_type: "RESPONSE",
      payload: { text: "phase 6d reply" },
      correlation_id: item.message_id,
      acknowledgement_required: true,
    });
    handled = { received_message_id: item.message_id, reply_message_id: reply.message_id };
    fs.writeFileSync(resultFile, JSON.stringify(handled));
  }
  if (!handled) await new Promise((resolve) => setTimeout(resolve, 100));
}
await new Promise((resolve) => setTimeout(resolve, 2000));
await connection.close();
if (!handled) process.exitCode = 1;
`);
  artifacts.peer = spawn(process.execPath, [
    peerHelper, pathToFileURL(distIndex).href, pathToFileURL(distClient).href, peer.file, stateDir,
    peerReady, peerResult,
  ], { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  let peerErr = "";
  artifacts.peer.stderr.on("data", (chunk) => { peerErr += chunk.toString(); });
  await waitUntil(() => fs.existsSync(peerReady), 20_000, "peer registration");
  const send = cliRun([
    "send", "--to", peer.identity.agent_id, "--text", "phase 6d round trip", "--ack", "--json",
  ]);
  const sendBody = send.status === 0 ? JSON.parse(send.stdout) : null;
  check("send exits 0 and returns a message id", send.status === 0 && typeof sendBody?.message_id === "string", send.stderr);
  const peerReply = await waitUntil(
    () => (fs.existsSync(peerResult) ? readJson(peerResult) : null),
    30_000,
    "peer reply",
  );
  const inbox = cliRun(["inbox", "--ack", "--json"]);
  const inboxBody = inbox.status === 0 ? JSON.parse(inbox.stdout) : null;
  const replyItem = inboxBody?.items?.find((item) => item.message_id === peerReply.reply_message_id);
  check(
    "inbox --ack exits 0, sees the peer reply and acks it",
    inbox.status === 0 && Boolean(replyItem)
      && replyItem.sender_agent_id === peer.identity.agent_id,
    `${inbox.status} ${inbox.stderr}`,
  );
  const events = () => parseJsonl(path.join(stateDir, "events.jsonl"));
  check(
    "the daemon recorded the CLI's ack of the reply",
    await waitUntil(
      () => events().some((event) => event.type === "message.acked"
        && event.payload?.message_id === peerReply.reply_message_id),
      10_000,
      "message.acked",
    ),
  );
  if (artifacts.peer.exitCode === null) await new Promise((resolve) => artifacts.peer.once("exit", resolve));
  check("peer client exited cleanly", artifacts.peer.exitCode === 0, peerErr);

  // --- 5. WRITE lock: no double grant after the holder exits --------------
  const resource = "file:src/family-d-lock.txt";
  const lock1Run = cliRun(["lock", resource, "--mode", "WRITE", "--lease-ms", "6000", "--json"]);
  const lock1 = lock1Run.status === 0 ? JSON.parse(lock1Run.stdout) : null;
  check(
    "one-shot lock exits 0 with a WRITE lease",
    lock1Run.status === 0 && lock1?.lock?.lock_mode === "WRITE"
      && lock1.lock.owner_agent_id === agentId,
    lock1Run.stderr,
  );
  const refused = cliRun(["lock", resource, "--mode", "WRITE", "--lease-ms", "2000"]);
  check(
    "a lock held by the exited one-shot process is not double-granted (exit 1, holder named)",
    refused.status === 1 && /is held by/.test(refused.stderr) && refused.stderr.includes(agentId)
      && !/lock_id/.test(refused.stdout),
    `exit ${refused.status} ${refused.stderr}`,
  );
  await sleep(Math.max(0, Date.parse(lock1.lock.expires_at) - Date.now()) + 400);
  const lock2Run = cliRun(["lock", resource, "--mode", "WRITE", "--lease-ms", "4000", "--json"]);
  const lock2 = lock2Run.status === 0 ? JSON.parse(lock2Run.stdout) : null;
  check(
    "after lease expiry the lock is reclaimable with a higher fence",
    lock2Run.status === 0 && lock2?.lock?.fence > lock1.lock.fence,
    `${lock2Run.status} ${lock2Run.stderr}`,
  );
  const unlock = cliRun(["unlock", resource, "--lock-id", lock2.lock.lock_id, "--json"]);
  check("unlock exits 0 and releases the reclaimer's lease", unlock.status === 0, unlock.stderr);
  const resources = JSON.parse(cliRun(["resources", "--json"]).stdout);
  const view = resources.resources.find((entry) => entry.resource_id === resource);
  check("no active holder remains after the explicit release", !view || view.locks.length === 0);
  check(
    "the expired lease is recorded as lock.expired",
    events().some((event) => event.type === "lock.expired" && event.payload?.lock_id === lock1.lock.lock_id),
  );

  // --- 6. daemon restart keeps identity and the CLI keeps working ---------
  // Registered before the killed-holder phase so each daemon process stays
  // inside its per-agent registration budget (LIMITS.registration_per_minute).
  await stopDaemon(daemon);
  const second = startDaemon();
  artifacts.daemon = second;
  const secondDaemon = await second.started;
  check("daemon restarts on the same state root (new pid/port)", secondDaemon.pid !== firstDaemon.pid);
  const identityAfter = fs.readFileSync(identityFile);
  check("the identity file is byte-identical across the daemon restart", identityAfter.equals(identityBytes));
  const workspace2 = cliRun(["workspace", "--json"]);
  const workspace2Body = workspace2.status === 0 ? JSON.parse(workspace2.stdout) : null;
  check(
    "CLI commands work after the restart with the same agent identity",
    workspace2.status === 0 && workspace2Body?.agent_id === agentId,
    `${workspace2.status} ${workspace2Body?.agent_id} ${workspace2.stderr}`,
  );
  // The presence lease survived in the snapshot; ask for the same state so the
  // frozen state machine accepts it (ONLINE -> ONLINE).
  const heartbeat2 = cliRun(["heartbeat", "--state", "ONLINE", "--json"]);
  check("presence can be refreshed after the restart", heartbeat2.status === 0, heartbeat2.stderr);
  const restartLock = cliRun(["lock", "file:src/family-d-restart.txt", "--mode", "WRITE", "--lease-ms", "3000", "--json"]);
  const restartLockBody = restartLock.status === 0 ? JSON.parse(restartLock.stdout) : null;
  check(
    "a WRITE lock taken after the restart still binds the same identity",
    restartLock.status === 0 && restartLockBody?.lock?.owner_agent_id === agentId,
    restartLock.stderr,
  );
  cliRun(["unlock", "file:src/family-d-restart.txt", "--lock-id", restartLockBody.lock.lock_id, "--json"]);

  // --- 7. a killed holder (PID) leaves a lease that expires, not a double grant
  const holder = loadOrCreateAgentIdentity(runtime, stateRoot, "mesh-6d-holder");
  const holderResource = "file:src/family-d-killed.txt";
  const holderHelper = writeHelper("holder.mjs", `const [resourceId] = rest;
const connection = await clientModule.MeshClient.connect({ stateDir, identity, displayName: "phase-6d holder" });
const grant = await connection.lock(resourceId, { mode: "WRITE", leaseMs: 5000 });
process.stdout.write(\`LOCKED \${grant.lock.lock_id} \${grant.lock.expires_at}\\n\`);
await new Promise(() => {});
`);
  artifacts.holder = spawn(process.execPath, [
    holderHelper, pathToFileURL(distIndex).href, pathToFileURL(distClient).href, holder.file, stateDir,
    holderResource,
  ], { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  let holderOut = "";
  artifacts.holder.stdout.on("data", (chunk) => { holderOut += chunk.toString(); });
  const holderGrant = await waitUntil(() => {
    const match = /LOCKED (lck_[A-Z0-9]+) (\S+)/.exec(holderOut);
    return match ? { lockId: match[1], expiresAt: match[2] } : null;
  }, 20_000, "holder grant");
  check("a second real client holds a WRITE lease", holderGrant.lockId.startsWith("lck_"));
  artifacts.holder.kill("SIGKILL");
  await Promise.race([
    new Promise((resolve) => artifacts.holder.once("exit", resolve)),
    sleep(5_000),
  ]);
  check(
    "the holder process is dead (killed by pid)",
    (artifacts.holder.exitCode !== null || artifacts.holder.signalCode !== null),
    `exit ${artifacts.holder.exitCode} signal ${artifacts.holder.signalCode}`,
  );
  const killedRefused = cliRun(["lock", holderResource, "--mode", "WRITE", "--lease-ms", "3000"]);
  check(
    "a lock held by the killed process is not double-granted",
    killedRefused.status === 1 && killedRefused.stderr.includes(holder.identity.agent_id),
    `exit ${killedRefused.status} ${killedRefused.stderr}`,
  );
  await sleep(Math.max(0, Date.parse(holderGrant.expiresAt) - Date.now()) + 500);
  const killedReclaim = cliRun(["lock", holderResource, "--mode", "WRITE", "--lease-ms", "3000", "--json"]);
  const killedReclaimBody = killedReclaim.status === 0 ? JSON.parse(killedReclaim.stdout) : null;
  check(
    "the killed holder's lease is reclaimable only after expiry",
    killedReclaim.status === 0 && killedReclaimBody?.lock?.owner_agent_id === agentId,
    `${killedReclaim.status} ${killedReclaim.stderr}`,
  );
  cliRun(["unlock", holderResource, "--lock-id", killedReclaimBody.lock.lock_id, "--json"]);

  // --- 8. evidence record + verify with a test key ------------------------
  const testIdentity = runtime.generateIdentity();
  const testKeyFile = path.join(sandbox, "test-signer.json");
  fs.writeFileSync(testKeyFile, `${JSON.stringify(runtime.identityToFile(testIdentity), null, 2)}\n`);
  const bundle = path.join(sandbox, "evidence", "usb-mesh-cli", "2026-12-14");
  fs.mkdirSync(bundle, { recursive: true });
  fs.copyFileSync(path.join(stateDir, "events.jsonl"), path.join(bundle, "events.jsonl"));
  fs.copyFileSync(path.join(stateDir, "audit.jsonl"), path.join(bundle, "audit.jsonl"));
  const allEvents = parseJsonl(path.join(stateDir, "events.jsonl"));
  const allAudit = parseJsonl(path.join(stateDir, "audit.jsonl"));
  const registrationEvent = allEvents.find((event) => event.type === "agent.registered" && event.payload?.agent_id === agentId);
  const sessionEvent = allEvents.find((event) => event.type === "session.opened" && event.payload?.agent_id === agentId);
  const heartbeatEvent = allEvents.find((event) => event.type === "heartbeat.recorded" && event.actor === agentId);
  const ackEvent = allEvents.find((event) => event.type === "message.acked" && event.payload?.message_id === peerReply.reply_message_id);
  const lockEvent = allEvents.find((event) => event.type === "lock.granted" && event.payload?.lock_id === lock2.lock.lock_id);
  const evidence = {
    schema: "usb-mesh-evidence/v1",
    adapter_id: "usb-mesh-cli",
    evidence_class: "runtime_observed",
    session_id: sessionEvent?.payload?.session_id ?? `ses_missing`,
    agent_id: agentId,
    agent_version: "0.4.0",
    adapter_version: "0.1.0",
    protocol_version: "usb-mesh-protocol/v1",
    os: `${os.type()} ${os.release()} (${os.arch()})`,
    node: process.version,
    recorded_at: new Date().toISOString(),
    operations: {
      registration: {
        verified_at: registrationEvent?.ts ?? new Date().toISOString(),
        detail: "phase-6d test-run bundle: CLI heartbeat registration",
      },
      heartbeat: {
        verified_at: heartbeatEvent?.ts ?? new Date().toISOString(),
        detail: "phase-6d test-run bundle: presence heartbeat",
      },
      message_round_trip: {
        verified_at: ackEvent?.ts ?? new Date().toISOString(),
        detail: "phase-6d test-run bundle: DIRECT send + peer reply + CLI ack",
        message_id: sendBody.message_id,
        reply_message_id: peerReply.reply_message_id,
      },
      task_or_lock: {
        verified_at: lockEvent?.ts ?? new Date().toISOString(),
        detail: "phase-6d test-run bundle: WRITE lock granted after lease expiry",
        lock_id: lock2.lock.lock_id,
      },
    },
    event_log_excerpt: "events.jsonl",
    audit_chain_segment: "audit.jsonl",
    notes: "TEST-RUN bundle written by scripts/check-mesh-6d.mjs; sandbox evidence for the verifier only, never agent support",
  };
  fs.writeFileSync(path.join(bundle, "evidence.json"), `${JSON.stringify(evidence, null, 2)}\n`);
  check(
    "phase-6d events/audit excerpts are contiguous real log tails",
    registrationEvent && sessionEvent && heartbeatEvent && ackEvent && lockEvent
      && allAudit.every((record, index) => index === 0
        || (record.seq === allAudit[index - 1].seq + 1 && record.prev_hash === allAudit[index - 1].hash)),
  );
  const record = cliRun([
    "adapters", "record", "--agent", "usb-mesh-cli", "--evidence", bundle,
    "--key", testKeyFile, "--json",
  ]);
  const recordBody = record.status === 0 ? JSON.parse(record.stdout) : null;
  check(
    "adapters record signs the bundle with the test key",
    record.status === 0 && recordBody?.verification === "VERIFIED"
      && fs.existsSync(path.join(bundle, "manifest.json")),
    `${record.status} ${record.stderr}`,
  );
  const signedManifest = readJson(path.join(bundle, "manifest.json"));
  const verify = cliRun([
    "adapters", "verify", "usb-mesh-cli", "--evidence", bundle,
    "--publisher-key", `${testIdentity.key_id}=${testIdentity.public_key}`, "--json",
  ]);
  const verifyBody = verify.status === 0 ? JSON.parse(verify.stdout) : null;
  check(
    "adapters verify with the test publisher key reports supported",
    verify.status === 0 && verifyBody?.state === "supported"
      && verifyBody?.reason === "evidence_complete_signed_runtime_observed"
      && signedManifest.publisher_identity === testIdentity.key_id,
    `${verify.status} ${verify.stderr} ${verify.stdout}`,
  );
  const verifyBare = cliRun(["adapters", "verify", "usb-mesh-cli", "--evidence", bundle]);
  check(
    "without the pinned publisher key the same bundle is refused (degraded, exit 2)",
    verifyBare.status === 2 && /publisher_not_trusted/.test(verifyBare.stdout),
    `${verifyBare.status} ${verifyBare.stdout}`,
  );

  // --- 9. the repo matrix row is honest about the family-D limits ---------
  const list = cliRun(["adapters", "list", "--json"]);
  const listBody = list.status === 0 ? JSON.parse(list.stdout) : null;
  const cliRow = listBody?.adapters?.find((row) => row.adapter_id === "usb-mesh-cli");
  check(
    "the shipped matrix keeps every family-D cell degraded/unsupported",
    Boolean(cliRow) && cliRow.counts.supported === 0,
    JSON.stringify(cliRow?.counts),
  );
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    failures.push("suite crashed");
  })
  .finally(async () => {
    for (const handle of [artifacts.peer, artifacts.holder]) {
      if (handle && handle.exitCode === null) handle.kill("SIGKILL");
    }
    if (artifacts.daemon) await stopDaemon(artifacts.daemon);
    console.log("");
    console.log("USB Agent Mesh — phase 6d family-D (one-shot CLI) behaviour");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     real local daemon + shipped one-shot CLI in a sandbox; the");
    console.log("           evidence bundle here is a test-run bundle, never agent support.");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
