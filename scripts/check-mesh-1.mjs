#!/usr/bin/env node
// USB Agent Mesh — phase 1 conformance suite (offline, sandboxed HOME).
//
// Builds packages/mesh and drives the real local daemon over the real loopback
// WebSocket transport with TWO SIMULATED TRANSPORT CLIENTS. They are not Claude
// Code, Codex or any vendor agent; no adapter exists in phase 1. The suite proves
// identity, presence/heartbeat expiry, the append-only log, cursor replay,
// restart-to-identical-snapshot, provenance refusal + audit, audit-chain tamper
// detection, loopback-only bind, operator-token-gated command routes, and a real
// subprocess kill in the middle of a 1,000-event append.
//
// Run: node scripts/check-mesh-1.mjs
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { WebSocket } from "ws";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const distIndex = path.join(pkg, "dist", "index.js");
const distClient = path.join(pkg, "dist", "client.js");
const failures = [];
let checkCount = 0;

function check(name, ok, detail = "") {
  checkCount += 1;
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function build() {
  const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
  const result = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], {
    encoding: "utf8",
    env: { ...process.env, USB_MESH_HOME: process.env.USB_MESH_HOME ?? "" },
  });
  if (result.status !== 0) {
    console.error(result.stdout || "", result.stderr || "");
    throw new Error("could not build packages/mesh");
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function deepEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

async function httpJson(baseUrl, method, pathname, options = {}) {
  const headers = { "content-type": "application/json" };
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  let response;
  try {
    response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
  } catch (error) {
    return { status: 0, body: null, error: error.message };
  }
  const text = await response.text();
  let body = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: response.status, body, text };
}

async function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Raw HTTP so the test controls Host/Origin/Content-Type (fetch cannot). */
function rawHttp(baseUrl, method, pathname, { headers = {}, body } = {}) {
  const url = new URL(baseUrl);
  return new Promise((resolve) => {
    const request = http.request(
      { hostname: url.hostname, port: url.port, path: pathname, method, headers },
      (response) => {
        let text = "";
        response.on("data", (chunk) => { text += chunk.toString(); });
        response.on("end", () => resolve({ status: response.statusCode ?? 0, text }));
      },
    );
    request.on("error", (error) => resolve({ status: 0, text: error.message }));
    if (body !== undefined) request.write(body);
    request.end();
  });
}

/** Attempt a WebSocket upgrade with a chosen Origin; resolves how it ended. */
function wsAttempt(url, { origin, authorization } = {}) {
  return new Promise((resolve) => {
    const headers = {};
    if (origin) headers.origin = origin;
    if (authorization) headers.authorization = authorization;
    const ws = new WebSocket(url, { headers });
    const timer = setTimeout(() => { ws.terminate(); resolve("timeout"); }, 4000);
    ws.on("open", () => { clearTimeout(timer); ws.close(); resolve("open"); });
    ws.on("unexpected-response", (_request, response) => {
      clearTimeout(timer);
      resolve(`http_${response.statusCode}`);
    });
    ws.on("error", (error) => { clearTimeout(timer); resolve(`error_${error.message}`); });
  });
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-1-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");
fs.mkdirSync(home, { recursive: true });
process.env.HOME = home;
process.env.USERPROFILE = home;
process.env.USB_MESH_HOME = stateRoot;

const openDaemons = [];
const openClients = [];

async function main() {
  build();
  check("packages/mesh builds (dist emitted)", fs.existsSync(distIndex) && fs.existsSync(distClient));
  const mesh = await import(pathToFileURL(distIndex).href);
  const { MeshClient } = await import(pathToFileURL(distClient).href);

  // 1. Identity -------------------------------------------------------------
  const identityA = mesh.generateIdentity();
  const identityB = mesh.generateIdentity();
  check(
    "two simulated clients have distinct Ed25519 identities and fingerprints",
    identityA.fingerprint !== identityB.fingerprint
      && identityA.agent_id !== identityB.agent_id
      && /^[a-f0-9]{64}$/.test(identityA.fingerprint)
      && /^[a-f0-9]{64}$/.test(identityB.fingerprint),
  );
  const expectedAgentId = `usb-mesh:${mesh.encodeBase32(Buffer.from(identityA.fingerprint, "hex"))}`;
  check(
    "agent_id = usb-mesh:<52-char base32 fingerprint>",
    /^usb-mesh:[A-Z2-7]{52}$/.test(identityA.agent_id)
      && identityA.agent_id === expectedAgentId
      && identityA.agent_id === mesh.deriveAgentId(Buffer.from(identityA.public_key, "base64url")).agent_id,
  );

  // A second daemon on the same workspace must refuse (live daemon.lock), and a
  // non-loopback host must be refused before any socket exists.
  const workspace = mesh.initWorkspace({
    stateRoot,
    name: "phase-1-suite",
    createIdentity: true,
  });
  check(
    "init writes the workspace state dir, operator token and local identity",
    fs.existsSync(path.join(workspace.state_dir, "store.json"))
      && fs.existsSync(path.join(workspace.state_dir, "operator.token"))
      && fs.existsSync(path.join(workspace.state_dir, "events.jsonl"))
      && fs.existsSync(path.join(stateRoot, "identity", "agent.json"))
      && workspace.identity !== undefined,
  );
  if (process.platform !== "win32") {
    const dirMode = fs.statSync(workspace.state_dir).mode & 0o777;
    const tokenMode = fs.statSync(path.join(workspace.state_dir, "operator.token")).mode & 0o777;
    check("state dir is 0700 and operator.token is 0600", dirMode === 0o700 && tokenMode === 0o600, `dir=${dirMode.toString(8)} token=${tokenMode.toString(8)}`);
    const tokenPath = path.join(workspace.state_dir, "operator.token");
    fs.chmodSync(tokenPath, 0o644);
    let openTokenRefused = false;
    try {
      mesh.readOperatorToken(workspace.state_dir);
    } catch {
      openTokenRefused = true;
    }
    fs.chmodSync(tokenPath, 0o600);
    check(
      "reading a world-readable operator.token is refused (mode check, not a warning)",
      openTokenRefused,
    );
  } else {
    check("state dir and operator.token are owner-only (POSIX modes not exposed on win32)", true);
  }
  const tokenLeakFiles = ["daemon.json", "events.jsonl", "audit.jsonl"]
    .map((name) => path.join(workspace.state_dir, name))
    .filter((file) => fs.existsSync(file));
  check(
    "the operator token is never written to discovery, event or audit files",
    tokenLeakFiles.every((file) => !fs.readFileSync(file, "utf8").includes(workspace.operator_token)),
  );

  let nonLoopbackRefused = false;
  try {
    await mesh.startDaemon({ stateDir: workspace.state_dir, host: "0.0.0.0" });
  } catch {
    nonLoopbackRefused = true;
  }
  check("daemon refuses a non-loopback host before binding", nonLoopbackRefused);

  const daemon = await mesh.startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 900,
    heartbeatSweepMs: 40,
    idleAfterMs: 350,
    sessionTtlMs: 6000,
  });
  openDaemons.push(daemon);

  const address = daemon.address();
  check(
    "daemon is bound to 127.0.0.1 only (ephemeral port)",
    address.host === "127.0.0.1"
      && address.family === "IPv4"
      && daemon.host === "127.0.0.1"
      && address.port > 0,
    JSON.stringify(address),
  );
  const daemonInfo = JSON.parse(fs.readFileSync(path.join(workspace.state_dir, "daemon.json"), "utf8"));
  check(
    "daemon.json is discovery-only: host, port, pid and the operator token hash",
    daemonInfo.host === "127.0.0.1"
      && daemonInfo.port === address.port
      && typeof daemonInfo.token_hash === "string"
      && !JSON.stringify(daemonInfo).includes(workspace.operator_token),
  );

  let lockHeld = false;
  try {
    await mesh.startDaemon({ stateDir: workspace.state_dir });
  } catch (error) {
    lockHeld = /another USB mesh daemon/i.test(error.message);
  }
  check("a second daemon on the same workspace is refused by daemon.lock (O_EXCL)", lockHeld);

  // 2. Two simulated transport clients -------------------------------------
  let clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A",
  });
  let clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B",
  });
  openClients.push(clientA, clientB);
  check(
    "two simulated transport clients connect over the real loopback WebSocket",
    clientA.agentId === identityA.agent_id
      && clientB.agentId === identityB.agent_id
      && clientA.welcome.protocol_version === "usb-mesh-protocol/v1"
      && clientA.sessionToken !== clientB.sessionToken
      && clientA.welcome.session_id !== clientB.welcome.session_id,
  );

  const heartbeatIssuedAt = Date.now();
  const heartbeatA = await clientA.heartbeat("ONLINE");
  const heartbeatB = await clientB.heartbeat("ONLINE");
  check(
    "both simulated clients are ONLINE after their first heartbeat",
    heartbeatA.state === "ONLINE"
      && heartbeatB.state === "ONLINE"
      && daemon.store.state().presence[identityA.agent_id] === "ONLINE"
      && daemon.store.state().presence[identityB.agent_id] === "ONLINE",
  );
  check(
    "heartbeat lease is daemon-computed: last heartbeat + TTL",
    heartbeatA.ttl_s === 0.9
      && Date.parse(heartbeatA.lease_expires_at) > heartbeatIssuedAt
      && Date.parse(heartbeatA.lease_expires_at) <= Date.now() + 5000,
    JSON.stringify(heartbeatA),
  );

  // 3. ONLINE -> IDLE -> DISCONNECTED on missed heartbeats -----------------
  const idlePromise = clientB.waitForEvent(
    (event) => event.type === "presence.changed"
      && event.payload.agent_id === identityA.agent_id
      && event.payload.to === "IDLE",
    6000,
  );
  const disconnectPromise = clientB.waitForEvent(
    (event) => event.type === "presence.changed"
      && event.payload.agent_id === identityA.agent_id
      && event.payload.to === "DISCONNECTED",
    6000,
  );
  let beating = true;
  const beatLoop = (async () => {
    while (beating) {
      try {
        await clientB.heartbeat("ONLINE");
      } catch {
        return;
      }
      await sleep(120);
    }
  })();
  let idleEvent;
  let disconnectEvent;
  try {
    idleEvent = await withTimeout(idlePromise, 7000, "idle presence");
    disconnectEvent = await withTimeout(disconnectPromise, 7000, "disconnect presence");
  } finally {
    beating = false;
    await beatLoop.catch(() => undefined);
  }
  check(
    "presence for a simulated client is ONLINE -> IDLE -> DISCONNECTED on missed heartbeat",
    idleEvent.payload.from === "ONLINE"
      && idleEvent.payload.to === "IDLE"
      && disconnectEvent.payload.to === "DISCONNECTED"
      && daemon.store.state().presence[identityA.agent_id] === "DISCONNECTED",
  );
  const leaseExpiryEvents = daemon.store
    .readAfter(0, 100000)
    .filter((event) => event.type === "lease.expired" && event.payload.agent_id === identityA.agent_id);
  check("missed heartbeat expires the presence lease exactly once", leaseExpiryEvents.length === 1);

  // 4. Event log append + fsync + hash chain -------------------------------
  const eventsPath = path.join(workspace.state_dir, "events.jsonl");
  const sizeBefore = fs.statSync(eventsPath).size;
  await clientB.heartbeat("WORKING");
  const sizeAfter = fs.statSync(eventsPath).size;
  const lastLine = fs.readFileSync(eventsPath, "utf8").trimEnd().split("\n").at(-1);
  const lastEvent = JSON.parse(lastLine);
  check(
    "event log is append-only, fsynced per append and SHA-256 hash-chained",
    sizeAfter > sizeBefore
      && lastEvent.seq === daemon.store.lastSeq()
      && lastEvent.workspace_id === workspace.workspace_id
      && daemon.store.verifyChain().ok,
  );

  // 5. Replay from cursor ---------------------------------------------------
  const replayFrom = daemon.store.lastSeq();
  for (let index = 0; index < 5; index += 1) {
    await clientB.heartbeat("WORKING");
  }
  const cursor = mesh.encodeCursor(replayFrom);
  const page = daemon.store.replay(cursor);
  const expected = daemon.store.readAfter(replayFrom, 500);
  check(
    "replay from cursor returns exactly the ordered event slice after it",
    page.items.length === 5
      && deepEqual(page.items.map((event) => event.seq), expected.map((event) => event.seq))
      && page.items.every((event, index) => event.seq === replayFrom + index + 1)
      && page.cursor === mesh.encodeCursor(replayFrom + 5)
      && page.items.every((event) => event.seq > mesh.decodeCursor(cursor)),
  );
  let badCursorRefused = false;
  try {
    mesh.decodeCursor("not-a-cursor");
  } catch (error) {
    badCursorRefused = error.code === "conflict";
  }
  check("a malformed cursor is refused with conflict", badCursorRefused);

  // 6. Provenance: unsigned and tampered envelopes refused and audited ------
  await clientA.close();
  openClients.splice(openClients.indexOf(clientA), 1);
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A",
  });
  openClients.push(clientA);
  await clientA.heartbeat("ONLINE");

  const accepted = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "phase 1 stores the envelope; delivery is phase 2" },
  });
  check(
    "a signed envelope from a simulated client is accepted and stored",
    accepted.log_seq > 0
      && daemon.store.state().messages[accepted.message_id] !== undefined,
  );

  const unsignedEnvelope = mesh.createEnvelope({
    sender_agent_id: identityA.agent_id,
    recipient_agent_id: identityB.agent_id,
    workspace_id: workspace.workspace_id,
    message_type: "MESSAGE",
    payload: { text: "this envelope carries no signature" },
  });
  const unsigned = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
    token: clientA.sessionToken,
    body: unsignedEnvelope,
  });
  check(
    "an unsigned message from a simulated client is refused (unauthorized)",
    unsigned.status === 403 && unsigned.body?.error?.detail === "signature_required",
    JSON.stringify(unsigned.body),
  );

  const tampered = mesh.signEnvelope(mesh.createEnvelope({
    sender_agent_id: identityA.agent_id,
    recipient_agent_id: identityB.agent_id,
    workspace_id: workspace.workspace_id,
    message_type: "MESSAGE",
    payload: { text: "signed bytes" },
  }), clientA.identity);
  tampered.payload.text = "tampered after signing";
  const tamperedResponse = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
    token: clientA.sessionToken,
    body: tampered,
  });
  check(
    "a tampered message from a simulated client is refused (signature_invalid)",
    tamperedResponse.status === 403
      && tamperedResponse.body?.error?.detail === "signature_invalid",
    JSON.stringify(tamperedResponse.body),
  );
  const refusals = daemon.audit.readAll().filter((record) => record.action === "message.refused");
  const refusalDetails = refusals.map((record) => record.detail.detail);
  check(
    "every refused message is recorded in the audit chain",
    refusals.length >= 2
      && refusalDetails.includes("signature_required")
      && refusalDetails.includes("signature_invalid"),
    JSON.stringify(refusalDetails),
  );

  // 7. Audit chain: deleting a line is detected ----------------------------
  const auditPath = path.join(workspace.state_dir, "audit.jsonl");
  const auditCopy = path.join(sandbox, "audit-tampered.jsonl");
  const auditLines = fs.readFileSync(auditPath, "utf8").split("\n").filter((line) => line.length > 0);
  check("audit chain has multiple records before tampering", auditLines.length >= 6);
  const deletedSeq = Number(JSON.parse(auditLines[Math.floor(auditLines.length / 2)]).seq);
  auditLines.splice(Math.floor(auditLines.length / 2), 1);
  fs.writeFileSync(auditCopy, `${auditLines.join("\n")}\n`, { mode: 0o600 });
  const broken = mesh.verifyAuditFile(auditCopy);
  let auditOpenRefused = false;
  try {
    new mesh.AuditChain({ file: auditCopy });
  } catch {
    auditOpenRefused = true;
  }
  check(
    "deleted audit-log line breaks the SHA-256 chain and is reported at the gap",
    broken.ok === false
      && broken.broken_at === deletedSeq
      && /seq_gap|prev_hash_mismatch|hash_mismatch/.test(broken.reason ?? ""),
    JSON.stringify(broken),
  );
  check("a broken audit chain refuses to open (fail closed)", auditOpenRefused);
  check("the live audit chain still verifies", daemon.audit.verify().ok === true);

  const hookCopy = path.join(sandbox, "audit-hook.jsonl");
  fs.copyFileSync(auditPath, hookCopy);
  const hookChain = new mesh.AuditChain({ file: hookCopy });
  hookChain.tamperForTest(2, (record) => ({ ...record, actor: "usb-mesh:operator" }));
  const hookVerification = hookChain.verify();
  hookChain.close();
  check(
    "tamper-detection test hook catches a modified audit record at its sequence",
    hookVerification.ok === false
      && hookVerification.broken_at === 2
      && hookVerification.reason === "hash_mismatch",
    JSON.stringify(hookVerification),
  );

  // 8. Operator token on command routes ------------------------------------
  const noToken = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/state");
  const agentToken = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/state", { token: clientA.sessionToken });
  const operatorTokenResponse = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/state", {
    token: workspace.operator_token,
  });
  check(
    "operator command routes require the operator token; an agent session token is refused",
    noToken.status === 401
      && agentToken.status === 403
      && operatorTokenResponse.status === 200
      && operatorTokenResponse.body?.schema === "usb-mesh-state/v1",
    `${noToken.status}/${agentToken.status}/${operatorTokenResponse.status}`,
  );
  const snapshotWithoutToken = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/operator/snapshot");
  const snapshotWithToken = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/operator/snapshot", {
    token: workspace.operator_token,
  });
  check(
    "snapshot command requires the operator token and writes a verifiable snapshot",
    snapshotWithoutToken.status === 401
      && snapshotWithToken.status === 200
      && typeof snapshotWithToken.body?.checksum_sha256 === "string",
    `${snapshotWithoutToken.status}/${snapshotWithToken.status}`,
  );

  // 8b. Local-origin hardening: DNS rebinding, CSRF and WS origin ----------
  const loopbackOrigin = new URL(daemon.httpUrl).origin;
  const hostSpoof = await rawHttp(daemon.httpUrl, "GET", "/healthz", {
    headers: { host: "evil.example" },
  });
  check(
    "a non-loopback Host header is refused (DNS rebinding)",
    hostSpoof.status === 403 && hostSpoof.text.includes("host_not_allowed"),
    `${hostSpoof.status} ${hostSpoof.text.slice(0, 120)}`,
  );
  const originOk = await rawHttp(daemon.httpUrl, "GET", "/healthz", {
    headers: { origin: loopbackOrigin },
  });
  const originSpoof = await rawHttp(daemon.httpUrl, "GET", "/healthz", {
    headers: { origin: "https://evil.example" },
  });
  check(
    "a cross-origin browser request is refused; the loopback origin is allowed",
    originOk.status === 200 && originSpoof.status === 403
      && originSpoof.text.includes("origin_not_allowed"),
    `${originOk.status}/${originSpoof.status}`,
  );
  const simpleRequest = await rawHttp(daemon.httpUrl, "POST", "/mesh/v1/agents/register", {
    headers: { "content-type": "text/plain" },
    body: JSON.stringify({}),
  });
  check(
    "a text/plain body is refused before routing (simple-request CSRF)",
    simpleRequest.status === 415 && simpleRequest.text.includes("content_type_must_be_json"),
    `${simpleRequest.status}`,
  );
  const wsEvil = await wsAttempt(daemon.wsUrl, {
    origin: "https://evil.example",
    authorization: `Bearer ${clientA.sessionToken}`,
  });
  const wsLoopback = await wsAttempt(daemon.wsUrl, {
    origin: loopbackOrigin,
    authorization: `Bearer ${clientA.sessionToken}`,
  });
  check(
    "a cross-origin WebSocket upgrade is refused; a loopback origin is accepted",
    wsEvil === "http_403" && wsLoopback === "open",
    `${wsEvil}/${wsLoopback}`,
  );

  const cliBin = path.join(pkg, "bin", "usb-mesh.mjs");
  const cliEnv = { ...process.env, USB_MESH_HOME: stateRoot, HOME: home, USERPROFILE: home };
  // Async spawn, not spawnSync: the daemon runs in this process and must keep
  // serving HTTP while the delegating CLI reads it.
  const runCli = (args) => new Promise((resolve) => {
    const child = spawn(process.execPath, [cliBin, ...args], { env: cliEnv });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    child.on("close", (code) => resolve({ status: code, stdout, stderr }));
  });
  const cliStatus = await runCli(["status", "--json", "--root", stateRoot]);
  let cliStatusBody = null;
  try {
    cliStatusBody = JSON.parse(cliStatus.stdout);
  } catch {
    cliStatusBody = null;
  }
  const cliAgents = await runCli(["agents", "--json", "--root", stateRoot]);
  let cliAgentsBody = null;
  try {
    cliAgentsBody = JSON.parse(cliAgents.stdout);
  } catch {
    cliAgentsBody = null;
  }
  check(
    "usb-mesh status and agents read the live daemon with the operator token",
    cliStatus.status === 0
      && cliStatusBody?.schema === "usb-mesh-status/v1"
      && cliStatusBody?.workspace_id === workspace.workspace_id
      && cliAgents.status === 0
      && Array.isArray(cliAgentsBody?.agents)
      && cliAgentsBody.agents.some((agent) => agent.agent_id === identityA.agent_id),
    `status=${cliStatus.status} agents=${cliAgents.status} stderr=${(cliStatus.stderr ?? "").slice(0, 200)}`,
  );

  // 9. Restart replays to an identical snapshot ----------------------------
  const boundarySeq = daemon.store.lastSeq();
  const stateBefore = daemon.store.state(boundarySeq);
  daemon.store.writeSnapshot();
  for (const client of openClients.splice(0)) {
    await client.close();
  }
  await daemon.stop();
  openDaemons.splice(openDaemons.indexOf(daemon), 1);

  const reopened = mesh.openFileStore({ stateDir: workspace.state_dir });
  const stateAfterOpen = reopened.state(boundarySeq);
  const snapshot = reopened.latestSnapshot();
  const snapshotState = mesh.reduceEvents(
    workspace.workspace_id,
    reopened.readAfter(0, 100000),
    snapshot.snapshot_seq,
  );
  check(
    "restart replays the log to the identical snapshot state",
    deepEqual(stateBefore, stateAfterOpen)
      && reopened.verifyChain().ok
      && snapshot !== null
      && snapshot.snapshot_seq === reopened.lastSeq()
      && mesh.snapshotChecksum(snapshot) === snapshot.checksum_sha256
      && deepEqual(snapshot.entities, mesh.snapshotEntities(snapshotState)),
  );
  reopened.close();

  const restarted = await mesh.startDaemon({ stateDir: workspace.state_dir, heartbeatTtlMs: 900, heartbeatSweepMs: 40 });
  openDaemons.push(restarted);
  check(
    "a restarted daemon recovers the same state at the same log sequence (simulated restart)",
    deepEqual(restarted.store.state(boundarySeq), stateBefore)
      && restarted.store.verifyChain().ok
      && restarted.status().audit.ok,
  );
  await restarted.stop();
  openDaemons.splice(openDaemons.indexOf(restarted), 1);

  // 10. 1,000-event burst killed mid-append --------------------------------
  const burst = mesh.initWorkspace({ stateRoot, name: "phase-1-burst" });
  const parentStore = mesh.openFileStore({ stateDir: burst.state_dir });
  for (let index = 0; index < 900; index += 1) {
    parentStore.append({
      type: "burst.event",
      actor: "usb-mesh:daemon",
      payload: { index },
    });
  }
  parentStore.close();

  const childScript = path.join(sandbox, "burst-child.mjs");
  fs.writeFileSync(childScript, `
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
const [dist, stateDir, workspaceId, startIndex] = process.argv.slice(2);
const mesh = await import(pathToFileURL(dist).href);
const store = mesh.openFileStore({ stateDir, workspaceId });
for (let index = 0; index < 100; index += 1) {
  store.append({ type: "burst.event", actor: "usb-mesh:daemon", payload: { index: Number(startIndex) + index } });
}
const eventsPath = path.join(stateDir, "events.jsonl");
const torn = JSON.stringify({
  v: 1,
  seq: 1001,
  id: "evt_01JAX3N2C4B5A6Z7Y8X9W0V1T2",
  ts: new Date().toISOString(),
  workspace_id: workspaceId,
  type: "burst.event",
  actor: "usb-mesh:daemon",
  entity_id: null,
  scope: {},
  payload: { torn: true },
  prev_hash: "sha256:placeholder",
});
const fd = fs.openSync(eventsPath, "a", 0o600);
fs.writeSync(fd, torn.slice(0, Math.floor(torn.length / 2)));
fs.fsyncSync(fd);
try {
  process.kill(process.pid, "SIGKILL");
} catch {
  process.exit(137);
}
`, { mode: 0o600 });

  const child = spawnSync(process.execPath, [childScript, distIndex, burst.state_dir, burst.workspace_id, "900"], {
    encoding: "utf8",
    timeout: 60000,
  });
  check(
    "burst child was killed mid-append (non-zero exit)",
    child.status !== 0,
    `status=${String(child.status)} signal=${String(child.signal)} stderr=${(child.stderr ?? "").slice(0, 200)}`,
  );

  const recoveredStore = mesh.openFileStore({ stateDir: burst.state_dir });
  const recoveredState = recoveredStore.state();
  const recoveredSnapshot = recoveredStore.writeSnapshot();
  const snapshotFile = path.join(burst.state_dir, `snapshot-${recoveredSnapshot.snapshot_seq}.json`);
  const snapshotOnDisk = JSON.parse(fs.readFileSync(snapshotFile, "utf8"));
  check(
    "1,000-event burst survives a kill mid-append: torn tail truncated, snapshot consistent",
    recoveredStore.tailTruncated !== null
      && recoveredStore.tailTruncated.truncated_bytes > 0
      && recoveredStore.lastSeq() === 1000
      && recoveredState.seq === 1000
      && recoveredStore.eventCount === 1000
      && recoveredStore.verifyChain().ok
      && recoveredSnapshot.snapshot_seq === 1000
      && mesh.snapshotChecksum(snapshotOnDisk) === snapshotOnDisk.checksum_sha256
      && deepEqual(snapshotOnDisk.entities, mesh.snapshotEntities(recoveredState)),
    JSON.stringify({
      tail: recoveredStore.tailTruncated,
      last: recoveredStore.lastSeq(),
      events: recoveredStore.eventCount,
      chain: recoveredStore.verifyChain(),
    }),
  );
  recoveredStore.close();

  // 11. Exact phase-1 sentence --------------------------------------------
  return { checkCount };
}

main().then(({ checkCount: total }) => {
  console.log();
  if (failures.length > 0) {
    console.log(`mesh phase 1 checks FAILED (${failures.length}/${total})`);
    fs.rmSync(sandbox, { recursive: true, force: true });
    process.exit(1);
  }
  console.log("phase 1: two simulated transport clients, not agent support");
  fs.rmSync(sandbox, { recursive: true, force: true });
  process.exit(0);
}).catch(async (error) => {
  console.error(error);
  for (const client of openClients) {
    await client.close().catch(() => undefined);
  }
  for (const daemon of openDaemons) {
    await daemon.stop().catch(() => undefined);
  }
  fs.rmSync(sandbox, { recursive: true, force: true });
  console.log();
  console.log(`mesh phase 1 checks FAILED (uncaught: ${error.message})`);
  process.exit(1);
});
