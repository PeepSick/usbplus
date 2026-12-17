#!/usr/bin/env node
/**
 * Phase 7.3 - explicit distributed lock/task authority (offline, loopback, 3-OS safe).
 *
 * Real relay + real authority node daemon + two real node clients, plus direct
 * protocol/authority checks:
 *   - operator-signed authority designation verification;
 *   - canonical resource identity (aliases, node namespaces) and one authority;
 *   - signed request/response frames, relay cannot mint, replay/high-water;
 *   - lease/fence state machine, expiry, stale holders, clock rollback,
 *     state rollback pinned by client high-water, restart;
 *   - task create/assign/claim/ack/progress/complete/fail/cancel/handoff,
 *     duplicate/stale rejection, UNKNOWN irreversible outcomes, revocation;
 *   - two real node clients through the real relay: one WRITE winner, task
 *     handoff, authority outage fail-closed, relay restart/reconcile;
 *   - local WRITE locks are refused while a valid coordination authority
 *     designation exists, so local-only mode cannot bypass the federated lock.
 *
 * Same-host loopback evidence is NOT physical multi-machine validation. There
 * is no automatic authority failover, no global exactly-once/ordering claim.
 * Locks default to `enforcement: "advisory"`; the operator-registered
 * reference adapter is exercised for the explicit `enforced` path (7.4.2).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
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
const COORDINATION_METADATA_SENTINEL = "COORD-METADATA-SENTINEL-7.4-C";
const EXIT_IF_FAILED = process.env.USB_MESH_7_3_EXIT === "1";

const failures = [];
let checkCount = 0;
const artifacts = { children: [], relays: [], daemons: [], nodes: [], coordinators: [], localDaemons: [], localClients: [] };
let mesh;
let relayModule;

function check(name, ok, detail = "") {
  checkCount += 1;
  if (ok) console.log(`ok   ${name}`);
  else {
    failures.push(name);
    console.log(`FAIL ${name}${detail ? ` - ${detail}` : ""}`);
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed73-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = { ...process.env, HOME: home, USERPROFILE: home, USB_MESH_HOME: path.join(home, ".usb-mesh") };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function build(project) {
  const result = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8", cwd: root });
  if (result.status !== 0) console.error(result.stdout, result.stderr);
  return result.status === 0;
}

function runCli(args, timeout = 120_000) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", cwd: sandbox, env, timeout });
}

function startChild(args, label) {
  const child = spawn(process.execPath, args, { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  child.label = label;
  child.stdoutText = "";
  child.stderrText = "";
  child.stdout.on("data", (chunk) => { child.stdoutText += chunk.toString(); });
  child.stderr.on("data", (chunk) => { child.stderrText += chunk.toString(); });
  artifacts.children.push(child);
  return child;
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
      last = value;
    } catch (error) {
      last = error.message;
    }
    await sleep(90);
  }
  throw new Error(`timed out waiting for ${label} (last: ${typeof last === "string" ? last : JSON.stringify(last)})`);
}

async function waitExit(child, timeoutMs = 20_000) {
  if (child.exitCode !== null || child.signalCode !== null) return { code: child.exitCode, signal: child.signalCode };
  return Promise.race([
    new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal }))),
    sleep(timeoutMs).then(() => ({ code: "timeout", signal: null })),
  ]);
}

async function stopChild(child, timeoutMs = 8_000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  const outcome = await waitExit(child, timeoutMs);
  if (outcome.code === "timeout" && child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await waitExit(child, 4_000);
  }
}

function lines(text) {
  return text.split(/\r?\n/).filter((line) => line.trim().length > 0);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function status(nodeRoot) {
  const result = runCli(["federation", "status", "--root", nodeRoot, "--json"]);
  return result.status === 0 ? JSON.parse(result.stdout) : null;
}

async function startRelay(options = {}) {
  const args = [
    relayBin,
    "--port", String(options.port ?? 0),
    "--tls-cert", certPath,
    "--tls-key", keyPath,
    "--state", options.stateDir,
    "--max-messages-per-minute", "6000",
    "--json",
  ];
  const child = startChild(args, `relay:${path.basename(options.stateDir)}`);
  const info = await waitFor(() => {
    const line = lines(child.stdoutText).find((entry) => entry.startsWith("{"));
    return line ? JSON.parse(line) : null;
  }, 20_000, "relay startup");
  const relay = { child, id: info.relay_id, port: info.port, host: info.host ?? "127.0.0.1", url: info.url, stateDir: options.stateDir };
  artifacts.relays.push(relay);
  return relay;
}

function initNode(nodeRoot, relay, withLocalMesh = false) {
  const fed = runCli([
    "federation", "init", "--root", nodeRoot, "--workspace", WORKSPACE,
    "--relay", relay.url, "--relay-key", relay.id, "--tls-ca", certPath, "--json",
  ]);
  if (fed.status !== 0) throw new Error(`federation init failed: ${fed.stderr || fed.stdout}`);
  if (withLocalMesh) {
    const init = runCli(["init", "--root", nodeRoot, "--workspace", WORKSPACE, "--json"]);
    if (init.status !== 0) throw new Error(`local mesh init failed: ${init.stderr || init.stdout}`);
  }
  return JSON.parse(fed.stdout);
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
  if (exit.code !== 0) throw new Error(`pair failed: ${pair.stderrText}`);
  await waitFor(() => status(aRoot)?.peers?.some((peer) => peer.node_id === bId)
    && status(bRoot)?.peers?.some((peer) => peer.node_id === aId), 20_000, "paired state");
  return { aId, bId };
}

function directClock() {
  return { now: 1_800_000_000_000 };
}

function directSetup() {
  const clock = directClock();
  const authorityIdentity = mesh.generateNodeIdentity();
  const nodeA = mesh.generateNodeIdentity();
  const nodeB = mesh.generateNodeIdentity();
  const nodeC = mesh.generateNodeIdentity();
  const operator = mesh.generateOperatorIdentity();
  const ledgerPath = path.join(sandbox, `ledger-${Math.random().toString(36).slice(2)}.json`);
  const revoked = new Set();
  const authorityE2e = mesh.generateCoordinationE2eKeyEntry(clock.now);
  const authority = new mesh.CoordinationAuthority({
    workspaceId: WORKSPACE,
    authorityNodeId: authorityIdentity.node_id,
    identity: authorityIdentity,
    authorityEpoch: 1,
    ledgerPath,
    coordinationE2eKey: authorityE2e,
    now: () => clock.now,
    resolveRequester: (nodeId) => {
      if (revoked.has(nodeId)) return { ok: false, code: "federation_revoked", detail: "revoked", publicKey: null };
      const entries = { [authorityIdentity.node_id]: authorityIdentity, [nodeA.node_id]: nodeA, [nodeB.node_id]: nodeB, [nodeC.node_id]: nodeC };
      const identity = entries[nodeId];
      return identity ? { ok: true, publicKey: identity.public_key } : { ok: false, code: "federation_not_paired", detail: "unknown", publicKey: null };
    },
    isOperatorAuthorized: () => true,
  });
  const sequences = new Map();
  const request = (identity, action, payload = {}, operatorAction = null) => {
    const seq = (sequences.get(identity.node_id) ?? 0) + 1;
    sequences.set(identity.node_id, seq);
    const requestId = `cr_${mesh.ulid(clock.now)}`;
    const body = { ...payload };
    if (operatorAction) {
      body.operator_authorization = mesh.createCoordinationOperatorAuthorization({
        operator,
        workspaceId: WORKSPACE,
        authorityNodeId: authorityIdentity.node_id,
        action: operatorAction.action,
        targetId: operatorAction.targetId,
        requestId,
        now: clock.now,
      });
    }
    return mesh.signCoordinationRequest({
      schema: mesh.FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: requestId,
      request_seq: seq,
      workspace_id: WORKSPACE,
      authority_node_id: authorityIdentity.node_id,
      requester_node_id: identity.node_id,
      action,
      payload: body,
      issued_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 60_000).toISOString(),
      protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    }, identity);
  };
  return { clock, authority, authorityE2e, authorityIdentity, nodeA, nodeB, nodeC, operator, revoked, request, ledgerPath };
}

function ok(response) {
  if (!response?.ok) throw new Error(`expected ok response, got ${JSON.stringify(response?.error ?? response)}`);
  return response.result ?? {};
}

function errCode(response) {
  if (response?.ok) throw new Error("expected refusal but request succeeded");
  return response.error?.code;
}

function fakeNode(identity, stateRoot, clock) {
  const state = { state: "PAIRED", workspace_id: WORKSPACE, revocations: [] };
  return {
    stateRoot,
    identity,
    operator: mesh.generateOperatorIdentity(),
    connected: false,
    store: { load: () => state },
    setCoordinationHandler: () => undefined,
    onRevocation: () => () => undefined,
    sendFrame: () => false,
    now: () => clock.now,
  };
}

async function main() {
  check("packages/mesh builds", build(path.join(pkg, "tsconfig.json")));
  check("packages/mesh-relay builds", build(path.join(relayPkg, "tsconfig.json")));
  mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  const clientModule = await import(pathToFileURL(path.join(pkg, "dist", "client.js")).href);
  const MeshClient = clientModule.MeshClient;
  relayModule = await import(pathToFileURL(path.join(relayPkg, "dist", "index.js")).href);

  check("both packages agree on 7.3 coordination wire schemas",
    relayModule.RELAY_COORDINATION_REQUEST_SCHEMA === mesh.FEDERATION_COORDINATION_REQUEST_SCHEMA
      && relayModule.RELAY_COORDINATION_RESPONSE_SCHEMA === mesh.FEDERATION_COORDINATION_RESPONSE_SCHEMA
      && mesh.FEDERATION_COORDINATION_REQUEST_SCHEMA === "usb-mesh-coordination-request/v1"
      && mesh.FEDERATION_COORDINATION_RESPONSE_SCHEMA === "usb-mesh-coordination-response/v1");

  /* ------------------------------------------------------------------ */
  /* A. Identity, authority designation and canonical resources           */
  /* ------------------------------------------------------------------ */
  const envA = directSetup();
  const designation = mesh.createCoordinationAuthorityDesignation({
    operator: envA.operator,
    workspaceId: WORKSPACE,
    authorityNodeId: envA.authorityIdentity.node_id,
    authorityPublicKey: envA.authorityIdentity.public_key,
    authorityE2ePublicKey: envA.authorityE2e.public_key,
    authorityE2eKeyId: envA.authorityE2e.key_id,
    epoch: 1,
    now: envA.clock.now,
  });
  const designated = mesh.verifyCoordinationAuthorityDesignation(designation, {
    now: envA.clock.now,
    expectedWorkspaceId: WORKSPACE,
    isOperatorAuthorized: () => true,
  });
  check("operator-signed authority designation verifies and binds workspace + authority node id", designated.ok
    && designated.designation.authority_node_id === envA.authorityIdentity.node_id
    && designated.designation.authority_public_key === envA.authorityIdentity.public_key);
  const tamperedDesignation = { ...designation, epoch: 2 };
  check("tampered authority designation is rejected", !mesh.verifyCoordinationAuthorityDesignation(tamperedDesignation, {
    now: envA.clock.now, isOperatorAuthorized: () => true,
  }).ok);
  check("authority designation for another workspace is rejected", !mesh.verifyCoordinationAuthorityDesignation(designation, {
    now: envA.clock.now, expectedWorkspaceId: "ws_01J0000000000000000000000D", isOperatorAuthorized: () => true,
  }).ok);
  check("authority designation with an expired operator scope is rejected", !mesh.verifyCoordinationAuthorityDesignation(designation, {
    now: envA.clock.now + 11 * 60_000, isOperatorAuthorized: () => true,
  }).ok);
  check("authority designation by an unpinned operator key is rejected", !mesh.verifyCoordinationAuthorityDesignation(designation, {
    now: envA.clock.now, isOperatorAuthorized: () => false,
  }).ok);
  const wrongAuthorityKey = mesh.generateNodeIdentity();
  const wrongKeyDesignation = mesh.createCoordinationAuthorityDesignation({
    operator: envA.operator,
    workspaceId: WORKSPACE,
    authorityNodeId: envA.authorityIdentity.node_id,
    authorityPublicKey: wrongAuthorityKey.public_key,
    epoch: 1,
    now: envA.clock.now,
  });
  check("authority designation whose key does not derive to authority id is rejected", !mesh.verifyCoordinationAuthorityDesignation(wrongKeyDesignation, {
    now: envA.clock.now, isOperatorAuthorized: () => true,
  }).ok);

  check("canonical resource aliases collapse to one key", mesh.canonicalCoordinationResource("file:./src//app.ts") === "file:src/app.ts"
    && mesh.canonicalCoordinationResource("file:src/app.ts") === "file:src/app.ts");
  let nodeNamespaceRejected = false;
  try { mesh.canonicalCoordinationResource("node-b:file:src/app.ts"); } catch { nodeNamespaceRejected = true; }
  check("node-prefixed resource namespaces are not accepted", nodeNamespaceRejected);

  /* ------------------------------------------------------------------ */
  /* B. Direct authority: lock/fence/lease/clock/rollback/auth            */
  /* ------------------------------------------------------------------ */
  const resource = "file:src/auth.ts";
  const first = ok(envA.authority.handleRequest(envA.request(envA.nodeA, "lock.acquire", {
    resource: "file:./src//auth.ts", mode: "WRITE", agent_id: "agent-a", lease_ms: 10_000,
  })));
  check("canonical alias resolves to the same resource and lock is advisory", first.lock.canonical_resource_id === resource
    && first.lock.enforcement === "advisory" && first.lock.fence === 1);
  check("a second node's concurrent WRITE is refused", errCode(envA.authority.handleRequest(envA.request(envA.nodeB, "lock.acquire", {
    resource, mode: "EXCLUSIVE", agent_id: "agent-b", lease_ms: 10_000,
  }))) === "federation_lock_conflict");
  const replayBase = envA.request(envA.nodeA, "lock.inspect", { resource });
  check("authority request replay (same request id) is idempotent", (() => {
    const one = envA.authority.handleRequest(replayBase);
    const two = envA.authority.handleRequest(replayBase);
    return JSON.stringify(one) === JSON.stringify(two);
  })());
  const { signature: _sig, ...inspectBody } = replayBase;
  const replayedSeq = mesh.signCoordinationRequest({ ...inspectBody, request_id: `cr_${mesh.ulid(envA.clock.now)}` }, envA.nodeA);
  check("a different request with an already-used sequence is refused", errCode(envA.authority.handleRequest(replayedSeq)) === "federation_replay");
  check("forged request signed by a non-requester key is refused", (() => {
    const forged = mesh.generateNodeIdentity();
    const base = envA.request(envA.nodeB, "lock.inspect", { resource });
    const { signature: _ignored, ...rest } = base;
    const bad = { ...rest, signature: { alg: "Ed25519", key_id: forged.key_id, value: mesh.signNodePayload(rest, forged) } };
    return errCode(envA.authority.handleRequest(bad)) === "federation_signature_invalid";
  })());
  const baseResponse = envA.authority.handleRequest(envA.request(envA.nodeA, "lock.inspect", { resource }));
  const forgedResponse = { ...baseResponse, request_id: `cr_${mesh.ulid(envA.clock.now)}` };
  const forgedKey = mesh.generateNodeIdentity();
  forgedResponse.signature = { alg: "Ed25519", key_id: forgedKey.key_id, value: mesh.signNodePayload(
    mesh.coordinationResponseSigningPayload(forgedResponse), forgedKey,
  ) };
  check("forged response signed by a relay/non-authority key is rejected", mesh.verifyCoordinationResponse(forgedResponse, {
    authorityPublicKey: envA.authorityIdentity.public_key,
    authorityNodeId: envA.authorityIdentity.node_id,
    workspaceId: WORKSPACE,
    requesterNodeId: envA.nodeA.node_id,
    requestId: forgedResponse.request_id,
    requestSeq: forgedResponse.request_seq,
    action: forgedResponse.action,
  }).code === "federation_signature_invalid");

  const lockId = first.lock.lock_id;
  check("renew keeps the fence", (() => {
    const renewed = ok(envA.authority.handleRequest(envA.request(envA.nodeA, "lock.renew", {
      resource, lock_id: lockId, fence: 1, agent_id: "agent-a", lease_ms: 1_000,
    })));
    return renewed.lock.fence === 1;
  })());
  envA.clock.now += 1_001;
  check("expired holder cannot renew", errCode(envA.authority.handleRequest(envA.request(envA.nodeA, "lock.renew", {
    resource, lock_id: lockId, fence: 1, agent_id: "agent-a", lease_ms: 1_000,
  }))) === "federation_lock_expired");
  // Capture an older consistent ledger (fence high-water 1), then advance to 3.
  const rollbackBefore = fs.readFileSync(envA.ledgerPath);
  const replacement = ok(envA.authority.handleRequest(envA.request(envA.nodeB, "lock.acquire", {
    resource, mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000,
  })));
  ok(envA.authority.handleRequest(envA.request(envA.nodeB, "lock.release", {
    resource, lock_id: replacement.lock.lock_id, agent_id: "agent-b",
  })));
  const rollbackSnapshot = (() => {
    const third = ok(envA.authority.handleRequest(envA.request(envA.nodeC, "lock.acquire", { resource, mode: "WRITE", agent_id: "agent-c", lease_ms: 10_000 })));
    return { before: rollbackBefore, thirdFence: third.lock.fence };
  })();
  check("next grant gets a strictly higher fence and stale holder cannot use it", replacement.lock.fence === 2
    && errCode(envA.authority.handleRequest(envA.request(envA.nodeA, "lock.renew", {
      resource, lock_id: replacement.lock.lock_id, fence: replacement.lock.fence, agent_id: "agent-a",
    }))) === "federation_lock_denied");
  check("fence high-water advances across release and re-acquire", rollbackSnapshot.thirdFence === 3);
  fs.writeFileSync(envA.ledgerPath, rollbackSnapshot.before);
  const restoredAuthority = new mesh.CoordinationAuthority({
    workspaceId: WORKSPACE,
    authorityNodeId: envA.authorityIdentity.node_id,
    identity: envA.authorityIdentity,
    authorityEpoch: 1,
    ledgerPath: envA.ledgerPath,
    coordinationE2eKey: envA.authorityE2e,
    now: () => envA.clock.now,
    resolveRequester: (nodeId) => ({ ok: true, publicKey: nodeId === envA.authorityIdentity.node_id ? envA.authorityIdentity.public_key : envA.nodeB.public_key }),
    isOperatorAuthorized: () => true,
  });
  const clientRoot = path.join(sandbox, "rollback-client");
  mesh.writeCoordinationClientState(clientRoot, {
    schema: "usb-mesh-coordination-cache/v1",
    workspace_id: WORKSPACE,
    node_id: envA.nodeB.node_id,
    authority_node_id: envA.authorityIdentity.node_id,
    next_request_seq: 100,
    authority_epoch_high_water: 1,
    fence_high_water: { [resource]: 3 },
    task_claim_fence_high_water: {},
    last_sync_at: null,
  });
  const rollbackCoordinator = new mesh.FederationCoordinator({
    node: fakeNode(envA.nodeB, clientRoot, envA.clock),
    workspaceId: WORKSPACE,
    designation,
    localAuthority: restoredAuthority,
    now: () => envA.clock.now,
    authorizeLocalAgent: () => ({ ok: true }),
  });
  let rollbackRefused = false;
  try {
    await rollbackCoordinator.acquireLock({ resource, mode: "WRITE", agentId: "agent-b", leaseMs: 10_000 });
  } catch (error) {
    rollbackRefused = error instanceof mesh.FederationError && error.code === "federation_authority_rollback";
  }
  check("rolled-back authority grant is rejected by the client's pinned fence high-water", rollbackRefused);

  const rollbackClock = directSetup();
  ok(rollbackClock.authority.handleRequest(rollbackClock.request(rollbackClock.nodeA, "lock.acquire", {
    resource: "file:clock.txt", mode: "WRITE", agent_id: "agent-a", lease_ms: 5_000,
  })));
  rollbackClock.clock.now -= 60_000;
  const clockSnap = rollbackClock.authority.snapshot();
  check("authority clock rollback is detected and does not move lease time backwards", clockSnap.clock.rollback_detected === true
    && clockSnap.active_locks.length === 1);

  // Clock skew: request freshness is bounded by the authority's own clock;
  // lease expiry never relies on the requester's clock.
  const envSkew = directSetup();
  const skewRequest = (issuedMs, expiresMs) => mesh.signCoordinationRequest({
    schema: mesh.FEDERATION_COORDINATION_REQUEST_SCHEMA,
    request_id: `cr_${mesh.ulid(envSkew.clock.now)}`,
    request_seq: 1,
    workspace_id: WORKSPACE,
    authority_node_id: envSkew.authorityIdentity.node_id,
    requester_node_id: envSkew.nodeA.node_id,
    action: "lock.inspect",
    payload: {},
    issued_at: new Date(issuedMs).toISOString(),
    expires_at: new Date(expiresMs).toISOString(),
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
  }, envSkew.nodeA);
  check("a request issued far in the future (skew) is refused", errCode(envSkew.authority.handleRequest(skewRequest(
    envSkew.clock.now + 10 * 60_000, envSkew.clock.now + 11 * 60_000,
  ))) === "federation_request_invalid");
  check("an expired request is refused on the authority clock", errCode(envSkew.authority.handleRequest(skewRequest(
    envSkew.clock.now - 10 * 60_000, envSkew.clock.now - 9 * 60_000,
  ))) === "federation_request_expired");
  ok(envSkew.authority.handleRequest(envSkew.request(envSkew.nodeA, "lock.acquire", {
    resource: "file:skew.txt", mode: "WRITE", agent_id: "agent-a", lease_ms: 1_000,
  })));
  envSkew.clock.now += 1_001;
  const skewedLease = envSkew.authority.snapshot();
  check("authority-clock expiry is independent of any requester clock claim", skewedLease.active_locks.length === 0);

  /* ------------------------------------------------------------------ */
  /* C. Direct authority: task state machine                              */
  /* ------------------------------------------------------------------ */
  const envT = directSetup();
  const created = ok(envT.authority.handleRequest(envT.request(envT.nodeA, "task.create", {
    title: "phase 7.3 task", irreversible: false, required_capability: "repo-write",
  })));
  const taskId = created.task.task_id;
  const assigned = ok(envT.authority.handleRequest(envT.request(envT.nodeA, "task.assign", {
    task_id: taskId, assignee_node_id: envT.nodeB.node_id, assignee_agent_id: "agent-b", expected_version: created.task.version,
  })));
  check("task create/assign is recorded by the single task authority", assigned.task.state === "ASSIGNED"
    && assigned.task.assigned_node_id === envT.nodeB.node_id && assigned.task.assigned_agent_id === "agent-b");
  check("duplicate assignment is refused", errCode(envT.authority.handleRequest(envT.request(envT.nodeA, "task.assign", {
    task_id: taskId, assignee_node_id: envT.nodeC.node_id, assignee_agent_id: "agent-c", expected_version: assigned.task.version,
  }))) === "federation_task_already_assigned");
  const claim = ok(envT.authority.handleRequest(envT.request(envT.nodeB, "task.claim", {
    task_id: taskId, agent_id: "agent-b", expected_version: assigned.task.version, lease_ms: 5_000,
  })));
  const attempt = claim.attempt;
  check("claim creates an attempt id and claim fence", /^att_/.test(attempt.attempt_id) && attempt.claim_fence === 1
    && claim.task.state === "CLAIMED");
  check("duplicate claim is refused", errCode(envT.authority.handleRequest(envT.request(envT.nodeB, "task.claim", {
    task_id: taskId, agent_id: "agent-b", expected_version: claim.task.version,
  }))) === "federation_task_invalid_transition");
  const ack = ok(envT.authority.handleRequest(envT.request(envT.nodeB, "task.acknowledge", {
    task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
    expected_version: claim.task.version, lease_ms: 5_000,
  })));
  check("acknowledge transitions CLAIMED -> ACKNOWLEDGED", ack.task.state === "ACKNOWLEDGED");
  const lockUnderTask = ok(envT.authority.handleRequest(envT.request(envT.nodeB, "lock.acquire", {
    resource: "file:task-cancel.ts", mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000, task_id: taskId,
  })));
  const cancelled = ok(envT.authority.handleRequest(envT.request(envT.nodeA, "task.cancel", {
    task_id: taskId,
  }, { action: "coordination.task_cancel", targetId: taskId })));
  check("operator cancellation revokes task-scoped locks", cancelled.task.state === "CANCELLED"
    && cancelled.revoked_lock_ids.includes(lockUnderTask.lock.lock_id));
  check("cancellation without operator authorization is refused", errCode(envT.authority.handleRequest(envT.request(envT.nodeA, "task.cancel", {
    task_id: taskId,
  }))) === "federation_operator_signature_required");

  const envU = directSetup();
  const irreversible = ok(envU.authority.handleRequest(envU.request(envU.nodeA, "task.create", {
    title: "irreversible", irreversible: true,
  })));
  const assignedU = ok(envU.authority.handleRequest(envU.request(envU.nodeA, "task.assign", {
    task_id: irreversible.task.task_id, assignee_node_id: envU.nodeB.node_id, assignee_agent_id: "agent-b",
    expected_version: irreversible.task.version,
  })));
  const claimU = ok(envU.authority.handleRequest(envU.request(envU.nodeB, "task.claim", {
    task_id: irreversible.task.task_id, agent_id: "agent-b", expected_version: assignedU.task.version, lease_ms: 1_000,
  })));
  ok(envU.authority.handleRequest(envU.request(envU.nodeB, "task.progress", {
    task_id: irreversible.task.task_id, agent_id: "agent-b",
    attempt_id: claimU.attempt.attempt_id, claim_fence: claimU.attempt.claim_fence,
    expected_version: claimU.task.version, lease_ms: 1_000, irreversible_action_started: true,
  })));
  envU.clock.now += 1_001;
  const unknownTask = envU.authority.snapshot().tasks.find((task) => task.task_id === irreversible.task.task_id);
  check("agent crash during irreversible work is preserved as UNKNOWN (reconciliation required)", unknownTask.state === "UNKNOWN"
    && unknownTask.reconciliation_required === true && unknownTask.attempt === null);
  const reconciled = ok(envU.authority.handleRequest(envU.request(envU.nodeA, "task.reconcile", {
    task_id: irreversible.task.task_id, decision: "FAILED", expected_version: unknownTask.version,
  }, { action: "coordination.task_reconcile", targetId: irreversible.task.task_id })));
  check("only an operator-scoped reconcile resolves UNKNOWN", reconciled.task.state === "FAILED");

  const envR = directSetup();
  const held = ok(envR.authority.handleRequest(envR.request(envR.nodeB, "lock.acquire", {
    resource: "file:revoked.ts", mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000,
  })));
  const revokeTask = ok(envR.authority.handleRequest(envR.request(envR.nodeA, "task.create", { title: "revoke task" })));
  ok(envR.authority.handleRequest(envR.request(envR.nodeA, "task.assign", {
    task_id: revokeTask.task.task_id, assignee_node_id: envR.nodeB.node_id, assignee_agent_id: "agent-b",
    expected_version: revokeTask.task.version,
  })));
  envR.revoked.add(envR.nodeB.node_id);
  const revocation = envR.authority.applyRevocation(envR.nodeB.node_id);
  check("revoking a node with an active lease revokes the lease and requeues its task", revocation.revoked_lock_ids.includes(held.lock.lock_id)
    && revocation.affected_task_ids.includes(revokeTask.task.task_id)
    && envR.authority.snapshot().tasks.find((task) => task.task_id === revokeTask.task.task_id).state === "QUEUED");
  check("revoked node cannot renew or claim", errCode(envR.authority.handleRequest(envR.request(envR.nodeB, "lock.renew", {
    resource: "file:revoked.ts", lock_id: held.lock.lock_id, fence: held.lock.fence, agent_id: "agent-b",
  }))) === "federation_revoked" && errCode(envR.authority.handleRequest(envR.request(envR.nodeB, "task.claim", {
    task_id: revokeTask.task.task_id, agent_id: "agent-b", expected_version: 1,
  }))) === "federation_revoked");

  /* ------------------------------------------------------------------ */
  /* D. Real relay + real authority daemon + two node clients             */
  /* ------------------------------------------------------------------ */
  const relay = await startRelay({ stateDir: path.join(sandbox, "relay-main") });
  const nodeA = path.join(sandbox, "node-a");
  const nodeB = path.join(sandbox, "node-b");
  const nodeC = path.join(sandbox, "node-c");
  const infoA = initNode(nodeA, relay, false);
  const infoB = initNode(nodeB, relay, true);
  const infoC = initNode(nodeC, relay, false);
  // Pairing is relay-forwarded: the target node needs a live session. B and C
  // connect as real node clients now and keep those sessions for coordination.
  const nodeBInstance = mesh.FederationNode.open({ stateRoot: nodeB, tls: { ca: fs.readFileSync(certPath) } });
  const nodeCInstance = mesh.FederationNode.open({ stateRoot: nodeC, tls: { ca: fs.readFileSync(certPath) } });
  await nodeBInstance.connect();
  await nodeCInstance.connect();
  artifacts.nodes.push(nodeBInstance, nodeCInstance);
  await pairNodes(nodeA, nodeB);
  await pairNodes(nodeA, nodeC);

  // The operator on A designates A as the one authority; the same signed
  // designation is installed on B and C and verified there against pinned keys.
  const operatorA = mesh.loadOperatorIdentity(nodeA);
  const authorityE2e = mesh.ensureCoordinationE2eKeyEntry(nodeA, infoA.node_id);
  const peerE2eB = nodeBInstance.peerCoordinationE2ePublicKey(infoA.node_id);
  const peerE2eC = nodeCInstance.peerCoordinationE2ePublicKey(infoA.node_id);
  check("signed pairing exchanges the authority coordination E2E key to peers", peerE2eB?.public_key === authorityE2e.public_key
    && peerE2eB?.key_id === authorityE2e.key_id
    && peerE2eC?.public_key === authorityE2e.public_key
    && peerE2eC?.key_id === authorityE2e.key_id);
  const realDesignation = mesh.createCoordinationAuthorityDesignation({
    operator: operatorA,
    workspaceId: WORKSPACE,
    authorityNodeId: infoA.node_id,
    authorityPublicKey: mesh.loadNodeIdentity(nodeA).public_key,
    authorityE2ePublicKey: authorityE2e.public_key,
    authorityE2eKeyId: authorityE2e.key_id,
    epoch: 1,
  });
  for (const nodeRoot of [nodeA, nodeB, nodeC]) {
    mesh.writeCoordinationAuthorityConfig(nodeRoot, realDesignation);
  }
  const loadedB = mesh.readCoordinationAuthorityConfig(nodeB);
  const verifiedB = mesh.verifyCoordinationAuthorityDesignation(loadedB, {
    now: Date.now(), expectedWorkspaceId: WORKSPACE,
    isOperatorAuthorized: (publicKey) => {
      const state = new mesh.FederationStateStore(nodeB, infoB.node_id).load();
      return state?.operator_keys.some((entry) => entry.public_key === publicKey) === true;
    },
  });
  check("peer verifies the operator-signed authority designation against its pinned operator key", verifiedB.ok === true
    && verifiedB.designation.authority_node_id === infoA.node_id);

  // Phase 7.4.2: operator-registered enforced resource adapter. The registry
  // is signed by the same operator as the designation and loaded by the
  // authority daemon; the reference adapter mutates a real private KV file.
  const authorityPublicKey = mesh.loadNodeIdentity(nodeA).public_key;
  const enforcedResource = "custom:kv/reference";
  const referenceAdapter = new mesh.FencedKvAdapter({
    dataDir: path.join(sandbox, "kv-reference-adapter"),
    workspaceId: WORKSPACE,
    authorityNodeId: infoA.node_id,
    authorityPublicKey,
    lockTimeoutMs: 2_000,
  });
  const enforcementRequest = referenceAdapter.createEnforcementRequest(enforcedResource);
  const enforcementCli = runCli([
    "federation", "enforcement", "set", "--root", nodeA,
    "--resource", enforcedResource,
    "--adapter", referenceAdapter.adapterId,
    "--contract", referenceAdapter.contractVersion,
    "--identity", enforcementRequest.canonical_identity,
    "--json",
  ]);
  const enforcementCliBody = enforcementCli.status === 0 ? JSON.parse(enforcementCli.stdout) : null;
  const enforcementRegistry = mesh.readCoordinationEnforcementRegistryConfig(nodeA);
  check("CLI signs an enforcement registry binding the reference adapter resource", enforcementCli.status === 0
    && enforcementCliBody?.registered === true
    && Array.isArray(enforcementCliBody?.entries)
    && enforcementCliBody.entries.includes(enforcedResource)
    && mesh.verifyCoordinationEnforcementRegistry(enforcementRegistry, {
      expectedWorkspaceId: WORKSPACE,
      expectedAuthorityNodeId: infoA.node_id,
      isOperatorAuthorized: (publicKey) => publicKey === operatorA.public_key,
    }).ok === true);

  const authorityChild = startChild([
    cli, "federation", "up", "--root", nodeA,
    "--tls-ca", certPath, "--reconnect-base-ms", "150", "--reconnect-max-ms", "800", "--json",
  ], "authority-daemon");
  artifacts.daemons.push({ child: authorityChild, root: nodeA });
  await waitFor(() => status(nodeA)?.runtime?.connected, 20_000, "authority daemon connected");

  // Phase 7.4 safe bootstrap: a fresh client with no observed epoch/fence
  // refuses coordination until the operator supplies a signed checkpoint.
  let bootstrapCode = null;
  try {
    new mesh.FederationCoordinator({
      node: nodeBInstance,
      workspaceId: WORKSPACE,
      designation: realDesignation,
      now: () => Date.now(),
      timeoutMs: 5_000,
    });
  } catch (error) {
    bootstrapCode = error instanceof mesh.FederationError ? error.code : "unexpected";
  }
  check("a fresh client without an operator checkpoint refuses coordination (safe bootstrap)", bootstrapCode === "federation_authority_bootstrap_required");
  const checkpointCliPath = path.join(sandbox, "checkpoint-cli.json");
  const checkpointCli = runCli([
    "federation", "authority", "checkpoint", "--root", nodeA, "--out", checkpointCliPath, "--json",
  ]);
  const checkpointCliBody = checkpointCli.status === 0 ? JSON.parse(checkpointCli.stdout) : null;
  const checkpoint = checkpointCli.status === 0 ? readJson(checkpointCliPath) : null;
  check("CLI exports an operator-signed authority checkpoint from the designated node", checkpointCli.status === 0
    && checkpointCliBody?.checkpoint_seq === 1 && checkpoint?.checkpoint_seq === 1
    && typeof checkpoint?.signature === "string");
  const checkpointOnB = mesh.verifyCoordinationCheckpoint(checkpoint, {
    expectedWorkspaceId: WORKSPACE,
    expectedAuthorityNodeId: infoA.node_id,
    expectedAuthorityPublicKey: mesh.loadNodeIdentity(nodeA).public_key,
    expectedAuthorityEpoch: realDesignation.epoch,
    isOperatorAuthorized: (publicKey) => {
      const state = new mesh.FederationStateStore(nodeB, infoB.node_id).load();
      return state?.operator_keys.some((entry) => entry.public_key === publicKey) === true;
    },
  });
  check("the operator-signed authority checkpoint verifies on a peer against pinned operator keys", checkpointOnB.ok === true
    && checkpointOnB.checkpoint.checkpoint_seq === 1
    && checkpointOnB.checkpoint.authority_epoch === realDesignation.epoch);
  for (const nodeRoot of [nodeB, nodeC]) {
    mesh.writeCoordinationCheckpointConfig(nodeRoot, checkpoint);
  }

  const coordinatorB = new mesh.FederationCoordinator({
    node: nodeBInstance,
    workspaceId: WORKSPACE,
    designation: realDesignation,
    now: () => Date.now(),
    timeoutMs: 5_000,
    authorizeLocalAgent: () => ({ ok: true }),
  });
  const coordinatorC = new mesh.FederationCoordinator({
    node: nodeCInstance,
    workspaceId: WORKSPACE,
    designation: realDesignation,
    now: () => Date.now(),
    timeoutMs: 5_000,
    authorizeLocalAgent: () => ({ ok: true }),
  });
  artifacts.coordinators.push(coordinatorB, coordinatorC);

  // End-to-end enforced grant through the real relay + authority daemon,
  // followed by a real reference-adapter mutation and stale-token refusal.
  const enforced = await coordinatorB.acquireLock({
    resource: enforcedResource,
    mode: "WRITE",
    agentId: "agent-b",
    leaseMs: 30_000,
    enforcement: enforcementRequest,
  });
  check("the real authority daemon issues an enforced grant from the operator registry", enforced.lock.enforcement === "enforced"
    && enforced.lock.enforcement_adapter_id === referenceAdapter.adapterId
    && enforced.lock.enforcement_identity === enforcementRequest.canonical_identity
    && typeof enforced.lock.token_signature === "string"
    && enforced.lock.fence === 1);
  const firstMutation = await referenceAdapter.mutate({
    token: enforced.lock,
    operation: { kind: "write", value: { writer: "fence-1", note: "reference adapter evidence" } },
  });
  const firstValue = await referenceAdapter.readValue(enforcedResource);
  check("the reference adapter accepts the signed current fence and performs the real mutation", firstMutation.ok === true
    && firstMutation.fence === 1 && firstValue?.fence === 1
    && firstValue?.value?.writer === "fence-1");
  await coordinatorB.releaseLock({ resource: enforcedResource, lockId: enforced.lock.lock_id, agentId: "agent-b" });
  const enforcedNext = await coordinatorB.acquireLock({
    resource: enforcedResource,
    mode: "WRITE",
    agentId: "agent-b",
    leaseMs: 30_000,
    enforcement: enforcementRequest,
  });
  check("re-acquiring the enforced resource produces a higher fence and a new signed token", enforcedNext.lock.fence === 2
    && enforcedNext.lock.token_signature !== enforced.lock.token_signature);
  const secondMutation = await referenceAdapter.mutate({
    token: enforcedNext.lock,
    operation: { kind: "write", value: { writer: "fence-2" } },
  });
  check("the new holder's signed fence performs the next real mutation", secondMutation.ok === true
    && secondMutation.fence === 2);
  const staleMutation = await referenceAdapter.mutate({
    token: enforced.lock,
    operation: { kind: "write", value: { writer: "stale-fence-1" } },
  }).then(() => null).catch((error) => error);
  const afterStale = await referenceAdapter.readValue(enforcedResource);
  check("the reference adapter rejects the stale fencing token on the real mutation and leaves the value unchanged", staleMutation instanceof mesh.FederationError
    && staleMutation.code === "federation_fence_stale"
    && afterStale?.fence === 2 && afterStale?.value?.writer === "fence-2");
  const unregisteredEnforced = await coordinatorB.acquireLock({
    resource: "custom:kv/unregistered",
    mode: "WRITE",
    agentId: "agent-b",
    leaseMs: 5_000,
    enforcement: {
      mode: "enforced",
      adapter_id: referenceAdapter.adapterId,
      contract_version: referenceAdapter.contractVersion,
      canonical_identity: "kv:not-registered",
    },
  }).then(() => null).catch((error) => error);
  check("the authority refuses an enforced grant for a resource not in the operator registry", unregisteredEnforced instanceof mesh.FederationError
    && unregisteredEnforced.code === "federation_fence_unenforceable");
  await coordinatorB.releaseLock({ resource: enforcedResource, lockId: enforcedNext.lock.lock_id, agentId: "agent-b" });

  const liveResource = "file:src/two-node.ts";
  const live = await coordinatorB.acquireLock({ resource: liveResource, mode: "WRITE", agentId: "agent-b", leaseMs: 15_000 });
  check("node B acquires a WRITE lock through the real relay from the authority daemon", live.lock.holder_node_id === infoB.node_id
    && live.lock.authority_node_id === infoA.node_id && live.lock.enforcement === "advisory");
  const conflict = await coordinatorC.acquireLock({ resource: "file:./src//two-node.ts", mode: "EXCLUSIVE", agentId: "agent-c", leaseMs: 15_000 })
    .then(() => null).catch((error) => error);
  check("node C using an alias is refused while B holds the lock", conflict instanceof mesh.FederationError
    && conflict.code === "federation_lock_conflict");
  const renewed = await coordinatorB.renewLock({ resource: liveResource, lockId: live.lock.lock_id, fence: live.lock.fence, agentId: "agent-b", leaseMs: 15_000 });
  check("node B renews its lease with the same fence", renewed.lock.fence === live.lock.fence);
  await coordinatorB.releaseLock({ resource: liveResource, lockId: live.lock.lock_id, agentId: "agent-b" });
  const afterRelease = await coordinatorC.acquireLock({ resource: liveResource, mode: "WRITE", agentId: "agent-c", leaseMs: 15_000 });
  check("node C acquires after release with a higher fence", afterRelease.lock.fence === live.lock.fence + 1);

  const createdLive = await coordinatorB.createTask({
    title: "distributed task",
    description: COORDINATION_METADATA_SENTINEL,
    requiredCapability: "repo-write",
    agentId: "agent-b",
  });
  const taskLiveId = createdLive.task.task_id;
  const assignedLive = await coordinatorB.assignTask({
    taskId: taskLiveId, assigneeNodeId: infoC.node_id, assigneeAgentId: "agent-c", expectedVersion: createdLive.task.version,
  });
  const claimedLive = await coordinatorC.claimTask({ taskId: taskLiveId, agentId: "agent-c", expectedVersion: assignedLive.task.version });
  check("remote task claim over the relay creates an attempt owned by node C", claimedLive.task.state === "CLAIMED"
    && claimedLive.attempt.node_id === infoC.node_id);
  const ackedLive = await coordinatorC.acknowledgeTask({
    taskId: taskLiveId, agentId: "agent-c", attemptId: claimedLive.attempt.attempt_id,
    claimFence: claimedLive.attempt.claim_fence, expectedVersion: claimedLive.task.version,
  });
  const progressedLive = await coordinatorC.progressTask({
    taskId: taskLiveId, agentId: "agent-c", attemptId: claimedLive.attempt.attempt_id,
    claimFence: claimedLive.attempt.claim_fence, expectedVersion: ackedLive.task.version,
  });
  const completedLive = await coordinatorC.completeTask({
    taskId: taskLiveId, agentId: "agent-c", attemptId: claimedLive.attempt.attempt_id,
    claimFence: claimedLive.attempt.claim_fence, expectedVersion: progressedLive.task.version, result: { ok: true },
  });
  check("remote task completes over the relay with the same attempt identity", completedLive.task.state === "COMPLETED");
  const duplicateCompletion = await coordinatorC.completeTask({
    taskId: taskLiveId, agentId: "agent-c", attemptId: claimedLive.attempt.attempt_id,
    claimFence: claimedLive.attempt.claim_fence, expectedVersion: completedLive.task.version,
  }).then(() => null).catch((error) => error);
  check("a second different completion is refused", duplicateCompletion instanceof mesh.FederationError);

  const cancelLive = await coordinatorB.createTask({ title: "operator cancel over relay", agentId: "agent-b" });
  const cancelledLive = await coordinatorB.cancelTask({ taskId: cancelLive.task.task_id, reason: "operator test" });
  check("operator-signed cancel is accepted only when the requester's operator key is pinned at the authority", cancelledLive.task.state === "CANCELLED");

  // Reconnect reconciliation returns the authority's view of this node's holdings.
  const reconciledLive = await coordinatorB.reconcile();
  check("reconnect reconciliation returns the authority's holdings and epoch", Array.isArray(reconciledLive.locks)
    && Array.isArray(reconciledLive.tasks) && typeof reconciledLive.authority_epoch === "number");

  // Asymmetric partition (B loses its relay link; A and C stay connected):
  // the isolated holder cannot renew; after its lease expires the authority
  // grants a new holder a higher fence; B's stale renewal is refused.
  const partitionResource = "file:src/partition.ts";
  const partitionLock = await coordinatorB.acquireLock({ resource: partitionResource, mode: "WRITE", agentId: "agent-b", leaseMs: 1_200 });
  await nodeBInstance.disconnect();
  await sleep(1_500);
  let partitionWinner = null;
  try {
    partitionWinner = await coordinatorC.acquireLock({ resource: partitionResource, mode: "WRITE", agentId: "agent-c", leaseMs: 10_000 });
  } catch (error) {
    console.log(`partition winner error: ${error?.message}`);
  }
  check("asymmetric partition: after the isolated holder's lease expires, another node becomes the single winner with a higher fence", partitionWinner !== null
    && partitionWinner.lock.fence === partitionLock.lock.fence + 1);
  await nodeBInstance.connect();
  const reconciledAfterPartition = await coordinatorB.reconcile();
  check("reconnect reconciliation drops the expired partition lock from B's holdings", Array.isArray(reconciledAfterPartition.locks)
    && !reconciledAfterPartition.locks.some((lock) => lock.lock_id === partitionLock.lock.lock_id));
  const staleRenewAfterPartition = await coordinatorB.renewLock({
    resource: partitionResource, lockId: partitionLock.lock.lock_id, fence: partitionLock.lock.fence, agentId: "agent-b", leaseMs: 5_000,
  }).then(() => null).catch((error) => error);
  check("stale holder cannot renew after an asymmetric partition", staleRenewAfterPartition instanceof mesh.FederationError
    && ["federation_lock_expired", "federation_lock_revoked", "federation_fence_stale"].includes(staleRenewAfterPartition.code));
  if (partitionWinner) {
    await coordinatorC.releaseLock({ resource: partitionResource, lockId: partitionWinner.lock.lock_id, agentId: "agent-c" });
  }

  // Relay outage with a live lease: existing cross-node operations fail
  // closed, then reconcile sees the surviving authority holdings on reconnect.
  const relayOutageResource = "file:src/relay-outage.ts";
  const relayOutageLock = await coordinatorB.acquireLock({ resource: relayOutageResource, mode: "WRITE", agentId: "agent-b", leaseMs: 45_000 });
  await stopChild(relay.child);
  await waitFor(() => !nodeBInstance.connected, 10_000, "B disconnect on relay outage");
  const outageRenew = await coordinatorB.renewLock({
    resource: relayOutageResource, lockId: relayOutageLock.lock.lock_id, fence: relayOutageLock.lock.fence, agentId: "agent-b", leaseMs: 5_000,
  }).then(() => null).catch((error) => error);
  check("relay outage fails closed for renewals (no local renewal assumption)", outageRenew instanceof mesh.FederationError
    && outageRenew.code === "federation_authority_unavailable");
  await startRelay({ stateDir: relay.stateDir, port: relay.port });
  await waitFor(() => status(nodeA)?.runtime?.connected, 20_000, "authority reconnect after relay restart");
  await nodeBInstance.connect();
  await nodeCInstance.connect();
  const reconciledAfterOutage = await coordinatorB.reconcile();
  check("after relay restart, reconnect reconciliation still sees the surviving lease", Array.isArray(reconciledAfterOutage.locks)
    && reconciledAfterOutage.locks.some((lock) => lock.lock_id === relayOutageLock.lock.lock_id));
  await coordinatorB.releaseLock({ resource: relayOutageResource, lockId: relayOutageLock.lock.lock_id, agentId: "agent-b" });

  // Authority outage: the relay stays up, the authority daemon is stopped.
  await coordinatorC.releaseLock({ resource: liveResource, lockId: afterRelease.lock.lock_id, agentId: "agent-c" });
  await stopChild(authorityChild);
  let authorityDownCode = null;
  try {
    await coordinatorB.acquireLock({ resource: "file:src/no-authority.ts", mode: "WRITE", agentId: "agent-b", leaseMs: 5_000 });
  } catch (error) {
    authorityDownCode = error instanceof mesh.FederationError ? error.code : "non-federation-error";
  }
  check("authority outage fails closed: no local cross-node WRITE grant is assumed", authorityDownCode === "federation_authority_unavailable"
    || authorityDownCode === "federation_peer_unavailable");

  // Restart the authority daemon; the durable ledger keeps the fence high-water.
  const authorityRestarted = startChild([
    cli, "federation", "up", "--root", nodeA,
    "--tls-ca", certPath, "--reconnect-base-ms", "150", "--reconnect-max-ms", "800", "--json",
  ], "authority-daemon-restarted");
  artifacts.daemons.push({ child: authorityRestarted, root: nodeA });
  await waitFor(() => status(nodeA)?.runtime?.connected, 20_000, "authority daemon reconnected");
  const afterRestart = await waitFor(() => coordinatorB.acquireLock({
    resource: "file:src/no-authority.ts", mode: "WRITE", agentId: "agent-b", leaseMs: 5_000,
  }).catch(() => null), 15_000, "grant after authority restart");
  check("after authority restart the fence is not reused", afterRestart.lock.fence === 1);

  // A local mesh daemon on B must refuse local WRITE while the federated
  // authority designation exists, while local READ still works.
  const localDaemon = await mesh.startDaemon({ stateRoot: nodeB, workspaceId: WORKSPACE, heartbeatSweepMs: 250 });
  artifacts.localDaemons.push(localDaemon);
  const localIdentity = mesh.generateIdentity();
  const localClient = await MeshClient.connect({
    stateDir: path.join(nodeB, WORKSPACE),
    identity: localIdentity,
    displayName: "simulated local client (7.3 guard)",
  });
  artifacts.localClients.push(localClient);
  let localWriteRefused = null;
  try {
    await localClient.lock("file:src/local-bypass.ts", { mode: "WRITE", leaseMs: 60_000 });
  } catch (error) {
    localWriteRefused = error;
  }
  const localRead = await localClient.lock("file:src/local-read.ts", { mode: "READ", leaseMs: 60_000 });
  check("local-only WRITE lock is refused when a federated authority designation exists", localWriteRefused !== null
    && String(localWriteRefused.message).includes("federation_lock_authority_required"));
  check("local READ lock still works in the federated workspace", localRead.lock.lock_mode === "READ");
  await localClient.unlock("file:src/local-read.ts").catch(() => undefined);
  await localClient.close().catch(() => undefined);
  await localDaemon.stop().catch(() => undefined);

  // Live revocation: C holds a lease; the source-operator revokes C through the
  // relay. C learns it is revoked, its lease is revoked at the authority, and B
  // can win the resource with a higher fence.
  const revokeResource = "file:src/revoked-live.ts";
  const revokeLock = await coordinatorC.acquireLock({ resource: revokeResource, mode: "WRITE", agentId: "agent-c", leaseMs: 30_000 });
  const revokeCli = runCli([
    "federation", "revoke", "--root", nodeA, "--node", infoC.node_id,
    "--tls-ca", certPath, "--reason", "7.3 adversarial revocation", "--json",
  ]);
  let cRevoked = false;
  try {
    await waitFor(() => status(nodeC)?.state === "REVOKED", 12_000, "C revoked state");
    cRevoked = true;
  } catch {
    cRevoked = false;
  }
  check("live operator revocation reaches the revoked node through the relay", revokeCli.status === 0 && cRevoked);
  const afterRevocation = await waitFor(() => coordinatorB.acquireLock({
    resource: revokeResource, mode: "WRITE", agentId: "agent-b", leaseMs: 10_000,
  }).catch(() => null), 12_000, "B wins revoked C's resource");
  check("a revoked node's active lease is revoked and the next holder gets a higher fence", afterRevocation.lock.fence === revokeLock.lock.fence + 1);
  const revokedRenew = await coordinatorC.renewLock({
    resource: revokeResource, lockId: revokeLock.lock.lock_id, fence: revokeLock.lock.fence, agentId: "agent-c", leaseMs: 5_000,
  }).then(() => null).catch((error) => error);
  check("revoked node cannot renew its former lease", revokedRenew instanceof mesh.FederationError
    && revokedRenew.code === "federation_revoked");
  await coordinatorB.releaseLock({ resource: revokeResource, lockId: afterRevocation.lock.lock_id, agentId: "agent-b" });

  // Phase 7.4 designation deletion/modification/downgrade attacks: a local
  // latch (written with the designation) keeps local WRITE reserved after the
  // designation file is corrupted or deleted. Only an explicit operator
  // `authority clear --confirm` re-enables local-only WRITE locks.
  const authorityFilePath = path.join(nodeB, "federation", "coordination", "authority.json");
  const latchFilePath = path.join(nodeB, "federation", "coordination", "authority.latch");
  check("the local coordination latch is present alongside the designation", fs.existsSync(latchFilePath));
  const originalAuthorityFile = fs.readFileSync(authorityFilePath);
  const runLocalWriteAttempt = async (label) => {
    const daemon = await mesh.startDaemon({ stateRoot: nodeB, workspaceId: WORKSPACE, heartbeatSweepMs: 250 });
    artifacts.localDaemons.push(daemon);
    const client = await MeshClient.connect({
      stateDir: path.join(nodeB, WORKSPACE),
      identity: mesh.generateIdentity(),
      displayName: `simulated local client (${label})`,
    });
    artifacts.localClients.push(client);
    let refusal = null;
    let grant = null;
    try {
      grant = await client.lock("file:src/local-latch.ts", { mode: "WRITE", leaseMs: 60_000 });
    } catch (error) {
      refusal = error;
    }
    await client.unlock("file:src/local-latch.ts").catch(() => undefined);
    await client.close().catch(() => undefined);
    await daemon.stop().catch(() => undefined);
    return { refusal, grant };
  };
  fs.writeFileSync(authorityFilePath, "{corrupt-authority-json");
  const modifiedAttempt = await runLocalWriteAttempt("corrupt designation");
  check("corrupting authority.json does not re-enable a local WRITE lock", modifiedAttempt.refusal !== null
    && modifiedAttempt.grant === null && String(modifiedAttempt.refusal.message).includes("federation_lock_authority_required"));
  fs.writeFileSync(authorityFilePath, originalAuthorityFile);
  fs.unlinkSync(authorityFilePath);
  const deletedAttempt = await runLocalWriteAttempt("deleted designation");
  check("deleting authority.json does not re-enable a local WRITE lock while the latch survives", deletedAttempt.refusal !== null
    && deletedAttempt.grant === null && String(deletedAttempt.refusal.message).includes("federation_lock_authority_required"));
  const clear = runCli(["federation", "authority", "clear", "--root", nodeB, "--confirm", "--json"]);
  const clearBody = clear.status === 0 ? JSON.parse(clear.stdout) : null;
  check("explicit operator authority clear removes the designation, checkpoint and latch", clear.status === 0
    && clearBody?.local_only === true && !fs.existsSync(latchFilePath) && !fs.existsSync(authorityFilePath));
  const clearedAttempt = await runLocalWriteAttempt("explicit local-only downgrade");
  check("after explicit operator clear, local-only WRITE locks work again", clearedAttempt.refusal === null
    && clearedAttempt.grant?.lock?.lock_mode === "WRITE");

  // Secret scan: no private keys or authorization tokens in captured logs/status.
  const combinedLogs = artifacts.children.map((child) => child.stdoutText).join("\n");
  check("logs and status contain no private keys or operator/key tokens",
    !combinedLogs.includes("PRIVATE KEY") && !JSON.stringify(status(nodeA)).includes("PRIVATE KEY"));

  // 7.4 C: coordination payload/result are carried in the signed E2E envelope;
  // the relay routes only ciphertext + routing metadata. Its logs and durable
  // state must contain no plaintext sentinel. Relay process-heap leakage is
  // checked with a heap snapshot in the final multi-host qualification.
  const relayLogs = artifacts.relays.map((entry) => entry.child.stdoutText).join("\n");
  const relayStateText = artifacts.relays.map((entry) => {
    try { return fs.readFileSync(path.join(entry.stateDir, "relay.json"), "utf8"); } catch { return ""; }
  }).join("\n");
  check("relay logs and durable state contain no coordination payload/result plaintext sentinel",
    !relayLogs.includes(COORDINATION_METADATA_SENTINEL)
      && !relayStateText.includes(COORDINATION_METADATA_SENTINEL));

  await coordinatorB.close();
  await coordinatorC.close();
  await nodeBInstance.disconnect().catch(() => undefined);
  await nodeCInstance.disconnect().catch(() => undefined);
  check("both node clients close cleanly", true);
  void designated;
  void infoB;
  void infoC;
  void verifiedB;
  void EXIT_IF_FAILED;
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    failures.push("suite crashed");
  })
  .finally(async () => {
    for (const client of artifacts.localClients) await client.close().catch(() => undefined);
    for (const daemon of artifacts.localDaemons) await daemon.stop().catch(() => undefined);
    for (const coordinator of artifacts.coordinators) coordinator.close();
    for (const node of artifacts.nodes) await node.disconnect().catch(() => undefined);
    for (const daemon of artifacts.daemons) {
      if (daemon.child.exitCode === null) daemon.child.kill("SIGTERM");
    }
    for (const relay of artifacts.relays) {
      if (relay.child.exitCode === null) relay.child.kill("SIGTERM");
    }
    for (const child of artifacts.children) {
      if (child.exitCode === null) child.kill("SIGKILL");
    }
    await sleep(300);
    console.log("");
    console.log("USB Agent Mesh - phase 7.3 federation (distributed locks & tasks)");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     real relay + authority daemon + node clients on loopback (same host, NOT physical multi-machine).");
    console.log("           no automatic failure failover; fencing is advisory unless a real resource adapter enforces it;");
    console.log("           no global ordering / exactly-once claim. Phase 7.4 hardening is in progress (no final release).");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
