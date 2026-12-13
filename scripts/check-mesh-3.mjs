#!/usr/bin/env node
// USB Agent Mesh — phase 3 conformance suite (offline, sandboxed HOME).
//
// Drives the real local daemon with TWO SIMULATED TRANSPORT CLIENTS (A and B) and
// real Ed25519 identities over the real loopback HTTP/WebSocket transport. They
// are NOT Claude Code, Codex or any vendor agent; no adapter exists in phase 3.
//
// Proves the phase-3 gate and the plan's suite bullets:
//   - two clients contend for WRITE on one file; the second is refused and the
//     refusal names the holder;
//   - SHARED/READ coexist; EXCLUSIVE excludes; EXCLUSIVE is refused for an
//     UNTRUSTED agent until the operator elevates it; WRITE is allowed while
//     UNTRUSTED (lease-bound);
//   - a lease expires without a reaper race and is released lazily;
//   - a stale holder cannot renew after expiry and the next grant's fencing
//     token is strictly larger;
//   - simultaneous requests produce exactly one winner;
//   - a conflict record is opened, emitted as a CONFLICT message to the holder,
//     and resolved by the operator (deny / revoke_holder / queue);
//   - all ten resource kinds bind correctly; traversal, absolute paths and
//     symlink escapes are refused;
//   - workspace registration, confinement, transfer manifests (SHA-256/size),
//     recipient accept and cross-workspace refusal;
//   - WS `lock`/`unlock`/`renew` frames and resource/conflict subscriptions.
//
// Run: node scripts/check-mesh-3.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import WebSocket from "ws";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const distIndex = path.join(pkg, "dist", "index.js");
const distClient = path.join(pkg, "dist", "client.js");
const cliBin = path.join(pkg, "bin", "usb-mesh.mjs");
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
  });
  if (result.status !== 0) {
    console.error(result.stdout || "", result.stderr || "");
    throw new Error("could not build packages/mesh");
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-3-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");
fs.mkdirSync(home, { recursive: true });
process.env.HOME = home;
process.env.USERPROFILE = home;
process.env.USB_MESH_HOME = stateRoot;

const openDaemons = [];
const openClients = [];

function cliEnv() {
  return { ...process.env, USB_MESH_HOME: stateRoot, HOME: home, USERPROFILE: home };
}

function runCli(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cliBin, ...args], { env: cliEnv() });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    child.on("close", (code) => resolve({ status: code, stdout, stderr }));
  });
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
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
    return { status: 0, body: null, text: error.message };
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

function errorOf(body) {
  if (!body || typeof body !== "object") return {};
  return body.error ?? {};
}

/**
 * Minimal real WebSocket frame client for the phase-3 frames. This is a test
 * harness around the real daemon socket, not a mock of it.
 */
async function connectWs(url, token) {
  const socket = new WebSocket(url, { headers: { authorization: `Bearer ${token}` } });
  const frames = [];
  const waiters = [];
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("ws open timed out")), 5000);
    socket.once("open", () => {
      clearTimeout(timer);
      resolve();
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
  socket.on("message", (raw) => {
    let frame;
    try {
      frame = JSON.parse(raw.toString("utf8"));
    } catch {
      return;
    }
    frames.push(frame);
    for (let index = waiters.length - 1; index >= 0; index -= 1) {
      if (!waiters[index].predicate(frame)) continue;
      const waiter = waiters[index];
      waiters.splice(index, 1);
      clearTimeout(waiter.timer);
      waiter.resolve(frame);
    }
  });
  const waitFor = (predicate, label, timeoutMs = 5000) => new Promise((resolve, reject) => {
    const existing = frames.find(predicate);
    if (existing) {
      resolve(existing);
      return;
    }
    const timer = setTimeout(() => {
      reject(new Error(`ws frame ${label} timed out; got ${JSON.stringify(frames.slice(-6))}`));
    }, timeoutMs);
    waiters.push({ predicate, resolve, timer });
  });
  return {
    socket,
    frames,
    waitFor,
    send: (frame) => socket.send(JSON.stringify(frame)),
    close: () => {
      try {
        socket.removeAllListeners();
        socket.close();
      } catch {
        // already gone
      }
    },
  };
}

async function main() {
  build();
  check("packages/mesh builds (dist emitted)", fs.existsSync(distIndex) && fs.existsSync(distClient));
  const mesh = await import(pathToFileURL(distIndex).href);
  const { MeshClient, MeshApiError } = await import(pathToFileURL(distClient).href);

  const workspace = mesh.initWorkspace({
    stateRoot,
    name: "phase-3-suite",
    createIdentity: true,
  });
  const daemon = await mesh.startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
    delivery: { maxAttempts: 3, retryDelaysMs: [250, 250, 250], sweepMs: 50 },
  });
  openDaemons.push(daemon);

  const identityA = mesh.generateIdentity();
  const identityB = mesh.generateIdentity();
  const clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (phase 3)",
  });
  const clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (phase 3)",
  });
  openClients.push(clientA, clientB);
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
  check(
    "two simulated transport clients are registered over loopback",
    daemon.store.state().counts.agents === 2
      && clientA.agentId === identityA.agent_id
      && clientB.agentId === identityB.agent_id,
  );

  // 1. Workspace registration + confinement ---------------------------------
  const workspaceA = await clientA.workspace();
  const workspaceB = await clientB.workspace();
  const agentDirA = mesh.agentDirName(clientA.agentId);
  const agentDirB = mesh.agentDirName(clientB.agentId);
  const expectedRootA = path.join(workspace.state_dir, "agents", agentDirA);
  const expectedRootB = path.join(workspace.state_dir, "agents", agentDirB);
  const sharedRoot = path.join(workspace.state_dir, "shared");
  const workspaceEvent = daemon.store.state().workspaces[clientA.agentId];
  const posixMode = (target) => (process.platform === "win32" ? 0o700 : (fs.statSync(target).mode & 0o777));
  check(
    "registration creates a per-agent workspace (0700) and a shared directory, recorded once in state",
    workspaceA.workspace !== null
      && workspaceA.workspace.path === expectedRootA
      && workspaceA.workspace.shared_path === sharedRoot
      && workspaceEvent?.path === expectedRootA
      && workspaceEvent?.created_at.length > 0
      && workspaceB.workspace?.path === expectedRootB
      && fs.existsSync(expectedRootA)
      && fs.existsSync(sharedRoot)
      && posixMode(expectedRootA) === 0o700
      && posixMode(sharedRoot) === 0o700,
    JSON.stringify({ a: workspaceA.workspace, b: workspaceB.workspace }),
  );
  const workspaceEvents = daemon.store
    .readAfter(0)
    .filter((event) => event.type === "workspace.registered");
  check(
    "the workspace registration event is appended once per agent and audited",
    workspaceEvents.length === 2
      && workspaceEvents.every((event) => event.payload.path && event.payload.created_at)
      && daemon.audit.readAll().filter((entry) => entry.action === "workspace.registered").length === 2,
  );

  const manager = new mesh.WorkspaceManager(workspace.state_dir);
  let traversal = "";
  try {
    manager.readAgentFile(clientA.agentId, `../${agentDirB}/store.json`);
  } catch (error) {
    traversal = error.code ?? error.name;
  }
  let absolute = "";
  try {
    manager.readAgentFile(clientA.agentId, "/etc/passwd");
  } catch (error) {
    absolute = error.code ?? error.name;
  }
  let crossScope = "";
  try {
    manager.assertAgentScope(clientA.agentId, path.join(expectedRootB, "incoming"));
  } catch (error) {
    crossScope = error.code ?? error.name;
  }
  check(
    "path confinement refuses traversal, absolute paths and another agent's root (no cross-workspace read)",
    traversal === "traversal_refused"
      && absolute === "absolute_path_refused"
      && crossScope === "cross_workspace_read_refused",
    JSON.stringify({ traversal, absolute, crossScope }),
  );

  // A symlink pointing outside the workspace must be refused, including writes
  // through the symlinked component. A Windows directory junction is used where
  // a POSIX symlink needs elevated privileges.
  const outside = path.join(sandbox, "outside-secret");
  fs.mkdirSync(outside, { recursive: true });
  fs.writeFileSync(path.join(outside, "secret.txt"), "outside the workspace\n");
  const linkPath = path.join(expectedRootA, "escape");
  let symlinkCreated = false;
  try {
    fs.symlinkSync(outside, linkPath, process.platform === "win32" ? "junction" : "dir");
    symlinkCreated = true;
  } catch {
    symlinkCreated = false;
  }
  let symlinkRead = "";
  let symlinkWrite = "";
  if (symlinkCreated) {
    try {
      manager.readAgentFile(clientA.agentId, "escape/secret.txt");
    } catch (error) {
      symlinkRead = error.code ?? error.name;
    }
    try {
      manager.writeAgentFile(clientA.agentId, "escape/written.txt", "nope");
    } catch (error) {
      symlinkWrite = error.code ?? error.name;
    }
  }
  check(
    "a symlink escaping the workspace is refused for reads and writes",
    symlinkCreated && symlinkRead === "symlink_refused" && symlinkWrite === "symlink_refused",
    JSON.stringify({ symlinkCreated, symlinkRead, symlinkWrite }),
  );
  const ordinaryWrite = manager.writeAgentFile(clientA.agentId, "outbox/report.txt", "phase 3 payload\n");
  const ordinaryRead = manager.readAgentFile(clientA.agentId, "outbox/report.txt");
  check(
    "an ordinary relative path reads and writes normally inside the agent workspace",
    ordinaryRead.buffer.toString("utf8") === "phase 3 payload\n"
      && ordinaryWrite.sha256 === sha256(Buffer.from("phase 3 payload\n")),
  );

  // 2. Gate: two clients contend for WRITE; second refused naming the holder --
  const fileResource = "file:src/auth.ts";
  const writeGrantA = await clientA.lock(fileResource, {
    mode: "WRITE",
    leaseMs: 60_000,
    reason: "editing auth",
  });
  check(
    "an UNTRUSTED agent may take a lease-bound WRITE lock",
    writeGrantA.lock.lock_mode === "WRITE"
      && writeGrantA.lock.owner_agent_id === clientA.agentId
      && writeGrantA.lock.fence === 1
      && Date.parse(writeGrantA.lock.expires_at) > Date.now(),
    JSON.stringify(writeGrantA.lock),
  );
  let contention = null;
  try {
    await clientB.lock(fileResource, { mode: "WRITE", leaseMs: 60_000, reason: "also editing" });
  } catch (error) {
    contention = error;
  }
  const contentionBody = contention?.body ?? {};
  check(
    "the second WRITE request is refused with a conflict that names the holder",
    contention instanceof MeshApiError
      && contention.status === 409
      && contention.code === "conflict"
      && contentionBody.holder_agent_id === clientA.agentId
      && Array.isArray(contentionBody.holders)
      && contentionBody.holders[0]?.agent_id === clientA.agentId
      && contentionBody.conflict?.holders?.[0]?.agent_id === clientA.agentId,
    JSON.stringify(contentionBody),
  );
  const gateResources = await clientB.resources();
  const heldFile = gateResources.resources.find((resource) => resource.resource_id === fileResource);
  check(
    "the first agent's ownership is visible in the resource list (mode, holder, fence)",
    heldFile?.locks.length === 1
      && heldFile.locks[0].owner_agent_id === clientA.agentId
      && heldFile.locks[0].lock_mode === "WRITE"
      && heldFile.locks[0].fence === 1,
    JSON.stringify(heldFile),
  );
  const conflictOne = contentionBody.conflict;
  check(
    "a conflict record is opened with requester, holder, resource, mode and created_at",
    typeof conflictOne?.conflict_id === "string"
      && conflictOne.resource_id === fileResource
      && conflictOne.requester_agent_id === clientB.agentId
      && conflictOne.requested_mode === "WRITE"
      && conflictOne.holders[0].agent_id === clientA.agentId
      && typeof conflictOne.created_at === "string",
    JSON.stringify(conflictOne),
  );
  await clientA.unlock(fileResource, { lockId: writeGrantA.lock.lock_id });
  const writeGrantB = await clientB.lock(fileResource, { mode: "WRITE", leaseMs: 60_000 });
  check(
    "after the holder releases, the waiting agent can take the same WRITE lock",
    writeGrantB.lock.owner_agent_id === clientB.agentId && writeGrantB.lock.fence === 2,
    JSON.stringify(writeGrantB.lock),
  );
  await clientB.unlock(fileResource);

  // 3. SHARED / READ coexist ------------------------------------------------
  const readResource = "file:docs/readme.md";
  const sharedA = await clientA.lock(readResource, { mode: "SHARED", leaseMs: 60_000 });
  const readB = await clientB.lock(readResource, { mode: "READ", leaseMs: 60_000 });
  const readList = await clientA.resources();
  const readHolders = readList.resources.find((resource) => resource.resource_id === readResource)?.locks ?? [];
  check(
    "SHARED and READ coexist on one resource",
    sharedA.lock.lock_mode === "SHARED"
      && readB.lock.lock_mode === "READ"
      && readHolders.length === 2
      && new Set(readHolders.map((lock) => lock.owner_agent_id)).size === 2,
    JSON.stringify(readHolders),
  );
  await clientA.unlock(readResource);
  await clientB.unlock(readResource);

  // 4. EXCLUSIVE excludes and requires operator-granted VERIFIED trust ------
  const exclusiveResource = "file:owned/exclusive.txt";
  let untrustedExclusive = null;
  try {
    await clientA.lock(exclusiveResource, { mode: "EXCLUSIVE", leaseMs: 60_000 });
  } catch (error) {
    untrustedExclusive = error;
  }
  check(
    "EXCLUSIVE is refused for an UNTRUSTED agent (operator elevation required)",
    untrustedExclusive instanceof MeshApiError
      && untrustedExclusive.status === 403
      && untrustedExclusive.code === "unauthorized"
      && untrustedExclusive.detail === "trust_level_insufficient",
    JSON.stringify(untrustedExclusive?.body ?? null),
  );
  const selfServiceTrust = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/agents/${encodeURIComponent(clientA.agentId)}/trust`,
    { token: clientA.sessionToken, body: { trust_level: "VERIFIED" } },
  );
  check(
    "an agent cannot self-service its trust level (operator token only)",
    selfServiceTrust.status === 403
      && errorOf(selfServiceTrust.body).code === "unauthorized",
    JSON.stringify(selfServiceTrust.body),
  );
  const elevated = await clientA.setTrust(clientA.agentId, "VERIFIED");
  const exclusiveA = await clientA.lock(exclusiveResource, { mode: "EXCLUSIVE", leaseMs: 60_000 });
  let exclusiveB = null;
  try {
    await clientB.lock(exclusiveResource, { mode: "EXCLUSIVE", leaseMs: 60_000 });
  } catch (error) {
    exclusiveB = error;
  }
  check(
    "the operator elevation is recorded and enables EXCLUSIVE for that agent",
    elevated.trust_level === "VERIFIED"
      && daemon.store.state().agents[clientA.agentId].trust_level === "VERIFIED"
      && daemon.store.readAfter(0).some(
        (event) => event.type === "agent.trust_changed"
          && event.payload.trust_level === "VERIFIED"
          && event.actor === "usb-mesh:operator",
      )
      && exclusiveA.lock.lock_mode === "EXCLUSIVE"
      && exclusiveB instanceof MeshApiError
      && exclusiveB.status === 403
      && exclusiveB.detail === "trust_level_insufficient",
    JSON.stringify({ elevated, exclusiveA: exclusiveA.lock, exclusiveB: exclusiveB?.body ?? null }),
  );
  await clientB.setTrust(clientB.agentId, "VERIFIED");
  let exclusiveVerifiedB = null;
  try {
    await clientB.lock(exclusiveResource, { mode: "EXCLUSIVE", leaseMs: 60_000 });
  } catch (error) {
    exclusiveVerifiedB = error;
  }
  check(
    "a VERIFIED second agent is still excluded by the live EXCLUSIVE holder, which is named",
    exclusiveVerifiedB instanceof MeshApiError
      && exclusiveVerifiedB.status === 409
      && exclusiveVerifiedB.body?.holder_agent_id === clientA.agentId
      && exclusiveVerifiedB.body?.holders?.[0]?.lock_mode === "EXCLUSIVE",
    JSON.stringify(exclusiveVerifiedB?.body ?? null),
  );
  await clientB.setTrust(clientB.agentId, "RESTRICTED");
  let restrictedExclusiveB = null;
  try {
    await clientB.lock(exclusiveResource, { mode: "EXCLUSIVE", leaseMs: 60_000 });
  } catch (error) {
    restrictedExclusiveB = error;
  }
  check(
    "a downgraded RESTRICTED agent cannot take EXCLUSIVE either",
    restrictedExclusiveB instanceof MeshApiError
      && restrictedExclusiveB.status === 403
      && restrictedExclusiveB.detail === "trust_level_insufficient",
    JSON.stringify(restrictedExclusiveB?.body ?? null),
  );
  await clientA.unlock(exclusiveResource);

  // 5. Lazy lease expiry (no reaper race) -----------------------------------
  const expiryResource = "port:3100";
  const expiryGrant = await clientA.lock(expiryResource, { mode: "SHARED", leaseMs: 120 });
  await sleep(260);
  // The next observation is what expires it; there is no background reaper.
  const afterExpiry = await clientB.lock(expiryResource, { mode: "SHARED", leaseMs: 60_000 });
  const expiryEvents = () => daemon.store
    .readAfter(0)
    .filter((event) => event.type === "lock.expired" && event.payload.lock_id === expiryGrant.lock.lock_id);
  const expiredRecord = daemon.store.state().locks[expiryGrant.lock.lock_id];
  let staleRelease = null;
  try {
    await clientA.unlock(expiryResource);
  } catch (error) {
    staleRelease = error;
  }
  check(
    "an expired lease releases lazily and exactly once (no reaper race)",
    afterExpiry.lock.owner_agent_id === clientB.agentId
      && expiredRecord?.status === "EXPIRED"
      && expiryEvents().length === 1
      && staleRelease instanceof MeshApiError
      && staleRelease.status === 409
      && staleRelease.code === "lease_expired",
    JSON.stringify({ status: expiredRecord?.status, expiryEvents: expiryEvents().length, staleRelease: staleRelease?.detail }),
  );
  await clientB.unlock(expiryResource);

  // 6. Stale renewal and fencing -------------------------------------------
  const fenceResource = "file:src/fence.txt";
  const fenceA = await clientA.lock(fenceResource, { mode: "WRITE", leaseMs: 100 });
  await sleep(220);
  const fenceB = await clientB.lock(fenceResource, { mode: "WRITE", leaseMs: 60_000 });
  let staleRenew = null;
  try {
    await clientA.renew(fenceResource, { lockId: fenceA.lock.lock_id, leaseMs: 60_000 });
  } catch (error) {
    staleRenew = error;
  }
  const renewedB = await clientB.renew(fenceResource, {
    lockId: fenceB.lock.lock_id,
    leaseMs: 60_000,
    fence: fenceB.lock.fence,
  });
  let staleFenceRenew = null;
  try {
    await clientB.renew(fenceResource, { lockId: fenceB.lock.lock_id, fence: fenceA.lock.fence });
  } catch (error) {
    staleFenceRenew = error;
  }
  check(
    "a stale holder cannot renew after expiry and the next grant's fence is larger",
    fenceB.lock.fence > fenceA.lock.fence
      && staleRenew instanceof MeshApiError
      && staleRenew.status === 409
      && staleRenew.code === "lease_expired"
      && staleRenew.detail === "stale_holder"
      && renewedB.fence === fenceB.lock.fence
      && staleFenceRenew instanceof MeshApiError
      && staleFenceRenew.detail === "fence_stale",
    JSON.stringify({ fenceA: fenceA.lock.fence, fenceB: fenceB.lock.fence, staleRenew: staleRenew?.detail }),
  );
  await clientB.unlock(fenceResource, { lockId: fenceB.lock.lock_id });

  // 7. Simultaneous requests: exactly one winner ----------------------------
  const raceResource = "file:src/race.txt";
  const attempts = [];
  for (let index = 0; index < 8; index += 1) {
    const client = index % 2 === 0 ? clientA : clientB;
    attempts.push(
      client.lock(raceResource, { mode: "WRITE", leaseMs: 60_000, reason: `racer ${index}` })
        .then((grant) => ({ ok: true, grant }))
        .catch((error) => ({ ok: false, error })),
    );
  }
  const raceResults = await Promise.all(attempts);
  const winners = raceResults.filter((result) => result.ok);
  const losers = raceResults.filter((result) => !result.ok);
  check(
    "eight simultaneous requests produce exactly one winner and seven conflicts",
    winners.length === 1
      && losers.length === 7
      && losers.every((result) => result.error instanceof MeshApiError
        && result.error.status === 409
        && result.error.body?.holder_agent_id === winners[0].grant.lock.owner_agent_id),
    JSON.stringify({ winners: winners.length, losers: losers.length }),
  );
  const raceWinner = winners[0].grant;
  await (raceWinner.lock.owner_agent_id === clientA.agentId ? clientA : clientB)
    .unlock(raceResource, { lockId: raceWinner.lock.lock_id });

  // 8. Conflict record, CONFLICT message to the holder, operator resolution --
  const conflictResource = "file:docs/conflict.txt";
  const conflictHold = await clientA.lock(conflictResource, { mode: "SHARED", leaseMs: 60_000 });
  let conflictRefusal = null;
  try {
    await clientB.lock(conflictResource, { mode: "WRITE", leaseMs: 60_000 });
  } catch (error) {
    conflictRefusal = error;
  }
  const openedConflict = conflictRefusal?.body?.conflict;
  const conflictMessages = Object.values(daemon.store.state().messages).filter(
    (record) => record.message_type === "CONFLICT"
      && record.recipient_agent_id === clientA.agentId
      && record.envelope?.payload?.resource_id === conflictResource,
  );
  check(
    "a refused request emits a CONFLICT protocol message to the holder",
    conflictMessages.length === 1
      && conflictMessages[0].envelope.payload.resolution === "REFUSED"
      && conflictMessages[0].envelope.payload.holders[0].agent_id === clientA.agentId,
    JSON.stringify(conflictMessages[0]?.envelope?.payload ?? null),
  );
  const conflicts = await clientA.conflicts();
  const listedConflict = conflicts.find((record) => record.conflict_id === openedConflict.conflict_id);
  check(
    "the operator lists the open conflict record",
    listedConflict?.status === "OPEN"
      && listedConflict.resource_id === conflictResource
      && listedConflict.requester_agent_id === clientB.agentId
      && listedConflict.holders[0].agent_id === clientA.agentId,
    JSON.stringify(listedConflict),
  );
  const resolved = await clientA.resolveConflict(openedConflict.conflict_id, "revoke_holder", "phase 3 suite");
  const revokedHolderLock = daemon.store.state().locks[conflictHold.lock.lock_id];
  check(
    "operator `revoke_holder` resolves the conflict and revokes the holder's lease, audited",
    resolved.status === "RESOLVED"
      && resolved.resolution === "REVOKE_HOLDER"
      && revokedHolderLock.status === "REVOKED"
      && daemon.audit.readAll().some(
        (entry) => entry.action === "conflict.resolved" && entry.entity_id === openedConflict.conflict_id,
      )
      && daemon.audit.readAll().some(
        (entry) => entry.action === "lock.revoked" && entry.entity_id === conflictHold.lock.lock_id,
      ),
  );

  // deny and queue are recorded resolutions too.
  const denyResource = "file:docs/deny.txt";
  const denyHold = await clientA.lock(denyResource, { mode: "SHARED", leaseMs: 60_000 });
  let denyRefusal = null;
  try {
    await clientB.lock(denyResource, { mode: "WRITE", leaseMs: 60_000 });
  } catch (error) {
    denyRefusal = error;
  }
  const denied = await clientA.resolveConflict(denyRefusal.body.conflict.conflict_id, "deny");
  const queueResource = "file:docs/queue.txt";
  const queueHold = await clientA.lock(queueResource, { mode: "SHARED", leaseMs: 60_000 });
  let queueRefusal = null;
  try {
    await clientB.lock(queueResource, { mode: "WRITE", leaseMs: 60_000 });
  } catch (error) {
    queueRefusal = error;
  }
  const queued = await clientA.resolveConflict(queueRefusal.body.conflict.conflict_id, "queue");
  check(
    "the operator can also resolve a conflict with `deny` and `queue`",
    denied.status === "DENIED"
      && denied.resolution === "DENY"
      && queued.status === "QUEUED"
      && queued.resolution === "QUEUE",
    JSON.stringify({ denied: denied.status, queued: queued.status }),
  );
  await clientA.unlock(denyResource, { lockId: denyHold.lock.lock_id });
  await clientA.unlock(queueResource, { lockId: queueHold.lock.lock_id });

  // 9. Operator force-unlock is operator-only ---------------------------------
  const forceResource = "directory:force-dir";
  const forceHold = await clientA.lock(forceResource, { mode: "EXCLUSIVE", leaseMs: 60_000 });
  const agentForce = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/resources/${encodeURIComponent(forceResource)}/force-unlock`,
    { token: clientB.sessionToken, body: { reason: "not mine" } },
  );
  const forced = await clientA.forceUnlock(forceResource, "phase 3 suite");
  check(
    "force-unlock is operator-only and audits the revocation",
    agentForce.status === 403
      && forced.length === 1
      && forced[0].lock_id === forceHold.lock.lock_id
      && daemon.store.state().locks[forceHold.lock.lock_id].status === "REVOKED"
      && daemon.audit.readAll().some(
        (entry) => entry.action === "resource.force_unlock" && entry.entity_id === forceResource,
      ),
    JSON.stringify({ agentForce: agentForce.status, revoked: forced.length }),
  );

  // 10. The ten resource kinds bind correctly ---------------------------------
  const tenKinds = [
    ["file:ten/a.txt", "FILE"],
    ["directory:ten/dir", "DIRECTORY"],
    ["port:3200", "PORT"],
    ["process:pid:4242", "PROCESS"],
    ["database:app/public", "DATABASE"],
    ["git-branch:feat/mesh", "GIT_BRANCH"],
    ["worktree:ten/wt", "WORKTREE"],
    ["test-environment:node-20", "TEST_ENVIRONMENT"],
    ["build-environment:ci-linux", "BUILD_ENVIRONMENT"],
    ["custom:design-doc", "CUSTOM_RESOURCE"],
  ];
  const kindResults = [];
  for (const [resourceId] of tenKinds) {
    const grant = await clientA.lock(resourceId, { mode: "SHARED", leaseMs: 60_000 });
    kindResults.push([resourceId, grant.lock.resource_type]);
  }
  const registeredTypes = Object.fromEntries(
    Object.values(daemon.store.state().resources).map((resource) => [resource.resource_id, resource.resource_type]),
  );
  check(
    "all ten resource kinds parse, register and bind to the right type",
    kindResults.every(([resourceId, type]) => registeredTypes[resourceId] === type)
      && kindResults.length === 10
      && new Set(kindResults.map(([, type]) => type)).size === 10,
    JSON.stringify(kindResults),
  );
  for (const [resourceId] of tenKinds) {
    await clientA.unlock(resourceId);
  }

  // 11. Traversal, absolute path, malformed ids and symlink escape refused ----
  const invalidResources = [
    ["file:../secret.txt", "resource_path_traversal_refused"],
    ["file:/etc/passwd", "resource_path_absolute_refused"],
    ["file:C:\\Windows\\win.ini", "resource_path_absolute_refused"],
    ["directory:../../etc", "resource_path_traversal_refused"],
    ["port:99999", "resource_port_out_of_range"],
    ["port:http", "resource_port_invalid"],
    ["git-branch:../evil", "resource_git_branch_invalid"],
    ["custom:../evil", "resource_locator_invalid"],
  ];
  const invalidResults = [];
  for (const [resourceId] of invalidResources) {
    try {
      await clientA.lock(resourceId, { mode: "SHARED" });
      invalidResults.push([resourceId, "GRANTED"]);
    } catch (error) {
      invalidResults.push([resourceId, error instanceof MeshApiError ? error.detail : error.message]);
    }
  }
  const symlinkResource = await (async () => {
    try {
      await clientA.lock("file:escape/secret.txt", { mode: "SHARED" });
      return "GRANTED";
    } catch (error) {
      return error instanceof MeshApiError ? error.detail : error.message;
    }
  })();
  check(
    "traversal, absolute paths, malformed ids and a symlink escape are refused before any grant",
    invalidResults.every(([resourceId, detail], index) => detail === invalidResources[index][1])
      && symlinkResource === "resource_path_symlink_refused",
    JSON.stringify({ invalidResults, symlinkResource }),
  );

  // 12. Managed transfer: manifest, hash, size, accept, cross-workspace ------
  const payload = Buffer.from("transfer payload for phase 3\n");
  const source = manager.writeAgentFile(clientA.agentId, "outbox/report.txt", payload);
  const transferListA = await clientA.transferSend({
    recipients: [clientB.agentId],
    path: "outbox/report.txt",
    name: "report.txt",
  });
  const transfer = transferListA[0];
  const incomingRelative = path.posix.join("incoming", transfer.transfer_id, "report.txt");
  const incomingAbsolute = path.join(expectedRootB, ...incomingRelative.split("/"));
  const manifestAbsolute = path.join(expectedRootB, "incoming", transfer.transfer_id, "usb-mesh-transfer.json");
  const copied = fs.existsSync(incomingAbsolute) ? fs.readFileSync(incomingAbsolute) : Buffer.alloc(0);
  const manifest = fs.existsSync(manifestAbsolute)
    ? JSON.parse(fs.readFileSync(manifestAbsolute, "utf8"))
    : null;
  const transferEvent = daemon.store.readAfter(0).find(
    (event) => event.type === "transfer.created" && event.entity_id === transfer.transfer_id,
  );
  check(
    "a transfer writes a usb-mesh-transfer/v1 manifest and an atomic copy into incoming/<msg_id>/",
    transfer.schema === "usb-mesh-transfer/v1"
      && transfer.sender_agent_id === clientA.agentId
      && transfer.recipient_agent_id === clientB.agentId
      && transfer.original_name === "report.txt"
      && transfer.size === payload.length
      && transfer.sha256 === sha256(payload)
      && source.sha256 === sha256(payload)
      && copied.equals(payload)
      && manifest?.schema === "usb-mesh-transfer/v1"
      && manifest?.sha256 === sha256(payload)
      && manifest?.recipient_agent_id === clientB.agentId
      && transferEvent !== undefined,
    JSON.stringify({ transfer, manifest }),
  );
  const leftoverTemps = fs.readdirSync(path.join(expectedRootB, "incoming", transfer.transfer_id))
    .filter((name) => name.includes(".tmp-"));
  const inboxB = await clientB.transferList({ box: "inbox" });
  const accepted = await clientB.acceptTransfer(transfer.transfer_id);
  const transferAcceptedEvent = daemon.store.readAfter(0).find(
    (event) => event.type === "transfer.accepted" && event.entity_id === transfer.transfer_id,
  );
  check(
    "the recipient lists and accepts the transfer; both events are recorded and audited",
    leftoverTemps.length === 0
      && inboxB.transfers.some((item) => item.transfer_id === transfer.transfer_id && item.status === "CREATED")
      && accepted.status === "ACCEPTED"
      && accepted.accepted_by === clientB.agentId
      && transferAcceptedEvent !== undefined
      && daemon.audit.readAll().some((entry) => entry.action === "transfer.created")
      && daemon.audit.readAll().some((entry) => entry.action === "transfer.accepted"),
    JSON.stringify({ leftoverTemps, accepted }),
  );
  const unknownAgent = mesh.generateIdentity().agent_id;
  let crossWorkspace = null;
  try {
    await clientA.transferSend({ recipients: [unknownAgent], path: "outbox/report.txt" });
  } catch (error) {
    crossWorkspace = error;
  }
  const escapeTransfer = await (async () => {
    try {
      await clientA.transferSend({ recipients: [clientB.agentId], path: "../outside-secret/secret.txt" });
      return "SENT";
    } catch (error) {
      return error instanceof MeshApiError ? error.detail : error.message;
    }
  })();
  check(
    "a transfer to an unregistered/foreign workspace recipient and a source outside the sender workspace are refused",
    crossWorkspace instanceof MeshApiError
      && crossWorkspace.status === 403
      && crossWorkspace.code === "not_member"
      && crossWorkspace.detail === "unknown_recipient"
      && escapeTransfer === "transfer_traversal_refused",
    JSON.stringify({ crossWorkspace: crossWorkspace?.body ?? null, escapeTransfer }),
  );
  const oversizedPath = path.join(expectedRootA, "outbox", "oversized.bin");
  const oversizedFd = fs.openSync(oversizedPath, "w");
  try {
    fs.ftruncateSync(oversizedFd, mesh.TRANSFER_MAX_BYTES + 1);
  } finally {
    fs.closeSync(oversizedFd);
  }
  let oversized = null;
  try {
    await clientA.transferSend({ recipients: [clientB.agentId], path: "outbox/oversized.bin" });
  } catch (error) {
    oversized = error;
  }
  check(
    "a transfer larger than the 25 MB limit is refused, never truncated",
    oversized instanceof MeshApiError
      && oversized.status === 413
      && oversized.code === "payload_too_large"
      && oversized.detail === "transfer_too_large",
    JSON.stringify(oversized?.body ?? null),
  );
  fs.rmSync(oversizedPath, { force: true });

  // 13. WebSocket lock/unlock/renew frames and subscriptions -----------------
  const ws = await connectWs(daemon.wsUrl, clientB.sessionToken);
  ws.send({ frame: "hello", protocol_version: "usb-mesh-protocol/v1", min_protocol_version: 1, max_protocol_version: 1 });
  await ws.waitFor((frame) => frame.frame === "welcome", "welcome");
  ws.send({ frame: "subscribe", scopes: [{ kind: "RESOURCE" }, { kind: "LOCK" }, { kind: "CONFLICT" }, { kind: "TRANSFER" }] });
  const subscribed = await ws.waitFor((frame) => frame.frame === "subscribed", "subscribed");
  ws.send({ frame: "lock", resource_id: "file:ws/socket.txt", mode: "WRITE", lease_ms: 60_000 });
  const lockResult = await ws.waitFor((frame) => frame.frame === "lock_result", "lock_result");
  const grantedEvent = await ws.waitFor(
    (frame) => frame.frame === "event" && frame.event.type === "lock.granted"
      && frame.event.payload.resource_id === "file:ws/socket.txt",
    "lock.granted event",
  );
  ws.send({ frame: "renew", resource_id: "file:ws/socket.txt", lock_id: lockResult.lock.lock_id, lease_ms: 60_000 });
  const renewResult = await ws.waitFor((frame) => frame.frame === "renew_result", "renew_result");
  ws.send({ frame: "unlock", resource_id: "file:ws/socket.txt", lock_id: lockResult.lock.lock_id });
  const unlockResult = await ws.waitFor((frame) => frame.frame === "unlock_result", "unlock_result");
  ws.close();
  check(
    "WS `lock`, `renew` and `unlock` frames work and resource/lock events reach a subscriber",
    subscribed.scopes.includes("LOCK")
      && lockResult.ok === true
      && lockResult.lock.owner_agent_id === clientB.agentId
      && grantedEvent.event.payload.fence === lockResult.lock.fence
      && renewResult.ok === true
      && renewResult.lock.fence === lockResult.lock.fence
      && unlockResult.ok === true
      && unlockResult.lock.status === "RELEASED",
    JSON.stringify({ lockResult, renewResult, unlockResult }),
  );

  // 14. CLI surfaces: lock/unlock/renew/resources/conflicts/workspace/transfer
  const cliWorkspaceResult = await runCli(["workspace", "--json", "--root", stateRoot]);
  const cliWorkspaceBody = parseJson(cliWorkspaceResult.stdout);
  const cliRoot = cliWorkspaceBody?.workspace?.path;
  if (typeof cliRoot === "string") {
    fs.mkdirSync(path.join(cliRoot, "outbox"), { recursive: true });
    fs.writeFileSync(path.join(cliRoot, "outbox", "cli.txt"), "sent by the CLI\n");
  }
  const cliLock = await runCli([
    "lock", "file:cli/lock.txt", "--mode", "SHARED", "--lease-ms", "60000",
    "--json", "--root", stateRoot,
  ]);
  const cliLockBody = parseJson(cliLock.stdout);
  const cliRenew = await runCli([
    "renew", "file:cli/lock.txt", "--lease-ms", "60000", "--json", "--root", stateRoot,
  ]);
  const cliRenewBody = parseJson(cliRenew.stdout);
  const cliResources = await runCli(["resources", "--json", "--root", stateRoot]);
  const cliResourcesBody = parseJson(cliResources.stdout);
  const cliTransfer = await runCli([
    "transfer", "send", "--to", clientB.agentId, "--path", "outbox/cli.txt",
    "--json", "--root", stateRoot,
  ]);
  const cliTransferBody = parseJson(cliTransfer.stdout);
  const cliTransferList = await runCli([
    "transfer", "list", "--sent", "--json", "--root", stateRoot,
  ]);
  const cliTransferListBody = parseJson(cliTransferList.stdout);
  const cliConflicts = await runCli(["conflicts", "--json", "--root", stateRoot]);
  const cliConflictsBody = parseJson(cliConflicts.stdout);
  const cliUnlock = await runCli([
    "unlock", "file:cli/lock.txt", "--json", "--root", stateRoot,
  ]);
  const cliUnlockBody = parseJson(cliUnlock.stdout);
  const cliTransferVisibleToB = await clientB.transferList({ box: "inbox" });
  check(
    "CLI lock/unlock/renew/resources/workspace/transfer/conflicts drive the real daemon",
    typeof cliRoot === "string"
      && cliWorkspaceBody?.agent_id === workspace.identity.agent_id
      && cliLock.status === 0
      && cliLockBody?.lock?.resource_id === "file:cli/lock.txt"
      && cliLockBody?.lock?.owner_agent_id === workspace.identity.agent_id
      && cliRenew.status === 0
      && cliRenewBody?.fence === cliLockBody?.lock?.fence
      && cliResources.status === 0
      && Array.isArray(cliResourcesBody?.resources)
      && cliResourcesBody.resources.some((resource) => resource.resource_id === "file:cli/lock.txt")
      && cliTransfer.status === 0
      && cliTransferBody?.transfers?.[0]?.sha256 === sha256(Buffer.from("sent by the CLI\n"))
      && cliTransferList.status === 0
      && cliTransferListBody?.transfers?.some((item) => item.transfer_id === cliTransferBody?.transfers?.[0]?.transfer_id)
      && cliTransferVisibleToB.transfers.some((item) => item.transfer_id === cliTransferBody?.transfers?.[0]?.transfer_id)
      && cliConflicts.status === 0
      && Array.isArray(cliConflictsBody?.conflicts)
      && cliUnlock.status === 0
      && cliUnlockBody?.status === "RELEASED",
    JSON.stringify({
      cliWorkspace: cliWorkspaceResult.status,
      cliLock: [cliLock.status, cliLock.stderr.slice(0, 160)],
      cliRenew: [cliRenew.status, cliRenew.stderr.slice(0, 160)],
      cliResources: cliResources.status,
      cliTransfer: [cliTransfer.status, cliTransfer.stderr.slice(0, 160)],
      cliTransferList: [cliTransferList.status, cliTransferList.stderr.slice(0, 160)],
      cliConflicts: [cliConflicts.status, cliConflicts.stderr.slice(0, 160)],
      cliUnlock: [cliUnlock.status, cliUnlock.stderr.slice(0, 160)],
    }),
  );

  // 15. Audit + state coverage ------------------------------------------------
  const audit = daemon.audit.readAll();
  const auditActions = new Set(audit.map((entry) => entry.action));
  check(
    "the audit chain covers trust, resources, locks, conflicts, workspace and transfers",
    daemon.audit.verify().ok
      && [
        "agent.trust_changed",
        "resource.registered",
        "lock.granted",
        "lock.renewed",
        "lock.expired",
        "lock.revoked",
        "conflict.opened",
        "conflict.resolved",
        "workspace.registered",
        "transfer.created",
        "transfer.accepted",
        "resource.force_unlock",
      ].every((action) => auditActions.has(action)),
    JSON.stringify([...auditActions].sort()),
  );
  const state = daemon.store.state();
  check(
    "every stored fact belongs to this workspace and no cross-workspace record exists",
    Object.values(state.messages).every(
      (record) => record.envelope === null || record.envelope.workspace_id === workspace.workspace_id,
    )
      && Object.values(state.workspaces).every(
        (record) => record.path.startsWith(path.join(workspace.state_dir, "agents")),
      )
      && Object.values(state.transfers).every(
        (record) => record.workspace_id === workspace.workspace_id,
      ),
  );

  return { checkCount };
}

main().then(({ checkCount: total }) => {
  console.log();
  if (failures.length > 0) {
    console.log(`mesh phase 3 checks FAILED (${failures.length}/${total})`);
    for (const client of openClients) {
      void client.close().catch(() => undefined);
    }
    for (const daemon of openDaemons) {
      void daemon.stop().catch(() => undefined);
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
    process.exit(1);
  }
  console.log("phase 3: two simulated transport clients, real locks/leases/fencing/conflicts and workspace transfers (no vendor agent support claimed)");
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
  console.log(`mesh phase 3 checks FAILED (uncaught: ${error.message})`);
  process.exit(1);
});
