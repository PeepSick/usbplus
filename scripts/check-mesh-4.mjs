#!/usr/bin/env node
// USB Agent Mesh — phase 4 conformance suite (offline, sandboxed HOME).
//
// Drives the real local daemon with THREE SIMULATED TRANSPORT CLIENTS (A, B, C)
// and real Ed25519 identities over the real loopback HTTP/WebSocket transport.
// They are NOT Claude Code, Codex or any vendor agent; no adapter exists in
// phase 4.
//
// Proves the phase-4 gate and the plan's suite bullets:
//   - three agents coordinate on A -> B -> C; B is BLOCKED until A completes and
//     becomes ready (QUEUED) event-driven, then C when B completes;
//   - handoff moves ownership with an audit entry, requires the eight-part
//     packet and the named receiver, and transfers no privilege;
//   - a dependency cycle is refused at creation and on an edge insert;
//   - a duplicate claim/assignment is refused; a non-owner cannot move status;
//   - false completion (no result / not IN_PROGRESS) is refused;
//   - an owner that disconnects mid-task blocks the task per the recorded policy
//     and is never silently reassigned;
//   - a decision is versioned, acks are counted, a supersede keeps history and
//     minority opinions;
//   - Council: non-members are refused, duplicate votes are refused, a forged
//     member identity is impossible (session identity only), membership and
//     threshold cannot be changed by a decision, and a passed decision changes
//     no trust level, grants no resource, overrides no operator denial and
//     executes no action.
//
// Run: node scripts/check-mesh-4.mjs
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

async function waitFor(predicate, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await sleep(25);
  }
  throw new Error(`${label} timed out after ${timeoutMs}ms`);
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-4-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");
const expiryRoot = path.join(home, ".usb-mesh-phase4b");
fs.mkdirSync(home, { recursive: true });
process.env.HOME = home;
process.env.USERPROFILE = home;
process.env.USB_MESH_HOME = stateRoot;

const openDaemons = [];
const openClients = [];
const openChildren = [];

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

function startMcp(args) {
  const child = spawn(process.execPath, [cliBin, "mcp", ...args], {
    env: cliEnv(),
    stdio: ["pipe", "pipe", "pipe"],
  });
  openChildren.push(child);
  let buffer = "";
  let stderr = "";
  let nextId = 1;
  const pending = new Map();
  child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString();
    let newline = buffer.indexOf("\n");
    while (newline >= 0) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      newline = buffer.indexOf("\n");
      if (line.length === 0) continue;
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        continue;
      }
      if (message.id !== undefined && pending.has(message.id)) {
        const entry = pending.get(message.id);
        pending.delete(message.id);
        clearTimeout(entry.timer);
        entry.resolve(message);
      }
    }
  });
  const request = (method, params) => new Promise((resolve, reject) => {
    const id = nextId;
    nextId += 1;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`mcp ${method} timed out (stderr: ${stderr.slice(-400)})`));
    }, 15000);
    pending.set(id, { resolve, timer });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });
  const notify = (method, params) => {
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  };
  const callTool = async (name, toolArgs = {}) => {
    const response = await request("tools/call", { name, arguments: toolArgs });
    if (response.error) throw new Error(JSON.stringify(response.error));
    const text = response.result?.content?.[0]?.text ?? "null";
    return { value: parseJson(text), isError: response.result?.isError === true };
  };
  return {
    request,
    notify,
    callTool,
    get stderr() { return stderr; },
    close() {
      try { child.stdin.end(); } catch { /* already closed */ }
      try { child.kill(); } catch { /* already gone */ }
    },
  };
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
  return { status: response.status, body: parseJson(text), text };
}

function errorOf(body) {
  if (!body || typeof body !== "object") return {};
  return body.error ?? {};
}

/** Minimal real WebSocket frame client over the real daemon socket. */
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

function packetFor(label) {
  return {
    task_context: `${label}: parser work is finished, wiring the reporter is not`,
    completed_work: `${label}: read src/parser.ts and wrote the tokenizer`,
    remaining_work: `${label}: connect the reporter and add two tests`,
    modified_files: ["src/parser.ts", "src/tokenizer.ts"],
    relevant_decisions: [],
    known_issues: ["the reporter drops the last token on empty input"],
    required_resources: ["file:src/parser.ts"],
    next_recommended_action: "start at src/reporter.ts and keep the tokenizer untouched",
  };
}

async function main() {
  build();
  check("packages/mesh builds (dist emitted)", fs.existsSync(distIndex) && fs.existsSync(distClient));
  const mesh = await import(pathToFileURL(distIndex).href);
  const { MeshClient, MeshApiError } = await import(pathToFileURL(distClient).href);

  const workspace = mesh.initWorkspace({
    stateRoot,
    name: "phase-4-suite",
    createIdentity: true,
  });
  const daemon = await mesh.startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 60_000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
    handoffTtlMs: 60_000,
  });
  openDaemons.push(daemon);

  const identityA = mesh.generateIdentity();
  const identityB = mesh.generateIdentity();
  const identityC = mesh.generateIdentity();
  const clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (phase 4)",
  });
  const clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (phase 4)",
  });
  const clientC = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityC,
    displayName: "simulated transport client C (phase 4)",
  });
  openClients.push(clientA, clientB, clientC);
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
  await clientC.heartbeat("ONLINE");
  check(
    "three simulated transport clients are registered over loopback",
    daemon.store.state().counts.agents === 3
      && new Set([clientA.agentId, clientB.agentId, clientC.agentId]).size === 3,
  );

  // 1. Dependency chain A -> B -> C -----------------------------------------
  const taskA = await clientA.createTask({ title: "tokenize the parser input" });
  const taskB = await clientA.createTask({
    title: "build the reporter",
    dependencies: [taskA.task_id],
  });
  const taskC = await clientA.createTask({
    title: "wire the reporter into the CLI",
    dependencies: [taskB.task_id],
  });
  check(
    "creation records CREATED -> QUEUED for a ready task and BLOCKED/dependencies_unmet for a waiting one",
    taskA.status === "QUEUED"
      && taskB.status === "BLOCKED"
      && taskB.blocking_reason === "dependencies_unmet"
      && taskC.status === "BLOCKED"
      && taskB.dependencies.includes(taskA.task_id)
      && taskC.dependencies.includes(taskB.task_id)
      && daemon.store.state().tasks[taskB.task_id].on_agent_lost === "BLOCKED",
    JSON.stringify({
      a: [taskA.status],
      b: [taskB.status, taskB.blocking_reason],
      c: [taskC.status, taskC.blocking_reason],
    }),
  );
  let blockedAssign = null;
  try {
    await clientA.assignTask(taskB.task_id, clientB.agentId);
  } catch (error) {
    blockedAssign = error;
  }
  check(
    "assignment of a dependency-blocked task is refused with dependency_unmet",
    blockedAssign instanceof MeshApiError
      && blockedAssign.status === 409
      && blockedAssign.code === "conflict"
      && blockedAssign.detail === "dependency_unmet",
    JSON.stringify(blockedAssign?.body ?? null),
  );

  // Agent sessions are refused on the operator-only routes.
  const agentCreate = await httpJson(
    daemon.httpUrl,
    "POST",
    "/mesh/v1/tasks",
    { token: clientA.sessionToken, body: { title: "an agent must not create tasks" } },
  );
  const agentAssign = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/tasks/${encodeURIComponent(taskA.task_id)}/assign`,
    { token: clientA.sessionToken, body: { agent_id: clientA.agentId } },
  );
  const agentCancel = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/tasks/${encodeURIComponent(taskA.task_id)}/cancel`,
    { token: clientA.sessionToken, body: {} },
  );
  check(
    "an agent session is refused on create, assign and cancel (operator-only routes)",
    agentCreate.status === 403
      && agentAssign.status === 403
      && agentCancel.status === 403
      && [agentCreate, agentAssign, agentCancel].every(
        (response) => errorOf(response.body).code === "unauthorized",
      ),
    JSON.stringify([agentCreate.status, agentAssign.status, agentCancel.status]),
  );

  // 2. Exactly one assignee: duplicate claim refused ------------------------
  const taskD = await clientA.createTask({ title: "independent docs task" });
  const claimed = await clientB.claimTask(taskD.task_id);
  let duplicateClaim = null;
  try {
    await clientC.claimTask(taskD.task_id);
  } catch (error) {
    duplicateClaim = error;
  }
  let duplicateAssign = null;
  try {
    await clientA.assignTask(taskD.task_id, clientC.agentId);
  } catch (error) {
    duplicateAssign = error;
  }
  check(
    "the first claim wins and a duplicate claim or assignment is refused (exactly one assignee)",
    claimed.assigned_agent === clientB.agentId
      && claimed.status === "ASSIGNED"
      && duplicateClaim instanceof MeshApiError
      && duplicateClaim.status === 409
      && duplicateClaim.detail === "task_already_assigned"
      && duplicateAssign instanceof MeshApiError
      && duplicateAssign.detail === "task_already_assigned"
      && daemon.store.state().tasks[taskD.task_id].assigned_agent === clientB.agentId,
    JSON.stringify({ claimed: claimed.assigned_agent, duplicateClaim: duplicateClaim?.detail }),
  );

  // 3. Ownership and false completion --------------------------------------
  const startedD = await clientB.setTaskStatus(taskD.task_id, "IN_PROGRESS");
  let falseCompletion = null;
  try {
    await clientB.setTaskStatus(taskD.task_id, "COMPLETED");
  } catch (error) {
    falseCompletion = error;
  }
  let foreignMove = null;
  try {
    await clientC.setTaskStatus(taskD.task_id, "REVIEW");
  } catch (error) {
    foreignMove = error;
  }
  check(
    "status moves are owner-only and completion without a result is refused",
    startedD.status === "IN_PROGRESS"
      && typeof startedD.started_at === "string"
      && falseCompletion instanceof MeshApiError
      && falseCompletion.status === 400
      && falseCompletion.detail === "result_required"
      && foreignMove instanceof MeshApiError
      && foreignMove.status === 403
      && foreignMove.detail === "not_assignee",
    JSON.stringify({ falseCompletion: falseCompletion?.detail, foreignMove: foreignMove?.detail }),
  );
  const completedD = await clientB.setTaskStatus(taskD.task_id, "COMPLETED", {
    result: { summary: "docs task done" },
  });
  check(
    "the owner completes a task with a result and the terminal state is immutable",
    completedD.status === "COMPLETED"
      && completedD.result?.summary === "docs task done"
      && typeof completedD.completed_at === "string",
  );
  let terminalMove = null;
  try {
    await clientB.setTaskStatus(taskD.task_id, "IN_PROGRESS");
  } catch (error) {
    terminalMove = error;
  }
  check(
    "a terminal task cannot move again",
    terminalMove instanceof MeshApiError
      && terminalMove.status === 409
      && terminalMove.detail === "task_terminal",
    JSON.stringify(terminalMove?.body ?? null),
  );

  // 4. Event-driven unblocking ---------------------------------------------
  await clientA.assignTask(taskA.task_id, clientA.agentId);
  await clientA.setTaskStatus(taskA.task_id, "IN_PROGRESS");
  const beforeCompleteB = daemon.store.state().tasks[taskB.task_id].status;
  await clientA.setTaskStatus(taskA.task_id, "COMPLETED", {
    result: { summary: "tokenizer landed" },
  });
  const afterCompleteB = daemon.store.state().tasks[taskB.task_id];
  const afterCompleteC = daemon.store.state().tasks[taskC.task_id];
  const unblockEvent = daemon.store
    .readAfter(0)
    .find((event) => event.type === "task.transitioned"
      && event.payload.task_id === taskB.task_id
      && event.payload.to === "QUEUED");
  check(
    "completing the dependency unblocks the dependent event-driven (BLOCKED -> QUEUED) and no further",
    beforeCompleteB === "BLOCKED"
      && afterCompleteB.status === "QUEUED"
      && afterCompleteB.blocking_reason === null
      && afterCompleteC.status === "BLOCKED"
      && unblockEvent !== undefined
      && unblockEvent.actor === clientA.agentId,
    JSON.stringify({ before: beforeCompleteB, b: afterCompleteB.status, c: afterCompleteC.status }),
  );

  // 5. Handoff: packet, ownership, audit, no privilege transfer ------------
  await clientA.assignTask(taskB.task_id, clientB.agentId);
  await clientB.setTaskStatus(taskB.task_id, "IN_PROGRESS");
  let incompletePacket = null;
  try {
    await clientB.offerHandoff(taskB.task_id, clientC.agentId, {
      ...packetFor("B"),
      known_issues: undefined,
    });
  } catch (error) {
    incompletePacket = error;
  }
  let foreignOffer = null;
  try {
    await clientA.offerHandoff(taskB.task_id, clientC.agentId, packetFor("A"));
  } catch (error) {
    foreignOffer = error;
  }
  check(
    "a handoff offer requires the complete eight-part packet and the current owner",
    incompletePacket instanceof MeshApiError
      && incompletePacket.status === 400
      && incompletePacket.detail === "handoff_packet_known_issues_required"
      && foreignOffer instanceof MeshApiError
      && foreignOffer.status === 403
      && foreignOffer.detail === "not_assignee",
    JSON.stringify({
      incompletePacket: incompletePacket?.detail,
      foreignOffer: foreignOffer?.detail,
    }),
  );
  const trustBeforeC = daemon.store.state().agents[clientC.agentId].trust_level;
  const locksBefore = Object.keys(daemon.store.state().locks).length;
  const resourcesBefore = Object.keys(daemon.store.state().resources).length;
  const handoff = await clientB.offerHandoff(taskB.task_id, clientC.agentId, packetFor("B"), "C owns the CLI");
  const stillOwnedByB = daemon.store.state().tasks[taskB.task_id].assigned_agent;
  let wrongReceiver = null;
  try {
    await clientA.acceptHandoff(taskB.task_id);
  } catch (error) {
    wrongReceiver = error;
  }
  const accepted = await clientC.acceptHandoff(taskB.task_id, handoff.handoff_id);
  const handoffAcceptedAudit = daemon.audit
    .readAll()
    .find((entry) => entry.action === "task.handoff_accepted"
      && entry.entity_id === handoff.handoff_id);
  check(
    "handoff keeps ownership with the offerer until the named receiver accepts, then moves it with an audit entry",
    handoff.phase === "OFFERED"
      && stillOwnedByB === clientB.agentId
      && wrongReceiver instanceof MeshApiError
      && wrongReceiver.status === 403
      && wrongReceiver.detail === "not_handoff_target"
      && accepted.task.assigned_agent === clientC.agentId
      && accepted.handoff.phase === "ACCEPTED"
      && typeof accepted.handoff.final_packet_hash === "string"
      && handoffAcceptedAudit !== undefined
      && handoffAcceptedAudit.detail.ownership_transferred === true,
    JSON.stringify({
      stillOwnedByB,
      after: accepted.task.assigned_agent,
      audit: handoffAcceptedAudit?.detail ?? null,
    }),
  );
  let previousOwnerMove = null;
  try {
    await clientB.setTaskStatus(taskB.task_id, "REVIEW");
  } catch (error) {
    previousOwnerMove = error;
  }
  check(
    "a handoff transfers ownership only: the previous owner loses status authority and the receiver gains no trust or resource",
    previousOwnerMove instanceof MeshApiError
      && previousOwnerMove.detail === "not_assignee"
      && daemon.store.state().agents[clientC.agentId].trust_level === trustBeforeC
      && Object.keys(daemon.store.state().locks).length === locksBefore
      && Object.keys(daemon.store.state().resources).length === resourcesBefore
      && daemon.store.state().tasks[taskB.task_id].required_capabilities.length === 0,
    JSON.stringify({ previousOwnerMove: previousOwnerMove?.detail, trust: trustBeforeC }),
  );
  await clientC.setTaskStatus(taskB.task_id, "COMPLETED", {
    result: { summary: "reporter built by C" },
  });
  const taskCReady = daemon.store.state().tasks[taskC.task_id];
  check(
    "the second dependency link unblocks C when B completes",
    taskCReady.status === "QUEUED",
    JSON.stringify(taskCReady),
  );

  // 6. Dependency cycles are refused ---------------------------------------
  const taskE = await clientA.createTask({ title: "cycle probe parent" });
  const taskF = await clientA.createTask({ title: "cycle probe child", dependencies: [taskE.task_id] });
  let cycleEdge = null;
  try {
    await clientA.addTaskDependency(taskE.task_id, taskF.task_id);
  } catch (error) {
    cycleEdge = error;
  }
  let selfDependency = null;
  try {
    await clientA.createTask({ title: "self cycle", dependencies: ["task_00000000000000000000000000"] });
  } catch (error) {
    selfDependency = error;
  }
  const explicitId = mesh.newTaskId();
  let selfCycle = null;
  try {
    await clientA.createTask({ title: "self cycle", taskId: explicitId, dependencies: [explicitId] });
  } catch (error) {
    selfCycle = error;
  }
  const graphIntact = daemon.store.state().tasks[taskE.task_id].dependencies;
  check(
    "a dependency edge that would close a cycle and a self-dependency are refused (dependency_cycle)",
    cycleEdge instanceof MeshApiError
      && cycleEdge.status === 409
      && cycleEdge.code === "conflict"
      && cycleEdge.detail === "dependency_cycle"
      && selfDependency instanceof MeshApiError
      && selfDependency.detail === "unknown_dependency"
      && selfCycle instanceof MeshApiError
      && selfCycle.detail === "dependency_cycle"
      && graphIntact.length === 0,
    JSON.stringify({ cycleEdge: cycleEdge?.detail, selfCycle: selfCycle?.detail, graphIntact }),
  );
  const edgeTarget = await clientA.createTask({ title: "an edge that is allowed" });
  const edgeHolder = await clientA.createTask({ title: "a task that gains an edge" });
  const edged = await clientA.addTaskDependency(edgeHolder.task_id, edgeTarget.task_id);
  check(
    "an acyclic dependency edge is recorded and blocks the dependent until it completes",
    edged.status === "BLOCKED"
      && edged.blocking_reason === "dependencies_unmet"
      && edged.dependencies.includes(edgeTarget.task_id)
      && daemon.store.state().tasks[edgeHolder.task_id].dependencies.length === 1,
    JSON.stringify(edged),
  );

  // 7. Council + decisions --------------------------------------------------
  const council = await clientA.createCouncil({
    name: "phase-4 design council",
    members: [clientA.agentId, clientB.agentId, clientC.agentId],
    threshold: "MAJORITY",
  });
  const memberJoin = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/councils/${encodeURIComponent(council.council_id)}/join`,
    { token: clientA.sessionToken, body: { agent_id: clientA.agentId } },
  );
  check(
    "the operator creates a Council with fixed members, threshold and quorum; an agent cannot join itself",
    council.members.length === 3
      && council.threshold === "MAJORITY"
      && council.quorum === 3
      && daemon.store.state().councils[council.council_id].members.length === 3
      && memberJoin.status === 403,
    JSON.stringify({ council, memberJoin: memberJoin.status }),
  );

  const identityD = mesh.generateIdentity();
  const clientD = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityD,
    displayName: "simulated transport client D (non-member)",
  });
  openClients.push(clientD);
  let nonMemberPropose = null;
  try {
    await clientD.proposeDecision({
      title: "outsider proposal",
      statement: "a non-member must not propose",
      alternatives: [{ description: "do nothing" }],
      councilId: council.council_id,
    });
  } catch (error) {
    nonMemberPropose = error;
  }
  check(
    "a non-member cannot propose into the Council",
    nonMemberPropose instanceof MeshApiError
      && nonMemberPropose.status === 403
      && nonMemberPropose.detail === "not_council_member",
    JSON.stringify(nonMemberPropose?.body ?? null),
  );

  const proposed = await clientA.proposeDecision({
    title: "reporter error policy",
    statement: "the reporter retries once, then reports a failure",
    alternatives: [
      { option_id: "retry", description: "retry once", tradeoffs: "slower" },
      { option_id: "fail_fast", description: "fail immediately", tradeoffs: "less resilient" },
    ],
    councilId: council.council_id,
  });
  check(
    "a Council member proposes version 1 of a decision; the record states it is record-only",
    proposed.version === 1
      && proposed.status === "PROPOSED"
      && proposed.passed === false
      && proposed.council_id === council.council_id
      && proposed.authority.record_only === true
      && proposed.authority.grants_trust === false
      && proposed.authority.grants_resources === false
      && proposed.authority.overrides_operator === false
      && proposed.authority.executes_action === false
      && proposed.alternatives.length === 2,
    JSON.stringify(proposed),
  );
  const ackB = await clientB.voteDecision(proposed.decision_id, "ACKNOWLEDGE");
  let duplicateVote = null;
  try {
    await clientB.voteDecision(proposed.decision_id, "OBJECT", { statement: "changed my mind" });
  } catch (error) {
    duplicateVote = error;
  }
  const ackA = await clientA.voteDecision(proposed.decision_id, "ACKNOWLEDGE");
  check(
    "acks are counted per member and a duplicate or replayed vote is refused",
    ackB.acks.length === 1
      && ackB.acks[0] === clientB.agentId
      && duplicateVote instanceof MeshApiError
      && duplicateVote.status === 409
      && duplicateVote.detail === "duplicate_vote"
      && ackA.acks.length === 2
      && ackA.passed === false,
    JSON.stringify({ acks: ackA.acks, duplicateVote: duplicateVote?.detail, passed: ackA.passed }),
  );

  // A forged member identity is impossible: the body's agent_id is ignored and
  // the vote is recorded against the authenticated session.
  const forged = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/decisions/${encodeURIComponent(proposed.decision_id)}/vote`,
    {
      token: clientD.sessionToken,
      body: { vote: "ACKNOWLEDGE", agent_id: clientA.agentId },
    },
  );
  check(
    "an agent cannot vote as another agent (identity comes from the session only)",
    forged.status === 403
      && errorOf(forged.body).detail === "not_council_member",
    JSON.stringify(forged.body),
  );

  const objected = await clientC.voteDecision(proposed.decision_id, "OBJECT", {
    statement: "the fail-fast path must stay for batch runs",
  });
  const passedBeforeExecute = objected.passed;
  const trustSnapshot = Object.fromEntries(
    Object.values(daemon.store.state().agents).map((agent) => [agent.agent_id, agent.trust_level]),
  );
  const resourceSnapshot = {
    resources: Object.keys(daemon.store.state().resources).length,
    locks: Object.keys(daemon.store.state().locks).length,
  };
  check(
    "an objection is retained as a minority opinion and the decision is disputed, not silently passed",
    objected.status === "DISPUTED"
      && objected.objections.length === 1
      && objected.objections[0].agent_id === clientC.agentId
      && objected.minority_opinions.length === 1
      && passedBeforeExecute === true,
    JSON.stringify({
      status: objected.status,
      objections: objected.objections,
      passed: passedBeforeExecute,
    }),
  );

  // Non-bypass: a decision payload that asks for authority is refused outright.
  const bypassProposals = [];
  for (const payload of [
    { trust_level: "TRUSTED" },
    { grant_resources: ["file:src/parser.ts"] },
    { override_operator: true },
    { add_member: clientD.agentId },
    { threshold: "UNANIMOUS" },
    { execute: "deploy" },
    { approvals: ["apr_00000000000000000000000000"] },
  ]) {
    const response = await httpJson(
      daemon.httpUrl,
      "POST",
      "/mesh/v1/decisions",
      {
        token: clientA.sessionToken,
        body: {
          title: "authority bypass attempt",
          statement: "try to obtain authority through a decision",
          alternatives: [{ description: "none" }],
          council_id: council.council_id,
          ...payload,
        },
      },
    );
    bypassProposals.push(response.status === 201 ? "ACCEPTED" : errorOf(response.body).detail);
  }
  const refusalCount = daemon.store.state().decisions[proposed.decision_id].length;
  check(
    "a decision cannot request trust, resources, an operator override, an approval, a member or a threshold change",
    bypassProposals.length === 7
      && bypassProposals.every((detail) => detail === "council_authority_denied")
      && Object.values(daemon.store.state().decisions).every(
        (versions) => versions.every((version) => version.title !== "authority bypass attempt"),
      )
      && refusalCount === 1,
    JSON.stringify({ bypassProposals, versionsOfProposal: refusalCount }),
  );
  const councilAfterBypass = await clientA.getCouncil(council.council_id);
  const resourcesAfter = {
    resources: Object.keys(daemon.store.state().resources).length,
    locks: Object.keys(daemon.store.state().locks).length,
  };
  const trustAfter = Object.fromEntries(
    Object.values(daemon.store.state().agents).map((agent) => [agent.agent_id, agent.trust_level]),
  );
  check(
    "a passed decision changes no trust level, grants no resource and executes nothing",
    passedBeforeExecute === true
      && JSON.stringify(trustAfter) === JSON.stringify(trustSnapshot)
      && resourcesAfter.resources === resourceSnapshot.resources
      && resourcesAfter.locks === resourceSnapshot.locks
      && councilAfterBypass.members.length === 3
      && councilAfterBypass.threshold === "MAJORITY"
      && daemon.store.state().decisions[proposed.decision_id]
        .every((version) => version.authority.executes_action === false),
    JSON.stringify({ trustAfter, resourcesAfter, council: councilAfterBypass.members.length }),
  );

  // 8. Supersede keeps the whole history -----------------------------------
  const superseded = await clientA.supersedeDecision(proposed.decision_id, {
    statement: "the reporter retries once, then reports a failure; batch mode keeps fail-fast",
    note: "incorporates C's objection",
  });
  const history = (await clientA.getDecision(proposed.decision_id)).history;
  const versionOne = history.find((version) => version.version === 1);
  check(
    "a supersede writes version 2, names its predecessor and keeps version 1 and its minority opinion",
    superseded.version === 2
      && superseded.supersedes === `${proposed.decision_id}@v1`
      && superseded.status === "PROPOSED"
      && superseded.minority_opinions.length === 1
      && superseded.minority_opinions[0].inherited === true
      && superseded.minority_opinions[0].agent_id === clientC.agentId
      && versionOne !== undefined
      && versionOne.status === "SUPERSEDED"
      && versionOne.superseded_by === `${proposed.decision_id}@v2`
      && versionOne.statement === proposed.statement
      && history.length === 2,
    JSON.stringify({
      version: superseded.version,
      supersedes: superseded.supersedes,
      inherited: superseded.minority_opinions,
      v1: versionOne?.status,
    }),
  );
  const decisionEvents = daemon.store.readAfter(0).filter((event) => event.type.startsWith("decision."));
  check(
    "the decision registry is append-only in the event log (propose, vote, supersede; no rewrite)",
    decisionEvents.some((event) => event.type === "decision.proposed")
      && decisionEvents.filter((event) => event.type === "decision.voted").length === 3
      && decisionEvents.filter((event) => event.type === "decision.superseded").length === 1
      && daemon.audit.readAll().some((entry) => entry.action === "decision.superseded"),
    JSON.stringify(decisionEvents.map((event) => event.type)),
  );

  // 9. Task events over the WebSocket --------------------------------------
  const ws = await connectWs(daemon.wsUrl, clientA.sessionToken);
  ws.send({ frame: "hello", protocol_version: "usb-mesh-protocol/v1", min_protocol_version: 1, max_protocol_version: 1 });
  await ws.waitFor((frame) => frame.frame === "welcome", "welcome");
  ws.send({ frame: "subscribe", scopes: [{ kind: "TASK" }, { kind: "DECISION" }, { kind: "COUNCIL" }] });
  const subscribed = await ws.waitFor((frame) => frame.frame === "subscribed", "subscribed");
  const wsTask = await clientA.createTask({ title: "task event probe" });
  const taskEvent = await ws.waitFor(
    (frame) => frame.frame === "event" && frame.event.type === "task.created"
      && frame.event.payload.task_id === wsTask.task_id,
    "task.created event",
  );
  await clientA.voteDecision(proposed.decision_id, "ACKNOWLEDGE");
  const decisionEvent = await ws.waitFor(
    (frame) => frame.frame === "event" && frame.event.type === "decision.voted"
      && frame.event.payload.decision_id === proposed.decision_id
      && frame.event.payload.version === 2,
    "decision.voted event",
  );
  ws.close();
  check(
    "task and decision events reach a WebSocket subscriber (TASK/DECISION/COUNCIL categories)",
    subscribed.scopes.includes("TASK")
      && subscribed.scopes.includes("DECISION")
      && subscribed.scopes.includes("COUNCIL")
      && taskEvent.event.payload.task_id === wsTask.task_id
      && decisionEvent.event.payload.agent_id === clientA.agentId,
    JSON.stringify({ subscribed: subscribed.scopes }),
  );
  await clientA.cancelTask(wsTask.task_id, "probe finished");

  // 10. Owner lost mid-task: BLOCKED, never reassigned (isolated short-TTL daemon)
  const expiryWorkspace = mesh.initWorkspace({
    stateRoot: expiryRoot,
    name: "phase-4-policy",
  });
  const expiryDaemon = await mesh.startDaemon({
    stateDir: expiryWorkspace.state_dir,
    heartbeatTtlMs: 1500,
    heartbeatSweepMs: 100,
    idleAfterMs: 60_000,
    handoffTtlMs: 150,
  });
  openDaemons.push(expiryDaemon);
  const identityX = mesh.generateIdentity();
  const identityY = mesh.generateIdentity();
  const clientX = await MeshClient.connect({
    stateDir: expiryWorkspace.state_dir,
    identity: identityX,
    displayName: "simulated transport client X (policy)",
  });
  const clientY = await MeshClient.connect({
    stateDir: expiryWorkspace.state_dir,
    identity: identityY,
    displayName: "simulated transport client Y (policy)",
  });
  openClients.push(clientX, clientY);
  await clientX.heartbeat("ONLINE");
  await clientY.heartbeat("ONLINE");
  const policyTask = await clientY.createTask({ title: "a task X starts and abandons" });
  await clientY.assignTask(policyTask.task_id, clientX.agentId);
  await clientX.setTaskStatus(policyTask.task_id, "IN_PROGRESS");
  const expiryTask = await clientY.createTask({ title: "a task whose handoff offer expires" });
  await clientY.assignTask(expiryTask.task_id, clientY.agentId);
  await clientY.setTaskStatus(expiryTask.task_id, "IN_PROGRESS");
  const expiringOffer = await clientY.offerHandoff(expiryTask.task_id, clientX.agentId, packetFor("Y"));
  await clientX.close();
  await sleep(300);
  const expiredView = await clientY.getTask(expiryTask.task_id);
  const expiryAudit = expiryDaemon.audit
    .readAll()
    .find((entry) => entry.action === "task.handoff_expired" && entry.entity_id === expiringOffer.handoff_id);
  check(
    "an offer that is not answered within its TTL expires, transfers nothing and is audited",
    expiredView.handoff === null
      && expiredView.handoffs.length === 1
      && expiredView.handoffs[0].phase === "EXPIRED"
      && expiredView.task.assigned_agent === clientY.agentId
      && expiryAudit !== undefined,
    JSON.stringify({ handoff: expiredView.handoffs[0] ?? null, audit: expiryAudit?.detail ?? null }),
  );
  await waitFor(
    () => expiryDaemon.store.state().tasks[policyTask.task_id].status === "BLOCKED",
    8000,
    "owner-lost BLOCKED",
  );
  const blockedPolicy = expiryDaemon.store.state().tasks[policyTask.task_id];
  const policyAudit = expiryDaemon.audit
    .readAll()
    .find((entry) => entry.action === "task.agent_lost" && entry.entity_id === policyTask.task_id);
  check(
    "an owner that disconnects mid-task leaves it BLOCKED with the recorded policy and is never silently reassigned",
    blockedPolicy.status === "BLOCKED"
      && blockedPolicy.blocking_reason === "agent_lost"
      && blockedPolicy.agent_lost === true
      && blockedPolicy.on_agent_lost === "BLOCKED"
      && blockedPolicy.assigned_agent === clientX.agentId
      && policyAudit !== undefined
      && policyAudit.detail.policy === "BLOCKED",
    JSON.stringify({
      status: blockedPolicy.status,
      blocking_reason: blockedPolicy.blocking_reason,
      assignee: blockedPolicy.assigned_agent,
      audit: policyAudit?.detail ?? null,
    }),
  );

  // 11. CLI surfaces --------------------------------------------------------
  // The first CLI command registers the CLI identity (a real agent session), so
  // a later operator assignment can name it.
  const cliWarmup = await runCli(["task", "list", "--json", "--root", stateRoot]);
  const cliCreate = await runCli(["task", "create", "--title", "task from the CLI", "--json", "--root", stateRoot]);
  const cliCreateBody = parseJson(cliCreate.stdout);
  const cliCreatedId = cliCreateBody?.task_id;
  if (typeof cliCreatedId === "string") {
    await clientA.assignTask(cliCreatedId, workspace.identity.agent_id);
  }
  const cliList = await runCli(["task", "list", "--json", "--root", stateRoot]);
  const cliListBody = parseJson(cliList.stdout);
  const cliStatus = await runCli([
    "task", "status", cliCreatedId ?? "", "IN_PROGRESS", "--json", "--root", stateRoot,
  ]);
  const cliStatusBody = parseJson(cliStatus.stdout);
  const cliShow = await runCli(["task", "show", cliCreatedId ?? "", "--json", "--root", stateRoot]);
  const cliShowBody = parseJson(cliShow.stdout);
  const cliHandoff = await runCli([
    "task", "handoff", cliCreatedId ?? "",
    "--to", clientA.agentId,
    "--context", "cli context", "--completed", "cli completed", "--remaining", "cli remaining",
    "--files", "a.ts,b.ts", "--decisions", "", "--issues", "none", "--resources", "file:a.ts",
    "--next", "cli next",
    "--json", "--root", stateRoot,
  ]);
  const cliHandoffBody = parseJson(cliHandoff.stdout);
  const cliAccepted = typeof cliHandoffBody?.handoff_id === "string"
    ? await clientA.acceptHandoff(cliCreatedId, cliHandoffBody.handoff_id)
    : null;
  check(
    "CLI task create/list/status/show/handoff drive the real daemon",
    cliWarmup.status === 0
      && cliCreate.status === 0
      && cliCreateBody?.status === "QUEUED"
      && cliList.status === 0
      && Array.isArray(cliListBody?.tasks)
      && cliListBody.tasks.some((task) => task.task_id === cliCreatedId)
      && cliStatus.status === 0
      && cliStatusBody?.status === "IN_PROGRESS"
      && cliShow.status === 0
      && cliShowBody?.task?.task_id === cliCreatedId
      && cliHandoff.status === 0
      && cliHandoffBody?.phase === "OFFERED"
      && cliAccepted?.task.assigned_agent === clientA.agentId,
    JSON.stringify({
      create: [cliCreate.status, cliCreate.stderr.slice(0, 200)],
      list: cliList.status,
      status: [cliStatus.status, cliStatus.stderr.slice(0, 200)],
      show: cliShow.status,
      handoff: [cliHandoff.status, cliHandoff.stderr.slice(0, 200)],
    }),
  );

  const cliCouncil = await runCli([
    "council", "create", "--name", "cli council",
    "--members", `${clientA.agentId},${workspace.identity.agent_id}`,
    "--json", "--root", stateRoot,
  ]);
  const cliCouncilBody = parseJson(cliCouncil.stdout);
  const cliPropose = await runCli([
    "decision", "propose", "--title", "cli decision", "--statement", "the CLI can propose",
    "--alternative", "do it", "--council", cliCouncilBody?.council_id ?? "",
    "--json", "--root", stateRoot,
  ]);
  const cliProposeBody = parseJson(cliPropose.stdout);
  const cliVote = await runCli([
    "decision", "vote", cliProposeBody?.decision_id ?? "", "--vote", "ACKNOWLEDGE",
    "--json", "--root", stateRoot,
  ]);
  const cliVoteBody = parseJson(cliVote.stdout);
  const cliDecisionList = await runCli(["decision", "list", "--json", "--root", stateRoot]);
  const cliDecisionListBody = parseJson(cliDecisionList.stdout);
  const cliCouncilList = await runCli(["council", "list", "--json", "--root", stateRoot]);
  const cliCouncilListBody = parseJson(cliCouncilList.stdout);
  check(
    "CLI council create/list plus decision propose/vote/list drive the real daemon",
    cliCouncil.status === 0
      && /^council_[0-9A-HJKMNP-TV-Z]{26}$/.test(cliCouncilBody?.council_id ?? "")
      && cliPropose.status === 0
      && cliProposeBody?.version === 1
      && cliVote.status === 0
      && cliVoteBody?.acks?.includes?.(workspace.identity.agent_id)
      && cliDecisionList.status === 0
      && Array.isArray(cliDecisionListBody?.decisions)
      && cliDecisionListBody.decisions.some((decision) => decision.decision_id === cliProposeBody?.decision_id)
      && cliCouncilList.status === 0
      && Array.isArray(cliCouncilListBody?.councils)
      && cliCouncilListBody.councils.some((item) => item.council_id === cliCouncilBody?.council_id),
    JSON.stringify({
      council: [cliCouncil.status, cliCouncil.stderr.slice(0, 200)],
      propose: [cliPropose.status, cliPropose.stderr.slice(0, 200)],
      vote: [cliVote.status, cliVote.stderr.slice(0, 200)],
      list: [cliDecisionList.status, cliCouncilList.status],
    }),
  );

  // 12. MCP access surface: 23 tools, tasks visible, operator tools fail closed
  const mcp = startMcp(["--agent", "phase4-mcp", "--root", stateRoot]);
  await mcp.request("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "check-mesh-4", version: "0.0.0" },
  });
  mcp.notify("notifications/initialized", {});
  const toolsList = await mcp.request("tools/list", {});
  const toolNames = (toolsList.result?.tools ?? []).map((tool) => tool.name);
  const mcpTasks = await mcp.callTool("mesh_task_list", {});
  const mcpCouncils = await mcp.callTool("mesh_council_list", {});
  const mcpCreate = await mcp.callTool("mesh_task_create", { title: "no operator authority here" });
  check(
    "MCP exposes 23 mesh_* tools; task/council reads work and operator-only creation fails closed",
    toolNames.length === 23
      && toolNames.every((name) => name.startsWith("mesh_"))
      && toolNames.includes("mesh_task_handoff_accept")
      && toolNames.includes("mesh_decision_vote")
      && mcpTasks.isError === false
      && Array.isArray(mcpTasks.value.tasks)
      && mcpTasks.value.tasks.length > 0
      && mcpCouncils.isError === false
      && Array.isArray(mcpCouncils.value.councils)
      && mcpCreate.isError === true
      && mcpCreate.value.error?.detail === "operator_authority_required",
    JSON.stringify({
      tools: toolNames.length,
      tasks: mcpTasks.value?.tasks?.length,
      create: mcpCreate.value,
    }),
  );
  mcp.close();

  // 13. Audit and state coverage -------------------------------------------
  const audit = daemon.audit.readAll();
  const actions = new Set(audit.map((entry) => entry.action));
  check(
    "the audit chain covers task, handoff, decision and council mutations",
    daemon.audit.verify().ok
      && [
        "task.created",
        "task.assigned",
        "task.claimed",
        "task.started",
        "task.completed",
        "task.handoff_offered",
        "task.handoff_accepted",
        "task.dependency_added",
        "decision.proposed",
        "decision.acknowledged",
        "decision.objected",
        "decision.superseded",
        "council.created",
      ].every((action) => actions.has(action)),
    JSON.stringify([...actions].sort()),
  );
  const state = daemon.store.state();
  check(
    "every task, handoff and decision belongs to this workspace; no cross-workspace record exists",
    Object.values(state.tasks).every((task) => task.workspace_id === workspace.workspace_id)
      && Object.values(state.decisions).flat().every(
        (decision) => decision.decision_id.startsWith("dec_") && decision.version >= 1,
      )
      && Object.values(state.councils).every(
        (council) => council.members.every((member) => state.agents[member] !== undefined),
      ),
    JSON.stringify({ tasks: state.counts.tasks, decisions: state.counts.decisions }),
  );

  return { checkCount };
}

main().then(({ checkCount: total }) => {
  console.log();
  if (failures.length > 0) {
    console.log(`mesh phase 4 checks FAILED (${failures.length}/${total})`);
    for (const client of openClients) void client.close().catch(() => undefined);
    for (const daemon of openDaemons) void daemon.stop().catch(() => undefined);
    for (const child of openChildren) { try { child.kill(); } catch { /* gone */ } }
    fs.rmSync(sandbox, { recursive: true, force: true });
    process.exit(1);
  }
  console.log("phase 4: three simulated transport clients, a dependency DAG with event-driven unblocking, audited handoff, append-only decisions and a non-executing Council (no vendor agent support claimed)");
  fs.rmSync(sandbox, { recursive: true, force: true });
  process.exit(0);
}).catch(async (error) => {
  console.error(error);
  for (const client of openClients) await client.close().catch(() => undefined);
  for (const daemon of openDaemons) await daemon.stop().catch(() => undefined);
  for (const child of openChildren) { try { child.kill(); } catch { /* gone */ } }
  fs.rmSync(sandbox, { recursive: true, force: true });
  console.log();
  console.log(`mesh phase 4 checks FAILED (uncaught: ${error.message})`);
  process.exit(1);
});
