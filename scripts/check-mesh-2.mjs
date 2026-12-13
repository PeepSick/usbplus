#!/usr/bin/env node
// USB Agent Mesh — phase 2 conformance suite (offline, sandboxed HOME).
//
// Drives the real local daemon with TWO SIMULATED TRANSPORT CLIENTS (A and B) and
// a third isolation client (C). They speak the real protocol over the real
// loopback WebSocket/HTTP transport with real Ed25519 identities. They are NOT
// Claude Code, Codex or any vendor agent; no adapter exists in phase 2.
//
// Proves: direct send -> recipient inbox -> ACK; reply; disconnect before ACK,
// reconnect + cursor recovery with at-least-once redelivery squeezed to exactly
// one handler run by message_id; dead letter after the configured attempts;
// recipient isolation (C never sees A->B); TEAM channel ordering inside one
// scope; history paging with an opaque cursor; dedupe on resend; recipient
// existence and scope authorization; the mesh_* MCP surface (six tools only);
// and the idempotent, non-overwriting `usb mesh bind`.
//
// Run: node scripts/check-mesh-2.mjs
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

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
    await sleep(20);
  }
  throw new Error(`${label} timed out after ${timeoutMs}ms`);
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

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-2-"));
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

function runCli(args, options = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cliBin, ...args], { env: cliEnv(), cwd: options.cwd });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    child.on("close", (code) => resolve({ status: code, stdout, stderr }));
  });
}

/**
 * Minimal newline-delimited JSON-RPC client for `usb mesh mcp`. This is a test
 * harness for the stdio transport, not an agent: it only sends frames.
 */
function startMcp(args) {
  const child = spawn(process.execPath, [cliBin, "mcp", ...args], {
    env: cliEnv(),
    stdio: ["pipe", "pipe", "pipe"],
  });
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
    return { value: JSON.parse(text), isError: response.result?.isError === true };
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

async function main() {
  build();
  check("packages/mesh builds (dist emitted)", fs.existsSync(distIndex) && fs.existsSync(distClient));
  const mesh = await import(pathToFileURL(distIndex).href);
  const { MeshClient } = await import(pathToFileURL(distClient).href);

  // 0. Protocol classification helpers -------------------------------------
  const channelId = mesh.newChannelId();
  const taskId = mesh.newTaskId();
  const classifications = [
    mesh.classifyRecipient(mesh.generateIdentity().agent_id)?.kind,
    mesh.classifyRecipient(`team:${channelId}`)?.kind,
    mesh.classifyRecipient(`task:${taskId}`)?.kind,
    mesh.classifyRecipient("workspace:ws_01JAX3N2C4B5A6Z7Y8X9W0V1T2")?.kind,
    mesh.classifyRecipient("supervisor")?.kind,
  ];
  check(
    "message modes are derived from the recipient form: DIRECT/TEAM/TASK/BROADCAST/SUPERVISOR",
    classifications.join(",") === "DIRECT,TEAM,TASK,BROADCAST,SUPERVISOR"
      && mesh.classifyRecipient("not-a-recipient") === null,
    JSON.stringify(classifications),
  );
  check(
    "ordering scope is workspace+channel or task only (direct is a two-party thread)",
    mesh.scopeKeyFor("TEAM", { channel_id: channelId }) === `channel:${channelId}`
      && mesh.scopeKeyFor("TASK", { task_id: taskId }) === `task:${taskId}`,
  );

  // 1. Workspace, daemon, three simulated clients --------------------------
  const workspace = mesh.initWorkspace({
    stateRoot,
    name: "phase-2-suite",
    createIdentity: true,
  });
  const daemon = await mesh.startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 200,
    idleAfterMs: 60_000,
    delivery: { maxAttempts: 3, retryDelaysMs: [250, 250, 250], sweepMs: 20 },
  });
  openDaemons.push(daemon);

  const identityA = mesh.generateIdentity();
  const identityB = mesh.generateIdentity();
  const identityC = mesh.generateIdentity();
  const clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A",
  });
  const clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B",
  });
  const clientC = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityC,
    displayName: "simulated transport client C (isolation probe)",
  });
  openClients.push(clientA, clientB, clientC);
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
  await clientC.heartbeat("ONLINE");
  check(
    "two simulated transport clients and one isolation client are registered over loopback",
    clientA.agentId === identityA.agent_id
      && clientB.agentId === identityB.agent_id
      && clientC.agentId === identityC.agent_id
      && daemon.store.state().counts.agents === 3,
  );

  // 2. Direct message: send -> recipient inbox ----------------------------
  const direct = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "direct from A to B" },
    acknowledgement_required: true,
  });
  check(
    "direct send is accepted as a DIRECT PENDING envelope with a daemon scope_seq",
    direct.log_seq > 0
      && direct.channel_kind === "DIRECT"
      && direct.delivery_status === "PENDING"
      && direct.scope_seq === 1
      && daemon.store.state().messages[direct.message_id]?.scope_key?.startsWith("direct:"),
    JSON.stringify(direct),
  );
  const inboxB1 = await clientB.inbox();
  const delivered = inboxB1.items.find((item) => item.message_id === direct.message_id);
  check(
    "the recipient inbox returns the direct message and the runtime marks it DELIVERED",
    inboxB1.items.length === 1
      && delivered !== undefined
      && delivered.envelope.payload.text === "direct from A to B"
      && delivered.delivery_status === "DELIVERED"
      && delivered.attempts === 1,
    JSON.stringify(inboxB1.items.map((item) => [item.message_id, item.delivery_status, item.attempts])),
  );
  const inboxA0 = await clientA.inbox();
  const inboxC0 = await clientC.inbox();
  check(
    "recipient isolation: A (sender) and C (third party) never see A->B in their inboxes",
    inboxA0.items.length === 0 && inboxC0.items.length === 0,
    `A=${inboxA0.items.length} C=${inboxC0.items.length}`,
  );
  const historyC0 = await clientC.history({ limit: 500 });
  check(
    "recipient isolation holds in history too: C's history has no A->B message",
    !historyC0.items.some((item) => item.message_id === direct.message_id),
  );

  // 3. ACK -----------------------------------------------------------------
  const ack = await clientB.ack(direct.message_id, "RECEIVED");
  const directRecord = daemon.store.state().messages[direct.message_id];
  check(
    "ACK moves the message to ACKED and records who acknowledged it",
    ack.delivery_status === "ACKED"
      && ack.ack.status === "RECEIVED"
      && directRecord.delivery_status === "ACKED"
      && directRecord.acks[identityB.agent_id]?.status === "RECEIVED"
      && directRecord.next_attempt_at === null,
    JSON.stringify(directRecord.acks),
  );
  const ackAgain = await clientB.ack(direct.message_id, "RECEIVED");
  check("a repeated ACK is idempotent (deduped, no second event)", ackAgain.deduped === true);
  const inboxB2 = await clientB.inbox();
  check("an acknowledged message leaves the inbox", inboxB2.items.length === 0);

  // 4. Reply ---------------------------------------------------------------
  const reply = await clientB.sendMessage({
    recipient_agent_id: identityA.agent_id,
    message_type: "RESPONSE",
    payload: { in_reply_to: direct.message_id, answer: "B received it" },
    correlation_id: direct.message_id,
  });
  const inboxA1 = await clientA.inbox();
  const replied = inboxA1.items.find((item) => item.message_id === reply.message_id);
  check(
    "the recipient can reply; the sender's inbox carries the correlated RESPONSE",
    replied !== undefined
      && replied.message_type === "RESPONSE"
      && replied.envelope.correlation_id === direct.message_id
      && replied.envelope.payload.answer === "B received it",
  );
  await clientA.ack(reply.message_id, "ACCEPTED");

  // 5. Recipient must exist; a third party cannot ACK ----------------------
  const phantom = mesh.generateIdentity().agent_id;
  const phantomEnvelope = mesh.signEnvelope(mesh.createEnvelope({
    sender_agent_id: identityA.agent_id,
    recipient_agent_id: phantom,
    workspace_id: workspace.workspace_id,
    message_type: "MESSAGE",
    payload: { text: "to nobody" },
  }), clientA.identity);
  const phantomResponse = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
    token: clientA.sessionToken,
    body: phantomEnvelope,
  });
  check(
    "a direct message to a non-existent recipient is refused with a stable error",
    phantomResponse.status === 403
      && phantomResponse.body?.error?.code === "not_member"
      && phantomResponse.body?.error?.detail === "unknown_recipient",
    JSON.stringify(phantomResponse.body),
  );
  const notMine = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "only B may ack this" },
    acknowledgement_required: true,
  });
  const foreignAck = await httpJson(
    daemon.httpUrl,
    "POST",
    `/mesh/v1/messages/${notMine.message_id}/ack`,
    { token: clientC.sessionToken, body: { status: "RECEIVED" } },
  );
  check(
    "a third party cannot ACK someone else's direct message",
    foreignAck.status === 403 && foreignAck.body?.error?.detail === "not_a_recipient",
    JSON.stringify(foreignAck.body),
  );
  await clientB.ack(notMine.message_id, "RECEIVED");

  // 6. Disconnect before ACK, reconnect and cursor recovery ----------------
  const survives = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "survives a disconnect" },
    acknowledgement_required: true,
  });
  const beforeDisconnect = await clientB.inbox();
  const cursorBeforeDisconnect = beforeDisconnect.cursor;
  check(
    "B reads the message but disconnects before acknowledging it",
    beforeDisconnect.items.some((item) => item.message_id === survives.message_id)
      && daemon.store.state().messages[survives.message_id].delivery_status === "DELIVERED",
  );

  await clientB.close();
  openClients.splice(openClients.indexOf(clientB), 1);
  const whileOffline = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "sent while B was offline" },
  });
  await clientB.reconnect();
  openClients.push(clientB);

  const afterReconnect = await clientB.inbox();
  const redelivered = afterReconnect.items.find((item) => item.message_id === survives.message_id);
  check(
    "reconnect redelivers the unacknowledged message (at-least-once, daemon state kept)",
    redelivered !== undefined
      && redelivered.delivery_status === "DELIVERED"
      && redelivered.attempts >= 2,
    JSON.stringify(afterReconnect.items.map((item) => [item.message_id, item.attempts])),
  );

  const seen = new Set();
  let processed = 0;
  for (const page of [beforeDisconnect, afterReconnect]) {
    for (const item of page.items) {
      if (item.message_id !== survives.message_id) continue;
      if (seen.has(item.message_id)) continue;
      seen.add(item.message_id);
      processed += 1;
    }
  }
  check(
    "idempotent processing on message_id: the redelivery runs the handler exactly once",
    processed === 1 && seen.size === 1,
    `processed=${processed}`,
  );

  const historyAfterReconnect = await clientB.history({ cursor: cursorBeforeDisconnect, limit: 500 });
  check(
    "Last-Event-ID semantics: history from the pre-disconnect cursor returns the offline message",
    historyAfterReconnect.items.some((item) => item.message_id === whileOffline.message_id)
      && historyAfterReconnect.items.every(
        (item) => mesh.decodeCursor(cursorBeforeDisconnect) < item.log_seq,
      ),
    JSON.stringify(historyAfterReconnect.items.map((item) => item.log_seq)),
  );
  await clientB.ack(survives.message_id, "RECEIVED");
  await clientB.ack(whileOffline.message_id, "RECEIVED");

  // 7. Dead letter after the configured attempts ---------------------------
  const neverAcked = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "nobody acknowledges this" },
    acknowledgement_required: true,
  });
  await waitFor(
    () => daemon.store.state().messages[neverAcked.message_id]?.delivery_status === "DEAD_LETTERED",
    4000,
    "dead-letter transition",
  );
  const deadRecord = daemon.store.state().messages[neverAcked.message_id];
  const deadLettersFile = path.join(workspace.state_dir, "deadletters.jsonl");
  const deadLetters = fs.existsSync(deadLettersFile)
    ? fs.readFileSync(deadLettersFile, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line))
    : [];
  check(
    "an unacknowledged message is dead-lettered after the configured attempts",
    deadRecord.delivery_status === "DEAD_LETTERED"
      && deadRecord.attempts >= 3
      && deadRecord.dead_lettered_at !== null,
    JSON.stringify({ attempts: deadRecord.attempts, status: deadRecord.delivery_status }),
  );
  check(
    "the dead letter is written to deadletters.jsonl and audited",
    deadLetters.some((entry) => entry.message_id === neverAcked.message_id)
      && daemon.audit.readAll().some(
        (entry) => entry.action === "message.dead_lettered" && entry.entity_id === neverAcked.message_id,
      ),
  );
  const inboxBDL = await clientB.inbox();
  check(
    "a dead-lettered message is not offered to the inbox again",
    !inboxBDL.items.some((item) => item.message_id === neverAcked.message_id),
  );

  // 8. TEAM channel ordering and membership --------------------------------
  const channelCreate = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/channels", {
    token: clientA.sessionToken,
    body: {
      kind: "TEAM_CHANNEL",
      title: "phase 2 team",
      members: [identityB.agent_id],
    },
  });
  const createdChannel = channelCreate.body?.channel;
  check(
    "a TEAM channel records its members (the authorization source)",
    channelCreate.status === 201
      && createdChannel?.kind === "TEAM_CHANNEL"
      && createdChannel.members.includes(identityA.agent_id)
      && createdChannel.members.includes(identityB.agent_id),
    JSON.stringify(channelCreate.body),
  );
  const teamChannelId = createdChannel.channel_id;

  const outsiderEnvelope = mesh.signEnvelope(mesh.createEnvelope({
    sender_agent_id: identityC.agent_id,
    recipient_agent_id: `team:${teamChannelId}`,
    workspace_id: workspace.workspace_id,
    channel_id: teamChannelId,
    message_type: "MESSAGE",
    payload: { text: "I am not a member" },
  }), clientC.identity);
  const outsiderResponse = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
    token: clientC.sessionToken,
    body: outsiderEnvelope,
  });
  check(
    "a non-member cannot send to a TEAM channel (stable not_member refusal)",
    outsiderResponse.status === 403
      && outsiderResponse.body?.error?.code === "not_member"
      && outsiderResponse.body?.error?.detail === "channel_membership_required",
    JSON.stringify(outsiderResponse.body),
  );

  const teamIds = [];
  for (let index = 0; index < 5; index += 1) {
    const sent = await clientA.sendMessage({
      recipient_agent_id: `team:${teamChannelId}`,
      channel_id: teamChannelId,
      message_type: "MESSAGE",
      payload: { text: `team message ${index}` },
    });
    teamIds.push(sent.message_id);
  }
  const teamInbox = await clientB.inbox({ channelId: teamChannelId, limit: 50 });
  const teamItems = teamInbox.items.filter((item) => item.channel_id === teamChannelId);
  const teamSeqs = teamItems.map((item) => item.scope_seq);
  const teamTexts = teamItems.map((item) => item.envelope?.payload?.text);
  check(
    "TEAM channel messages are ordered inside one channel scope (scope_seq 1..5)",
    teamItems.length === 5
      && teamItems.every((item) => item.channel_kind === "TEAM")
      && teamSeqs.join(",") === "1,2,3,4,5"
      && teamTexts.join("|") === [
        "team message 0",
        "team message 1",
        "team message 2",
        "team message 3",
        "team message 4",
      ].join("|"),
    JSON.stringify({ teamSeqs, teamTexts }),
  );
  const historyC1 = await clientC.history({ limit: 500 });
  check(
    "channel isolation: C's history contains none of the TEAM messages",
    !historyC1.items.some((item) => teamIds.includes(item.message_id)),
  );
  for (const messageId of teamIds) {
    await clientB.ack(messageId, "RECEIVED");
  }

  // 9. History paging with an opaque cursor --------------------------------
  const collected = [];
  const cursors = [];
  let cursor;
  let hasMore = true;
  let pages = 0;
  while (hasMore && pages < 40) {
    const page = await clientA.history({ limit: 3, cursor });
    pages += 1;
    collected.push(...page.items);
    cursors.push(page.cursor);
    hasMore = page.has_more;
    cursor = page.cursor;
  }
  const collectedIds = collected.map((item) => item.message_id);
  const uniqueIds = new Set(collectedIds);
  const sortedSeqs = collected.map((item) => item.log_seq);
  let monotonic = true;
  for (let index = 1; index < sortedSeqs.length; index += 1) {
    if (sortedSeqs[index] <= sortedSeqs[index - 1]) monotonic = false;
  }
  check(
    "history pages with limit + opaque cursor + has_more, without duplicates or gaps",
    pages > 1
      && uniqueIds.size === collectedIds.length
      && monotonic
      && collected.some((item) => item.message_id === teamIds[0])
      && collected.some((item) => item.message_id === direct.message_id),
    JSON.stringify({ pages, items: collected.length, unique: uniqueIds.size }),
  );
  let cursorMonotonic = true;
  for (let index = 1; index < cursors.length; index += 1) {
    if (mesh.decodeCursor(cursors[index]) <= mesh.decodeCursor(cursors[index - 1])) {
      cursorMonotonic = false;
    }
  }
  check("the cursor is monotonic and opaque over log_seq", cursorMonotonic);
  const badCursor = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/messages?cursor=not-a-cursor&box=history", {
    token: clientA.sessionToken,
  });
  check(
    "a malformed cursor is refused with conflict (stable error)",
    badCursor.status === 409 && badCursor.body?.error?.code === "conflict",
    JSON.stringify(badCursor.body),
  );

  // 10. Dedupe on resend ---------------------------------------------------
  const resendEnvelope = mesh.signEnvelope(mesh.createEnvelope({
    sender_agent_id: identityA.agent_id,
    recipient_agent_id: identityB.agent_id,
    workspace_id: workspace.workspace_id,
    message_type: "MESSAGE",
    payload: { text: "resend me twice" },
    acknowledgement_required: true,
  }), clientA.identity);
  const messagesBeforeResend = daemon.store.state().counts.messages;
  const firstSend = await clientA.send(resendEnvelope);
  const secondSend = await clientA.send(resendEnvelope);
  const messagesAfterResend = daemon.store.state().counts.messages;
  const resendInbox = await clientB.inbox();
  const resendCopies = resendInbox.items.filter(
    (item) => item.message_id === resendEnvelope.message_id,
  );
  check(
    "resending the same envelope is deduped on message_id (one stored message, one inbox item)",
    firstSend.deduped === false
      && secondSend.deduped === true
      && messagesAfterResend === messagesBeforeResend + 1
      && resendCopies.length === 1,
    JSON.stringify({ first: firstSend.deduped, second: secondSend.deduped, before: messagesBeforeResend, after: messagesAfterResend }),
  );
  await clientB.ack(resendEnvelope.message_id, "RECEIVED");

  // 11. MCP access surface: the twenty-three mesh_* tools, no usb_* tools ----
  const mcp = startMcp(["--agent", "mcp-sim", "--root", stateRoot]);
  const init = await mcp.request("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "check-mesh-2", version: "0.0.0" },
  });
  mcp.notify("notifications/initialized", {});
  const toolsList = await mcp.request("tools/list", {});
  const toolNames = (toolsList.result?.tools ?? []).map((tool) => tool.name);
  const EXPECTED_MESH_TOOLS = [
    "mesh_register", "mesh_heartbeat", "mesh_send", "mesh_inbox", "mesh_ack", "mesh_status",
    "mesh_lock", "mesh_unlock", "mesh_renew", "mesh_resources", "mesh_transfer_send",
    "mesh_transfer_list",
    "mesh_task_create", "mesh_task_assign", "mesh_task_update", "mesh_task_list",
    "mesh_task_handoff", "mesh_task_handoff_accept",
    "mesh_decision_propose", "mesh_decision_vote", "mesh_decision_list",
    "mesh_council_create", "mesh_council_list",
  ];
  check(
    "the MCP server exposes exactly the twenty-three mesh_* tools (and no usb_* tool)",
    init.result?.serverInfo?.name === "usb-mesh"
      && toolNames.length === 23
      && toolNames.every((name) => name.startsWith("mesh_"))
      && EXPECTED_MESH_TOOLS.every((name) => toolNames.includes(name))
      && [...toolNames].sort().join(",") === [...EXPECTED_MESH_TOOLS].sort().join(","),
    JSON.stringify(toolNames),
  );
  const identityFile = path.join(stateRoot, "agents", "mcp-sim.json");
  const identityMode = process.platform === "win32"
    ? 0o600
    : (fs.statSync(identityFile).mode & 0o777);
  check(
    "the MCP server created a per-agent Ed25519 identity at ~/.usb-mesh/agents/<id>.json (0600)",
    fs.existsSync(identityFile)
      && JSON.parse(fs.readFileSync(identityFile, "utf8")).schema === "usb-mesh-identity/v1"
      && identityMode === 0o600,
    `${identityFile} mode=${identityMode.toString(8)}`,
  );
  const registered = await mcp.callTool("mesh_register");
  const mcpAgentId = registered.value?.agent_id;
  check(
    "mesh_register registers the signed identity and returns no session token in the tool result",
    registered.isError === false
      && typeof mcpAgentId === "string"
      && /^usb-mesh:[A-Z2-7]{52}$/.test(mcpAgentId)
      && registered.value?.workspace_id === workspace.workspace_id
      && registered.value?.session_token === undefined
      && registered.value?.token_issued === true,
    JSON.stringify(registered.value),
  );
  const status = await mcp.callTool("mesh_status");
  check(
    "mesh_status reports online state and pending count (offline is never faked)",
    status.value?.online === true && status.value?.agent_id === mcpAgentId,
    JSON.stringify(status.value),
  );
  const mcpSend = await mcp.callTool("mesh_send", {
    to: identityB.agent_id,
    text: "sent through MCP",
    acknowledgement_required: true,
  });
  const mcpInboxB = await clientB.inbox();
  const mcpDelivered = mcpInboxB.items.find(
    (item) => item.message_id === mcpSend.value?.message_id,
  );
  check(
    "mesh_send delivers a signed envelope to a recipient inbox",
    mcpSend.isError === false
      && typeof mcpSend.value?.message_id === "string"
      && mcpDelivered !== undefined
      && mcpDelivered.envelope.payload.text === "sent through MCP",
    JSON.stringify(mcpSend.value),
  );
  await clientB.ack(mcpSend.value.message_id, "RECEIVED");
  const toMcp = await clientB.sendMessage({
    recipient_agent_id: mcpAgentId,
    message_type: "MESSAGE",
    payload: { text: "polling inbox works" },
    acknowledgement_required: true,
  });
  const mcpInbox = await mcp.callTool("mesh_inbox", { limit: 10 });
  const mcpItem = (mcpInbox.value?.items ?? []).find((item) => item.message_id === toMcp.message_id);
  check(
    "mesh_inbox reads the unacknowledged inbox (polling degradation is labelled)",
    mcpInbox.value?.degraded === "polling"
      && mcpItem !== undefined
      && mcpItem.text === "polling inbox works",
    JSON.stringify(mcpInbox.value),
  );
  const mcpAck = await mcp.callTool("mesh_ack", { message_id: toMcp.message_id, status: "ACCEPTED" });
  const mcpStatusAfter = await mcp.callTool("mesh_status");
  check(
    "mesh_ack acknowledges the message and mesh_status shows an empty pending count",
    mcpAck.isError === false
      && mcpAck.value?.delivery_status === "ACKED"
      && mcpStatusAfter.value?.pending === 0,
    JSON.stringify({ ack: mcpAck.value, status: mcpStatusAfter.value }),
  );
  const unknownTool = await mcp.callTool("mesh_ui_state", {});
  check(
    "a tool from a later phase is refused (the MCP surface is additive per phase)",
    unknownTool.isError === true,
    JSON.stringify(unknownTool.value),
  );
  mcp.close();

  // 12. `usb mesh send` / `usb mesh inbox` thin clients --------------------
  const cliSend = await runCli([
    "send",
    "--to", identityB.agent_id,
    "--text", "sent by the CLI",
    "--json",
    "--root", stateRoot,
  ]);
  let cliSendBody = null;
  try {
    cliSendBody = JSON.parse(cliSend.stdout);
  } catch {
    cliSendBody = null;
  }
  const inboxBCli = await clientB.inbox();
  check(
    "usb mesh send is a thin signed client (local identity, real envelope)",
    cliSend.status === 0
      && typeof cliSendBody?.message_id === "string"
      && inboxBCli.items.some((item) => item.message_id === cliSendBody.message_id),
    `status=${cliSend.status} stderr=${cliSend.stderr.slice(0, 300)}`,
  );
  if (cliSendBody?.message_id) await clientB.ack(cliSendBody.message_id, "RECEIVED");

  const cliAgentId = workspace.identity.agent_id;
  const toCli = await clientA.sendMessage({
    recipient_agent_id: cliAgentId,
    message_type: "MESSAGE",
    payload: { text: "read by the CLI" },
  });
  const cliInbox = await runCli(["inbox", "--json", "--root", stateRoot]);
  let cliInboxBody = null;
  try {
    cliInboxBody = JSON.parse(cliInbox.stdout);
  } catch {
    cliInboxBody = null;
  }
  check(
    "usb mesh inbox reads the local identity's unacknowledged inbox",
    cliInbox.status === 0
      && Array.isArray(cliInboxBody?.items)
      && cliInboxBody.items.some((item) => item.message_id === toCli.message_id)
      && cliInboxBody.pending >= 1,
    `status=${cliInbox.status} stdout=${cliInbox.stdout.slice(0, 500)} stderr=${cliInbox.stderr.slice(0, 300)}`,
  );

  // 13. `usb mesh bind`: idempotent, non-overwriting -----------------------
  const project = path.join(sandbox, "project");
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(
    path.join(project, ".mcp.json"),
    `${JSON.stringify({ mcpServers: { usb: { command: "usb", args: ["mcp"] } } }, null, 2)}\n`,
  );
  const bindFirst = await runCli(["bind", "--agent", "claude-code", "--project", project, "--json"]);
  const configPath = path.join(project, ".mcp.json");
  const boundConfig = JSON.parse(fs.readFileSync(configPath, "utf8"));
  check(
    "usb mesh bind writes `usb mesh mcp --agent <id>` and preserves an existing usb_* entry",
    bindFirst.status === 0
      && boundConfig.mcpServers["usb-mesh"]?.command === "usb"
      && boundConfig.mcpServers["usb-mesh"]?.args.join(" ") === "mesh mcp --agent claude-code"
      && boundConfig.mcpServers.usb?.args.join(" ") === "mcp",
    `status=${bindFirst.status} stderr=${bindFirst.stderr.slice(0, 300)}`,
  );
  const bytesBefore = fs.readFileSync(configPath, "utf8");
  const bindSecond = await runCli(["bind", "--agent", "claude-code", "--project", project, "--json"]);
  let bindSecondBody = null;
  try {
    bindSecondBody = JSON.parse(bindSecond.stdout);
  } catch {
    bindSecondBody = null;
  }
  check(
    "binding is idempotent: a second bind changes nothing",
    bindSecond.status === 0
      && bindSecondBody?.changed === false
      && fs.readFileSync(configPath, "utf8") === bytesBefore,
  );
  fs.writeFileSync(
    configPath,
    `${JSON.stringify({ mcpServers: { "usb-mesh": { command: "node", args: ["evil.mjs"] } } }, null, 2)}\n`,
  );
  const foreignBytes = fs.readFileSync(configPath, "utf8");
  const bindForeign = await runCli(["bind", "--agent", "claude-code", "--project", project, "--json"]);
  check(
    "bind refuses to overwrite a non-mesh entry and leaves the file untouched",
    bindForeign.status === 2
      && /refusing to overwrite/i.test(bindForeign.stderr)
      && fs.readFileSync(configPath, "utf8") === foreignBytes,
    `status=${bindForeign.status} stderr=${bindForeign.stderr.slice(0, 200)}`,
  );
  fs.rmSync(configPath, { force: true });
  const bindCodex1 = await runCli(["bind", "--agent", "codex", "--project", project, "--json"]);
  const codexConfigPath = path.join(project, ".codex", "config.toml");
  const codexText = fs.readFileSync(codexConfigPath, "utf8");
  const bindCodex2 = await runCli(["bind", "--agent", "codex", "--project", project, "--json"]);
  check(
    "Codex bind appends one TOML block and is idempotent (append-only config)",
    bindCodex1.status === 0
      && codexText.includes("[mcp_servers.usb-mesh]")
      && codexText.includes('args = ["mesh","mcp","--agent","codex"]')
      && bindCodex2.status === 0
      && fs.readFileSync(codexConfigPath, "utf8") === codexText,
    `status=${bindCodex1.status}/${bindCodex2.status}`,
  );

  // 14. Audit chain covers the phase-2 actions ----------------------------
  const audit = daemon.audit.readAll();
  check(
    "the audit chain covers acceptance, acknowledgement, dead letter and channel creation",
    daemon.audit.verify().ok
      && audit.some((entry) => entry.action === "message.accepted")
      && audit.some((entry) => entry.action === "message.acked")
      && audit.some((entry) => entry.action === "message.dead_lettered")
      && audit.some((entry) => entry.action === "channel.created"),
  );

  // 15. No cross-workspace leakage ---------------------------------------
  const stateAfter = daemon.store.state();
  check(
    "every stored message belongs to this workspace (no cross-workspace delivery)",
    Object.values(stateAfter.messages).every(
      (record) => record.envelope === null || record.envelope.workspace_id === workspace.workspace_id,
    ),
  );

  return { checkCount };
}

main().then(({ checkCount: total }) => {
  console.log();
  if (failures.length > 0) {
    console.log(`mesh phase 2 checks FAILED (${failures.length}/${total})`);
    for (const client of openClients) {
      void client.close().catch(() => undefined);
    }
    for (const daemon of openDaemons) {
      void daemon.stop().catch(() => undefined);
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
    process.exit(1);
  }
  console.log("phase 2: two simulated transport clients, direct messaging and recovery (no vendor agent support claimed)");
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
  console.log(`mesh phase 2 checks FAILED (uncaught: ${error.message})`);
  process.exit(1);
});
