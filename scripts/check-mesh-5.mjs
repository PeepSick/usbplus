#!/usr/bin/env node
/**
 * USB Agent Mesh — phase 5 Command Center suite (offline, sandboxed HOME).
 *
 * It starts the REAL local daemon in-process (temp HOME + temp workspace) and a
 * REAL Next.js dev server (no prior `next build`; the `cli` CI job installs
 * dependencies only). `next dev` is the smallest reliable server for this job:
 * it compiles the App Router routes on demand and needs no production build.
 *
 * Asserts the plan's phase-5 bullets:
 *   - the extended state snapshot has the usb-mesh-state/v1 shape and counts
 *     that match the daemon's own state;
 *   - SSE frames carry the daemon cursor as `id:`, advance monotonically, and a
 *     Last-Event-ID reconnect does not replay the frame the client already had;
 *   - with the daemon down every screen renders the exact offline copy and NO
 *     agent card / agent id (no "last known state");
 *   - the agent-graph builder emits no edge without a recorded link, and one
 *     edge per real message/handoff/lock window;
 *   - POST /api/mesh/command refuses a missing x-usb-mesh-command header, a
 *     foreign Origin and a non-JSON body, and never forwards them (the daemon
 *     audit chain does not grow);
 *   - a direct daemon call without the operator token is refused;
 *   - an accepted operator action is audited and returns the daemon's chain head;
 *   - each screen's static render in empty / no-agents / authority / error /
 *     offline states contains none of the forbidden strings from ui.md §5.
 *
 * The simulated clients below are transport clients only; no vendor agent is
 * claimed and no adapter exists in phase 5.
 *
 * Run: node scripts/check-mesh-5.mjs
 */
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const distIndex = path.join(pkg, "dist", "index.js");
const distClient = path.join(pkg, "dist", "client.js");
const nextBin = path.join(root, "node_modules", "next", "dist", "bin", "next");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");

const SCREENS = [
  "/mesh",
  "/mesh/messages",
  "/mesh/resources",
  "/mesh/tasks",
  "/mesh/decisions",
  "/mesh/settings",
];

const FORBIDDEN = [
  "example-agent",
  "sample-agent",
  "demo-agent",
  "lorem ipsum",
  "fake metrics",
  "last known state",
  "screenshot mode",
  "demo mode",
];

const failures = [];
let checkCount = 0;

function check(name, ok, detail = "") {
  checkCount += 1;
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function buildMesh() {
  const result = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], {
    encoding: "utf8",
  });
  if (result.status !== 0) {
    console.error(result.stdout || "", result.stderr || "");
    throw new Error("could not build packages/mesh");
  }
}

/** Compile the pure graph builder so the suite can call it without a browser. */
function compileGraph(outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const result = spawnSync(
    process.execPath,
    [
      tsc,
      "--target", "ES2022",
      "--module", "commonjs",
      "--moduleResolution", "node",
      "--strict",
      "--skipLibCheck",
      "--outDir", outDir,
      path.join(root, "src", "app", "mesh", "graph.ts"),
    ],
    { encoding: "utf8" },
  );
  if (result.status !== 0) {
    console.error(result.stdout || "", result.stderr || "");
    throw new Error("could not compile src/app/mesh/graph.ts");
  }
  const require = createRequire(import.meta.url);
  return require(path.join(outDir, "graph.js"));
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

async function waitForHttp(url, timeoutMs, child, logs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "no response";
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Next.js exited early (code ${child.exitCode}):\n${logs()}`);
    }
    try {
      const response = await fetch(url, { cache: "no-store" });
      if (response.status === 200) return;
      lastError = `status ${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await sleep(400);
  }
  throw new Error(`Next.js did not answer ${url} in ${timeoutMs}ms (${lastError})\n${logs()}`);
}

function startNext(port, env, output) {
  const child = spawn(
    process.execPath,
    [nextBin, "dev", "-p", String(port), "-H", "127.0.0.1"],
    {
      cwd: root,
      env: {
        ...env,
        NEXT_TELEMETRY_DISABLED: "1",
        PORT: String(port),
      },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    },
  );
  child.stdout.on("data", (chunk) => {
    output.stdout = `${output.stdout}${chunk.toString()}`.slice(-20000);
  });
  child.stderr.on("data", (chunk) => {
    output.stderr = `${output.stderr}${chunk.toString()}`.slice(-20000);
  });
  return child;
}

async function getText(base, route) {
  const response = await fetch(`${base}${route}`, { cache: "no-store" });
  return { status: response.status, text: await response.text() };
}

function containsForbidden(html) {
  const lower = html.toLowerCase();
  return FORBIDDEN.filter((value) => lower.includes(value));
}

async function assertScreens(name, base, expectations) {
  const problems = [];
  for (const route of SCREENS) {
    let result;
    try {
      result = await getText(base, route);
    } catch (error) {
      problems.push(`${route}: fetch failed ${error instanceof Error ? error.message : error}`);
      continue;
    }
    if (result.status !== 200) problems.push(`${route}: HTTP ${result.status}`);
    const forbidden = containsForbidden(result.text);
    if (forbidden.length > 0) problems.push(`${route}: forbidden ${JSON.stringify(forbidden)}`);
    const expectation = expectations[route];
    if (expectation !== undefined && !result.text.includes(expectation)) {
      problems.push(`${route}: missing copy ${JSON.stringify(expectation)}`);
    }
  }
  check(name, problems.length === 0, problems.join(" · "));
}

function decodeCursor(value) {
  try {
    const decoded = Buffer.from(value, "base64url").toString("utf8");
    const match = /^v1:(\d+)$/.exec(decoded);
    return match ? Number(match[1]) : null;
  } catch {
    return null;
  }
}

/** Read SSE frames over node:http (stable on the 3-OS runner; no undici abort). */
function sseRequest(url, headers, { wanted, timeoutMs }) {
  return new Promise((resolve) => {
    const frames = [];
    let finished = false;
    let request = null;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try {
        request?.destroy();
      } catch {
        // already gone
      }
      resolve(frames);
    };
    const timer = setTimeout(finish, timeoutMs);
    try {
      request = http.get(
        url,
        { headers: { accept: "text/event-stream", ...headers } },
        (response) => {
          if (response.statusCode !== 200) {
            response.resume();
            finish();
            return;
          }
          response.setEncoding("utf8");
          let buffer = "";
          response.on("data", (chunk) => {
            buffer += chunk;
            let split = buffer.indexOf("\n\n");
            while (split >= 0) {
              const block = buffer.slice(0, split);
              buffer = buffer.slice(split + 2);
              split = buffer.indexOf("\n\n");
              const frame = { id: null, event: null, data: null };
              for (const line of block.split("\n")) {
                if (line.startsWith("id: ")) frame.id = line.slice(4).trim();
                else if (line.startsWith("event: ")) frame.event = line.slice(7).trim();
                else if (line.startsWith("data: ")) frame.data = line.slice(6);
              }
              if (frame.event !== null) frames.push(frame);
              if (frames.length >= wanted) {
                finish();
                return;
              }
            }
          });
          response.on("end", finish);
          response.on("error", finish);
        },
      );
      request.on("error", finish);
    } catch {
      finish();
    }
  });
}

/** Read SSE frames until `wanted` complete frames or the deadline. */
async function readSse(url, headers, wanted, timeoutMs) {
  return sseRequest(url, headers, { wanted, timeoutMs });
}

/** Wait `ms` and return any frames seen (to prove a reconnect did not replay). */
async function readSseFor(url, headers, ms) {
  return sseRequest(url, headers, { wanted: Number.POSITIVE_INFINITY, timeoutMs: ms });
}

async function postCommand(base, body, options = {}) {
  const headers = { "content-type": "application/json", ...(options.headers ?? {}) };
  const response = await fetch(`${base}/api/mesh/command`, {
    method: "POST",
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
    cache: "no-store",
  });
  return { status: response.status, body: parseJson(await response.text()) };
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-5-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");
fs.mkdirSync(home, { recursive: true });
process.env.HOME = home;
process.env.USERPROFILE = home;
process.env.USB_MESH_HOME = stateRoot;

const nextEnv = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  USB_MESH_HOME: stateRoot,
};

const openDaemons = [];
const openClients = [];
const openServers = [];
let nextChild = null;
const nextOutput = { stdout: "", stderr: "" };
const agentsFile = path.join(root, "AGENTS.md");
const nextEnvFile = path.join(root, "next-env.d.ts");
const agentsBefore = fs.existsSync(agentsFile) ? fs.readFileSync(agentsFile, "utf8") : null;
const nextEnvBefore = fs.existsSync(nextEnvFile) ? fs.readFileSync(nextEnvFile, "utf8") : null;

async function cleanup() {
  for (const client of openClients) await client.close().catch(() => undefined);
  for (const daemon of openDaemons) await daemon.stop().catch(() => undefined);
  for (const server of openServers) await new Promise((resolve) => server.close(resolve));
  if (nextChild !== null && nextChild.exitCode === null) {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/pid", String(nextChild.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      nextChild.kill("SIGTERM");
    }
    await sleep(500);
    if (nextChild.exitCode === null) nextChild.kill("SIGKILL");
  }
  // `next dev` writes AGENTS.md / next-env.d.ts; put the checkout back exactly
  // as it was so the suite never leaves the tree modified. The short loop wins
  // a race with a worker that flushes its file just after the server is killed.
  for (let attempt = 0; attempt < 5; attempt += 1) {
    if (agentsBefore === null) fs.rmSync(agentsFile, { force: true });
    else fs.writeFileSync(agentsFile, agentsBefore);
    if (nextEnvBefore !== null) fs.writeFileSync(nextEnvFile, nextEnvBefore);
    await sleep(150);
  }
  if (agentsBefore === null) fs.rmSync(agentsFile, { force: true });
  else fs.writeFileSync(agentsFile, agentsBefore);
  if (nextEnvBefore !== null) fs.writeFileSync(nextEnvFile, nextEnvBefore);
  fs.rmSync(sandbox, { recursive: true, force: true });
}

async function main() {
  buildMesh();
  check("packages/mesh builds (dist emitted)", fs.existsSync(distIndex) && fs.existsSync(distClient));

  // 0. Pure graph builder: no link => no edge -------------------------------
  const graph = compileGraph(path.join(sandbox, "graph"));
  const now = Date.now();
  const emptyGraph = graph.buildAgentGraph({ agents: [], messages: [], conflicts: [] }, 900000, now);
  const onlineOnly = graph.buildAgentGraph(
    {
      agents: [
        { agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", presence_state: "ONLINE" },
        { agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", presence_state: "ONLINE" },
      ],
      messages: [],
      conflicts: [],
    },
    900000,
    now,
  );
  const outsideWindow = graph.buildAgentGraph(
    {
      agents: [
        { agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", presence_state: "ONLINE" },
        { agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", presence_state: "ONLINE" },
      ],
      messages: [
        {
          sender_agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          recipient_agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
          message_type: "MESSAGE",
          timestamp: new Date(now - 3_600_000).toISOString(),
        },
      ],
      conflicts: [],
    },
    60_000,
    now,
  );
  const withMessage = graph.buildAgentGraph(
    {
      agents: [
        { agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", presence_state: "ONLINE" },
        { agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", presence_state: "ONLINE" },
      ],
      messages: [
        {
          sender_agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          recipient_agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
          message_type: "MESSAGE",
          timestamp: new Date(now - 1000).toISOString(),
        },
      ],
      conflicts: [],
    },
    60_000,
    now,
  );
  const withConflict = graph.buildAgentGraph(
    {
      agents: [
        { agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", presence_state: "ONLINE" },
        { agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", presence_state: "ONLINE" },
      ],
      messages: [],
      conflicts: [
        {
          requester_agent_id: "usb-mesh:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
          resource_id: "file:src/index.ts",
          created_at: new Date(now - 1000).toISOString(),
          holders: [{ agent_id: "usb-mesh:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }],
        },
      ],
    },
    60_000,
    now,
  );
  check(
    "graph builder emits no edge without a recorded link (empty, online-only, out-of-window) and one edge per real link",
    emptyGraph.nodes.length === 0
      && emptyGraph.edges.length === 0
      && onlineOnly.nodes.length === 2
      && onlineOnly.edges.length === 0
      && outsideWindow.edges.length === 0
      && withMessage.edges.length === 1
      && withMessage.edges[0].kind === "message"
      && withConflict.edges.length === 1
      && withConflict.edges[0].kind === "lock"
      && withConflict.edges[0].label.includes("waits on file:src/index.ts"),
    JSON.stringify({
      empty: emptyGraph.edges.length,
      onlineOnly: onlineOnly.edges.length,
      outsideWindow: outsideWindow.edges.length,
      message: withMessage.edges,
      conflict: withConflict.edges,
    }),
  );

  // 1. Next dev server on an ephemeral port, before any workspace exists ----
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  nextChild = startNext(port, nextEnv, nextOutput);
  const nextReadyAt = Date.now();
  await waitForHttp(`${base}/mesh`, 180000, nextChild, () => `${nextOutput.stdout}\n${nextOutput.stderr}`);
  check(
    "a real Next.js server starts without a prior build and answers /mesh",
    Date.now() - nextReadyAt < 180000,
    `${Date.now() - nextReadyAt}ms`,
  );

  // 2. Empty workspace (no state dir at all): exact copy, no forbidden text.
  const emptyExpect = Object.fromEntries(SCREENS.map((route) => [route, "No workspace initialized."]));
  await assertScreens("empty workspace: every screen renders the exact empty copy with no forbidden string", base, emptyExpect);
  const emptyApi = await getText(base, "/api/mesh/state");
  const emptyBody = parseJson(emptyApi.text);
  check(
    "empty workspace state route answers 503 {state:'empty'}",
    emptyApi.status === 503 && emptyBody?.state === "empty",
    JSON.stringify({ status: emptyApi.status, body: emptyBody }),
  );

  // 3. Real daemon, no agents yet ------------------------------------------
  const mesh = await import(pathToFileURL(distIndex).href);
  const { MeshClient } = await import(pathToFileURL(distClient).href);
  const workspace = mesh.initWorkspace({ stateRoot, name: "phase-5-suite", createIdentity: true });
  const daemon = await mesh.startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 60000,
    heartbeatSweepMs: 500,
  });
  openDaemons.push(daemon);

  const noAgentsExpect = {
    "/mesh": "No agents connected.",
    "/mesh/messages": "No messages recorded yet.",
    "/mesh/resources": "No resource has been registered",
    "/mesh/tasks": "No tasks recorded.",
    "/mesh/decisions": "No decisions recorded.",
    "/mesh/settings": "No agent is registered",
  };
  await assertScreens(
    "no agents: every screen renders its exact empty-agent copy with no forbidden string",
    base,
    noAgentsExpect,
  );

  // 4. Two simulated transport clients, one message, one task, one lock.
  const identityA = mesh.generateIdentity();
  const identityB = mesh.generateIdentity();
  const clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (phase 5)",
  });
  const clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (phase 5)",
  });
  openClients.push(clientA, clientB);
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
  const sent = await clientA.sendMessage({
    recipient_agent_id: clientB.agentId,
    message_type: "MESSAGE",
    payload: { text: "phase 5 suite: a real recorded envelope" },
    acknowledgement_required: false,
  });
  const task = await clientA.createTask({
    title: "phase 5 suite task",
    description: "created by a simulated transport client",
  });
  await clientA.lock("file:src/app/mesh/page.tsx", {
    mode: "SHARED",
    leaseMs: 120000,
    reason: "phase 5 suite lock",
  });

  const stateResponse = await getText(base, "/api/mesh/state");
  const stateBody = parseJson(stateResponse.text);
  const counts = stateBody?.counts ?? {};
  const daemonState = daemon.store.state();
  check(
    "state snapshot has the usb-mesh-state/v1 shape and counts that match the daemon",
    stateResponse.status === 200
      && stateBody?.schema === "usb-mesh-state/v1"
      && typeof stateBody.workspace_id === "string"
      && typeof stateBody.cursor === "string"
      && typeof stateBody.agents === "object"
      && typeof stateBody.messages === "object"
      && typeof stateBody.resources === "object"
      && typeof stateBody.locks === "object"
      && typeof stateBody.conflicts === "object"
      && typeof stateBody.tasks === "object"
      && typeof stateBody.decisions === "object"
      && typeof stateBody.councils === "object"
      && typeof stateBody.transfers === "object"
      && stateBody.daemon?.status === "online"
      && stateBody.audit?.ok === true
      && counts.agents === daemonState.counts.agents
      && counts.messages === daemonState.counts.messages
      && counts.resources === daemonState.counts.resources
      && counts.locks_active === daemonState.counts.locks_active
      && counts.tasks === daemonState.counts.tasks
      && counts.decisions === daemonState.counts.decisions
      && counts.conflicts_open === daemonState.counts.conflicts_open
      && counts.transfers === daemonState.counts.transfers
      && counts.agents === 2
      && counts.messages >= 1
      && counts.tasks >= 1
      && counts.resources >= 1
      && counts.locks_active >= 1,
    JSON.stringify({ status: stateResponse.status, counts, daemon: daemonState.counts }),
  );

  // 5. Direct daemon call without the operator token is refused -------------
  const direct = await fetch(`${daemon.httpUrl}/mesh/v1/state`, { cache: "no-store" });
  check(
    "a direct daemon call without the operator token is refused",
    direct.status === 401 || direct.status === 403,
    `status ${direct.status}`,
  );

  // 6. Proxy refusals: header, origin, content type — none forwarded ---------
  const auditBefore = daemon.audit.length;
  const command = { command: "set_trust", params: { agent_id: clientA.agentId, trust_level: "VERIFIED" } };
  const noHeader = await postCommand(base, command);
  const foreignOrigin = await postCommand(base, command, {
    headers: { "x-usb-mesh-command": "1", origin: "https://evil.example" },
  });
  const nonJson = await postCommand(base, JSON.stringify(command), {
    headers: { "x-usb-mesh-command": "1", "content-type": "text/plain" },
  });
  const getMethod = await fetch(`${base}/api/mesh/command`, { cache: "no-store" });
  const auditAfterRefusals = daemon.audit.length;
  const trustAfterRefusals = daemon.store.state().agents[clientA.agentId]?.trust_level;
  check(
    "the proxy refuses a command without the header, with a foreign Origin, with a non-JSON body or a GET, and never forwards it",
    noHeader.status === 400
      && noHeader.body?.error === "command_header_missing"
      && foreignOrigin.status === 403
      && foreignOrigin.body?.error === "origin_not_allowed"
      && nonJson.status === 415
      && nonJson.body?.error === "content_type_must_be_json"
      && getMethod.status === 405
      && auditAfterRefusals === auditBefore
      && trustAfterRefusals === "UNTRUSTED",
    JSON.stringify({
      noHeader: [noHeader.status, noHeader.body?.error],
      foreign: [foreignOrigin.status, foreignOrigin.body?.error],
      nonJson: [nonJson.status, nonJson.body?.error],
      get: getMethod.status,
      audit: [auditBefore, auditAfterRefusals],
      trust: trustAfterRefusals,
    }),
  );

  // 7. An accepted action is audited and returns the daemon chain head ------
  const accepted = await postCommand(base, command, {
    headers: { "x-usb-mesh-command": "1", origin: base },
  });
  const trustAfter = daemon.store.state().agents[clientA.agentId]?.trust_level;
  const auditAfter = daemon.audit.length;
  const auditActions = daemon.audit.readAll().map((entry) => entry.action);
  check(
    "an accepted operator action is forwarded with authority, audited by the daemon and returns its chain head",
    accepted.status === 200
      && accepted.body?.schema === "usb-mesh-command-result/v1"
      && accepted.body?.ok === true
      && typeof accepted.body?.audit?.last_hash === "string"
      && accepted.body.audit.last_hash === daemon.audit.hash
      && accepted.body.audit.entries === auditAfter
      && auditAfter === auditBefore + 1
      && auditActions.includes("agent.trust_changed")
      && trustAfter === "VERIFIED"
      && accepted.body?.result?.previous_trust_level === "UNTRUSTED"
      && !JSON.stringify(accepted.body).includes("operator.token"),
    JSON.stringify({
      status: accepted.status,
      body: accepted.body,
      trust: trustAfter,
      audit: [auditBefore, auditAfter],
    }),
  );

  // 8. SSE id + Last-Event-ID replay without duplicates ---------------------
  const streamUrl = `${base}/api/mesh/stream`;
  const firstFrames = await readSse(streamUrl, {}, 1, 20000);
  const firstId = firstFrames[0]?.id ?? "";
  await clientB.sendMessage({
    recipient_agent_id: clientA.agentId,
    message_type: "MESSAGE",
    payload: { text: "phase 5 suite: SSE advanced the cursor" },
    acknowledgement_required: false,
  });
  const nextFrames = await readSse(streamUrl, { "last-event-id": firstId }, 1, 20000);
  const nextId = nextFrames[0]?.id ?? "";
  const replayFrames = await readSseFor(streamUrl, { "last-event-id": nextId }, 3500);
  const replayIds = replayFrames.map((frame) => frame.id);
  const firstSeq = decodeCursor(firstId);
  const nextSeq = decodeCursor(nextId);
  check(
    "SSE frames carry the opaque daemon cursor as id, advance, and a Last-Event-ID reconnect does not replay the same frame",
    firstId.length > 0
      && nextId.length > 0
      && firstSeq !== null
      && nextSeq !== null
      && nextSeq > firstSeq
      && !replayIds.includes(nextId)
      && nextFrames[0]?.event === "state",
    JSON.stringify({ firstId, nextId, firstSeq, nextSeq, replayIds }),
  );

  // 9. Authority state while the daemon is up but the token is unreadable ---
  const tokenFile = path.join(workspace.state_dir, "operator.token");
  const tokenBackup = path.join(sandbox, "operator.token.bak");
  fs.renameSync(tokenFile, tokenBackup);
  const authorityExpect = Object.fromEntries(
    SCREENS.map((route) => [route, "Operator authority unavailable."]),
  );
  await assertScreens(
    "authority missing: every screen renders the exact authority copy with no forbidden string",
    base,
    authorityExpect,
  );
  fs.renameSync(tokenBackup, tokenFile);

  // 10. Generic read-error state: a live pid and a loopback answer that is not
  // the expected schema (the error copy, not a cached earlier read).
  const daemonInfoFile = path.join(workspace.state_dir, "daemon.json");
  const daemonInfoBackup = fs.readFileSync(daemonInfoFile, "utf8");
  const stub = net.createServer((socket) => {
    socket.on("data", () => {
      const body = '{"schema":"not-usb-mesh-state/v1"}';
      socket.end(
        `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
      );
    });
  });
  await new Promise((resolve, reject) => {
    stub.on("error", reject);
    stub.listen(0, "127.0.0.1", resolve);
  });
  openServers.push(stub);
  const stubPort = stub.address().port;
  fs.writeFileSync(
    daemonInfoFile,
    JSON.stringify({
      schema: "usb-mesh-daemon/v1",
      pid: process.pid,
      host: "127.0.0.1",
      port: stubPort,
      workspace_id: workspace.workspace_id,
      protocol_version: "usb-mesh-protocol/v1",
      daemon_version: "0.5.0-test-stub",
      started_at: new Date().toISOString(),
    }),
  );
  const errorExpect = Object.fromEntries(
    SCREENS.map((route) => [route, "The Command Center could not read mesh state."]),
  );
  await assertScreens(
    "read error: every screen renders the exact error copy with no forbidden string",
    base,
    errorExpect,
  );
  fs.writeFileSync(daemonInfoFile, daemonInfoBackup);

  // 11. Offline daemon: exact copy, no agent cards, no known agent id -------
  for (const client of openClients) await client.close().catch(() => undefined);
  openClients.length = 0;
  await daemon.stop();
  openDaemons.length = 0;
  const offlineExpect = Object.fromEntries(
    SCREENS.map((route) => [route, "Mesh daemon is not running."]),
  );
  await assertScreens(
    "offline daemon: every screen renders the exact offline copy with no forbidden string",
    base,
    offlineExpect,
  );
  const offlineOverview = await getText(base, "/mesh");
  check(
    "offline overview contains no agent card and no registered agent id",
    !offlineOverview.text.includes("data-mesh-agent-card")
      && !offlineOverview.text.includes(clientA.agentId)
      && !offlineOverview.text.includes(clientB.agentId),
    JSON.stringify({
      cards: offlineOverview.text.includes("data-mesh-agent-card"),
      a: offlineOverview.text.includes(clientA.agentId),
      b: offlineOverview.text.includes(clientB.agentId),
    }),
  );
  const offlineApi = await getText(base, "/api/mesh/state");
  const offlineBody = parseJson(offlineApi.text);
  const offlineCommand = await postCommand(
    base,
    { command: "force_unlock", params: { resource_id: "file:src/index.ts", reason: "offline check" } },
    { headers: { "x-usb-mesh-command": "1", origin: base } },
  );
  check(
    "offline state route answers 503 {state:'offline'} and never a cached snapshot; commands answer 503 too",
    offlineApi.status === 503
      && offlineBody?.state === "offline"
      && offlineCommand.status === 503
      && offlineCommand.body?.state === "offline",
    JSON.stringify({
      status: offlineApi.status,
      body: offlineBody,
      command: [offlineCommand.status, offlineCommand.body?.state],
    }),
  );

  return { checkCount };
}

main()
  .then(async ({ checkCount: total }) => {
    console.log();
    await cleanup();
    if (failures.length > 0) {
      console.log(`mesh phase 5 checks FAILED (${failures.length}/${total})`);
      process.exit(1);
    }
    console.log(
      "phase 5: real daemon + real Next.js render of the Command Center; two simulated transport clients only (no vendor agent support claimed)",
    );
    process.exit(0);
  })
  .catch(async (error) => {
    console.error(error);
    const total = checkCount;
    await cleanup();
    console.log();
    console.log(`mesh phase 5 checks FAILED (uncaught: ${error.message})`);
    console.log(`passed ${total - failures.length}/${total} before the uncaught failure`);
    process.exit(1);
  });
