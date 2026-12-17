#!/usr/bin/env node
/**
 * Phase 7.4 independent-host qualification controller.
 *
 * Runs real Windows/macOS/Linux node workers against a real WSS relay and
 * collects an independent-host evidence bundle. It is deliberately fail-closed:
 * a scenario is PASS only after runtime assertions on the actual hosts, and an
 * incomplete/loopback/fixture run is never promoted to qualification.
 *
 * Host access details are supplied in a local (non-committed) JSON file; this
 * script never contains SSH keys, pairing codes, node private keys or tokens.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const repoRoot = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const mesh = await import(pathToFileURL(path.join(repoRoot, "packages", "mesh", "dist", "index.js")).href);

function arg(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 && process.argv[index + 1] !== undefined ? process.argv[index + 1] : fallback;
}
const configPath = arg("config", "");
if (!configPath) {
  process.stderr.write("usage: run-federation-7.4-multimachine.mjs --config HOSTS.json [--out DIR]\n");
  process.exit(2);
}
const config = JSON.parse(fs.readFileSync(path.resolve(configPath), "utf8"));
const workspace = config.workspace;
if (!/^ws_[0-9A-HJKMNP-TV-Z]{26}$/.test(workspace ?? "")) {
  process.stderr.write("config.workspace must be a ws_<ULID> id\n");
  process.exit(2);
}
const runId = config.run_id ?? new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14);
const coordinationE2eMarker = randomMarker("COORD-E2E-QUAL");
const hostLabels = config.hosts;
const relayConfig = config.relay;
const relayHost = hostLabels[relayConfig.host];
if (!relayHost) {
  process.stderr.write("config.relay.host must name a configured host\n");
  process.exit(2);
}
const outputDir = path.resolve(arg("out", path.join(repoRoot, "artifacts", `federation-7.4-multimachine-${runId}`)));
fs.mkdirSync(outputDir, { recursive: true });

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function lines(text) {
  return text.split(/\r?\n/).filter((line) => line.trim().length > 0);
}
function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}
function unique(list) {
  return [...new Set(list)];
}
function randomMarker(prefix) {
  return `${prefix}-${crypto.randomBytes(8).toString("hex")}`;
}
function notSecret(value) {
  return typeof value === "string" && value.length > 0 && !value.includes("PRIVATE KEY") && !value.includes("pairing_code");
}
function writeLocal(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

class Host {
  constructor(label, cfg) {
    this.label = label;
    this.kind = cfg.kind;
    this.target = cfg.target ?? null;
    this.sshKey = cfg.sshKey ?? null;
    this.repoPath = cfg.repoPath;
    this.nodePath = cfg.nodePath;
    this.stateBase = cfg.stateBase;
    this.address = cfg.address ?? null;
    this.runBase = this.join(this.stateBase, `run-${runId}`);
    this.caPath = this.join(this.runBase, "relay-ca.pem");
    this.certPath = cfg.certPath ?? null;
    this.keyPath = cfg.keyPath ?? null;
  }
  join(...parts) {
    const clean = parts.filter((part) => part !== undefined && part !== null && part !== "");
    return this.kind === "local" ? path.join(...clean) : clean.join("/").replace(/\/+/g, "/");
  }
  get isLocal() { return this.kind === "local"; }
  sshArgs() {
    const args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"];
    if (this.sshKey) args.push("-i", this.sshKey);
    args.push(this.target);
    return args;
  }
  async run(command, args = [], options = {}) {
    const timeoutMs = options.timeoutMs ?? 120_000;
    return await new Promise((resolve, reject) => {
      let child;
      let commandLabel;
      if (this.isLocal) {
        commandLabel = command;
        child = spawn(command, args, { cwd: options.cwd ?? this.repoPath, env: options.env ?? process.env, windowsHide: true });
      } else {
        commandLabel = `${this.target} ${command}`;
        const parts = [command, ...args].map((part) => /^[A-Za-z0-9_./:@%+=,-]+$/.test(String(part)) ? String(part) : shellQuote(part));
        child = spawn("ssh", [...this.sshArgs(), `cd ${shellQuote(this.repoPath)} && ${parts.join(" ")}`], {
          env: process.env,
          windowsHide: true,
        });
      }
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => {
        try { child.kill(); } catch { /* best effort */ }
        reject(new Error(`command timed out (${timeoutMs}ms): ${commandLabel}`));
      }, timeoutMs);
      child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
      child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
      child.on("error", (error) => { clearTimeout(timer); reject(error); });
      child.on("close", (status) => {
        clearTimeout(timer);
        if (status !== 0 && !options.allowFailure) {
          reject(new Error(`command failed (${status}): ${commandLabel}\n${stderr || stdout}`.trim()));
          return;
        }
        resolve({ status, stdout, stderr });
      });
      if (options.input !== undefined) child.stdin.end(options.input);
      else child.stdin.end();
      if (options.onSpawn) options.onSpawn(child);
    });
  }
  async node(scriptRel, args = [], options = {}) {
    if (this.isLocal) {
      return this.run(this.nodePath, [path.join(this.repoPath, scriptRel), ...args], options);
    }
    const remote = `${shellQuote(this.nodePath)} ${shellQuote(path.posix.join(this.repoPath, scriptRel))} ${args.map((part) => /^[A-Za-z0-9_./:@%+=,-]+$/.test(String(part)) ? String(part) : shellQuote(part)).join(" ")}`;
    const ssh = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"];
    if (this.sshKey) ssh.push("-i", this.sshKey);
    ssh.push(this.target, `cd ${shellQuote(this.repoPath)} && ${remote}`);
    const child = spawn("ssh", ssh, { env: process.env, windowsHide: true });
    return await new Promise((resolve, reject) => {
      let stdout = "";
      let stderr = "";
      const timeoutMs = options.timeoutMs ?? 120_000;
      const timer = setTimeout(() => {
        try { child.kill(); } catch { /* best effort */ }
        reject(new Error(`remote node command timed out (${timeoutMs}ms): ${scriptRel}`));
      }, timeoutMs);
      child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
      child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
      child.on("error", (error) => { clearTimeout(timer); reject(error); });
      child.on("close", (status) => {
        clearTimeout(timer);
        if (status !== 0 && !options.allowFailure) {
          reject(new Error(`remote node command failed (${status}): ${scriptRel}\n${stderr || stdout}`.trim()));
          return;
        }
        resolve({ status, stdout, stderr });
      });
      if (options.input !== undefined) child.stdin.end(options.input);
      else child.stdin.end();
    });
  }
  async sshScript(script, options = {}) {
    if (this.isLocal) throw new Error("sshScript is only for remote hosts");
    return await new Promise((resolve, reject) => {
      const child = spawn("ssh", [...this.sshArgs(), script], { env: process.env, windowsHide: true });
      let stdout = "";
      let stderr = "";
      const timeoutMs = options.timeoutMs ?? 60_000;
      const timer = setTimeout(() => {
        try { child.kill(); } catch { /* best effort */ }
        reject(new Error(`ssh script timed out (${timeoutMs}ms)`));
      }, timeoutMs);
      child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
      child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
      child.on("error", (error) => { clearTimeout(timer); reject(error); });
      child.on("close", (status) => {
        clearTimeout(timer);
        if (status !== 0 && !options.allowFailure) {
          reject(new Error(`ssh script failed (${status}):\n${stderr || stdout}`.trim()));
          return;
        }
        resolve({ status, stdout, stderr });
      });
      if (options.input !== undefined) child.stdin.end(options.input);
      else child.stdin.end();
    });
  }
  async mkdirp(remotePath) {
    if (this.isLocal) fs.mkdirSync(remotePath, { recursive: true });
    else await this.sshScript(`mkdir -p ${shellQuote(remotePath)}`);
  }
  async writeFile(remotePath, content) {
    if (this.isLocal) {
      writeLocal(remotePath, content);
      return;
    }
    await this.sshScript(`mkdir -p ${shellQuote(path.posix.dirname(remotePath))} && cat > ${shellQuote(remotePath)}`, { input: content });
  }
  async readFile(remotePath) {
    if (this.isLocal) return fs.readFileSync(remotePath, "utf8");
    const result = await this.sshScript(`cat ${shellQuote(remotePath)}`, { allowFailure: true });
    if (result.status !== 0) throw new Error(`remote file is unreadable: ${remotePath}`);
    return result.stdout;
  }
  async fileExists(remotePath) {
    if (this.isLocal) return fs.existsSync(remotePath);
    const result = await this.sshScript(`test -f ${shellQuote(remotePath)}`, { allowFailure: true });
    return result.status === 0;
  }
}

const hosts = Object.fromEntries(Object.entries(hostLabels).map(([label, cfg]) => [label, new Host(label, cfg)]));
const relayHostObj = hosts[relayConfig.host];
const relayStateDir = relayConfig.stateDir ?? relayHostObj.join(relayHostObj.runBase, "relay");
const relayCertificateLocal = relayConfig.certificate ?? relayConfig.certificatePath ?? "";

class Agent {
  constructor(label, host, stateRoot, child) {
    this.label = label;
    this.host = host;
    this.stateRoot = stateRoot;
    this.child = child;
    this.stdout = "";
    this.stderr = "";
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.exited = false;
    child.stdout.on("data", (chunk) => this.onStdout(chunk.toString()));
    child.stderr.on("data", (chunk) => { this.stderr += chunk.toString(); });
    child.on("close", () => {
      this.exited = true;
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timer);
        pending.reject(new Error(`agent ${this.label} exited before responding`));
      }
      this.pending.clear();
    });
  }
  onStdout(chunk) {
    this.stdout += chunk;
    let newline;
    while ((newline = this.stdout.indexOf("\n")) >= 0) {
      const line = this.stdout.slice(0, newline).trim();
      this.stdout = this.stdout.slice(newline + 1);
      if (!line.startsWith("@@")) continue;
      let event;
      try { event = JSON.parse(line.slice(2)); } catch { continue; }
      this.events.push(event);
      if (event.kind === "response") {
        const pending = this.pending.get(event.id);
        if (pending) {
          clearTimeout(pending.timer);
          this.pending.delete(event.id);
          if (event.ok) pending.resolve(event.result);
          else {
            const error = new Error(event.error?.message ?? "agent command failed");
            error.code = event.error?.code ?? null;
            pending.reject(error);
          }
        }
        continue;
      }
      for (const pending of this.pending.values()) {
        if (pending.onEvent) pending.onEvent(event);
      }
    }
  }
  request(cmd, args = {}, options = {}) {
    const id = String(this.nextId++);
    const timeoutMs = options.timeoutMs ?? 120_000;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`agent ${this.label} timed out on ${cmd}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer, onEvent: options.onEvent });
      if (this.exited) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new Error(`agent ${this.label} is not running`));
        return;
      }
      this.child.stdin.write(`${JSON.stringify({ id, cmd, args })}\n`);
    });
  }
  async pair(peerNodeId, options = {}) {
    let resolveCode;
    let rejectCode;
    const codePromise = new Promise((resolve, reject) => { resolveCode = resolve; rejectCode = reject; });
    const finalPromise = this.request("pair", {
      peerNodeId,
      workspaceId: options.workspaceId ?? workspace,
      waitMs: options.waitMs ?? 90_000,
      ttlMs: options.ttlMs,
    }, {
      timeoutMs: (options.waitMs ?? 90_000) + 30_000,
      onEvent: (event) => {
        if (event.kind === "pair_code") resolveCode(event.code);
      },
    });
    finalPromise.catch(rejectCode);
    const timer = setTimeout(() => rejectCode(new Error(`pairing code timeout for ${this.label}`)), 30_000);
    try {
      const code = await codePromise;
      clearTimeout(timer);
      return { code, finalPromise };
    } catch (error) {
      clearTimeout(timer);
      throw error;
    }
  }
  async close() {
    if (this.exited) return;
    try { await this.request("close", {}, { timeoutMs: 20_000 }); } catch { /* best effort */ }
    try { this.child.stdin.end(); } catch { /* best effort */ }
    await Promise.race([
      new Promise((resolve) => this.child.once("close", resolve)),
      sleep(8_000),
    ]);
    if (!this.exited) {
      try { this.child.kill(); } catch { /* best effort */ }
    }
  }
}

async function startAgent(label, host, stateRoot) {
  let child;
  if (host.isLocal) {
    child = spawn(host.nodePath, [
      path.join(host.repoPath, "scripts", "federation-qualification-agent.mjs"),
      "--root", stateRoot, "--workspace", workspace, "--tls-ca", host.caPath,
    ], { cwd: host.repoPath, env: process.env, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  } else {
    const remote = `${shellQuote(host.nodePath)} ${shellQuote(path.posix.join(host.repoPath, "scripts", "federation-qualification-agent.mjs"))} --root ${shellQuote(stateRoot)} --workspace ${shellQuote(workspace)} --tls-ca ${shellQuote(host.caPath)}`;
    child = spawn("ssh", [...host.sshArgs(), `cd ${shellQuote(host.repoPath)} && ${remote}`], {
      env: process.env, windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
    });
  }
  const agent = new Agent(label, host, stateRoot, child);
  await agent.request("status", {}, { timeoutMs: 30_000 });
  return agent;
}

async function pairNodes(initiator, target) {
  const initiatorStatus = await initiator.request("status");
  const targetStatus = await target.request("status");
  const { code, finalPromise } = await initiator.pair(targetStatus.node_id);
  await waitFor("pairing request to reach target", 20_000, async () => {
    const state = await target.request("status", {}, { timeoutMs: 15_000 });
    return (state.pending_pairings ?? 0) > 0;
  });
  const approved = await target.request("approve", { code });
  const paired = await finalPromise;
  return {
    initiator_node_id: initiatorStatus.node_id,
    target_node_id: targetStatus.node_id,
    approved_peer_node_id: approved.peer_node_id,
    pair_state: paired.peer?.state ?? "PAIRED",
    workspace_id: paired.workspace_id,
  };
}

async function withTimeout(promise, timeoutMs, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`timed out waiting for ${label}`)), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function waitFor(label, timeoutMs, fn) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (error) {
      lastError = error;
    }
    await sleep(300);
  }
  throw new Error(`timed out waiting for ${label}${lastError ? `: ${lastError.message}` : ""}`);
}

function parseJson(text) {
  const trimmed = String(text).trim();
  try { return JSON.parse(trimmed); } catch { /* try line-oriented output */ }
  const textLines = lines(text);
  for (let index = textLines.length - 1; index >= 0; index -= 1) {
    try { return JSON.parse(textLines[index]); } catch { /* continue */ }
  }
  throw new Error(`no JSON object in command output:\n${trimmed.slice(0, 2000)}`);
}

const setupOnly = process.argv.includes("--setup-only");
const skipBuild = process.argv.includes("--skip-build");
const expectedCommit = config.expected_commit ?? null;
const roles = {
  windows: config.roles?.windows ?? "win",
  macos: config.roles?.macos ?? "mac",
  linux: config.roles?.linux ?? "linux",
  e2e: config.roles?.e2e ?? "win",
  bootstrap: config.roles?.bootstrap ?? "mac",
};
for (const role of Object.values(roles)) {
  if (!hosts[role]) throw new Error(`role host ${role} is not configured`);
}
if (roles.windows === roles.macos || roles.windows === roles.linux || roles.macos === roles.linux) {
  throw new Error("qualification roles must be three distinct host entries");
}
const agents = new Map();
const nodes = new Map();
const qualification = {
  designation: null,
  checkpoint: null,
  pairing: null,
  main_labels: null,
  authority_label: null,
  windows_label: null,
  macos_label: null,
};
let relay = null;
let relayPid = null;
let relayLog = "";
const evidence = {
  schema: "usb-mesh-federation-qualification/v1",
  generated_at: null,
  evidence_kind: "runtime_observed",
  fixture: false,
  classification: "independent_hosts",
  hosts: [],
  relay: null,
  scenarios: [],
  secrets: { private_keys_in_bundle: false, tokens_in_bundle: false, pairing_codes_in_bundle: false },
  collected_by: "usbplus phase 7.4 qualification controller",
  tested_commit: expectedCommit,
  notes: "Three independent hosts; real WSS relay; authority/node protocol handlers run in long-lived qualification worker processes. Loopback/CI evidence is separate.",
};
const artifacts = {};
function artifact(name, value) {
  artifacts[name] = value;
  writeLocal(path.join(outputDir, name), `${JSON.stringify(value, null, 2)}\n`);
}
function assert(condition, message) {
  if (!condition) throw new Error(`qualification assertion failed: ${message}`);
}
function scenario(id, passed, summary, evidenceRefs, details) {
  evidence.scenarios.push({
    id,
    status: passed ? "PASS" : "FAIL",
    runtime_observed: true,
    observed_at: new Date().toISOString(),
    summary,
    evidence_refs: evidenceRefs,
  });
  artifact(`scenario-${id}.json`, { id, passed, summary, details });
  if (!passed) throw new Error(`scenario failed: ${id}: ${summary}`);
}

async function preflight(host) {
  const remote = await host.run("git", ["rev-parse", "HEAD"], { timeoutMs: 30_000 });
  const commit = remote.stdout.trim();
  if (expectedCommit && commit !== expectedCommit) {
    throw new Error(`${host.label} is at ${commit}, expected ${expectedCommit}`);
  }
  if (!skipBuild) {
    await host.node("node_modules/typescript/bin/tsc", ["-p", "packages/mesh/tsconfig.json"], { timeoutMs: 180_000 });
    await host.node("node_modules/typescript/bin/tsc", ["-p", "packages/mesh-relay/tsconfig.json"], { timeoutMs: 180_000 });
  }
  return { commit };
}
async function startRelay() {
  if (relayConfig.kind === "local") {
    const child = spawn(relayHostObj.nodePath, [
      path.join(relayHostObj.repoPath, "packages/mesh-relay/bin/usb-mesh-relay.mjs"),
      "--port", String(relayConfig.port), "--host", relayConfig.bindHost ?? "127.0.0.1",
      "--tls-cert", relayConfig.certPath, "--tls-key", relayConfig.keyPath,
      "--state", relayStateDir, "--json", "--max-messages-per-minute", "6000",
    ], { cwd: relayHostObj.repoPath, env: process.env, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    relay = { child, url: `wss://${relayConfig.publicHost}:${relayConfig.port}` };
    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk.toString();
      const match = output.match(/\{[^\n]*"relay_id"[^\n]*\}/);
      if (match && !relay.id) {
        try { relay.id = JSON.parse(match[0]).relay_id; } catch { /* continue */ }
      }
    });
    await waitFor("local relay startup", 20_000, () => relay.id);
    return relay;
  }
  const conflictCheck = await relayHostObj.sshScript(`ss -ltnH ${shellQuote(`sport = :${relayConfig.port}`)}`, { allowFailure: true });
  const listeners = lines(conflictCheck.stdout).map((line) => line.trim());
  const publicAddress = `${relayConfig.publicHost}:${relayConfig.port}`;
  const blocked = listeners.filter((line) => {
    const local = line.split(/\s+/)[3] ?? "";
    return local === `*:${relayConfig.port}` || local === `[::]:${relayConfig.port}` || local === `0.0.0.0:${relayConfig.port}` || local === publicAddress;
  });
  if (blocked.length > 0) {
    throw new Error(`relay port conflict on ${relayConfig.bindHost}:${relayConfig.port}: ${blocked.join("; ")}`);
  }
  artifact("relay-port-preflight.json", { host: relayConfig.host, port: relayConfig.port, publicHost: relayConfig.publicHost, listeners, blocked, checked_at: new Date().toISOString() });
  await relayHostObj.mkdirp(relayStateDir);
  const heapDir = relayHostObj.join(relayHostObj.runBase, "heap");
  await relayHostObj.mkdirp(heapDir);
  const logFile = relayHostObj.join(relayHostObj.runBase, "relay.log");
  const pidFile = relayHostObj.join(relayHostObj.runBase, "relay.pid");
  const command = [
    "cd", shellQuote(relayHostObj.repoPath), ";",
    `nohup ${shellQuote(relayHostObj.nodePath)} --heapsnapshot-signal=SIGUSR2 --diagnostic-dir=${shellQuote(heapDir)} packages/mesh-relay/bin/usb-mesh-relay.mjs`,
    "--port", String(relayConfig.port), "--host", relayConfig.bindHost ?? relayConfig.publicHost,
    "--tls-cert", shellQuote(relayConfig.certPath), "--tls-key", shellQuote(relayConfig.keyPath),
    "--state", shellQuote(relayStateDir), "--json", "--max-messages-per-minute", "6000",
    `</dev/null > ${shellQuote(logFile)} 2>&1 & echo $! > ${shellQuote(pidFile)}; exit 0`,
  ].join(" ");
  await relayHostObj.sshScript(command, { timeoutMs: 30_000 });
  relayPid = Number((await relayHostObj.readFile(pidFile)).trim());
  let id = null;
  await waitFor("remote relay startup", 30_000, async () => {
    const text = await relayHostObj.readFile(logFile).catch(() => "");
    relayLog = text;
    for (const line of lines(text)) {
      try {
        const parsed = JSON.parse(line);
        if (parsed.relay_id) { id = parsed.relay_id; return true; }
      } catch { /* continue */ }
    }
    return false;
  });
  relay = { url: `wss://${relayConfig.publicHost}:${relayConfig.port}`, id, pid: relayPid, logFile, pidFile };
  return relay;
}
async function stopRelay() {
  if (!relay) return;
  if (relay.child) {
    try { relay.child.kill("SIGTERM"); } catch { /* best effort */ }
    await sleep(500);
    if (relay.child.exitCode === null) try { relay.child.kill(); } catch { /* best effort */ }
  } else if (relayPid) {
    await relayHostObj.sshScript(`kill ${relayPid} 2>/dev/null || true`, { allowFailure: true });
  }
  relay = null;
  relayPid = null;
}
async function initNode(label, host, stateRoot) {
  await host.mkdirp(stateRoot);
  const federation = await host.node("packages/mesh/bin/usb-mesh.mjs", [
    "federation", "init", "--root", stateRoot, "--workspace", workspace,
    "--relay", relay.url, "--relay-key", relay.id, "--tls-ca", host.caPath, "--json",
  ], { timeoutMs: 60_000 });
  const federationBody = parseJson(federation.stdout);
  const local = await host.node("packages/mesh/bin/usb-mesh.mjs", [
    "init", "--root", stateRoot, "--workspace", workspace, "--json",
  ], { timeoutMs: 60_000 });
  parseJson(local.stdout);
  nodes.set(label, { label, host, stateRoot, nodeId: federationBody.node_id, ...federationBody });
  return nodes.get(label);
}
async function startNodeAgent(label) {
  const node = nodes.get(label);
  if (!node) throw new Error(`node ${label} is not initialized`);
  const agent = await startAgent(label, node.host, node.stateRoot);
  agents.set(label, agent);
  return agent;
}
async function attest(host, label, stateRoot) {
  const result = await host.node("scripts/federation-host-attestation.mjs", [
    "--state-root", stateRoot, "--host-id", label,
  ], { timeoutMs: 60_000 });
  return parseJson(result.stdout);
}
async function agentStatus(label) {
  const agent = agents.get(label);
  if (!agent) throw new Error(`agent ${label} is not running`);
  return await agent.request("status", {}, { timeoutMs: 30_000 });
}
async function connectAll(labels) {
  for (const label of labels) await agents.get(label).request("connect", {}, { timeoutMs: 30_000 });
}
async function cleanup() {
  for (const [label, agent] of agents.entries()) {
    try { await agent.close(); } catch { /* best effort */ }
    agents.delete(label);
  }
  await stopRelay().catch(() => undefined);
}

async function main() {
  const mainLabels = unique([roles.windows, roles.macos, roles.linux]);
  const relayCertificatePath = relayCertificateLocal
    || (relayConfig.kind === "local" ? relayConfig.certPath : "");
  if (!relayCertificatePath || !fs.existsSync(relayCertificatePath)) {
    throw new Error("relay.certificate must point to the local CA certificate file");
  }
  const caContent = fs.readFileSync(relayCertificatePath, "utf8");
  for (const host of Object.values(hosts)) await host.mkdirp(host.runBase);

  const buildReport = {};
  for (const label of mainLabels) {
    buildReport[label] = await preflight(hosts[label]);
    await hosts[label].writeFile(hosts[label].caPath, caContent);
  }
  if (!mainLabels.includes(relayConfig.host)) {
    await hosts[relayConfig.host].writeFile(hosts[relayConfig.host].caPath, caContent);
  }
  // The qualification worker is test tooling, not product code. It is placed
  // beside the final product checkout (untracked) so the protocol/runtime code
  // under test remains exactly the recorded commit.
  const agentScriptPath = path.join(repoRoot, "scripts", "federation-qualification-agent.mjs");
  const agentScript = fs.readFileSync(agentScriptPath, "utf8");
  const harness = {
    agent_sha256: crypto.createHash("sha256").update(agentScript).digest("hex"),
    controller_sha256: crypto.createHash("sha256").update(fs.readFileSync(fileURLToPath(import.meta.url))).digest("hex"),
    worker_placement: "untracked scripts/federation-qualification-agent.mjs beside the checked-out tested commit",
  };
  for (const host of Object.values(hosts)) {
    await host.writeFile(host.join(host.repoPath, "scripts", "federation-qualification-agent.mjs"), agentScript);
  }
  artifact("preflight.json", { expected_commit: expectedCommit, harness, hosts: buildReport });

  relay = await startRelay();
  artifact("relay-start.json", {
    url: relay.url, relay_id: relay.id, host: relayConfig.host,
    bind_host: relayConfig.bindHost ?? relayConfig.publicHost, port: relayConfig.port,
  });

  for (const label of mainLabels) await initNode(label, hosts[label], hosts[label].join(hosts[label].runBase, `node-${label}`));
  for (const label of mainLabels) {
    const node = nodes.get(label);
    const att = await attest(node.host, label, node.stateRoot);
    await node.host.writeFile(path.join(outputDir, `host-attestation-${label}.json`), `${JSON.stringify(att, null, 2)}\n`);
    const address = hosts[label].address
      ?? (att.non_loopback_addresses ?? []).find((entry) => !/^127\./.test(entry) && entry !== "::1" && entry !== "localhost");
    if (!address) throw new Error(`no non-loopback address for ${label}`);
    const entry = {
      host_id: label,
      host_fingerprint: att.host_fingerprint,
      os: att.os,
      os_version: att.os_version,
      arch: att.arch,
      non_loopback_address: address,
      node_id: att.node.node_id,
      node_key_fingerprint: att.node.node_key_fingerprint,
    };
    evidence.hosts.push(entry);
    if (label === relayConfig.host) {
      evidence.relay = { relay_url: relay.url, relay_host_id: label, relay_host_fingerprint: att.host_fingerprint };
    }
  }
  if (evidence.hosts.length !== 3) throw new Error("exactly three main host attestations are required");
  artifact("host-attestations.json", evidence.hosts);
  if (!evidence.relay) throw new Error("relay host attestation was not collected");

  const authorityLabel = roles.linux;
  qualification.main_labels = mainLabels;
  qualification.authority_label = authorityLabel;
  qualification.windows_label = roles.windows;
  qualification.macos_label = roles.macos;
  for (const label of mainLabels) await startNodeAgent(label);
  await connectAll(mainLabels);
  const pairLw = await pairNodes(agents.get(authorityLabel), agents.get(roles.windows));
  const pairLm = await pairNodes(agents.get(authorityLabel), agents.get(roles.macos));
  qualification.pairing = { authority_to_windows: pairLw, authority_to_macos: pairLm };
  artifact("pairing.json", {
    authority_to_windows: pairLw,
    authority_to_macos: pairLm,
    peers: {
      [authorityLabel]: await agentStatus(authorityLabel),
      [roles.windows]: await agentStatus(roles.windows),
      [roles.macos]: await agentStatus(roles.macos),
    },
  });

  const designation = (await agents.get(authorityLabel).request("makeDesignation", {
    epoch: 1, generation: 1, ttlMs: 10 * 60_000,
  })).designation;
  qualification.designation = designation;
  await agents.get(roles.windows).request("setDesignation", { designation });
  await agents.get(roles.macos).request("setDesignation", { designation });
  const authorityStarted = await agents.get(authorityLabel).request("startCoordination");
  const checkpoint = (await agents.get(authorityLabel).request("makeCheckpoint")).checkpoint;
  qualification.checkpoint = checkpoint;
  await agents.get(roles.windows).request("setCheckpoint", { checkpoint });
  await agents.get(roles.macos).request("setCheckpoint", { checkpoint });
  const winCoordination = await agents.get(roles.windows).request("startCoordination");
  const macCoordination = await agents.get(roles.macos).request("startCoordination");
  artifact("authority-setup.json", {
    designation,
    checkpoint,
    authority_node_id: nodes.get(authorityLabel).nodeId,
    authority_epoch: authorityStarted.epoch,
    windows: winCoordination,
    macos: macCoordination,
  });
  artifact("authority-info-initial.json", await agents.get(authorityLabel).request("authorityInfo"));

  const authorityInfo = await agents.get(authorityLabel).request("authorityInfo");
  assert(authorityInfo.ledger?.authority_epoch === 1, "authority ledger epoch is 1 after initial start");

  if (setupOnly) {
    artifact("setup-status.json", {
      setup_only: true,
      relay_url: relay.url,
      hosts: evidence.hosts,
      authority: authorityInfo,
      peers: { [roles.windows]: (await agentStatus(roles.windows)).peers?.length, [roles.macos]: (await agentStatus(roles.macos)).peers?.length },
    });
    return;
  }

  await runScenarios();
}

async function coord(label, method, args = {}) {
  const agent = agents.get(label);
  if (!agent) throw new Error(`agent ${label} is not running`);
  return await agent.request("coord", { method, args }, { timeoutMs: args.timeoutMs ?? 30_000 });
}
async function nodeReplica(label) {
  return (await agents.get(label).request("replica", {}, { timeoutMs: 30_000 })).events ?? [];
}
async function reconnectAgent(label) {
  const agent = agents.get(label);
  if (!agent) return null;
  try { await agent.request("disconnect", {}, { timeoutMs: 15_000 }); } catch { /* already down */ }
  await agent.request("connect", {}, { timeoutMs: 30_000 });
  await waitFor(`${label} reconnected`, 20_000, async () => (await agent.request("status", {}, { timeoutMs: 15_000 })).connected === true);
  return agent;
}
async function restartAgent(label, options = {}) {
  const old = agents.get(label);
  if (old) {
    await old.close();
    agents.delete(label);
  }
  const agent = await startNodeAgent(label);
  await agent.request("connect", {}, { timeoutMs: 30_000 });
  if (options.coordination) await agent.request("startCoordination", {}, { timeoutMs: 30_000 });
  if (options.replication) await agent.request("startReplication", { source: options.source === true }, { timeoutMs: 30_000 });
  return agent;
}
async function readRelayState() {
  const file = relayHostObj.join(relayStateDir, "relay.json");
  const text = await relayHostObj.readFile(file);
  return JSON.parse(text);
}

async function runReplicationScenario() {
  const authority = qualification.authority_label;
  const win = qualification.windows_label;
  const mac = qualification.macos_label;
  await agents.get(authority).request("startReplication", { source: true });
  await agents.get(win).request("startReplication", {});
  await agents.get(mac).request("startReplication", {});
  const event1 = (await agents.get(authority).request("appendEvent", {
    messageId: `qual-repl-${runId}-1`, text: "qualification replicated event one",
  })).event;
  const event2 = (await agents.get(authority).request("appendEvent", {
    messageId: `qual-repl-${runId}-2`, text: "qualification replicated event two",
  })).event;
  await waitFor("both replicated events on Windows and macOS", 45_000, async () => {
    const [winEvents, macEvents] = await Promise.all([nodeReplica(win), nodeReplica(mac)]);
    return winEvents.some((entry) => entry.id === event1.id)
      && winEvents.some((entry) => entry.id === event2.id)
      && macEvents.some((entry) => entry.id === event1.id)
      && macEvents.some((entry) => entry.id === event2.id);
  });
  let info = null;
  await waitFor("destination receipts for both recipients", 30_000, async () => {
    info = await agents.get(authority).request("replicationInfo");
    const recipients = new Set((info.outbound?.destination_receipts ?? []).map((entry) => entry.recipient_node_id));
    return recipients.has(nodes.get(win).nodeId) && recipients.has(nodes.get(mac).nodeId);
  });
  const outboundFile = nodes.get(authority).host.join(nodes.get(authority).stateRoot, "federation", "replication", "outbound.json");
  const outboundText = await nodes.get(authority).host.readFile(outboundFile);
  const outbound = JSON.parse(outboundText);
  writeLocal(path.join(outputDir, "replication-outbound-authority.json"), `${JSON.stringify(outbound, null, 2)}\n`);
  const [winReplica, macReplica] = await Promise.all([nodeReplica(win), nodeReplica(mac)]);
  const receipts = outbound.destination_receipts ?? [];
  const pass = receipts.some((entry) => entry.recipient_node_id === nodes.get(win).nodeId)
    && receipts.some((entry) => entry.recipient_node_id === nodes.get(mac).nodeId)
    && outbound.next_seq >= 2
    && winReplica.some((entry) => entry.id === event1.id)
    && macReplica.some((entry) => entry.id === event1.id);
  scenario("replicated-events-receipts", pass, "real WSS relay delivered signed batches to Windows and macOS with destination receipts and advanced cursors", [
    "scenario-replicated-events-receipts.json",
    "replication-outbound-authority.json",
    "host-attestation-windows.json",
    "host-attestation-macos.json",
  ], {
    event_ids: [event1.id, event2.id],
    source: { node_id: nodes.get(authority).nodeId, next_seq: outbound.next_seq, receipts: receipts.map((entry) => ({ recipient_node_id: entry.recipient_node_id, origin_seq: entry.origin_seq, batch_id: entry.batch_id })) },
    windows: { node_id: nodes.get(win).nodeId, has_both: winReplica.some((entry) => entry.id === event1.id) && winReplica.some((entry) => entry.id === event2.id) },
    macos: { node_id: nodes.get(mac).nodeId, has_both: macReplica.some((entry) => entry.id === event1.id) && macReplica.some((entry) => entry.id === event2.id) },
  });
}

async function runCoordinationScenarios() {
  const win = qualification.windows_label;
  const mac = qualification.macos_label;
  const authority = qualification.authority_label;
  const lockResource = `custom:qualification/lock-${runId}-${coordinationE2eMarker}`;
  const attempts = await Promise.allSettled([
    coord(win, "acquireLock", { resource: lockResource, mode: "WRITE", agentId: "agent-windows", leaseMs: 20_000 }),
    coord(mac, "acquireLock", { resource: lockResource, mode: "WRITE", agentId: "agent-macos", leaseMs: 20_000 }),
  ]);
  const winners = [];
  const losers = [];
  for (let index = 0; index < attempts.length; index += 1) {
    const label = index === 0 ? win : mac;
    const agentId = index === 0 ? "agent-windows" : "agent-macos";
    const attempt = attempts[index];
    if (attempt.status === "fulfilled") winners.push({ label, agentId, lock: attempt.value.lock });
    else losers.push({ label, agentId, code: attempt.reason?.code ?? null, message: attempt.reason?.message ?? String(attempt.reason) });
  }
  assert(winners.length === 1 && losers.length === 1, "exactly one concurrent WRITE lock request wins");
  assert(losers[0].code === "federation_lock_conflict", "the loser observes federation_lock_conflict");
  const winner = winners[0];
  const loser = losers[0];
  await coord(winner.label, "releaseLock", { resource: lockResource, lockId: winner.lock.lock_id, agentId: winner.agentId });
  const retry = await coord(loser.label, "acquireLock", { resource: lockResource, mode: "WRITE", agentId: loser.agentId, leaseMs: 20_000 });
  const pass = retry.lock.fence > winner.lock.fence;
  await coord(loser.label, "releaseLock", { resource: lockResource, lockId: retry.lock.lock_id, agentId: loser.agentId });
  scenario("concurrent-lock", pass, "two independent hosts raced for one WRITE lock; one won, the stale loser was refused and later received a higher fence", [
    "scenario-concurrent-lock.json",
  ], {
    winner: { host: winner.label, fence: winner.lock.fence, lock_id: winner.lock.lock_id },
    loser: { host: loser.label, code: loser.code, retry_fence: retry.lock.fence, retry_after_release: true },
  });

  const created = await coord(authority, "createTask", {
    title: `qualification task ${runId}`,
    description: `performed across three hosts ${coordinationE2eMarker}`,
    agentId: "agent-linux",
  });
  const taskId = created.task.task_id;
  const assigned = await coord(authority, "assignTask", {
    taskId, assigneeNodeId: nodes.get(mac).nodeId, assigneeAgentId: "agent-macos", expectedVersion: created.task.version,
  });
  const claimed = await coord(mac, "claimTask", {
    taskId, agentId: "agent-macos", expectedVersion: assigned.task.version,
  });
  const acknowledged = await coord(mac, "acknowledgeTask", {
    taskId, agentId: "agent-macos", attemptId: claimed.attempt.attempt_id, claimFence: claimed.attempt.claim_fence,
    expectedVersion: claimed.task.version,
  });
  const progressed = await coord(mac, "progressTask", {
    taskId, agentId: "agent-macos", attemptId: claimed.attempt.attempt_id, claimFence: claimed.attempt.claim_fence,
    expectedVersion: acknowledged.task.version,
  });
  const completed = await coord(mac, "completeTask", {
    taskId, agentId: "agent-macos", attemptId: claimed.attempt.attempt_id, claimFence: claimed.attempt.claim_fence,
    expectedVersion: progressed.task.version, result: { qualification: true, run_id: runId, marker: coordinationE2eMarker },
  });
  scenario("distributed-task", completed.task.state === "COMPLETED", "the authority (local self-request path) created/assigned a task and the macOS host claimed, acknowledged, progressed and completed it with attempt fencing", [
    "scenario-distributed-task.json",
  ], {
    task_id: taskId, final_state: completed.task.state,
    authority_self_request: true,
    assigned_to: nodes.get(mac).nodeId,
    claim_fence: claimed.attempt.claim_fence,
  });
}

async function runPartitionScenario() {
  const win = qualification.windows_label;
  const mac = qualification.macos_label;
  const authority = qualification.authority_label;
  const resource = `custom:qualification/partition-${runId}`;
  const held = await coord(mac, "acquireLock", { resource, mode: "WRITE", agentId: "agent-macos", leaseMs: 6_000 });
  const oldFence = held.lock.fence;
  const oldLockId = held.lock.lock_id;
  await agents.get(mac).request("disconnect", {}, { timeoutMs: 15_000 });
  await sleep(7_000);
  const replacement = await coord(win, "acquireLock", { resource, mode: "WRITE", agentId: "agent-windows", leaseMs: 20_000 });
  const pendingEvent = (await agents.get(authority).request("appendEvent", {
    messageId: `qual-partition-${runId}`, text: "queued while macOS was partitioned",
  })).event;
  const queuedEntry = await waitFor("partition batch queued for macOS", 20_000, async () => {
    const state = await readRelayState();
    return (state.queue ?? []).find((entry) => entry.batch?.events?.some((event) => event.event_id === pendingEvent.id)) ?? false;
  });
  const duplicateSends = [];
  for (let index = 0; index < 2; index += 1) {
    duplicateSends.push(await agents.get(authority).request("sendRawBatch", { batch: queuedEntry.batch }, { timeoutMs: 15_000 }));
  }
  await sleep(700);
  await agents.get(mac).request("connect", {}, { timeoutMs: 30_000 });
  await waitFor("partitioned macOS receives queued replication event", 30_000, async () => {
    const replica = await nodeReplica(mac);
    return replica.some((entry) => entry.id === pendingEvent.id);
  });
  const macReplicaAfterPartition = await nodeReplica(mac);
  const replicaCopies = macReplicaAfterPartition.filter((entry) => entry.id === pendingEvent.id).length;
  let renewalCode = null;
  try {
    await coord(mac, "renewLock", { resource, lockId: oldLockId, fence: oldFence, agentId: "agent-macos", leaseMs: 5_000 });
  } catch (error) {
    renewalCode = error.code ?? error.message;
  }
  const staleRefused = renewalCode === "federation_lock_expired" || renewalCode === "federation_lock_not_held" || renewalCode === "federation_lock_denied";
  await coord(win, "releaseLock", { resource, lockId: replacement.lock.lock_id, agentId: "agent-windows" });
  scenario("partition-reconnect-revocation", staleRefused && replacement.lock.fence > oldFence && replicaCopies === 1,
    "the macOS node was partitioned past its lease; another host won with a higher fence, the stale renewal was refused, duplicate frames were offered for a relay-queued event, and the event applied exactly once after reconnect", [
      "scenario-partition-reconnect-revocation.json",
    ], {
      partitioned_host: mac,
      old_fence: oldFence,
      replacement_fence: replacement.lock.fence,
      replacement_host: win,
      stale_renewal_code: renewalCode,
      queued_event: pendingEvent.id,
      duplicate_frames_sent: duplicateSends.length,
      replica_copies_of_queued_event: replicaCopies,
    });
}

async function runRestartScenario() {
  const win = qualification.windows_label;
  const mac = qualification.macos_label;
  const authority = qualification.authority_label;
  const resource = `custom:qualification/restart-${runId}`;
  const before = await coord(win, "acquireLock", { resource, mode: "WRITE", agentId: "agent-windows", leaseMs: 120_000 });
  const beforeFence = before.lock.fence;
  const beforeInfo = await agents.get(authority).request("authorityInfo");
  await agents.get(authority).close();
  agents.delete(authority);
  let outageCode = null;
  try {
    await coord(win, "acquireLock", { resource: `custom:qualification/outage-${runId}-${coordinationE2eMarker}`, mode: "WRITE", agentId: "agent-windows", leaseMs: 5_000 });
  } catch (error) {
    outageCode = error.code ?? error.message;
  }
  const authorityAgent = await restartAgent(authority, { coordination: true });
  const afterInfo = await agents.get(authority).request("authorityInfo");
  const persistedFence = afterInfo.ledger?.fences?.[resource]?.fence_high_water ?? 0;
  assert(persistedFence >= beforeFence, "authority restart preserved the fence high-water");

  await stopRelay();
  await sleep(600);
  relay = await startRelay();
  const mainLabels = qualification.main_labels;
  for (const label of mainLabels) await reconnectAgent(label);
  await sleep(500);
  const relayRestartInfo = await agents.get(authority).request("authorityInfo");
  const afterRelayFence = await coord(win, "acquireLock", { resource: `custom:qualification/relay-restart-${runId}`, mode: "WRITE", agentId: "agent-windows", leaseMs: 20_000 });
  const afterRelayInfo = await agents.get(authority).request("replicationInfo");

  await restartAgent(win, { coordination: true });
  const clientRestart = await coord(win, "acquireLock", { resource: `custom:qualification/client-restart-${runId}`, mode: "WRITE", agentId: "agent-windows", leaseMs: 20_000 });
  const replica = await nodeReplica(mac);
  const pass = outageCode !== null
    && relayRestartInfo.ledger?.authority_epoch === afterInfo.ledger?.authority_epoch
    && afterRelayFence.lock.fence >= 1
    && clientRestart.lock.fence >= 1
    && replica.length >= 2;
  scenario("restart-continuity", pass, "authority, relay and client were restarted; the authority refused work while down, kept fences across restart, relay reconnect succeeded, and the restarted client retained coordination state", [
    "scenario-restart-continuity.json",
  ], {
    authority_down_attempt_code: outageCode,
    fence_before: beforeFence,
    persisted_fence: persistedFence,
    authority_epoch_before: beforeInfo.ledger?.authority_epoch,
    authority_epoch_after: afterInfo.ledger?.authority_epoch,
    relay_restart_epoch: relayRestartInfo.ledger?.authority_epoch,
    relay_restart_fence: afterRelayFence.lock.fence,
    client_restart_fence: clientRestart.lock.fence,
    authority_agent_started: authorityAgent !== null,
    authority_replication_info_after_relay_restart: afterRelayInfo?.outbound?.next_seq ?? null,
    mac_replica_events: replica.length,
  });
}

async function runBootstrapScenario() {
  const authority = qualification.authority_label;
  const bootHostRole = roles.bootstrap;
  const bootHost = hosts[bootHostRole];
  const boot = await initNode("boot", bootHost, bootHost.join(bootHost.runBase, `node-boot-${runId}`));
  const bootAgent = await startNodeAgent("boot");
  await bootAgent.request("connect", {}, { timeoutMs: 30_000 });
  const bootPairing = await pairNodes(agents.get(authority), bootAgent);
  await bootAgent.request("setDesignation", { designation: qualification.designation });
  let bootstrapCode = null;
  try {
    await bootAgent.request("startCoordination", {}, { timeoutMs: 30_000 });
  } catch (error) {
    bootstrapCode = error.code ?? error.message;
  }
  await bootAgent.request("setCheckpoint", { checkpoint: qualification.checkpoint });
  const started = await bootAgent.request("startCoordination", {}, { timeoutMs: 30_000 });
  const lock = await coord("boot", "acquireLock", {
    resource: `custom:qualification/bootstrap-${runId}`, mode: "WRITE", agentId: "agent-boot", leaseMs: 10_000,
  });
  await coord("boot", "releaseLock", { resource: `custom:qualification/bootstrap-${runId}`, lockId: lock.lock.lock_id, agentId: "agent-boot" });
  scenario("authority-bootstrap-checkpoint", bootstrapCode === "federation_authority_bootstrap_required" && started.authority === false && lock.lock.fence >= 1,
    "a fresh client refused coordination until an operator checkpoint was installed, then acquired a lock", [
      "scenario-authority-bootstrap-checkpoint.json",
    ], {
      bootstrap_refusal_code: bootstrapCode,
      checkpoint_seq: qualification.checkpoint.checkpoint_seq,
      boot_node_id: boot.nodeId,
      pairing: bootPairing,
      post_bootstrap_fence: lock.lock.fence,
    });
}

async function runE2eScenario() {
  const e2eRole = roles.e2e;
  const e2eHost = hosts[e2eRole];
  const e2e = await initNode("e2e", e2eHost, e2eHost.join(e2eHost.runBase, `node-e2e-${runId}`));
  const e2eAgent = await startNodeAgent("e2e");
  await e2eAgent.request("connect", {}, { timeoutMs: 30_000 });
  const macLabel = qualification.macos_label;
  const e2ePairing = await pairNodes(e2eAgent, agents.get(macLabel));
  const sender = await e2eAgent.request("e2eKey", { generation: 1 });
  const receiver = await agents.get(macLabel).request("e2eKey", { generation: 1 });
  await agents.get(macLabel).request("e2eTrust", { record: sender.record });
  await e2eAgent.request("e2eTrust", { record: receiver.record });
  await agents.get(macLabel).request("stopReplication", {});
  await agents.get(macLabel).request("disconnect", {}, { timeoutMs: 15_000 });
  await sleep(500);
  await agents.get(macLabel).request("startE2eReceiver", {}, { timeoutMs: 30_000 });
  const plaintext = randomMarker("E2E-QUAL");
  const plaintextHash = `sha256:${crypto.createHash("sha256").update(plaintext, "utf8").digest("hex")}`;
  const batch = await e2eAgent.request("sendE2eBatch", {
    messageId: `qual-e2e-${runId}`,
    receiverNodeId: nodes.get(macLabel).nodeId,
    receiverAgentId: receiver.agent_id,
    receiverPublicEntry: receiver.public_entry,
    plaintext,
    originSeq: 1,
  });
  const relayState = await waitFor("encrypted E2E batch in the relay queue", 30_000, async () => {
    const state = await readRelayState();
    const entry = (state.queue ?? []).find((candidate) => candidate.batch?.batch_id === batch.batch_id);
    return entry ?? false;
  });
  const relayText = JSON.stringify(relayState);
  assert(!relayText.includes(plaintext), "relay queue must not contain E2E plaintext");
  artifact("e2e-relay-capture.json", { batch_id: batch.batch_id, queue_entry: relayState, plaintext_sha256: plaintextHash, plaintext_absent_from_relay: true });
  await agents.get(macLabel).request("connect", {}, { timeoutMs: 30_000 });
  const captured = await waitFor("destination E2E decryption", 30_000, async () => {
    const result = await agents.get(macLabel).request("e2eCaptured", {});
    return (result.captured ?? []).find((entry) => entry.event_id === batch.event_id) ?? false;
  });
  await agents.get(macLabel).request("stopE2eReceiver", {});
  scenario("direct-e2e", captured.plaintext_sha256 === plaintextHash && captured.plaintext_length === Buffer.byteLength(plaintext, "utf8") && !relayText.includes(plaintext),
    "an encrypted DIRECT event was queued by the relay as ciphertext, delivered after the macOS receiver reconnected, and decrypted only on that receiver", [
      "scenario-direct-e2e.json",
      "e2e-relay-capture.json",
    ], {
      batch_id: batch.batch_id,
      sender_node_id: e2e.nodeId,
      receiver_node_id: nodes.get(macLabel).nodeId,
      pairing: e2ePairing,
      relay_plaintext_absent: true,
      receiver_plaintext_sha256: captured.plaintext_sha256,
      receiver_plaintext_length: captured.plaintext_length,
    });
}

async function runRevocationScenario() {
  const authority = qualification.authority_label;
  const e2eAgent = agents.get("e2e");
  const e2eNode = nodes.get("e2e");
  assert(e2eAgent && e2eNode, "E2E target node is present for revocation");
  await reconnectAgent("e2e");
  const revocationPairing = await pairNodes(agents.get(authority), e2eAgent);
  const revokeResult = await agents.get(authority).request("revoke", { nodeId: e2eNode.nodeId, reason: "qualification revocation scenario" });
  assert(revokeResult.broadcast === "sent", `revocation broadcast was not sent (${revokeResult.broadcast}${revokeResult.refusal_code ? `: ${revokeResult.refusal_code}` : ""})`);
  await waitFor("revoked target observes revocation", 20_000, async () => {
    const state = await e2eAgent.request("status");
    return state.state === "REVOKED" || (state.revocations ?? []).some((entry) => entry.node_id === e2eNode.nodeId);
  });
  let connectCode = null;
  try { await e2eAgent.request("connect", {}, { timeoutMs: 15_000 }); } catch (error) { connectCode = error.code ?? error.message; }
  const status = await e2eAgent.request("status");
  scenario("identity-pairing-revocation", status.state === "REVOKED" && connectCode === "federation_revoked",
    "three hosts paired through the real relay; the authority operator revoked a target and the target could no longer connect", [
      "scenario-identity-pairing-revocation.json",
      "pairing.json",
    ], {
      pairing: {
        authority_to_windows: qualification.pairing?.authority_to_windows,
        authority_to_macos: qualification.pairing?.authority_to_macos,
        authority_to_revocation_target: revocationPairing,
      },
      revoked_node_id: e2eNode.nodeId,
      revocation_broadcast: revokeResult.broadcast,
      revocation_generation: revokeResult.generation,
      target_state: status.state,
      reconnect_code: connectCode,
    });
}

async function runCoordinationE2eRelayConfidentiality() {
  const win = qualification.windows_label;
  const authority = qualification.authority_label;
  const marker = coordinationE2eMarker;
  const markerHash = `sha256:${crypto.createHash("sha256").update(marker, "utf8").digest("hex")}`;
  assert(!relayHostObj.isLocal && relay?.pid, "coordination E2E relay heap check requires the remote Linux relay");
  const resource = `custom:qualification/e2e-relay-${runId}-${marker}`;
  const acquired = await coord(win, "acquireLock", {
    resource, mode: "WRITE", agentId: "agent-windows", leaseMs: 20_000,
  });
  await coord(win, "releaseLock", { resource, lockId: acquired.lock.lock_id, agentId: "agent-windows" });

  // Error path: remove the authority, then send a protected request containing
  // the same marker. The relay must fail closed without logging/persisting or
  // retaining the protected plaintext.
  const authorityAgent = agents.get(authority);
  assert(authorityAgent, "authority worker is present for the relay error-path check");
  await authorityAgent.close();
  agents.delete(authority);
  await sleep(700);
  let errorPathCode = null;
  try {
    await coord(win, "acquireLock", {
      resource: `custom:qualification/e2e-relay-error-${runId}-${marker}`,
      mode: "WRITE",
      agentId: "agent-windows",
      leaseMs: 5_000,
    });
  } catch (error) {
    errorPathCode = error?.code ?? error?.message ?? String(error);
  }
  assert(errorPathCode !== null, "authority-offline coordination request must fail closed");

  const relayLogText = await relayHostObj.readFile(relay.logFile).catch(() => "");
  const relayStateText = await relayHostObj.readFile(relayHostObj.join(relayStateDir, "relay.json")).catch(() => "");
  const relayLogContains = relayLogText.includes(marker);
  const relayStateContains = relayStateText.includes(marker);

  const heapDir = relayHostObj.join(relayHostObj.runBase, "heap");
  await relayHostObj.mkdirp(heapDir);
  await relayHostObj.sshScript(`rm -f ${shellQuote(heapDir)}/Heap.*.heapsnapshot`, { allowFailure: true });
  await relayHostObj.sshScript(`kill -USR2 ${Number(relay.pid)}`, { timeoutMs: 10_000 });
  let snapshotPath = null;
  for (let attempt = 0; attempt < 120 && !snapshotPath; attempt += 1) {
    const found = await relayHostObj.sshScript(
      `find ${shellQuote(heapDir)} -maxdepth 1 -type f -name 'Heap.*.heapsnapshot' | head -1`,
      { allowFailure: true },
    );
    snapshotPath = found.stdout.split(/\r?\n/).map((line) => line.trim()).find(Boolean) ?? null;
    if (!snapshotPath) await sleep(500);
  }
  assert(snapshotPath, "relay heap snapshot was not produced");
  let snapshotBytes = null;
  const sizeResult = await relayHostObj.sshScript(`stat -c %s ${shellQuote(snapshotPath)}`, { allowFailure: true });
  if (sizeResult.status === 0) snapshotBytes = Number(sizeResult.stdout.trim()) || null;
  const grepResult = await relayHostObj.sshScript(
    `grep -a -F -c ${shellQuote(marker)} ${shellQuote(snapshotPath)}`,
    { allowFailure: true, timeoutMs: 120_000 },
  );
  assert(grepResult.status === 0 || grepResult.status === 1, "relay heap snapshot search failed");
  const heapContains = Number(grepResult.stdout.trim()) > 0;
  await relayHostObj.sshScript(`rm -f ${shellQuote(snapshotPath)}`, { allowFailure: true });
  const pass = !relayLogContains && !relayStateContains && !heapContains;
  assert(pass, "relay logs/state/heap must not contain protected coordination plaintext");
  artifact("coordination-e2e-relay.json", {
    marker_sha256: markerHash,
    successful_coordination: true,
    error_path_code: errorPathCode,
    relay_log_contains_marker: relayLogContains,
    relay_state_contains_marker: relayStateContains,
    relay_heap_snapshot_checked: true,
    relay_heap_snapshot_bytes: snapshotBytes,
    relay_heap_contains_marker: heapContains,
    snapshot_signal: "SIGUSR2",
  });
  scenario("coordination-e2e-relay-confidentiality", pass,
    "the relay routed protected coordination payload/result requests, retained no marker in logs or durable state, and a SIGUSR2 heap snapshot after a successful request and an authority-offline relay error path contained no protected plaintext",
    ["coordination-e2e-relay.json"], {
      marker_sha256: markerHash,
      error_path_code: errorPathCode,
      relay_log_contains_marker: relayLogContains,
      relay_state_contains_marker: relayStateContains,
      relay_heap_snapshot_checked: true,
      relay_heap_snapshot_bytes: snapshotBytes,
      relay_heap_contains_marker: heapContains,
    });
}

async function finalizeEvidence() {
  evidence.generated_at = new Date().toISOString();
  const required = [
    "identity-pairing-revocation", "direct-e2e", "replicated-events-receipts", "concurrent-lock",
    "distributed-task", "partition-reconnect-revocation", "restart-continuity", "authority-bootstrap-checkpoint",
    "coordination-e2e-relay-confidentiality",
  ];
  for (const id of required) {
    const matches = evidence.scenarios.filter((entry) => entry.id === id);
    assert(matches.length === 1 && matches[0].status === "PASS", `required scenario ${id} is exactly one PASS`);
  }
  const validation = mesh.validateFederationQualification(evidence);
  artifact("evidence.json", evidence);
  writeLocal(path.join(outputDir, "README.md"), [
    "# Phase 7.4 independent-host qualification evidence",
    "",
    `- run id: ${runId}`,
    `- tested commit: ${expectedCommit ?? "not recorded in config"}`,
    `- generated: ${evidence.generated_at}`,
    `- hosts: ${evidence.hosts.map((host) => `${host.host_id} (${host.os})`).join(", ")}`,
    `- relay: ${evidence.relay?.relay_url}`,
    "- classification: independent_hosts",
    "- runtime observed: yes; fixture: no",
    "- The three hosts are the Windows PC, the Mac Mini and the Linux VPS. Same-host loopback/CI runs are not used as qualification.",
    "- Node/authority protocol handlers run in long-lived qualification worker processes on each host; the relay is a real WSS process on the Linux host.",
    "- No private keys, pairing codes, operator tokens or E2E plaintext are included.",
    "",
    `Validator result: ${validation.gate}${validation.reasons.length ? ` (${validation.reasons.join(", ")})` : ""}`,
    "",
  ].join("\n"));
  const files = fs.readdirSync(outputDir).filter((name) => name !== "checksums.json" && fs.statSync(path.join(outputDir, name)).isFile());
  const filesMap = {};
  for (const name of files) {
    filesMap[name] = crypto.createHash("sha256").update(fs.readFileSync(path.join(outputDir, name))).digest("hex");
  }
  writeLocal(path.join(outputDir, "checksums.json"), `${JSON.stringify({ algorithm: "sha256", files: filesMap }, null, 2)}\n`);
  if (validation.gate !== "PASS") throw new Error(`qualification validation is ${validation.gate}: ${validation.reasons.join(", ")}`);
  process.stdout.write(`qualification PASS: ${outputDir}\n`);
}

async function runScenarios() {
  await runReplicationScenario();
  await runCoordinationScenarios();
  await runPartitionScenario();
  await runRestartScenario();
  await runBootstrapScenario();
  await runE2eScenario();
  await runRevocationScenario();
  await runCoordinationE2eRelayConfidentiality();
  await finalizeEvidence();
}

await main().catch(async (error) => {
  try {
    artifact("failure.json", { error: error instanceof Error ? error.message : String(error), stack: error instanceof Error ? error.stack : null, at: new Date().toISOString() });
  } catch { /* best effort */ }
  process.stderr.write(`qualification failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
  process.exitCode = 1;
}).finally(async () => {
  await cleanup();
});

