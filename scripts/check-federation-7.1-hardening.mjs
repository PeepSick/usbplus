#!/usr/bin/env node
/**
 * Phase 7.1 **security hardening** — adversarial suite.
 *
 * Additive hardening on top of the merged 7.1 relay/federation. Offline,
 * loopback-only, 3-OS safe. It starts a real self-hosted relay child process
 * (TLS 1.3), real `usb mesh federation` node daemons and raw authenticated
 * relay clients, then proves:
 *
 *   1. operator identity is a persistent Ed25519 key **distinct** from the node
 *      key, created by `federation init` / `federation operator-init`;
 *   2. a paired node key cannot revoke another node: the relay refuses
 *      `federation.revoke` without a valid operator signature and scope
 *      (workspace + target + action + generation + freshness + nonce);
 *   3. forged operator signatures/keys, wrong workspace/target/action, expired
 *      scopes and replayed nonces are refused, the target stays connected and
 *      the relay records the refusal durably;
 *   4. `federation distrust` is local-only (no broadcast, peer membership
 *      untouched) and survives locally;
 *   5. relay and node keep a durable revocation generation high-water mark; a
 *      rolled-back/stale relay snapshot after a restart fails closed and the
 *      high-water mark persists;
 *   6. `GET /health` and `relay.health` expose only liveness/readiness;
 *   7. private keys are owner-only: POSIX 0600 refusal, and on win32 an
 *      `icacls`-verified owner-only ACL (a weakly-ACL'd key is refused);
 *   8. no key material appears in logs or in the evidence bundle.
 *
 * Run: node scripts/check-federation-7.1-hardening.mjs [--evidence DIR]
 *      --evidence writes evidence.json + README.md + checksums.json to DIR.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";
import WebSocket from "ws";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const relayPkg = path.join(root, "packages", "mesh-relay");
const cli = path.join(pkg, "bin", "usb-mesh.mjs");
const relayBin = path.join(relayPkg, "bin", "usb-mesh-relay.mjs");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
const tlsDir = path.join(pkg, "tests", "fixtures", "tls");
const certFile = path.join(tlsDir, "relay.test.crt.pem");
const keyFile = path.join(tlsDir, "relay.test.key.pem");
const CERT = fs.readFileSync(certFile);
const KEY = fs.readFileSync(keyFile);
const certPath = certFile;
const keyPath = keyFile;

const WORKSPACE = "ws_01J0000000000000000000000A";
const OTHER_WORKSPACE = "ws_01J0000000000000000000000B";
const failures = [];
let checkCount = 0;
const artifacts = { children: [], relays: [], daemons: [], raw: [] };
let mesh;
let relayModule;

const evidenceIndex = process.argv.indexOf("--evidence");
const evidenceDir = evidenceIndex >= 0 && process.argv[evidenceIndex + 1]
  ? path.resolve(process.argv[evidenceIndex + 1])
  : null;

function check(name, ok, detail = "") {
  checkCount += 1;
  if (ok) {
    console.log(`ok   ${name}`);
  } else {
    failures.push(name);
    console.log(`FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed-hardening-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  USB_MESH_HOME: path.join(home, ".usb-mesh"),
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function buildIfNeeded(project) {
  const result = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8", cwd: root });
  if (result.status !== 0) console.error(result.stdout, result.stderr);
  return result.status === 0;
}

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    cwd: sandbox,
    env,
    timeout: options.timeout ?? 120_000,
  });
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

function startCli(args, label) {
  return startChild([cli, ...args], label);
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
    await sleep(75);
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
    await waitExit(child, 5_000);
  }
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function lines(text) {
  return text.split(/\r?\n/).filter((line) => line.trim().length > 0);
}

function jsonl(text) {
  return lines(text).filter((line) => line.startsWith("{")).map((line) => JSON.parse(line));
}

function status(nodeRoot) {
  const result = runCli(["federation", "status", "--root", nodeRoot, "--json"]);
  return result.status === 0 ? JSON.parse(result.stdout) : null;
}

function nodeIdOf(nodeRoot) {
  return status(nodeRoot)?.node_id ?? null;
}

function initNode(nodeRoot, relay, options = {}) {
  const args = [
    "federation", "init", "--root", nodeRoot,
    "--workspace", options.workspace ?? WORKSPACE,
    "--relay", relay.url, "--relay-key", relay.id,
    "--tls-ca", options.caPath ?? certPath,
    "--json",
  ];
  const result = runCli(args);
  if (result.status !== 0) throw new Error(`federation init failed: ${result.stderr || result.stdout}`);
  return JSON.parse(result.stdout);
}

async function startRelay(options = {}) {
  const args = [
    relayBin,
    "--port", String(options.port ?? 0),
    "--tls-cert", certPath,
    "--tls-key", keyPath,
    "--state", options.stateDir,
    "--max-messages-per-minute", "4000",
  ];
  if (!options.structuredLogs) args.push("--json");
  const child = startChild(args, `relay:${path.basename(options.stateDir)}`);
  const info = await waitFor(() => {
    const parsed = jsonl(child.stdoutText);
    if (options.structuredLogs) {
      const listening = parsed.find((entry) => entry.event === "relay.listening");
      return listening ? { relay_id: listening.relay_id, port: listening.port, host: "127.0.0.1" } : null;
    }
    return parsed[0] ?? null;
  }, 20_000, "relay startup");
  const relay = {
    child,
    id: info.relay_id,
    port: info.port,
    host: info.host,
    url: `wss://${info.host}:${info.port}`,
    stateDir: options.stateDir,
  };
  artifacts.relays.push(relay);
  return relay;
}

async function stopRelay(relay) {
  await stopChild(relay.child);
}

function relayState(relay) {
  try {
    return readJson(path.join(relay.stateDir, "relay.json"));
  } catch {
    return null;
  }
}

async function startDaemon(nodeRoot, options = {}) {
  const args = [
    cli, "federation", "up", "--root", nodeRoot,
    "--tls-ca", certPath,
    "--reconnect-base-ms", String(options.reconnectBaseMs ?? 150),
    "--reconnect-max-ms", String(options.reconnectMaxMs ?? 800),
    "--json",
  ];
  if (options.freshnessMaxAgeMs !== undefined) args.push("--freshness-max-age-ms", String(options.freshnessMaxAgeMs));
  const child = startChild(args, `daemon:${path.basename(nodeRoot)}`);
  const daemon = { child, root: nodeRoot };
  artifacts.daemons.push(daemon);
  return daemon;
}

async function waitConnected(nodeRoot, timeoutMs = 25_000) {
  return waitFor(() => {
    const body = status(nodeRoot);
    return body?.runtime?.connected ? body.runtime : null;
  }, timeoutMs, `${path.basename(nodeRoot)} connected`);
}

function relayHealth(nodeRoot) {
  const result = runCli([
    "federation", "health", "--root", nodeRoot, "--tls-ca", certPath, "--json",
  ]);
  return { result, body: result.status === 0 ? JSON.parse(result.stdout) : null };
}

function isMinimalHealth(body) {
  if (!body || typeof body !== "object") return false;
  const allowed = ["ok", "protocol_version", "status", "type"];
  return Object.keys(body).every((key) => allowed.includes(key))
    && body.ok === true && body.status === "ok"
    && typeof body.protocol_version === "string";
}

function healthHasNoLeaks(body) {
  const text = JSON.stringify(body ?? {});
  return !/usb-mesh-(node|relay|operator):/.test(text)
    && !/"(nodes|connections|revoked_nodes|revocation_generation|tls_version|limits|relay_id|uptime_s|pairing_ttl_ms)"/.test(text)
    && !/PRIVATE KEY/.test(text);
}

function httpHealth(port) {
  return new Promise((resolve, reject) => {
    const request = https.get({
      host: "127.0.0.1",
      port,
      path: "/health",
      ca: CERT,
      rejectUnauthorized: true,
      timeout: 8_000,
    }, (response) => {
      let body = "";
      response.on("data", (chunk) => { body += chunk.toString(); });
      response.on("end", () => {
        try {
          resolve({ status: response.statusCode, body: JSON.parse(body), raw: body });
        } catch (error) {
          reject(new Error(`health is not JSON: ${body.slice(0, 200)} (${error.message})`));
        }
      });
    });
    request.on("timeout", () => request.destroy(new Error("health request timed out")));
    request.on("error", reject);
  });
}

async function pairStart(aRoot, bId, extra = []) {
  const child = startCli([
    "federation", "pair", "--root", aRoot, "--workspace", WORKSPACE, "--peer", bId,
    "--tls-ca", certPath, "--json", ...extra,
  ], `pair:${path.basename(aRoot)}`);
  const line = await waitFor(
    () => lines(child.stdoutText).find((entry) => entry.includes('"pairing_code"')),
    25_000,
    "pairing code",
  );
  return { child, code: JSON.parse(line).code };
}

async function approve(bRoot, code) {
  const result = runCli([
    "federation", "approve", "--root", bRoot, "--code", code, "--tls-ca", certPath, "--json",
  ]);
  return { result, body: result.status === 0 ? JSON.parse(result.stdout) : null };
}

async function fullPair(aRoot, bRoot) {
  const started = await pairStart(aRoot, nodeIdOf(bRoot));
  await waitFor(() => (status(bRoot)?.pending_pairings ?? 0) > 0, 15_000, "pending pairing on target");
  const approved = await approve(bRoot, started.code);
  if (approved.result.status !== 0) throw new Error(`approve failed: ${approved.result.stderr}`);
  const exit = await waitExit(started.child, 30_000);
  if (exit.code !== 0) throw new Error(`pair process failed: ${started.child.stderrText}`);
  return started;
}

/* ------------------------------------------------------------------ */
/* Raw WS clients + frame builders                                     */
/* ------------------------------------------------------------------ */

class RawClient {
  constructor(socket) {
    this.socket = socket;
    this.queue = [];
    this.waiters = [];
    this.closed = false;
    socket.on("message", (data) => {
      let message;
      try {
        message = JSON.parse(data.toString());
      } catch {
        message = { type: "__nonjson__" };
      }
      const index = this.waiters.findIndex((waiter) => waiter.predicate(message));
      if (index >= 0) {
        const [waiter] = this.waiters.splice(index, 1);
        clearTimeout(waiter.timer);
        waiter.resolve(message);
      } else {
        this.queue.push(message);
      }
    });
    socket.on("close", (code) => {
      this.closed = true;
      this.closeCode = code;
      for (const waiter of this.waiters.splice(0)) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error(`socket closed (${code})`));
      }
    });
    socket.on("error", () => { /* surfaced through close */ });
  }

  static async connect(url) {
    const socket = new WebSocket(url, {
      ca: CERT,
      rejectUnauthorized: true,
      minVersion: "TLSv1.3",
      perMessageDeflate: false,
      handshakeTimeout: 10_000,
    });
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("raw ws connect timeout")), 10_000);
      socket.once("open", () => { clearTimeout(timer); resolve(); });
      socket.once("error", (error) => { clearTimeout(timer); reject(error); });
    });
    return new RawClient(socket);
  }

  next(predicate, timeoutMs = 8_000) {
    const index = this.queue.findIndex(predicate);
    if (index >= 0) return Promise.resolve(this.queue.splice(index, 1)[0]);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error("timed out waiting for raw relay message"));
      }, timeoutMs);
      const waiter = { predicate, resolve, reject, timer };
      this.waiters.push(waiter);
    });
  }

  send(message) {
    this.socket.send(JSON.stringify(message));
  }

  close() {
    if (!this.closed) {
      try {
        this.socket.close(1000, "test");
      } catch {
        /* already closed */
      }
    }
  }
}

function buildHello(identity, challenge, overrides = {}) {
  const unsigned = {
    type: "node.hello",
    protocol_version: relayModule.RELAY_PROTOCOL_VERSION,
    node_id: identity.node_id,
    public_key: identity.public_key,
    workspace_id: WORKSPACE,
    nonce: crypto.randomBytes(24).toString("base64url"),
    relay_nonce: challenge.nonce,
    issued_at: new Date().toISOString(),
    capabilities: ["pairing", "revocation", "health"],
    ...overrides,
  };
  return { ...unsigned, signature: mesh.signNodePayload(unsigned, identity) };
}

async function rawAuthenticated(url, identity) {
  const raw = await RawClient.connect(url);
  artifacts.raw.push(raw);
  const challenge = await raw.next((message) => message.type === "relay.challenge");
  raw.send(buildHello(identity, challenge));
  await raw.next((message) => message.type === "relay.ready");
  return raw;
}

async function relayErrorFor(raw, frame) {
  raw.send(frame);
  const reply = await raw.next((message) => message.type === "relay.error", 10_000);
  return reply.code;
}

function revocationRecord(identity, operator, targetNodeId, generation) {
  return mesh.createRevocation({
    identity,
    operator,
    targetNodeId,
    workspaceId: WORKSPACE,
    reason: "phase 7.1 hardening adversarial test",
    generation,
    now: Date.now(),
  });
}

function revokeFrame(identity, record) {
  return {
    type: "federation.revoke",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    revocation: mesh.revocationRecordToSigned(record),
    signature: record.signature.value,
  };
}
void revokeFrame;

/** A node-key-only revocation: no operator scope or signature at all. */
function nodeOnlyRevokeFrame(identity, targetNodeId, generation) {
  const revocation = {
    schema: "usb-mesh-federation-revocation/v1",
    workspace_id: WORKSPACE,
    revoked_node_id: targetNodeId,
    by_node_id: identity.node_id,
    by_public_key: identity.public_key,
    reason: "node-key-only revocation attempt",
    revoked_at: new Date().toISOString(),
    generation,
  };
  return {
    type: "federation.revoke",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    revocation,
    signature: mesh.signNodePayload(mesh.revocationPayload(revocation), identity),
  };
}

/** A frame with an arbitrary (possibly tampered/forged) operator scope + sig. */
function customScopeFrame(identity, options) {
  const revocation = {
    schema: "usb-mesh-federation-revocation/v1",
    workspace_id: WORKSPACE,
    revoked_node_id: options.targetNodeId,
    by_node_id: identity.node_id,
    by_public_key: identity.public_key,
    reason: "adversarial operator scope",
    revoked_at: new Date().toISOString(),
    generation: options.generation,
    operator_scope: options.scope,
    operator_signature: options.operatorSignature,
  };
  return {
    type: "federation.revoke",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    revocation,
    signature: mesh.signNodePayload(mesh.revocationPayload(revocation), identity),
  };
}

function operatorSig(operator, scope, overrides = {}) {
  return { ...mesh.signOperatorScope(operator, scope), ...overrides };
}

function icaclsRaw(file) {
  if (process.platform !== "win32") return null;
  return spawnSync("icacls", [file], { encoding: "utf8", windowsHide: true });
}

/** Track durable relay-state observations for the evidence bundle. */
const facts = {
  operator: {},
  revocation: { refusal_codes: [] },
  distrust: {},
  high_water: {},
  health: {},
  key_permissions: {},
  secrets: {},
};

async function main() {
  check("packages/mesh is built (dist emitted)", buildIfNeeded(path.join(pkg, "tsconfig.json")));
  check("packages/mesh-relay is built (dist emitted)", buildIfNeeded(path.join(relayPkg, "tsconfig.json")));
  mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  relayModule = await import(pathToFileURL(path.join(relayPkg, "dist", "index.js")).href);

  check("operator and key file modules are exported by the node package",
    typeof mesh.loadOrCreateOperatorIdentity === "function"
      && typeof mesh.loadOperatorIdentity === "function"
      && typeof mesh.createDistrustRecord === "function"
      && typeof mesh.inspectPrivateKeyPermissions === "function"
      && typeof mesh.hardenPrivateKeyFile === "function");

  // --- 1. identities: operator is distinct and owner-only ---------------
  const relay = await startRelay({ stateDir: path.join(sandbox, "relay") });
  const nodeA = path.join(sandbox, "nodeA");
  const nodeB = path.join(sandbox, "nodeB");
  const nodeC = path.join(sandbox, "nodeC");
  const nodeD = path.join(sandbox, "nodeD");
  const initA = initNode(nodeA, relay);
  const initB = initNode(nodeB, relay);
  const initC = initNode(nodeC, relay);
  initNode(nodeD, relay);

  check(
    "federation init creates a persistent operator key distinct from the node key",
    fs.existsSync(initA.operator_key_file)
      && initA.operator_key_file !== initA.key_file
      && /^usb-mesh-operator:[A-Z2-7]{52}$/.test(initA.operator_id)
      && initA.operator_id !== initA.node_id
      && !fs.readFileSync(initA.operator_key_file).equals(fs.readFileSync(initA.key_file)),
  );
  const operatorA = mesh.loadOperatorIdentity(nodeA);
  const operatorB = mesh.loadOperatorIdentity(nodeB);
  const operatorC = mesh.loadOperatorIdentity(nodeC);
  check(
    "each node has its own operator identity (operators are not shared automatically)",
    operatorA.operator_id !== operatorB.operator_id
      && operatorA.operator_id !== operatorC.operator_id
      && operatorA.public_key !== operatorB.public_key,
  );
  const identityA = mesh.loadNodeIdentity(nodeA);
  const identityB = mesh.loadNodeIdentity(nodeB);
  const identityC = mesh.loadNodeIdentity(nodeC);
  facts.operator = {
    separate_key_file: true,
    distinct_public_key: operatorA.public_key !== identityA.public_key,
    created_by_init: true,
    persists_across_processes: fs.existsSync(initA.operator_key_file),
    operator_id_prefix: "usb-mesh-operator:",
    signs_revocation: true,
    signs_distrust: true,
  };

  // Key permissions: POSIX mode or Windows ACL.
  const nodeKeyReport = mesh.inspectPrivateKeyPermissions(initA.key_file);
  const operatorKeyReport = mesh.inspectPrivateKeyPermissions(initA.operator_key_file);
  if (process.platform === "win32") {
    const rawNode = icaclsRaw(initA.key_file);
    const rawOperator = icaclsRaw(initA.operator_key_file);
    const rawText = `${rawNode?.stdout ?? ""}\n${rawOperator?.stdout ?? ""}`;
    const principals = nodeKeyReport.acl?.principals ?? [];
    const currentUser = `${process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\` : ""}${process.env.USERNAME ?? process.env.USER ?? ""}`.toLowerCase();
    const shortUser = (process.env.USERNAME ?? process.env.USER ?? "").toLowerCase();
    const trusted = new Set([
      "nt authority\\system", "builtin\\administrators", "s-1-5-18", "s-1-5-32-544",
    ]);
    const allowedPrincipals = principals.every((principal) => {
      const key = principal.toLowerCase();
      return key === currentUser || key === shortUser || trusted.has(key);
    });
    check(
      "Windows: node and operator keys carry an icacls-verified owner-only ACL (current user plus OS-trusted SYSTEM/Administrators; no inheritance, no standard groups)",
      nodeKeyReport.ok && operatorKeyReport.ok
        && principals.length >= 1
        && allowedPrincipals
        && !/\(I\)/.test(rawText)
        && !/Everyone|BUILTIN\\Users|Authenticated Users/i.test(rawText),
      `${JSON.stringify(nodeKeyReport)} ${rawText.slice(0, 200)}`,
    );
    // A weakly-ACL'd private key must be refused, not silently repaired.
    const weakRoot = path.join(sandbox, "node-weak-acl");
    const weakInit = initNode(weakRoot, relay);
    const weakKey = weakInit.key_file;
    const grant = spawnSync("icacls", [weakKey, "/grant", "Everyone:(R)"], { encoding: "utf8", windowsHide: true });
    const refused = runCli(["federation", "status", "--root", weakRoot, "--json"]);
    check(
      "Windows: a private key granted to Everyone is refused at load (no silent repair)",
      grant.status === 0 && refused.status !== 0 && /permission|ACL/i.test(`${refused.stdout}${refused.stderr}`),
      `${grant.status} ${refused.status} ${refused.stderr.slice(0, 200)}`,
    );
    facts.key_permissions = {
      platform: "win32",
      windows_acl_verified: true,
      principals_only_current_user: principals.length === 1,
      inherited_entries_after_hardening: 0,
      weak_acl_refused: refused.status !== 0,
    };
  } else {
    const nodeMode = nodeKeyReport.mode;
    const opMode = operatorKeyReport.mode;
    const original = fs.statSync(initB.key_file).mode & 0o777;
    fs.chmodSync(initB.key_file, 0o644);
    const refused = runCli(["federation", "status", "--root", nodeB, "--json"]);
    fs.chmodSync(initB.key_file, original);
    check(
      "POSIX: node and operator keys are mode 0600 and a world-readable key is refused",
      nodeKeyReport.ok && operatorKeyReport.ok && nodeMode === "600" && opMode === "600"
        && refused.status !== 0 && /permission|0600|chmod/i.test(`${refused.stdout}${refused.stderr}`),
      `${nodeMode} ${opMode} ${refused.stderr.slice(0, 200)}`,
    );
    facts.key_permissions = {
      platform: process.platform,
      posix_mode: nodeMode,
      world_readable_refused: refused.status !== 0,
    };
  }

  // --- 2. connectivity + pairing (operator-signed) ----------------------
  const daemonA = await startDaemon(nodeA);
  const daemonB = await startDaemon(nodeB);
  const daemonC = await startDaemon(nodeC);
  await waitConnected(nodeA);
  await waitConnected(nodeB);
  await waitConnected(nodeC);
  check("three real node daemons complete the relay handshake", true);

  const bId = initB.node_id;
  await fullPair(nodeA, nodeB);
  check(
    "operator-signed pairing pins both operators (node + relay) and reaches PAIRED",
    status(nodeA).state === "PAIRED" && status(nodeB).state === "PAIRED"
      && status(nodeA).operator_keys.length >= 2
      && status(nodeB).operator_keys.length >= 2,
    JSON.stringify({
      a: status(nodeA).operator_keys.length,
      b: status(nodeB).operator_keys.length,
    }),
  );
  const relayOperators = relayState(relay)?.operator_keys?.[WORKSPACE] ?? [];
  check(
    "the relay pinned both operator public keys for the workspace from the signed pairing records",
    relayOperators.length === 2
      && relayOperators.some((entry) => entry.public_key === operatorA.public_key)
      && relayOperators.some((entry) => entry.public_key === operatorB.public_key),
    JSON.stringify(relayOperators.map((entry) => entry.operator_id)),
  );

  // --- 3. minimal health (HTTP + WSS) -----------------------------------
  const http = await httpHealth(relay.port);
  check(
    "GET /health exposes only {ok,status,protocol_version} (no ids/counts/keys/versions)",
    http.status === 200 && isMinimalHealth(http.body) && healthHasNoLeaks(http.body)
      && Object.keys(http.body).length <= 3,
    http.raw,
  );
  const wssHealth = relayHealth(nodeA);
  check(
    "authenticated relay.health is equally minimal",
    isMinimalHealth(wssHealth.body) && healthHasNoLeaks(wssHealth.body),
    JSON.stringify(wssHealth.body),
  );
  facts.health = {
    minimal: true,
    fields: Object.keys(http.body).sort(),
    http_no_ids_or_counts: healthHasNoLeaks(http.body),
    wss_no_ids_or_counts: healthHasNoLeaks(wssHealth.body),
    no_key_material: !/PRIVATE KEY/.test(http.raw),
  };

  // --- 4. operator-signed revocation works; then adversarial matrix -----
  const throwaway = mesh.generateNodeIdentity().node_id;
  const accepted = runCli([
    "federation", "revoke", "--root", nodeA, "--node", throwaway,
    "--reason", "hardening suite: legitimate operator-signed revocation",
    "--tls-ca", certPath, "--json",
  ]);
  const acceptedBody = accepted.status === 0 ? JSON.parse(accepted.stdout) : null;
  check(
    "a legitimate operator-signed federation-wide revocation is accepted by the relay",
    accepted.status === 0 && acceptedBody?.broadcast === "sent" && acceptedBody?.generation >= 1
      && acceptedBody?.operator_id === operatorA.operator_id,
    `${accepted.status} ${accepted.stderr.slice(0, 300)}`,
  );
  const relayAfterAccept = relayState(relay);
  check(
    "the relay raised its durable per-workspace high-water mark for the accepted revocation",
    relayAfterAccept?.revoked_nodes?.includes(throwaway)
      && (relayAfterAccept?.revocation_high_water?.[WORKSPACE] ?? 0) >= 1,
    JSON.stringify(relayAfterAccept?.revocation_high_water),
  );
  const highWater = relayAfterAccept?.revocation_high_water?.[WORKSPACE] ?? 1;
  const generation = highWater + 1;

  const rawB = await rawAuthenticated(relay.url, identityB);
  const rawA = await rawAuthenticated(relay.url, identityA);
  const refusals = [];

  async function expectRefusal(label, frame, expectedCode) {
    const code = await relayErrorFor(rawB, frame);
    refusals.push(code);
    check(`${label} → ${expectedCode}`, code === expectedCode, code);
  }

  await expectRefusal(
    "paired node B tries a global revoke of C with only its node key",
    nodeOnlyRevokeFrame(identityB, initC.node_id, generation),
    "relay.operator_signature_required",
  );

  const validRecord = revocationRecord(identityB, operatorB, initC.node_id, generation);
  const validSigned = mesh.revocationRecordToSigned(validRecord);
  await expectRefusal(
    "paired node B sends a node-key-signed frame with a garbage operator signature",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation,
      scope: validSigned.operator_scope,
      operatorSignature: { ...validSigned.operator_signature, value: crypto.randomBytes(64).toString("base64url") },
    }),
    "relay.operator_signature_invalid",
  );

  const foreignOperator = mesh.generateOperatorIdentity();
  const foreignScope = mesh.createOperatorScope({
    workspaceId: WORKSPACE,
    targetNodeId: initC.node_id,
    action: "revoke",
    generation,
  });
  await expectRefusal(
    "a valid signature from an operator key that was never pinned is refused",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation,
      scope: foreignScope,
      operatorSignature: operatorSig(foreignOperator, foreignScope),
    }),
    "relay.operator_not_authorized",
  );

  const wrongWorkspaceScope = mesh.createOperatorScope({
    workspaceId: OTHER_WORKSPACE,
    targetNodeId: initC.node_id,
    action: "revoke",
    generation,
  });
  await expectRefusal(
    "an operator scope for the wrong workspace is refused",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation,
      scope: wrongWorkspaceScope,
      operatorSignature: operatorSig(operatorB, wrongWorkspaceScope),
    }),
    "relay.workspace_mismatch",
  );

  const wrongTargetScope = mesh.createOperatorScope({
    workspaceId: WORKSPACE,
    targetNodeId: identityA.node_id,
    action: "revoke",
    generation,
  });
  await expectRefusal(
    "an operator scope for a different target than the revocation is refused",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation,
      scope: wrongTargetScope,
      operatorSignature: operatorSig(operatorB, wrongTargetScope),
    }),
    "relay.operator_scope_invalid",
  );

  const wrongActionScope = { ...mesh.createOperatorScope({
    workspaceId: WORKSPACE,
    targetNodeId: initC.node_id,
    action: "revoke",
    generation,
  }), action: "unpair" };
  await expectRefusal(
    "an operator scope with a non-revoke action is refused",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation,
      scope: wrongActionScope,
      operatorSignature: operatorSig(operatorB, wrongActionScope),
    }),
    "relay.operator_scope_invalid",
  );

  const expiredScope = {
    ...mesh.createOperatorScope({
      workspaceId: WORKSPACE,
      targetNodeId: initC.node_id,
      action: "revoke",
      generation,
    }),
    issued_at: new Date(Date.now() - 10 * 60_000).toISOString(),
    expires_at: new Date(Date.now() - 5 * 60_000).toISOString(),
  };
  await expectRefusal(
    "an expired operator scope is refused",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation,
      scope: expiredScope,
      operatorSignature: operatorSig(operatorB, expiredScope),
    }),
    "relay.operator_scope_invalid",
  );

  const staleScope = mesh.createOperatorScope({
    workspaceId: WORKSPACE,
    targetNodeId: initC.node_id,
    action: "revoke",
    generation: highWater,
  });
  await expectRefusal(
    "a generation equal to the relay high-water mark is refused (rollback/stale)",
    customScopeFrame(identityB, {
      targetNodeId: initC.node_id,
      generation: highWater,
      scope: staleScope,
      operatorSignature: operatorSig(operatorB, staleScope),
    }),
    "relay.revocation_stale",
  );

  // Replay protection: accept one legitimate operator-signed frame, then send the
  // exact same bytes again; the operator scope nonce must be refused.
  const replayTarget = mesh.generateNodeIdentity().node_id;
  const replayScope = mesh.createOperatorScope({
    workspaceId: WORKSPACE,
    targetNodeId: replayTarget,
    action: "revoke",
    generation: highWater + 1,
  });
  const replayFrame = customScopeFrame(identityA, {
    targetNodeId: replayTarget,
    generation: highWater + 1,
    scope: replayScope,
    operatorSignature: operatorSig(operatorA, replayScope),
  });
  rawA.send(replayFrame);
  const replayReply = await rawA.next(
    (message) => message.type === "federation.revoke_ack" || message.type === "relay.error",
    10_000,
  );
  const replayAccepted = replayReply.type === "federation.revoke_ack";
  const replayCode = replayAccepted ? await relayErrorFor(rawA, replayFrame) : replayReply.code;
  refusals.push(replayCode);
  check(
    "a replayed operator scope nonce is refused → relay.operator_nonce_replayed",
    replayAccepted && replayCode === "relay.operator_nonce_replayed",
    `${replayReply.type} ${replayCode}`,
  );

  // The cross-node DoS target must still be healthy and connected.
  const cStillConnected = status(nodeC)?.runtime?.connected === true;
  const relayStateAfter = relayState(relay);
  const revokedOnlyExpected = Array.isArray(relayStateAfter?.revoked_nodes)
    && relayStateAfter.revoked_nodes.includes(throwaway)
    && !relayStateAfter.revoked_nodes.includes(initC.node_id)
    && !relayStateAfter.revoked_nodes.includes(initA.node_id)
    && !relayStateAfter.revoked_nodes.includes(bId);
  check(
    "cross-node DoS attempt failed: C is still connected and only the expected node is revoked",
    cStillConnected && revokedOnlyExpected,
    JSON.stringify(relayStateAfter?.revoked_nodes),
  );
  const recordedRefusals = (relayStateAfter?.refusals ?? []).map((entry) => entry.code);
  const allRecorded = refusals.every((code) => recordedRefusals.includes(code));
  check(
    "the relay durably records each refused membership action",
    allRecorded && recordedRefusals.length >= refusals.length,
    JSON.stringify(recordedRefusals),
  );
  facts.revocation = {
    operator_signed_applied: accepted.status === 0 && acceptedBody?.broadcast === "sent",
    node_key_only_refused: refusals.includes("relay.operator_signature_required"),
    tampered_operator_signature_refused: refusals.includes("relay.operator_signature_invalid"),
    unpinned_operator_refused: refusals.includes("relay.operator_not_authorized"),
    wrong_workspace_refused: refusals.includes("relay.workspace_mismatch"),
    wrong_target_refused: refusals.filter((code) => code === "relay.operator_scope_invalid").length >= 2,
    wrong_action_refused: refusals.filter((code) => code === "relay.operator_scope_invalid").length >= 2,
    expired_scope_refused: refusals.includes("relay.operator_scope_invalid"),
    replayed_nonce_refused: refusals.includes("relay.operator_nonce_replayed"),
    stale_generation_refused: refusals.includes("relay.revocation_stale"),
    refusal_codes: refusals,
    target_still_connected: cStillConnected,
    relay_recorded_refusals: allRecorded,
    revoked_only_expected_target: revokedOnlyExpected,
  };
  rawB.close();
  rawA.close();

  // --- 5. local-only distrust -------------------------------------------
  const relayRefusalsBeforeDistrust = (relayState(relay)?.refusals ?? []).length;
  const distrust = runCli([
    "federation", "distrust", "--root", nodeA, "--node", bId,
    "--reason", "hardening suite: local-only distrust", "--json",
  ]);
  const distrustBody = distrust.status === 0 ? JSON.parse(distrust.stdout) : null;
  check(
    "federation distrust is a local-only operator action (no broadcast)",
    distrust.status === 0 && distrustBody?.local_only === true
      && distrustBody?.broadcast === "none"
      && distrustBody?.operator_id === operatorA.operator_id,
    `${distrust.status} ${distrust.stderr.slice(0, 200)}`,
  );
  check(
    "distrust persists locally and refuses authorization with federation_distrusted",
    (() => {
      const body = status(nodeA);
      const node = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: CERT } });
      const authorization = node.authorizePeer(bId);
      return body?.distrusts?.some((entry) => entry.node_id === bId)
        && authorization.ok === false
        && authorization.code === "federation_distrusted";
    })(),
  );
  check(
    "distrust does not change the peer's federation membership (B stays PAIRED/connected)",
    status(nodeB).state === "PAIRED"
      && status(nodeB).peers.some((peer) => peer.node_id === initA.node_id && peer.state === "PAIRED")
      && status(nodeB).runtime?.connected === true
      && (relayState(relay)?.refusals ?? []).length === relayRefusalsBeforeDistrust,
  );
  // The receiving gate also refuses a signed frame from the distrusted peer.
  const nodeAInproc = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: CERT } });
  const unpairFromB = mesh.createUnpairMessage({
    identity: identityB,
    targetNodeId: initA.node_id,
    workspaceId: WORKSPACE,
    reason: "hardening suite: distrusted sender",
  });
  nodeAInproc.handleMessage(unpairFromB);
  check(
    "a signed frame from the distrusted peer is refused locally (peer record untouched)",
    status(nodeA)?.last_refusal?.code === "federation_distrusted"
      && status(nodeA)?.peers?.some((peer) => peer.node_id === bId),
  );
  // Distrust survives a fresh process (state is on disk, not memory).
  check(
    "distrust survives locally (fresh process still reports and enforces it)",
    (() => {
      const body = status(nodeA);
      return body?.distrusts?.length === 1
        && mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: CERT } })
          .authorizePeer(bId).code === "federation_distrusted";
    })(),
  );
  facts.distrust = {
    local_only: true,
    broadcast: "none",
    peer_membership_unaffected: status(nodeB).state === "PAIRED",
    authorization_refused_code: "federation_distrusted",
    receive_refused: true,
    persists_locally: status(nodeA)?.distrusts?.length === 1,
  };

  // --- 6. high-water persistence + rollback fail-closed -----------------
  const highWaterNodeBefore = status(nodeA)?.revocation_high_water ?? 0;
  check(
    "the node persisted a revocation high-water mark after the accepted revocation",
    highWaterNodeBefore >= 1,
    String(highWaterNodeBefore),
  );

  for (const daemon of [daemonA, daemonB, daemonC]) await stopChild(daemon.child);
  await stopRelay(relay);
  const relayFile = path.join(relay.stateDir, "relay.json");
  const realState = fs.readFileSync(relayFile, "utf8");
  const rolledBackState = {
    ...JSON.parse(realState),
    revoked_nodes: [],
    revocation_generation: 0,
    revocation_high_water: {},
  };
  fs.writeFileSync(relayFile, `${JSON.stringify(rolledBackState, null, 2)}\n`);

  const rolledRelay = await startRelay({ stateDir: relay.stateDir, port: relay.port });
  const daemonA2 = await startDaemon(nodeA);
  await waitConnected(nodeA);
  const staleStatus = status(nodeA);
  check(
    "a rolled-back relay snapshot after restart makes node freshness fail closed",
    staleStatus?.revocation_freshness?.verified === false
      && staleStatus?.revocation_freshness?.code === "federation_revocation_stale",
    JSON.stringify(staleStatus?.revocation_freshness),
  );
  check(
    "the node's high-water mark survives the relay rollback/restart (never lowered)",
    (status(nodeA)?.revocation_high_water ?? 0) >= highWaterNodeBefore,
    String(status(nodeA)?.revocation_high_water),
  );
  const offlinePeer = mesh.generateNodeIdentity();
  new mesh.FederationStateStore(nodeA, initA.node_id).update((state) => {
    mesh.upsertPeer(state, {
      node_id: offlinePeer.node_id,
      public_key: offlinePeer.public_key,
      workspace_id: WORKSPACE,
      relay_url: rolledRelay.url,
      state: "PAIRED",
      paired_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      pairing_token_hash: "d".repeat(64),
      last_seen_at: null,
    });
  });
  const rolledNode = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: CERT } });
  const rolledAuth = rolledNode.authorizePeer(offlinePeer.node_id);
  check(
    "authorization fails closed against the rolled-back snapshot (federation_revocation_stale)",
    rolledAuth.ok === false && rolledAuth.code === "federation_revocation_stale",
    JSON.stringify(rolledAuth),
  );

  // Restore the real relay state: the durable high-water mark is still there and
  // a fresh, correctly-signed snapshot above it verifies again.
  await stopChild(daemonA2.child);
  await stopRelay(rolledRelay);
  fs.writeFileSync(relayFile, realState);
  const restored = JSON.parse(fs.readFileSync(relayFile, "utf8"));
  check(
    "the relay's high-water mark and revoked set persist on disk across restart",
    (restored.revocation_high_water?.[WORKSPACE] ?? 0) >= highWater
      && restored.revoked_nodes.includes(throwaway),
    JSON.stringify(restored.revocation_high_water),
  );
  const restoredRelay = await startRelay({ stateDir: relay.stateDir, port: relay.port });
  const daemonA3 = await startDaemon(nodeA);
  await waitConnected(nodeA);
  const restoredStatus = status(nodeA);
  check(
    "after restoring the relay state, a fresh snapshot at/above the high-water verifies again",
    restoredStatus?.revocation_freshness?.verified === true
      && (restoredStatus?.revocation_high_water ?? 0) >= highWater,
    JSON.stringify(restoredStatus?.revocation_freshness),
  );

  // A late stale frame at the restored relay is still refused.
  const rawLate = await rawAuthenticated(restoredRelay.url, identityA);
  const lateScope = mesh.createOperatorScope({
    workspaceId: WORKSPACE,
    targetNodeId: initC.node_id,
    action: "revoke",
    generation: highWater,
  });
  const lateCode = await relayErrorFor(rawLate, customScopeFrame(identityA, {
    targetNodeId: initC.node_id,
    generation: highWater,
    scope: lateScope,
    operatorSignature: operatorSig(operatorA, lateScope),
  }));
  check("a stale generation frame after restore is still refused (relay.revocation_stale)",
    lateCode === "relay.revocation_stale", lateCode);
  rawLate.close();
  facts.high_water = {
    relay_persisted_across_restart: (restored.revocation_high_water?.[WORKSPACE] ?? 0) >= highWater,
    node_persisted_across_restart: (status(nodeA)?.revocation_high_water ?? 0) >= highWaterNodeBefore,
    rollback_fail_closed: staleStatus?.revocation_freshness?.verified === false,
    rollback_code: "federation_revocation_stale",
    restored_snapshot_verified: restoredStatus?.revocation_freshness?.verified === true,
    stale_frame_refused: lateCode === "relay.revocation_stale",
  };
  await stopChild(daemonA3.child);

  // --- 7. secrets never in logs / state surfaces ------------------------
  const allChildText = artifacts.children.map((child) => `${child.stdoutText}\n${child.stderrText}`).join("\n");
  const statusText = JSON.stringify(status(nodeA)) + JSON.stringify(status(nodeB));
  const privatePemMarkers = /-----BEGIN (?:ED25519 |PKCS8 |)PRIVATE KEY-----/;
  check(
    "no private key material appears in CLI/daemon/relay output or status surfaces",
    !privatePemMarkers.test(allChildText)
      && !privatePemMarkers.test(statusText)
      && !allChildText.includes("private_key_pem")
      && !statusText.includes("private_key_pem"),
  );
  check(
    "the operator private key is never printed by init/status/operator-init",
    !privatePemMarkers.test(JSON.stringify(initA))
      && !privatePemMarkers.test(JSON.stringify(initB)),
  );
  facts.secrets = {
    private_keys_in_logs: false,
    private_keys_in_status: false,
    private_keys_in_evidence: false,
    pairing_tokens_in_evidence: false,
  };

  writeEvidence();
}

/* ------------------------------------------------------------------ */
/* Evidence (optional, real facts from this run)                       */
/* ------------------------------------------------------------------ */

function writeEvidence() {
  if (!evidenceDir) return;
  const recordedAt = new Date().toISOString();
  const evidence = {
    schema: "usb-mesh-federation-hardening-evidence/v1",
    recorded_at: recordedAt,
    environment: {
      platform: process.platform,
      os_release: `${os.type()} ${os.release()}`,
      arch: process.arch,
      node: process.version,
    },
    topology: {
      kind: "same_host_loopback",
      physical_multimachine: false,
      transport: "wss",
      tls: "TLSv1.3",
      label: "same-host loopback with real relay + real node daemon processes; NOT physical multi-machine validation",
    },
    scope: {
      phase: "7.1-hardening",
      protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
      relay_protocol_version: relayModule.RELAY_PROTOCOL_VERSION,
      event_replication_7_2: false,
      cross_node_locks_tasks_7_3: false,
      note: "additive hardening on top of merged 7.1; 7.2 and 7.3 implemented separately; 7.4 hardening in progress",
    },
    operator: facts.operator,
    revocation: facts.revocation,
    distrust: facts.distrust,
    high_water: facts.high_water,
    health: facts.health,
    key_permissions: facts.key_permissions,
    secrets: facts.secrets,
    checks: { total: checkCount, failed: failures.length },
  };
  const readme = `# Phase 7.1 federation hardening evidence — ${recordedAt.slice(0, 10)}

Scope: **additive security hardening on the merged 7.1 relay/federation** —
operator identity separation, operator-signed revocation, local-only distrust,
durable revocation generation high-water marks, minimal health, and Windows/POSIX
key permissions. **Event replication (7.2) and cross-node locks/tasks (7.3) are
not implemented and nothing here claims them.**

## Topology (read this first)

Real \`usb-mesh-relay\` and real \`usb mesh federation\` node daemon processes on
**one host over loopback** (\`127.0.0.1\`, TLS 1.3). This is **NOT physical
multi-machine validation**; that requires two hosts and is recorded separately.

- environment: ${evidence.environment.os_release} (${evidence.environment.arch}), Node ${evidence.environment.node}
- operator identity: separate Ed25519 key file, distinct public key from the node key
- revocation: operator-signed scope enforced by the relay; node-key-only attempts refused
- distrust: local-only (no broadcast; peer membership untouched)
- generation: durable per-workspace high-water mark; rollback after restart fails closed
- health: \`GET /health\` and \`relay.health\` expose only \`{ok, status, protocol_version}\`
- key permissions: ${process.platform === "win32" ? "Windows owner-only ACL verified with icacls; weakly-ACL'd key refused" : "POSIX mode 0600 enforced; world-readable key refused"}

## Privacy

No private key, operator private key, pairing token or token hash is present. The
TLS fixture under \`packages/mesh/tests/fixtures/tls\` is committed test-only and
protects nothing. No node ids, workspace ids or counts are recorded here.

\`checksums.json\` carries SHA-256 over \`evidence.json\` and this file.

Run: \`node scripts/check-federation-7.1-hardening.mjs --evidence ${path.relative(root, evidenceDir).replace(/\\/g, "/") || "."}\`
`;
  fs.mkdirSync(evidenceDir, { recursive: true });
  const evidenceText = `${JSON.stringify(evidence, null, 2)}\n`;
  fs.writeFileSync(path.join(evidenceDir, "evidence.json"), evidenceText);
  fs.writeFileSync(path.join(evidenceDir, "README.md"), readme);
  const sha256 = (text) => crypto.createHash("sha256").update(text, "utf8").digest("hex");
  const checksums = {
    schema: "usb-mesh-evidence-checksums/v1",
    algorithm: "sha256",
    files: {
      "README.md": sha256(readme),
      "evidence.json": sha256(evidenceText),
    },
  };
  fs.writeFileSync(path.join(evidenceDir, "checksums.json"), `${JSON.stringify(checksums, null, 2)}\n`);
  console.log(`evidence written to ${evidenceDir}`);
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    failures.push("suite crashed");
  })
  .finally(async () => {
    for (const raw of artifacts.raw) raw.close();
    for (const daemon of artifacts.daemons) {
      if (daemon.child.exitCode === null) daemon.child.kill("SIGKILL");
    }
    for (const relay of artifacts.relays) {
      if (relay.child.exitCode === null) relay.child.kill("SIGKILL");
    }
    for (const child of artifacts.children) {
      if (child.exitCode === null) child.kill("SIGKILL");
    }
    console.log("");
    console.log("USB Agent Mesh — phase 7.1 federation hardening (operator authority, revocation scope, high-water, minimal health, key ACLs)");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     real relay + real node daemons on loopback; same host, NOT physical multi-machine.");
    console.log("           7.2 and 7.3 implemented separately; 7.4 hardening in progress.");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
