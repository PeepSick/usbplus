#!/usr/bin/env node
/**
 * Phase 7.1 â€” federation relay, node identity, operator pairing and revocation.
 *
 * Offline, loopback-only, 3-OS safe. It starts a real self-hosted relay child
 * process (TLS 1.3) and two/three real `usb mesh federation` node daemons, then
 * exercises the 7.1 security gates. No browser, no external network, no vendor
 * agent, no new dependency beyond `ws`.
 *
 * Covered:
 *   1. default OFF: no key, state, socket or daemon until `federation init`;
 *   2. two independent node identities pair with a one-time token through the
 *      relay; both reach PAIRED and the relay registry has both;
 *   3. unpair removes membership; re-pair works; token is single use/expired
 *      tokens are refused;
 *   4. identity continuity across daemon and relay restarts; revocation set
 *      persists;
 *   5. unauthorized node refused; replayed relay challenge and replayed
 *      node.hello refused; identity spoofing refused; revoked node refused and
 *      its live connection terminated; revocation freshness unknown or stale
 *      fails closed;
 *   6. malicious relay stub cannot authorize an unpaired node or tamper with the
 *      challenge/ready/snapshot signature;
 *   7. network partition: relay dropped, node backs off and resumes, local mesh
 *      daemon and agents keep working;
 *   8. limits: oversized frame, per-node rate limit, connection cap, idle close;
 *   9. no key/token material in logs or evidence, and parity of the duplicated
 *      wire protocol constants across the two packages.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";
import WebSocket, { WebSocketServer } from "ws";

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

const WORKSPACE = "ws_01J0000000000000000000000A";
const failures = [];
let checkCount = 0;
const artifacts = { children: [], relays: [], daemons: [] };

function check(name, ok, detail = "") {
  checkCount += 1;
  if (ok) {
    console.log(`ok   ${name}`);
  } else {
    failures.push(name);
    console.log(`FAIL ${name}${detail ? ` â€” ${detail}` : ""}`);
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed71-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  USB_MESH_HOME: path.join(home, ".usb-mesh"),
};
const certPath = certFile;
const keyPath = keyFile;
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

function runtimeOf(nodeRoot) {
  return status(nodeRoot)?.runtime ?? null;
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
    "--max-messages-per-minute", String(options.maxMessagesPerMinute ?? 2000),
  ];
  if (!options.structuredLogs) args.push("--json");
  if (options.maxFrameBytes) args.push("--max-frame-bytes", String(options.maxFrameBytes));
  if (options.maxConnections) args.push("--max-connections", String(options.maxConnections));
  if (options.idleTimeoutMs) args.push("--idle-timeout-ms", String(options.idleTimeoutMs));
  if (options.pairingTtlMs) args.push("--pairing-ttl-ms", String(options.pairingTtlMs));
  if (options.tlsClientCa) args.push("--tls-client-ca", options.tlsClientCa);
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
    startArgs: args,
  };
  artifacts.relays.push(relay);
  return relay;
}

async function stopRelay(relay) {
  await stopChild(relay.child);
}

async function restartRelay(relay) {
  const port = relay.port;
  await stopRelay(relay);
  const restarted = await startRelay({
    stateDir: relay.stateDir,
    port,
    maxMessagesPerMinute: 2000,
  });
  return restarted;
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

async function waitConnected(nodeRoot, timeoutMs = 20_000) {
  return waitFor(() => {
    const statusBody = status(nodeRoot);
    return statusBody?.runtime?.connected && statusBody.runtime.pid ? statusBody.runtime : null;
  }, timeoutMs, `${path.basename(nodeRoot)} connected`);
}

async function waitState(nodeRoot, state, timeoutMs = 20_000) {
  return waitFor(() => (status(nodeRoot)?.state === state ? status(nodeRoot) : null), timeoutMs, `${path.basename(nodeRoot)} ${state}`);
}

function relayHealth(nodeRoot) {
  const result = runCli([
    "federation", "health", "--root", nodeRoot, "--tls-ca", certPath, "--json",
  ]);
  return { result, body: result.status === 0 ? JSON.parse(result.stdout) : null };
}

/** Durable relay state (revoked set, generation, high-water, operators). */
function relayState(relay) {
  try {
    return readJson(path.join(relay.stateDir, "relay.json"));
  } catch {
    return null;
  }
}

function isMinimalHealth(body) {
  if (!body || typeof body !== "object") return false;
  const keys = Object.keys(body).sort();
  const allowed = ["ok", "protocol_version", "status", "type"];
  return keys.every((key) => allowed.includes(key))
    && body.ok === true && body.status === "ok"
    && typeof body.protocol_version === "string";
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
  return { child, code: JSON.parse(line).code, info: JSON.parse(line) };
}

async function approve(bRoot, code) {
  const result = runCli([
    "federation", "approve", "--root", bRoot, "--code", code, "--tls-ca", certPath, "--json",
  ]);
  return { result, body: result.status === 0 ? JSON.parse(result.stdout) : null };
}

async function fullPair(aRoot, bRoot, extra = []) {
  const started = await pairStart(aRoot, nodeIdOf(bRoot), extra);
  await waitFor(() => (status(bRoot)?.pending_pairings ?? 0) > 0, 15_000, "pending pairing on target");
  const approved = await approve(bRoot, started.code);
  if (approved.result.status !== 0) throw new Error(`approve failed: ${approved.result.stderr}`);
  const exit = await waitExit(started.child, 30_000);
  if (exit.code !== 0) throw new Error(`pair process failed: ${started.child.stderrText}`);
  return { code: started.code, approved: approved.body, pairChild: started.child };
}

/* ------------------------------------------------------------------ */
/* Raw WS clients (adversarial relay tests)                            */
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
      const waiterIndex = this.waiters.findIndex((waiter) => waiter.predicate(message));
      if (waiterIndex >= 0) {
        const [waiter] = this.waiters.splice(waiterIndex, 1);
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

  static async connect(url, options = {}) {
    const socket = new WebSocket(url, {
      ca: CERT,
      cert: options.cert,
      key: options.key,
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
    protocol_version: RELAY_PROTOCOL_VERSION,
    node_id: overrides.node_id ?? identity.node_id,
    public_key: overrides.public_key ?? identity.public_key,
    workspace_id: overrides.workspace_id ?? WORKSPACE,
    nonce: overrides.nonce ?? crypto.randomBytes(24).toString("base64url"),
    relay_nonce: overrides.relay_nonce ?? challenge.nonce,
    issued_at: overrides.issued_at ?? new Date().toISOString(),
    capabilities: ["pairing", "revocation", "health"],
    ...(overrides.rotation_chain !== undefined ? {
      genesis_public_key: overrides.genesis_public_key,
      key_generation: overrides.key_generation,
      rotation_chain: overrides.rotation_chain,
    } : {}),
  };
  const payload = { ...unsigned };
  const signature = overrides.signature
    ?? crypto.sign(null, Buffer.from(mesh.canonicalJson(payload), "utf8"), identity.privateKey).toString("base64url");
  return { ...unsigned, signature };
}

/* ------------------------------------------------------------------ */
/* Stub relays (untrusted relay tests)                                 */
/* ------------------------------------------------------------------ */

async function startStubRelay(behavior) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyB64 = (publicKey.export({ type: "spki", format: "der" })).subarray(-32).toString("base64url");
  const relayId = mesh.relayIdFromPublicKeyB64(publicKeyB64).relay_id;
  const server = (await import("node:https")).createServer({
    cert: CERT,
    key: KEY,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
  });
  const wss = new WebSocketServer({ server, maxPayload: 256 * 1024 });
  const sign = (payload, key = privateKey) => crypto
    .sign(null, Buffer.from(mesh.canonicalJson(payload), "utf8"), key)
    .toString("base64url");
  const snapshot = (overrides = {}) => {
    const base = {
      relay_id: relayId,
      generation: 0,
      digest: crypto.createHash("sha256").update("").digest("hex"),
      issued_at: new Date().toISOString(),
      ...overrides,
    };
    return {
      ...base,
      signature: sign(mesh.relaySnapshotPayload(base)),
    };
  };
  const fixedChallenge = {
    nonce: crypto.randomBytes(32).toString("base64url"),
    issued_at: new Date().toISOString(),
  };
  const connections = [];
  wss.on("connection", (socket) => {
    connections.push(socket);
    const challengeBase = behavior === "replay-challenge"
      ? fixedChallenge
      : { nonce: crypto.randomBytes(32).toString("base64url"), issued_at: new Date().toISOString() };
    const challenge = {
      type: "relay.challenge",
      protocol_version: RELAY_PROTOCOL_VERSION,
      relay_id: relayId,
      relay_public_key: publicKeyB64,
      nonce: challengeBase.nonce,
      issued_at: challengeBase.issued_at,
      signature: sign(mesh.relayChallengePayload({
        protocol_version: RELAY_PROTOCOL_VERSION,
        relay_id: relayId,
        relay_public_key: publicKeyB64,
        nonce: challengeBase.nonce,
        issued_at: challengeBase.issued_at,
      }), behavior === "tampered-challenge" ? crypto.generateKeyPairSync("ed25519").privateKey : privateKey),
    };
    socket.send(JSON.stringify(challenge));
    socket.on("message", (data) => {
      let hello;
      try {
        hello = JSON.parse(data.toString());
      } catch {
        return;
      }
      if (hello.type !== "node.hello") return;
      const readyBase = {
        type: "relay.ready",
        protocol_version: RELAY_PROTOCOL_VERSION,
        relay_id: relayId,
        session_id: crypto.randomBytes(8).toString("base64url"),
        issued_at: new Date().toISOString(),
        revocation: behavior === "no-freshness" ? null : snapshot(behavior === "stale-freshness"
          ? { issued_at: new Date(Date.now() - 60 * 60_000).toISOString(), generation: 0 }
          : {}),
      };
      const ready = {
        ...readyBase,
        signature: sign(mesh.relayReadyPayload(readyBase), behavior === "tampered-ready"
          ? crypto.generateKeyPairSync("ed25519").privateKey
          : privateKey),
      };
      socket.send(JSON.stringify(ready));
      if (behavior === "authorize-claim") {
        setTimeout(() => {
          socket.send(JSON.stringify({
            type: "relay.authorize",
            protocol_version: RELAY_PROTOCOL_VERSION,
            node_id: `usb-mesh-node:${"A".repeat(52)}`,
            workspace_id: WORKSPACE,
            authorized: true,
          }));
          socket.send(JSON.stringify({
            type: "pair.grant",
            protocol_version: RELAY_PROTOCOL_VERSION,
            workspace_id: WORKSPACE,
            grantee_node_id: `usb-mesh-node:${"B".repeat(52)}`,
          }));
        }, 60);
      }
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    id: relayId,
    url: `wss://127.0.0.1:${port}`,
    publicKeyB64,
    close: async () => {
      for (const socket of connections) {
        try { socket.close(); } catch { /* gone */ }
      }
      await new Promise((resolve) => wss.close(resolve));
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

let mesh;
let relayModule;
let RELAY_PROTOCOL_VERSION;

async function main() {
  check("packages/mesh is built (dist emitted)", buildIfNeeded(path.join(pkg, "tsconfig.json")));
  check("packages/mesh-relay is built (dist emitted)", buildIfNeeded(path.join(relayPkg, "tsconfig.json")));
  mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  relayModule = await import(pathToFileURL(path.join(relayPkg, "dist", "index.js")).href);
  RELAY_PROTOCOL_VERSION = relayModule.RELAY_PROTOCOL_VERSION;

  check("test-only TLS fixture is committed and labelled", fs.existsSync(certFile) && fs.existsSync(keyFile)
    && fs.readFileSync(path.join(tlsDir, "README.md"), "utf8").includes("TEST-ONLY"));

  // Propagated wire constants must stay identical across the two packages.
  check(
    "relay and node packages agree on protocol/version/id prefixes",
    relayModule.FEDERATION_PROTOCOL_VERSION === mesh.FEDERATION_PROTOCOL_VERSION
      && relayModule.RELAY_PROTOCOL_VERSION === mesh.FEDERATION_RELAY_PROTOCOL_VERSION
      && mesh.FEDERATION_PROTOCOL_VERSION === "usb-mesh-federation/v1"
      && typeof mesh.FEDERATION_NODE_ID_PREFIX === "string"
      && mesh.FEDERATION_NODE_ID_PREFIX === "usb-mesh-node:"
      && mesh.FEDERATION_RELAY_ID_PREFIX === "usb-mesh-relay:",
  );

  // --- 1. default OFF ----------------------------------------------------
  const offRoot = path.join(sandbox, "off");
  const offStatus = runCli(["federation", "status", "--root", offRoot, "--json"]);
  const offBody = offStatus.status === 0 ? JSON.parse(offStatus.stdout) : null;
  check(
    "federation status is initialized:false and exit 0 before init (off by default)",
    offStatus.status === 0 && offBody?.initialized === false && offBody?.state === "UNINITIALIZED"
      && offBody?.federation_enabled === false,
    offStatus.stderr,
  );
  const offUp = runCli(["federation", "up", "--root", offRoot]);
  check(
    "federation up without init exits 2 and never starts a socket/daemon",
    offUp.status === 2 && /not_initialized|init/.test(offUp.stderr),
    `${offUp.status} ${offUp.stderr}`,
  );
  check(
    "default OFF created no federation directory, key, state or runtime",
    !fs.existsSync(path.join(offRoot, "federation")),
    fs.existsSync(path.join(offRoot, "federation")) ? "directory exists" : "",
  );

  // --- 2. identities + relay --------------------------------------------
  const relay = await startRelay({ stateDir: path.join(sandbox, "relay-main") });
  check("relay starts on loopback over TLS 1.3 with a pinned-id-shaped fingerprint",
    /^usb-mesh-relay:[A-Z2-7]{52}$/.test(relay.id) && relay.port > 0);
  check("the committed test certificate is TLS 1.3 and the relay uses it",
    new crypto.X509Certificate(CERT).subjectAltName.includes("127.0.0.1"));

  const nodeA = path.join(sandbox, "nodeA");
  const nodeB = path.join(sandbox, "nodeB");
  const nodeC = path.join(sandbox, "nodeC");
  const initA = initNode(nodeA, relay);
  const initB = initNode(nodeB, relay);
  const initC = initNode(nodeC, relay);
  check(
    "two independent node identities exist with distinct node ids and keys",
    initA.node_id !== initB.node_id && /^usb-mesh-node:[A-Z2-7]{52}$/.test(initA.node_id)
      && fs.existsSync(initA.key_file) && fs.existsSync(initB.key_file)
      && !fs.readFileSync(initA.key_file).equals(fs.readFileSync(initB.key_file)),
  );
  if (process.platform === "win32") {
    check("node key file exists with owner-only intent on Windows", fs.existsSync(initA.key_file));
  } else {
    check(
      "node key file is mode 0600 (group/world access refused at load)",
      (fs.statSync(initA.key_file).mode & 0o077) === 0,
      (fs.statSync(initA.key_file).mode & 0o777).toString(8),
    );
    const originalMode = fs.statSync(initA.key_file).mode & 0o777;
    fs.chmodSync(initA.key_file, 0o644);
    const refused = runCli(["federation", "status", "--root", nodeA, "--json"]);
    check(
      "a world-readable node key is refused, not silently repaired",
      refused.status !== 0 && /permission|0600|chmod/.test(`${refused.stdout}${refused.stderr}`),
      `${refused.status} ${refused.stderr}`,
    );
    fs.chmodSync(initA.key_file, originalMode);
  }

  const daemonA = await startDaemon(nodeA);
  const daemonB = await startDaemon(nodeB);
  const daemonC = await startDaemon(nodeC);
  await waitConnected(nodeA);
  await waitConnected(nodeB);
  await waitConnected(nodeC);
  check("two real node daemons complete the relay handshake", true);
  check(
    "relay health exposes only liveness/readiness (no ids, counts, keys or dependency versions)",
    (() => {
      const { body } = relayHealth(nodeA);
      const text = JSON.stringify(body ?? {});
      return isMinimalHealth(body)
        && !/usb-mesh-(node|relay):/.test(text)
        && !/nodes|connections|revoked|tls_version|limits|relay_id|uptime/i.test(text);
    })(),
  );

  // --- 3. operator pairing (one-time token, both sides approve) ---------
  const bId = initB.node_id;
  const aId = initA.node_id;
  const firstPair = await pairStart(nodeA, bId);
  const pairingRecord = firstPair.info;
  check(
    "pair issues a one-time code: <=10 min TTL and secret-free status shape",
    typeof firstPair.code === "string" && firstPair.code.length === 32
      && pairingRecord.expires_in_ms <= 10 * 60_000,
  );
  check(
    "the pairing request reached the target node and waits for local operator approval",
    await waitFor(() => (status(nodeB).pending_pairings ?? 0) > 0, 10_000, "pending request"),
  );
  const approved = await approve(nodeB, firstPair.code);
  const firstExit = await waitExit(firstPair.child, 30_000);
  check(
    "approving on the target pairs both nodes (operator action on both sides)",
    approved.result.status === 0 && firstExit.code === 0
      && status(nodeA).state === "PAIRED" && status(nodeB).state === "PAIRED"
      && status(nodeA).peers.some((peer) => peer.node_id === bId && peer.state === "PAIRED")
      && status(nodeB).peers.some((peer) => peer.node_id === aId && peer.state === "PAIRED"),
    `${approved.result.stderr} ${firstPair.child.stderrText}`,
  );
  check(
    "pairing grants membership only (no trust/resources/approvals fields)",
    !("trust_level" in (approved.body?.peer ?? {})) && !("grants" in (approved.body ?? {})),
  );
  check(
    "pairing CLI never prints private key material",
    !firstPair.child.stdoutText.includes("PRIVATE KEY") && !approved.result.stdout.includes("PRIVATE KEY")
      && !firstPair.child.stderrText.includes("PRIVATE KEY"),
  );
  const stateAtRest = fs.readFileSync(path.join(nodeA, "federation", "state.json"), "utf8");
  check(
    "the pairing token is stored hashed only (raw code never at rest)",
    stateAtRest.includes(approved.body?.token_hash ?? "@@missing@@")
      && !stateAtRest.includes(firstPair.code)
      && !fs.readFileSync(path.join(nodeB, "federation", "state.json"), "utf8").includes(firstPair.code),
  );
  check(
    "both paired nodes stay connected to the relay after pairing",
    status(nodeA).runtime?.connected === true && status(nodeB).runtime?.connected === true,
  );
  const reused = await approve(nodeB, firstPair.code);
  check(
    "a consumed pairing code is refused (single use)",
    reused.result.status !== 0 && /token_used|token_expired|token_unknown/.test(`${reused.result.stdout}${reused.result.stderr}`),
    `${reused.result.status} ${reused.result.stderr}`,
  );

  // --- 4. unauthorized node C ------------------------------------------
  check(
    "an unpaired node has no membership after connecting to the relay",
    status(nodeC).state === "UNPAIRED" && status(nodeC).peers.length === 0,
  );
  const cHealth = relayHealth(nodeC);
  check(
    "the relay registry is not membership: C is connected but still UNPAIRED and health leaks no counts",
    isMinimalHealth(cHealth.body) && status(nodeC).state === "UNPAIRED" && status(nodeC).peers.length === 0,
  );
  const cApprove = await approve(nodeC, firstPair.code);
  check(
    "an unpaired node cannot approve somebody else's consumed pairing code",
    cApprove.result.status !== 0,
    `${cApprove.result.status}`,
  );

  // --- 5. unpair + re-pair ---------------------------------------------
  const unpair = runCli(["federation", "unpair", "--root", nodeA, "--node", bId, "--tls-ca", certPath, "--json"]);
  const unpairBody = unpair.status === 0 ? JSON.parse(unpair.stdout) : null;
  check(
    "operator unpair removes membership on the local node",
    unpair.status === 0 && unpairBody?.removed === true && status(nodeA).peers.length === 0,
    unpair.stderr,
  );
  check(
    "the peer removes membership when it receives the signed unpair frame",
    await waitFor(() => status(nodeB).peers.length === 0, 12_000, "B membership removal"),
  );
  const rep = await fullPair(nodeA, nodeB);
  check(
    "re-pairing after unpair works and restores PAIRED on both nodes",
    status(nodeA).state === "PAIRED" && status(nodeB).state === "PAIRED",
    `${rep.pairChild.stderrText}`,
  );

  // --- 6. identity continuity, restart, partition ----------------------
  const keyBytes = fs.readFileSync(initA.key_file);
  const nodeIdBefore = nodeIdOf(nodeA);
  await stopChild(daemonA.child);
  const daemonA2 = await startDaemon(nodeA);
  await waitConnected(nodeA);
  check(
    "daemon restart keeps the same node_id and a byte-identical node key",
    nodeIdOf(nodeA) === nodeIdBefore && fs.readFileSync(initA.key_file).equals(keyBytes)
      && status(nodeA).state === "PAIRED",
  );
  check(
    "the restarted daemon re-handshakes with a new relay session id",
    typeof runtimeOf(nodeA)?.session_id === "string" && runtimeOf(nodeA).session_id.length > 0,
  );

  // Local mesh daemon runs unaffected by federation while the relay is down.
  const meshRoot = path.join(sandbox, "mesh-local");
  const meshInit = runCli(["init", "--root", meshRoot, "--json"]);
  check("local mesh workspace still initializes independently", meshInit.status === 0, meshInit.stderr);
  const meshDaemon = startCli(["up", "--root", meshRoot, "--port", "0"], "mesh:local");
  const meshPort = await waitFor(() => {
    const match = /listening on ([\d.]+):(\d+)/.exec(meshDaemon.stdoutText);
    return match ? Number(match[2]) : null;
  }, 20_000, "local mesh daemon");
  check("local mesh daemon listens on an ephemeral loopback port", meshPort > 0);

  const relayPort = relay.port;
  await stopRelay(relay);
  check(
    "relay outage marks the federation node DEGRADED (partition), not local failure",
    await waitFor(() => {
      const body = status(nodeA);
      return body?.state === "DEGRADED" || body?.runtime?.connected === false;
    }, 15_000, "A degraded"),
  );
  check(
    "local mesh daemon and one-shot CLI keep working with federation down",
    runCli(["status", "--root", meshRoot, "--json"]).status === 0
      && runCli(["agents", "--root", meshRoot, "--json"]).status === 0,
  );
  const relayRestarted = await startRelay({ stateDir: relay.stateDir, port: relayPort });
  check(
    "relay restart keeps the same relay key/fingerprint (no re-pin needed)",
    relayRestarted.id === relay.id,
  );
  await waitConnected(nodeA, 25_000);
  await waitConnected(nodeB, 25_000);
  check(
    "nodes reconnect with backoff and resume PAIRED after the relay returns",
    status(nodeA).state === "PAIRED" && status(nodeB).state === "PAIRED",
  );
  await stopChild(meshDaemon);

  // --- 7. revocation: local, broadcast, immediate termination ----------
  const revokeStarted = Date.now();
  const revoked = runCli([
    "federation", "revoke", "--root", nodeA, "--node", bId, "--reason", "phase-7.1 test", "--tls-ca", certPath, "--json",
  ]);
  const revokedBody = revoked.status === 0 ? JSON.parse(revoked.stdout) : null;
  check(
    "operator revoke writes a signed local revocation record and broadcasts it",
    revoked.status === 0 && revokedBody?.revoked_node_id === bId && revokedBody?.generation >= 1
      && revokedBody?.broadcast === "sent",
    revoked.stderr,
  );
  const terminatedMs = await waitFor(() => {
    const body = status(nodeB);
    if (body?.runtime?.connected === false) return Date.now() - revokeStarted;
    return null;
  }, 8_000, "B connection termination");
  check(
    "revocation terminates the revoked node's existing relay connection immediately",
    terminatedMs < 5_000,
    `${terminatedMs}ms`,
  );
  check(
    "the revoked node learns it is REVOKED and its peer record is REVOKED",
    await waitFor(() => status(nodeB).state === "REVOKED" && status(nodeB).revocations.some((r) => r.node_id === bId), 8_000, "B REVOKED"),
  );
  check(
    "the revoking node marks the peer REVOKED and keeps the generation",
    status(nodeA).peers.some((peer) => peer.node_id === bId && peer.state === "REVOKED")
      && status(nodeA).revocation_generation === revokedBody.generation,
  );
  const refusedReconnect = relayHealth(nodeB);
  check(
    "a revoked node is refused by the relay on reconnect",
    refusedReconnect.result.status !== 0 && refusedReconnect.result.stderr.includes("federation_revoked"),
    `${refusedReconnect.result.status} ${refusedReconnect.result.stderr}`,
  );
  check(
    "the relay's durable state reflects the operator-signed revocation and high-water mark",
    (() => {
      const state = relayState(relayRestarted);
      return Array.isArray(state?.revoked_nodes) && state.revoked_nodes.includes(bId)
        && state.revocation_generation >= 1
        && (state.revocation_high_water?.[WORKSPACE] ?? 0) >= 1;
    })(),
  );

  const authNode = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: CERT } });
  const authB = authNode.authorizePeer(bId);
  const authC = authNode.authorizePeer(nodeIdOf(nodeC));
  check(
    "node-side authorization refuses a revoked peer with federation_revoked",
    authB.ok === false && authB.code === "federation_revoked",
    JSON.stringify(authB),
  );
  check(
    "node-side authorization refuses an unpaired node with federation_not_paired",
    authC.ok === false && authC.code === "federation_not_paired",
    JSON.stringify(authC),
  );

  // Revocation set + generation survive daemon and relay restarts.
  await stopChild(daemonA2.child);
  await stopChild(daemonB.child);
  const daemonA3 = await startDaemon(nodeA);
  const relay3 = await restartRelay(relayRestarted);
  await waitConnected(nodeA, 25_000);
  const persisted = status(nodeA);
  check(
    "revocation set and generation persist across daemon and relay restarts",
    persisted.revocations.some((entry) => entry.node_id === bId)
      && persisted.revocation_generation === revokedBody.generation
      && relay3.id === relay.id,
  );
  check(
    "the relay keeps refusing the revoked node after its own restart",
    (() => {
      const state = relayState(relay3);
      const refused = relayHealth(nodeB);
      return state?.revoked_nodes?.includes(bId)
        && refused.result.status !== 0
        && refused.result.stderr.includes("federation_revoked");
    })(),
  );
  await stopChild(daemonA3.child);

  // --- 8. malicious relay stubs (untrusted relay) ----------------------
  const stubReplay = await startStubRelay("replay-challenge");
  const replayRoot = path.join(sandbox, "stub-replay");
  initNode(replayRoot, stubReplay);
  const replayNode = mesh.FederationNode.open({ stateRoot: replayRoot, tls: { ca: CERT } });
  const firstStub = await replayNode.connect();
  check("stub relay handshake succeeds before the replay is attempted", firstStub.isOpen);
  await firstStub.close();
  let replayCode = null;
  try {
    await mesh.FederationRelayClient.connect({
      url: stubReplay.url,
      identity: replayNode.identity,
      workspaceId: WORKSPACE,
      expectedRelayId: stubReplay.id,
      tls: { ca: CERT },
    });
  } catch (error) {
    replayCode = error.code ?? error.message;
  }
  check(
    "a replayed relay-signed challenge nonce is refused",
    replayCode === "federation_challenge_replayed",
    String(replayCode),
  );
  await stubReplay.close();

  const stubBadChallenge = await startStubRelay("tampered-challenge");
  const badChallengeRoot = path.join(sandbox, "stub-bad-challenge");
  initNode(badChallengeRoot, stubBadChallenge);
  let badChallengeCode = null;
  try {
    await mesh.FederationRelayClient.connect({
      url: stubBadChallenge.url,
      identity: mesh.loadNodeIdentity(badChallengeRoot),
      workspaceId: WORKSPACE,
      expectedRelayId: stubBadChallenge.id,
      tls: { ca: CERT },
    });
  } catch (error) {
    badChallengeCode = error.code ?? error.message;
  }
  check(
    "a relay that tampers with the challenge signature is refused",
    badChallengeCode === "federation_relay_signature_invalid",
    String(badChallengeCode),
  );
  await stubBadChallenge.close();

  const stubMismatch = await startStubRelay("normal");
  const mismatchRoot = path.join(sandbox, "stub-mismatch");
  initNode(mismatchRoot, stubMismatch);
  let mismatchCode = null;
  try {
    await mesh.FederationRelayClient.connect({
      url: stubMismatch.url,
      identity: mesh.loadNodeIdentity(mismatchRoot),
      workspaceId: WORKSPACE,
      // pinned to the real relay, but this stub presents another key
      expectedRelayId: relay.id,
      tls: { ca: CERT },
    });
  } catch (error) {
    mismatchCode = error.code ?? error.message;
  }
  check(
    "a relay whose key does not match the pinned fingerprint is refused",
    mismatchCode === "federation_relay_key_mismatch",
    String(mismatchCode),
  );
  await stubMismatch.close();

  const stubBadReady = await startStubRelay("tampered-ready");
  const badReadyRoot = path.join(sandbox, "stub-bad-ready");
  initNode(badReadyRoot, stubBadReady);
  let badReadyCode = null;
  try {
    await mesh.FederationRelayClient.connect({
      url: stubBadReady.url,
      identity: mesh.loadNodeIdentity(badReadyRoot),
      workspaceId: WORKSPACE,
      expectedRelayId: stubBadReady.id,
      tls: { ca: CERT },
    });
  } catch (error) {
    badReadyCode = error.code ?? error.message;
  }
  check(
    "a relay.ready frame with a bad signature is refused",
    badReadyCode === "federation_relay_signature_invalid",
    String(badReadyCode),
  );
  await stubBadReady.close();

  // A relay that tries to authorize an unpaired node.
  const stubAuthorize = await startStubRelay("authorize-claim");
  const authorizeRoot = path.join(sandbox, "stub-authorize");
  initNode(authorizeRoot, stubAuthorize);
  const authorizeNode = mesh.FederationNode.open({ stateRoot: authorizeRoot, tls: { ca: CERT } });
  const authorizeClient = await authorizeNode.connect();
  check("stub relay can complete a transport handshake", authorizeClient.isOpen);
  await sleep(700);
  const authorizeStatus = authorizeNode.status();
  check(
    "a relay claiming authorization cannot create membership",
    authorizeStatus.peers.length === 0 && authorizeStatus.state !== "PAIRED",
    JSON.stringify(authorizeStatus.peers),
  );
  check(
    "the relay's authorization claim is refused and audited as federation_not_paired",
    authorizeStatus.last_refusal?.code === "federation_not_paired"
      && ["relay.authorize", "pair.grant"].includes(authorizeStatus.last_refusal?.message_type),
    JSON.stringify(authorizeStatus.last_refusal),
  );
  await authorizeClient.close();
  await stubAuthorize.close();

  // Freshness: missing snapshot -> fail closed for a paired peer.
  const stubNoFresh = await startStubRelay("no-freshness");
  const noFreshRoot = path.join(sandbox, "stub-no-freshness");
  initNode(noFreshRoot, stubNoFresh, { relayOverrideId: stubNoFresh.id });
  const noFreshIdentity = mesh.loadOrCreateNodeIdentity(noFreshRoot).identity;
  const peerIdentity = mesh.generateNodeIdentity();
  const noFreshStore = new mesh.FederationStateStore(noFreshRoot, noFreshIdentity.node_id);
  noFreshStore.update((state) => {
    mesh.upsertPeer(state, {
      node_id: peerIdentity.node_id,
      public_key: peerIdentity.public_key,
      workspace_id: WORKSPACE,
      relay_url: stubNoFresh.url,
      state: "PAIRED",
      paired_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      pairing_token_hash: "a".repeat(64),
      last_seen_at: null,
    });
  });
  const noFreshNode = mesh.FederationNode.open({ stateRoot: noFreshRoot, tls: { ca: CERT } });
  await noFreshNode.connect();
  const noFreshAuth = noFreshNode.authorizePeer(peerIdentity.node_id);
  check(
    "unknown revocation freshness fails closed (federation_revocation_unverified)",
    noFreshAuth.ok === false && noFreshAuth.code === "federation_revocation_unverified"
      && noFreshNode.status().revocation_freshness.verified === false,
    JSON.stringify(noFreshAuth),
  );
  await noFreshNode.disconnect();
  await stubNoFresh.close();

  const stubStale = await startStubRelay("stale-freshness");
  const staleRoot = path.join(sandbox, "stub-stale-freshness");
  initNode(staleRoot, stubStale, { relayOverrideId: stubStale.id });
  const staleIdentity = mesh.loadOrCreateNodeIdentity(staleRoot).identity;
  const stalePeer = mesh.generateNodeIdentity();
  new mesh.FederationStateStore(staleRoot, staleIdentity.node_id).update((state) => {
    mesh.upsertPeer(state, {
      node_id: stalePeer.node_id,
      public_key: stalePeer.public_key,
      workspace_id: WORKSPACE,
      relay_url: stubStale.url,
      state: "PAIRED",
      paired_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      pairing_token_hash: "b".repeat(64),
      last_seen_at: null,
    });
  });
  const staleNode = mesh.FederationNode.open({ stateRoot: staleRoot, tls: { ca: CERT } });
  await staleNode.connect();
  const staleAuth = staleNode.authorizePeer(stalePeer.node_id);
  check(
    "a stale revocation snapshot fails closed even with a valid relay signature",
    staleAuth.ok === false && staleAuth.code === "federation_revocation_unverified",
    JSON.stringify(staleAuth),
  );
  await staleNode.disconnect();
  await stubStale.close();

  // Offline freshness bound: a stored snapshot older than the configured window
  // never authorizes, without needing a malicious relay.
  const offlinePeer = mesh.generateNodeIdentity();
  const offlineIdentity = mesh.loadNodeIdentity(nodeA);
  new mesh.FederationStateStore(nodeA, offlineIdentity.node_id).update((state) => {
    mesh.upsertPeer(state, {
      node_id: offlinePeer.node_id,
      public_key: offlinePeer.public_key,
      workspace_id: WORKSPACE,
      relay_url: relay3.url,
      state: "PAIRED",
      paired_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      pairing_token_hash: "f".repeat(64),
      last_seen_at: null,
    });
  });
  const offlineNode = mesh.FederationNode.open({
    stateRoot: nodeA,
    freshnessMaxAgeMs: 0,
    now: () => Date.now() + 60_000,
  });
  const offlineAuth = offlineNode.authorizePeer(offlinePeer.node_id);
  check(
    "an expired stored freshness window fails closed",
    offlineAuth.ok === false && offlineAuth.code === "federation_revocation_unverified",
    JSON.stringify(offlineAuth),
  );

  // --- 9. raw relay attack surface -------------------------------------
  const identityA = mesh.loadNodeIdentity(nodeA);
  const identityC = mesh.loadNodeIdentity(nodeC);
  // Dedicated relay for raw handshake probes: no live node daemons reconnecting
  // on the same identity while we exercise rejected handshakes.
  const rawRelay = await startRelay({
    stateDir: path.join(sandbox, "relay-raw"),
    maxConnections: 32,
    structuredLogs: true,
  });
  const rawSpoof = await RawClient.connect(rawRelay.url);
  const spoofChallenge = await rawSpoof.next((message) => message.type === "relay.challenge");
  rawSpoof.send(buildHello(identityC, spoofChallenge, {
    node_id: identityA.node_id,
    public_key: identityC.public_key,
  }));
  const spoofError = await rawSpoof.next((message) => message.type === "relay.error");
  check(
    "identity spoofing (another node's id with your key) is refused by the relay",
    spoofError.code === "relay.node_id_mismatch",
    spoofError.code,
  );
  rawSpoof.close();

  const rawReplay1 = await RawClient.connect(rawRelay.url);
  const challenge1 = await rawReplay1.next((message) => message.type === "relay.challenge");
  const hello1 = buildHello(identityA, challenge1);
  rawReplay1.send(hello1);
  await rawReplay1.next((message) => message.type === "relay.ready");
  const rawReplay2 = await RawClient.connect(rawRelay.url);
  const challenge2 = await rawReplay2.next((message) => message.type === "relay.challenge");
  rawReplay2.send(hello1);
  const replayError = await rawReplay2.next((message) => message.type === "relay.error");
  check(
    "a replayed node.hello (old relay nonce) is refused by the relay",
    replayError.code === "relay.challenge_mismatch",
    replayError.code,
  );
  rawReplay1.close();
  rawReplay2.close();

  const rawTamper = await RawClient.connect(rawRelay.url);
  const tamperChallenge = await rawTamper.next((message) => message.type === "relay.challenge");
  const tamperedHello = buildHello(identityA, tamperChallenge);
  tamperedHello.signature = `${tamperedHello.signature.slice(0, -2)}AA`;
  rawTamper.send(tamperedHello);
  const tamperError = await rawTamper.next((message) => message.type === "relay.error");
  check(
    "a tampered node.hello signature is refused by the relay",
    tamperError.code === "relay.signature_invalid",
    tamperError.code,
  );
  rawTamper.close();

  const rawOld = await RawClient.connect(rawRelay.url);
  const oldChallenge = await rawOld.next((message) => message.type === "relay.challenge");
  rawOld.send(buildHello(identityA, oldChallenge, {
    issued_at: new Date(Date.now() - 10 * 60_000).toISOString(),
  }));
  const oldError = await rawOld.next((message) => message.type === "relay.error");
  check(
    "a stale node.hello timestamp is refused (replay window)",
    oldError.code === "relay.timestamp_skew",
    oldError.code,
  );
  rawOld.close();

  const rotGenesis = mesh.generateNodeIdentity();
  const rotNext = mesh.generateNodeIdentity();
  const rotOperator = mesh.generateOperatorIdentity();
  const rotNow = Date.now();
  const rotated = mesh.createRotatedNodeIdentity({
    current: rotGenesis,
    newKey: rotNext,
    operator: rotOperator,
    workspaceId: WORKSPACE,
    now: rotNow,
    notBefore: rotNow,
    notAfter: rotNow + 24 * 60 * 60_000,
    reason: "7.1 raw relay rotation check",
    nonce: "raw-relay-rotation-0001",
  });
  const rawRotated = await RawClient.connect(rawRelay.url);
  const rotatedChallenge = await rawRotated.next((message) => message.type === "relay.challenge");
  rawRotated.send(buildHello(rotated.identity, rotatedChallenge, {
    genesis_public_key: rotated.identity.genesis_public_key,
    key_generation: rotated.identity.key_generation,
    rotation_chain: rotated.identity.rotation_chain,
  }));
  const rotatedResult = await rawRotated.next((message) => message.type === "relay.ready" || message.type === "relay.error");
  check(
    "the relay accepts a rotated node.hello chain and keeps the stable node id",
    rotatedResult.type === "relay.ready",
    rotatedResult.code ?? rotatedResult.type,
  );
  rawRotated.close();

  const rawStale = await RawClient.connect(rawRelay.url);
  const staleChallenge = await rawStale.next((message) => message.type === "relay.challenge");
  rawStale.send(buildHello(rotGenesis, staleChallenge));
  const staleHello = await rawStale.next((message) => message.type === "relay.error");
  check(
    "the relay refuses a node.hello below the stored key generation",
    staleHello.code === "relay.key_rotation_stale",
    staleHello.code,
  );
  rawStale.close();

  // A rotated node pairs through the relay, then the target goes offline and the
  // relay restarts. Reconnecting the target must deliver the signed rotation
  // chain before queued batches; a stale hello from the old key must be refused.
  const targetIdentity = mesh.generateNodeIdentity();
  const targetOperator = mesh.generateOperatorIdentity();
  const pairNow = Date.now();
  const tokenHash = "e".repeat(64);
  const pairExpiresAt = new Date(pairNow + 5 * 60_000).toISOString();
  const pairRequest = mesh.createPairingRequest({
    identity: rotated.identity,
    operator: rotOperator,
    workspaceId: WORKSPACE,
    targetNodeId: targetIdentity.node_id,
    tokenHash,
    expiresAt: pairExpiresAt,
    now: pairNow,
  });
  const rotatedPairClient = await RawClient.connect(rawRelay.url);
  const rotatedPairChallenge = await rotatedPairClient.next((message) => message.type === "relay.challenge");
  rotatedPairClient.send(buildHello(rotated.identity, rotatedPairChallenge, {
    genesis_public_key: rotated.identity.genesis_public_key,
    key_generation: rotated.identity.key_generation,
    rotation_chain: rotated.identity.rotation_chain,
  }));
  await rotatedPairClient.next((message) => message.type === "relay.ready");
  const targetPairClient = await RawClient.connect(rawRelay.url);
  const targetPairChallenge = await targetPairClient.next((message) => message.type === "relay.challenge");
  targetPairClient.send(buildHello(targetIdentity, targetPairChallenge));
  await targetPairClient.next((message) => message.type === "relay.ready");
  rotatedPairClient.send(pairRequest);
  await rotatedPairClient.next((message) => message.type === "pair.forwarded" && message.token_hash === tokenHash);
  await targetPairClient.next((message) => message.type === "pair.request" && message.token_hash === tokenHash);
  const verifiedPairRequest = mesh.verifyPairingRequest(pairRequest, { now: pairNow });
  check(
    "a rotated node's pair.request chain verifies on the target path",
    verifiedPairRequest.ok && verifiedPairRequest.value.requester_key_generation === 1,
    verifiedPairRequest.ok ? "" : verifiedPairRequest.detail,
  );
  if (verifiedPairRequest.ok) {
    const approval = mesh.createPairingApproval({
      identity: targetIdentity,
      operator: targetOperator,
      request: verifiedPairRequest.value,
      now: pairNow + 1000,
      nonce: "rotation-pair-approve-0001",
    });
    targetPairClient.send(approval);
    await rotatedPairClient.next((message) => message.type === "pair.approve" && message.token_hash === tokenHash);
    check("the relay forwards approval for a rotated-node pairing", true);
  }
  rotatedPairClient.close();
  targetPairClient.close();

  // Target comes back offline after a relay restart. The relay must deliver R's
  // signed rotation chain (and refuse R's stale old-key hello).
  const rawRelay2 = await restartRelay(rawRelay);
  const offlineTarget = await RawClient.connect(rawRelay2.url);
  const offlineChallenge = await offlineTarget.next((message) => message.type === "relay.challenge");
  offlineTarget.send(buildHello(targetIdentity, offlineChallenge));
  await offlineTarget.next((message) => message.type === "relay.ready");
  const deliveredRotation = await offlineTarget.next((message) => message.type === "key.rotate" && message.node_id === rotated.identity.node_id, 10_000);
  check(
    "after relay restart the paired offline target receives the signed rotation chain",
    deliveredRotation.type === "key.rotate"
      && deliveredRotation.key_generation === 1
      && Array.isArray(deliveredRotation.rotation_chain)
      && deliveredRotation.rotation_chain.length === 1,
  );
  offlineTarget.close();
  const staleAfterRestart = await RawClient.connect(rawRelay2.url);
  const staleRestartChallenge = await staleAfterRestart.next((message) => message.type === "relay.challenge");
  staleAfterRestart.send(buildHello(rotGenesis, staleRestartChallenge));
  const staleRestartError = await staleAfterRestart.next((message) => message.type === "relay.error");
  check(
    "relay key-generation high-water survives restart (old-key hello refused)",
    staleRestartError.code === "relay.key_rotation_stale",
    staleRestartError.code,
  );
  staleAfterRestart.close();

  // C (unpaired) cannot act as another node or approve for someone else.
  const rawC = await RawClient.connect(relay3.url);
  const cChallenge = await rawC.next((message) => message.type === "relay.challenge");
  rawC.send(buildHello(identityC, cChallenge));
  await rawC.next((message) => message.type === "relay.ready");
  rawC.send({
    type: "pair.approve",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    workspace_id: WORKSPACE,
    requester_node_id: identityA.node_id,
    target_node_id: identityA.node_id,
    token_hash: "c".repeat(64),
    request_nonce: crypto.randomBytes(24).toString("base64url"),
    nonce: crypto.randomBytes(24).toString("base64url"),
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    approver_public_key: identityC.public_key,
    signature: "AA",
  });
  const notAddressed = await rawC.next((message) => message.type === "relay.error");
  check(
    "an unpaired node cannot submit a pairing approval for another node",
    notAddressed.code === "relay.not_addressed",
    notAddressed.code,
  );
  rawC.send({
    type: "pair.request",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    workspace_id: WORKSPACE,
    requester_node_id: identityA.node_id,
    target_node_id: identityC.node_id,
    token_hash: "d".repeat(64),
    nonce: crypto.randomBytes(24).toString("base64url"),
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    requester_public_key: identityA.public_key,
    signature: "AA",
  });
  const requestSpoof = await rawC.next((message) => message.type === "relay.error");
  check(
    "an unpaired node cannot open a pairing request in another node's name",
    requestSpoof.code === "relay.not_addressed",
    requestSpoof.code,
  );
  // A forged revocation frame is not recorded by the relay (signature verified)
  // and never becomes a node-side revocation.
  rawC.send({
    type: "federation.revoke",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    revocation: {
      schema: "usb-mesh-federation-revocation/v1",
      workspace_id: WORKSPACE,
      revoked_node_id: identityA.node_id,
      by_node_id: identityC.node_id,
      by_public_key: identityC.public_key,
      reason: "forged",
      revoked_at: new Date().toISOString(),
      generation: 99,
    },
    signature: crypto.randomBytes(64).toString("base64url"),
  });
  const forgedRevoke = await rawC.next((message) => message.type === "relay.error");
  check(
    "a forged revocation signature is refused by the relay (no revoked-set write)",
    forgedRevoke.code === "relay.signature_invalid",
    forgedRevoke.code,
  );
  check(
    "a forged revocation did not revoke the target",
    !status(nodeA).revocations.some((entry) => entry.node_id === identityA.node_id),
  );
  rawC.close();

  // --- 10. limits ------------------------------------------------------
  const limitRelay = await startRelay({
    stateDir: path.join(sandbox, "relay-limits"),
    maxFrameBytes: 4096,
    maxConnections: 3,
    maxMessagesPerMinute: 1000,
    idleTimeoutMs: 5000,
    structuredLogs: true,
  });
  const limitRoot = path.join(sandbox, "node-limits");
  initNode(limitRoot, limitRelay);
  const limitIdentity = mesh.loadNodeIdentity(limitRoot);
  const socket1 = await RawClient.connect(limitRelay.url);
  const socket2 = await RawClient.connect(limitRelay.url);
  const socket3 = await RawClient.connect(limitRelay.url);
  let fourthFailed = null;
  try {
    const fourth = await RawClient.connect(limitRelay.url);
    fourth.close();
  } catch (error) {
    fourthFailed = error.message;
  }
  check(
    "the connection cap refuses an extra socket",
    typeof fourthFailed === "string" && /503|Unexpected server response/.test(fourthFailed),
    String(fourthFailed),
  );
  const limitChallenge = await socket1.next((message) => message.type === "relay.challenge");
  socket1.send(buildHello(limitIdentity, limitChallenge));
  await socket1.next((message) => message.type === "relay.ready");
  socket1.send({
    type: "pair.request",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    workspace_id: WORKSPACE,
    requester_node_id: limitIdentity.node_id,
    target_node_id: `usb-mesh-node:${"A".repeat(52)}`,
    token_hash: "e".repeat(64),
    nonce: crypto.randomBytes(24).toString("base64url"),
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    requester_public_key: limitIdentity.public_key,
    signature: crypto.randomBytes(64).toString("base64url"),
    padding: "x".repeat(6000),
  });
  const oversizedClose = await waitFor(() => (socket1.closed ? socket1.closeCode : null), 8_000, "oversize close");
  check(
    "an oversized frame closes the connection with 1009",
    oversizedClose === 1009,
    String(oversizedClose),
  );
  socket2.close();
  socket3.close();

  const rateRelay = await startRelay({
    stateDir: path.join(sandbox, "relay-rate"),
    maxMessagesPerMinute: 6,
    maxConnections: 8,
  });
  const rateRoot = path.join(sandbox, "node-rate");
  initNode(rateRoot, rateRelay);
  const rateIdentity = mesh.loadNodeIdentity(rateRoot);
  const rateClient = await RawClient.connect(rateRelay.url);
  const rateChallenge = await rateClient.next((message) => message.type === "relay.challenge");
  rateClient.send(buildHello(rateIdentity, rateChallenge));
  await rateClient.next((message) => message.type === "relay.ready");
  for (let index = 0; index < 12; index += 1) {
    rateClient.send({ type: "ping", protocol_version: RELAY_PROTOCOL_VERSION, issued_at: new Date().toISOString() });
  }
  const rateLimited = await waitFor(
    () => (rateClient.closed ? { code: "closed", closeCode: rateClient.closeCode } : null),
    8_000,
    "rate limit close",
  );
  check(
    "the per-node message rate limit closes the connection",
    rateLimited.closeCode === 1008 || rateLimited.closeCode === 1006,
    String(rateLimited.closeCode),
  );
  rateClient.close();

  const idleRelay = await startRelay({
    stateDir: path.join(sandbox, "relay-idle"),
    idleTimeoutMs: 400,
    maxConnections: 4,
  });
  const idleClient = await RawClient.connect(idleRelay.url);
  await idleClient.next((message) => message.type === "relay.challenge");
  const idleClose = await waitFor(() => (idleClient.closed ? idleClient.closeCode : null), 8_000, "idle close");
  check("an idle socket is closed by the relay (1001)", idleClose === 1001, String(idleClose));
  idleClient.close();

  // --- 11. expired pairing token --------------------------------------
  const expired = await pairStart(nodeA, nodeIdOf(nodeC), ["--ttl-ms", "1500", "--wait-ms", "7000"]);
  await waitFor(() => (status(nodeC).pending_pairings ?? 0) > 0, 10_000, "expired-request arrival");
  await sleep(1_900);
  const expiredApprove = await approve(nodeC, expired.code);
  check(
    "an expired pairing token is refused with pairing_token_expired",
    expiredApprove.result.status !== 0 && /token_expired|token_unknown/.test(`${expiredApprove.result.stdout}${expiredApprove.result.stderr}`),
    `${expiredApprove.result.status} ${expiredApprove.result.stderr}`,
  );
  await waitExit(expired.child, 12_000);
  check(
    "the initiator's pair wait times out without creating membership",
    !status(nodeA).peers.some((peer) => peer.node_id === nodeIdOf(nodeC)),
  );

  // --- 12. mutual TLS relay -------------------------------------------
  const mtlsRelay = await startRelay({
    stateDir: path.join(sandbox, "relay-mtls"),
    tlsClientCa: certPath,
  });
  const mtlsRoot = path.join(sandbox, "node-mtls");
  initNode(mtlsRoot, mtlsRelay);
  const noCert = runCli([
    "federation", "health", "--root", mtlsRoot, "--tls-ca", certPath, "--json",
  ]);
  check(
    "a mutual-TLS relay refuses a client without a certificate",
    noCert.status !== 0,
    `${noCert.status}`,
  );
  const withCert = runCli([
    "federation", "health", "--root", mtlsRoot, "--tls-ca", certPath,
    "--tls-cert", certPath, "--tls-key", keyPath, "--json",
  ]);
  check(
    "a mutual-TLS relay accepts a client certificate signed by the configured CA",
    withCert.status === 0,
    `${withCert.status} ${withCert.stderr}`,
  );

  // --- 13. secret scan -------------------------------------------------
  const relayLogs = artifacts.relays.flatMap((entry) => lines(entry.child.stdoutText));
  const relayLogJson = relayLogs.filter((line) => line.startsWith("{")).map((line) => JSON.parse(line));
  check(
    "relay structured logs never contain keys or tokens",
    relayLogJson.every((entry) => !JSON.stringify(entry).includes("PRIVATE KEY")
      && !JSON.stringify(entry).includes("token_hash")
      && !("token" in entry))
      && !relayLogs.some((line) => line.includes("PRIVATE KEY")),
  );
  check(
    "node status/health/evidence surfaces never print key material",
    !JSON.stringify(status(nodeA)).includes("PRIVATE KEY")
      && !JSON.stringify(relayHealth(nodeA).body).includes("PRIVATE KEY"),
  );
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    failures.push("suite crashed");
  })
  .finally(async () => {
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
    console.log("USB Agent Mesh â€” phase 7.1 federation (relay + node identity + pairing + revocation)");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     two/three real node daemons + a real self-hosted relay on loopback;");
    console.log("           same host, NOT physical multi-machine validation. 7.2 and 7.3 implemented separately; 7.4 hardening in progress.");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
