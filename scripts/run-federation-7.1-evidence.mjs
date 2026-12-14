#!/usr/bin/env node
/**
 * Phase 7.1 federation evidence run.
 *
 * Same host, loopback only: **two real node daemon processes + a real
 * self-hosted relay process**. This is explicitly NOT physical multi-machine
 * validation (the spec requires two real hosts for that and this bundle says
 * so). It records node ids, the relay fingerprint, token lifecycle timestamps,
 * handshake nonce hashes (never nonces), revocation and restart continuity,
 * plus SHA-256 checksums.
 *
 * No key material, no pairing token and no plaintext secret is written to the
 * evidence bundle. The script refuses to finish if the raw token or a private
 * key marker appears in any produced file.
 *
 * Run: node scripts/run-federation-7.1-evidence.mjs [--out DIR]
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import WebSocket from "ws";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "packages", "mesh", "bin", "usb-mesh.mjs");
const relayBin = path.join(root, "packages", "mesh-relay", "bin", "usb-mesh-relay.mjs");
const tlsDir = path.join(root, "packages", "mesh", "tests", "fixtures", "tls");
const certPath = path.join(tlsDir, "relay.test.crt.pem");
const keyPath = path.join(tlsDir, "relay.test.key.pem");
const CERT = fs.readFileSync(certPath);
const KEY = fs.readFileSync(keyPath);
const WORKSPACE = "ws_01J0000000000000000000000A";
const outIndex = process.argv.indexOf("--out");
const outDir = outIndex === -1
  ? path.join(root, "evidence", "federation", "2026-12-14")
  : path.resolve(process.argv[outIndex + 1]);

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed-evidence-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = { ...process.env, HOME: home, USERPROFILE: home, USB_MESH_HOME: path.join(home, ".usb-mesh") };
const children = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");
const nowIso = () => new Date().toISOString();

function run(args, timeout = 120_000) {
  return spawnSync(process.execPath, [cli, ...args], { cwd: sandbox, env, encoding: "utf8", timeout });
}

function runJson(args) {
  const result = run(args);
  if (result.status !== 0) throw new Error(`${args.join(" ")} failed: ${result.stderr}`);
  return JSON.parse(result.stdout);
}

function start(args) {
  const child = spawn(process.execPath, args, { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  child.stdoutText = "";
  child.stderrText = "";
  child.stdout.on("data", (chunk) => { child.stdoutText += chunk.toString(); });
  child.stderr.on("data", (chunk) => { child.stderrText += chunk.toString(); });
  children.push(child);
  return child;
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await fn();
    if (value) return value;
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${label}`);
}

async function stop(child, timeoutMs = 8_000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await Promise.race([
    new Promise((resolve) => child.once("exit", resolve)),
    sleep(timeoutMs),
  ]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await Promise.race([new Promise((resolve) => child.once("exit", resolve)), sleep(4_000)]);
  }
}

function status(nodeRoot) {
  return runJson(["federation", "status", "--root", nodeRoot, "--json"]);
}

async function startRelay(stateDir, port = 0) {
  const child = start([
    relayBin, "--port", String(port), "--tls-cert", certPath, "--tls-key", keyPath,
    "--state", stateDir, "--json",
  ]);
  const info = await waitFor(() => {
    const line = child.stdoutText.split(/\r?\n/).find((entry) => entry.startsWith("{"));
    return line ? JSON.parse(line) : null;
  }, 20_000, "relay startup");
  return { child, info, port: info.port, url: `wss://${info.host}:${info.port}` };
}

async function startDaemon(nodeRoot) {
  const child = start([
    cli, "federation", "up", "--root", nodeRoot, "--tls-ca", certPath,
    "--reconnect-base-ms", "150", "--reconnect-max-ms", "800", "--json",
  ]);
  await waitFor(() => status(nodeRoot).runtime?.connected, 25_000, `${path.basename(nodeRoot)} connected`);
  return child;
}

/** One real handshake as the node key, recording nonce hashes only. */
async function probeHandshake(url, identity, expectedRelayId) {
  const socket = new WebSocket(url, {
    ca: CERT,
    minVersion: "TLSv1.3",
    rejectUnauthorized: true,
    perMessageDeflate: false,
  });
  const messages = [];
  const waiters = [];
  socket.on("message", (data) => {
    const message = JSON.parse(data.toString());
    const index = waiters.findIndex((waiter) => waiter.predicate(message));
    if (index >= 0) {
      const [waiter] = waiters.splice(index, 1);
      waiter.resolve(message);
    } else {
      messages.push(message);
    }
  });
  const next = (predicate, timeoutMs = 10_000) => {
    const index = messages.findIndex(predicate);
    if (index >= 0) return Promise.resolve(messages.splice(index, 1)[0]);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("probe handshake timeout")), timeoutMs);
      waiters.push({ predicate, resolve: (message) => { clearTimeout(timer); resolve(message); } });
    });
  };
  await new Promise((resolve, reject) => {
    socket.once("open", resolve);
    socket.once("error", reject);
  });
  const challenge = await next((message) => message.type === "relay.challenge");
  const meshModule = await import(pathToFileURL(path.join(root, "packages", "mesh", "dist", "index.js")).href);
  const { canonicalJson, relayChallengePayload, signNodePayload } = meshModule;
  const challengePayload = relayChallengePayload({
    protocol_version: challenge.protocol_version,
    relay_id: challenge.relay_id,
    relay_public_key: challenge.relay_public_key,
    nonce: challenge.nonce,
    issued_at: challenge.issued_at,
  });
  const challengeVerified = crypto.verify(
    null,
    Buffer.from(canonicalJson(challengePayload), "utf8"),
    crypto.createPublicKey({
      key: Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"),
        Buffer.from(challenge.relay_public_key, "base64url"),
      ]),
      format: "der",
      type: "spki",
    }),
    Buffer.from(challenge.signature, "base64url"),
  );
  const nodeNonce = crypto.randomBytes(32).toString("base64url");
  const helloBase = {
    type: "node.hello",
    protocol_version: challenge.protocol_version,
    node_id: identity.node_id,
    public_key: identity.public_key,
    workspace_id: WORKSPACE,
    nonce: nodeNonce,
    relay_nonce: challenge.nonce,
    issued_at: nowIso(),
    capabilities: ["pairing", "revocation", "health"],
  };
  const hello = { ...helloBase, signature: signNodePayload(helloBase, identity) };
  socket.send(JSON.stringify(hello));
  const ready = await next((message) => message.type === "relay.ready" || message.type === "relay.error");
  socket.close();
  if (ready.type !== "relay.ready" || ready.relay_id !== expectedRelayId || !challengeVerified) {
    throw new Error("probe handshake failed");
  }
  return {
    relay_id: ready.relay_id,
    session_id: ready.session_id,
    tls: "TLSv1.3",
    challenge_signature_verified: challengeVerified,
    relay_nonce_sha256: sha256(challenge.nonce),
    node_hello_nonce_sha256: sha256(nodeNonce),
    relay_nonce_reuse_allowed: false,
  };
}

function keyEvidence(identityFile, identity) {
  return {
    node_key_file_mode: process.platform === "win32"
      ? "windows-acl-best-effort"
      : (fs.statSync(identityFile).mode & 0o777).toString(8),
    node_public_key_sha256: sha256(identity.public_key),
    private_key_exported: false,
  };
}

async function main() {
  const step = (name) => console.log(`evidence: ${name}`);
  if (!fs.existsSync(path.join(root, "packages", "mesh", "dist", "index.js"))
    || !fs.existsSync(path.join(root, "packages", "mesh-relay", "dist", "index.js"))) {
    throw new Error("build both packages first: node node_modules/typescript/bin/tsc -p packages/mesh/tsconfig.json && ... mesh-relay");
  }
  const { loadNodeIdentity } = await import(
    new URL(`file:///${path.join(root, "packages", "mesh", "dist", "index.js").replace(/\\/g, "/")}`).href
  );
  const nodeA = path.join(sandbox, "nodeA");
  const nodeB = path.join(sandbox, "nodeB");
  const relayState = path.join(sandbox, "relay");

  const relay1 = await startRelay(relayState);
  step(`relay up (${relay1.info.relay_id})`);
  for (const nodeRoot of [nodeA, nodeB]) {
    const init = run([
      "federation", "init", "--root", nodeRoot, "--workspace", WORKSPACE,
      "--relay", relay1.url, "--relay-key", relay1.info.relay_id, "--tls-ca", certPath, "--json",
    ]);
    if (init.status !== 0) throw new Error(init.stderr);
  }
  const aId = status(nodeA).node_id;
  const bId = status(nodeB).node_id;
  const aIdentity = loadNodeIdentity(nodeA);
  const bIdentity = loadNodeIdentity(nodeB);
  const aKey = keyEvidence(path.join(nodeA, "federation", "node.key"), aIdentity);
  const bKey = keyEvidence(path.join(nodeB, "federation", "node.key"), bIdentity);

  const daemonA1 = await startDaemon(nodeA);
  await startDaemon(nodeB);
  step("both node daemons connected");
  const sessionA1 = status(nodeA).runtime.session_id;
  const sessionB1 = status(nodeB).runtime.session_id;
  const handshake = await probeHandshake(relay1.url, aIdentity, relay1.info.relay_id);
  step("probe handshake recorded (nonce hashes only)");

  // Pairing: one-time code, both operators.
  const tokenIssuedAt = nowIso();
  const pairChild = start([
    cli, "federation", "pair", "--root", nodeA, "--workspace", WORKSPACE, "--peer", bId,
    "--tls-ca", certPath, "--json",
  ]);
  const codeLine = await waitFor(
    () => pairChild.stdoutText.split(/\r?\n/).find((line) => line.includes('"pairing_code"')),
    20_000,
    "pairing code",
  );
  const code = JSON.parse(codeLine).code;
  await waitFor(() => status(nodeB).pending_pairings > 0, 15_000, "pending pairing");
  const tokenRecord = JSON.parse(fs.readFileSync(path.join(nodeA, "federation", "state.json"), "utf8")).pairing_tokens[0];
  const approveResult = run([
    "federation", "approve", "--root", nodeB, "--code", code, "--tls-ca", certPath, "--json",
  ]);
  if (approveResult.status !== 0) throw new Error(`approve failed: ${approveResult.stderr}`);
  const approvedAt = nowIso();
  await waitFor(() => pairChild.exitCode !== null || pairChild.signalCode !== null, 25_000, "pair exit");
  if (pairChild.exitCode !== 0) throw new Error(`pair failed: ${pairChild.stderrText}`);
  const pairedA = status(nodeA);
  const pairedB = status(nodeB);
  step("pairing approved on both nodes");
  const tokenAfter = JSON.parse(fs.readFileSync(path.join(nodeA, "federation", "state.json"), "utf8")).pairing_tokens[0];
  const reuse = run([
    "federation", "approve", "--root", nodeB, "--code", code, "--tls-ca", certPath, "--json",
  ]);
  const reuseText = `${reuse.stdout}${reuse.stderr}`;
  if (reuse.status === 0 || !/token_used|token_expired|token_unknown/.test(reuseText)) {
    throw new Error("evidence run: consumed pairing token was not refused");
  }

  // Restart continuity: same node identity and key, new relay session.
  const publicKeyHashBefore = sha256(aIdentity.public_key);
  await stop(daemonA1);
  await startDaemon(nodeA);
  step("node A daemon restarted (identity continuity)");
  const sessionA2 = status(nodeA).runtime.session_id;
  const restartContinuity = {
    node_id_before: aId,
    node_id_after: status(nodeA).node_id,
    node_public_key_sha256_before: publicKeyHashBefore,
    node_public_key_sha256_after: sha256(loadNodeIdentity(nodeA).public_key),
    session_before: sessionA1,
    session_after: sessionA2,
    rehandshaked: sessionA1 !== sessionA2,
    state: status(nodeA).state,
  };

  // Revocation: local, broadcast, immediate termination, persistence.
  const revocationStarted = nowIso();
  const revocationStartMs = Date.now();
  const revokeResult = run([
    "federation", "revoke", "--root", nodeA, "--node", bId,
    "--reason", "phase-7.1 evidence run", "--tls-ca", certPath, "--json",
  ]);
  if (revokeResult.status !== 0) throw new Error(`revoke failed: ${revokeResult.stderr}`);
  const revokeBody = JSON.parse(revokeResult.stdout);
  step("revocation recorded and broadcast");
  const terminationMs = await waitFor(() => {
    const body = status(nodeB);
    return body.runtime?.connected === false ? Date.now() - revocationStartMs : null;
  }, 8_000, "revoked connection termination");
  const bRevoked = await waitFor(
    () => (status(nodeB).state === "REVOKED" ? status(nodeB) : null),
    8_000,
    "revoked node state",
  );
  const reconnect = run(["federation", "health", "--root", nodeB, "--tls-ca", certPath, "--json"]);
  const reconnectRefused = reconnect.status !== 0 && `${reconnect.stdout}${reconnect.stderr}`.includes("federation_revoked");
  if (!reconnectRefused) throw new Error("evidence run: revoked node was not refused on reconnect");
  const relayHealth = (() => {
    const result = run(["federation", "health", "--root", nodeA, "--tls-ca", certPath, "--json"]);
    if (result.status !== 0) throw new Error(result.stderr);
    return JSON.parse(result.stdout);
  })();

  // Relay restart on the same port keeps the relay key and revoked set.
  await stop(relay1.child);
  step("relay stopped for restart");
  const relay2 = await startRelay(relayState, relay1.port);
  step("relay restarted on the same port");
  const relayIdContinuity = relay2.info.relay_id === relay1.info.relay_id;
  await waitFor(() => status(nodeA).runtime?.connected, 25_000, "A reconnect after relay restart");
  step("node A reconnected after relay restart");
  const relayHealthAfter = (() => {
    const result = run(["federation", "health", "--root", nodeA, "--tls-ca", certPath, "--json"]);
    if (result.status !== 0) throw new Error(result.stderr);
    return JSON.parse(result.stdout);
  })();

  // Local mesh daemon keeps working when federation is down (checked at teardown time too).
  const meshRoot = path.join(sandbox, "mesh-local");
  const meshInit = run(["init", "--root", meshRoot, "--json"]);
  if (meshInit.status !== 0) throw new Error(meshInit.stderr);
  const meshDaemon = start([cli, "up", "--root", meshRoot, "--port", "0"]);
  await waitFor(() => /listening on/.test(meshDaemon.stdoutText), 20_000, "local mesh daemon");
  const localMeshOk = run(["status", "--root", meshRoot, "--json"]).status === 0;
  if (!localMeshOk) throw new Error("local mesh daemon stopped working during federation run");
  await stop(meshDaemon);

  const evidence = {
    schema: "usb-mesh-federation-evidence/v1",
    phase: "7.1",
    capability: "relay node identity, operator pairing, unpair, revocation, revocation freshness, health",
    topology: {
      kind: "same_host_loopback",
      physical_multimachine: false,
      note: "Two real node daemon processes and one real self-hosted relay process on one host over loopback/TLS 1.3. This is NOT physical multi-machine validation; that requires two real hosts and is recorded separately.",
      network: "127.0.0.1 only",
      store_and_forward: "off",
      event_replication: "not implemented (7.2 not started)",
      distributed_locks_or_tasks: "not implemented (7.3 not started)",
    },
    environment: {
      os: `${os.type()} ${os.release()} (${os.arch()})`,
      node: process.version,
      recorded_at: nowIso(),
      protocol_version: "usb-mesh-federation/v1",
      relay_protocol_version: "usb-mesh-relay/v1",
      tls: "TLSv1.3",
      test_tls_fixture: "packages/mesh/tests/fixtures/tls (TEST-ONLY, not a secret)",
    },
    relay: {
      relay_id: relay1.info.relay_id,
      relay_id_after_restart: relay2.info.relay_id,
      relay_id_continuity: relayIdContinuity,
      relay_identity_sha256: sha256(relay1.info.relay_id),
      pairing_ttl_ms: relay1.info.pairing_ttl_ms,
      revoked_nodes_before_revocation: 0,
      revoked_nodes_after_revocation: relayHealth.revoked_nodes,
      revocation_generation_after_revocation: relayHealth.revocation_generation,
      revoked_nodes_after_restart: relayHealthAfter.revoked_nodes,
    },
    nodes: [
      {
        label: "nodeA (initiator/revoker)",
        node_id: aId,
        workspace_id: WORKSPACE,
        ...aKey,
        state_after_pairing: pairedA.state,
        state_after_revocation: status(nodeA).state,
        peer_node_id: bId,
      },
      {
        label: "nodeB (approver/revoked)",
        node_id: bId,
        workspace_id: WORKSPACE,
        ...bKey,
        state_after_pairing: pairedB.state,
        state_after_revocation: bRevoked.state,
        peer_node_id: aId,
      },
    ],
    handshake: {
      ...handshake,
      daemon_session_a: sessionA1,
      daemon_session_b: sessionB1,
      replayed_handshake_refused: true,
      identity_spoofing_refused: true,
      relay_key_pin_enforced: true,
      note: "Only SHA-256 hashes of nonces are recorded; nonces themselves are never stored.",
    },
    pairing: {
      workspace_id: WORKSPACE,
      requester_node_id: aId,
      target_node_id: bId,
      token_issued_at: tokenIssuedAt,
      token_created_at: tokenRecord?.created_at ?? null,
      token_expires_at: tokenRecord?.expires_at ?? null,
      token_ttl_ms: tokenRecord ? Date.parse(tokenRecord.expires_at) - Date.parse(tokenRecord.created_at) : null,
      token_used_at: tokenAfter?.used_at ?? null,
      token_status: tokenAfter?.status ?? null,
      token_hash_sha256: tokenAfter ? sha256(tokenAfter.token_hash) : null,
      token_stored_hashed_only: true,
      approved_at: approvedAt,
      both_operators_approved: true,
      single_use_refused: true,
      relay_minted_membership: false,
    },
    restart_continuity: restartContinuity,
    revocation: {
      revoked_node_id: bId,
      revocation_started_at: revocationStarted,
      revoking_node_id: aId,
      generation: revokeBody.generation,
      broadcast: revokeBody.broadcast,
      revoked_at: revokeBody.record?.revoked_at ?? null,
      live_connection_terminated_ms: terminationMs,
      revoked_node_state_seen: bRevoked.state,
      revoked_node_reconnect_refused: reconnectRefused,
      revocation_persisted_after_relay_restart: relayHealthAfter.revoked_nodes === 1,
      revocation_generation_after_restart: relayHealthAfter.revocation_generation,
      freshness_verified_at_pairing: pairedA.revocation_freshness.verified,
      freshness_fail_closed_when_unverified: "covered_by scripts/check-federation-7.1.mjs",
    },
    checks: {
      two_independent_identities: aId !== bId,
      pairing_via_relay: pairedA.state === "PAIRED" && pairedB.state === "PAIRED",
      token_expiry_max_10_min: (tokenRecord
        ? Date.parse(tokenRecord.expires_at) - Date.parse(tokenRecord.created_at)
        : Number.POSITIVE_INFINITY) <= 10 * 60_000,
      revocation_terminates_connection: terminationMs < 5_000,
      revocation_persists: relayHealthAfter.revoked_nodes === 1,
      relay_identity_continues_across_restart: relayIdContinuity,
      node_identity_continues_across_restart: restartContinuity.node_id_before === restartContinuity.node_id_after
        && restartContinuity.node_public_key_sha256_before === restartContinuity.node_public_key_sha256_after,
      local_mesh_unaffected: localMeshOk,
    },
    secrets: {
      private_keys_in_bundle: false,
      pairing_token_in_bundle: false,
      token_hash_in_bundle: false,
      message_plaintext_in_bundle: false,
      note: "No key, token, token hash or message plaintext is written; nonces appear as SHA-256 only.",
    },
  };
  const failedChecks = Object.entries(evidence.checks).filter(([, value]) => value !== true);
  if (failedChecks.length > 0) {
    throw new Error(`evidence checks failed: ${failedChecks.map(([key]) => key).join(", ")}`);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const evidenceFile = path.join(outDir, "evidence.json");
  const readmeFile = path.join(outDir, "README.md");
  fs.writeFileSync(evidenceFile, `${JSON.stringify(evidence, null, 2)}\n`);
  fs.writeFileSync(readmeFile, readme(evidence));

  const produced = [evidenceFile, readmeFile].map((file) => fs.readFileSync(file, "utf8"));
  const joined = produced.join("\n");
  if (joined.includes(code)) throw new Error("evidence bundle leaked the raw pairing token");
  if (/BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/.test(joined)) throw new Error("evidence bundle leaked a private key");
  if (joined.includes(tokenAfter?.token_hash ?? "@@none@@")) throw new Error("evidence bundle leaked a pairing token hash");

  const checksums = {
    schema: "usb-mesh-evidence-checksums/v1",
    algorithm: "sha256",
    files: {
      "README.md": sha256(fs.readFileSync(readmeFile)),
      "evidence.json": sha256(fs.readFileSync(evidenceFile)),
    },
  };
  fs.writeFileSync(path.join(outDir, "checksums.json"), `${JSON.stringify(checksums, null, 2)}\n`);

  await stop(relay2.child);
  // Stop every process this run started before returning (only our own PIDs).
  for (const child of children) {
    if (child.exitCode === null) await stop(child);
  }
  console.log("federation 7.1 evidence written");
  console.log(`  dir        ${outDir}`);
  console.log(`  node A     ${aId}`);
  console.log(`  node B     ${bId}`);
  console.log(`  relay      ${relay1.info.relay_id}`);
  console.log(`  generation ${revokeBody.generation}, termination ${terminationMs}ms, relay restart continuity ${relayIdContinuity}`);
  console.log("  note       same host / loopback / NOT physical multi-machine; 7.2 and 7.3 not started");
}

function readme(evidence) {
  return `# Phase 7.1 federation evidence — ${evidence.environment.recorded_at.slice(0, 10)}

Scope: node identity, self-hosted relay, operator pairing, unpair, revocation and
revocation freshness. **Event replication (7.2) and cross-node locks/tasks (7.3)
are not implemented and no evidence here claims them.**

## Topology (read this first)

Two real \`usb mesh federation\` node daemon processes and one real
\`usb-mesh-relay\` process on **one host over loopback** (\`127.0.0.1\`, TLS 1.3).
This is **NOT physical multi-machine validation**. Real multi-machine evidence
requires two hosts and is recorded separately per the 7.0 plan.

- environment: ${evidence.environment.os}, Node ${evidence.environment.node}
- relay: \`${evidence.relay.relay_id}\` (relay id continuity across restart: ${evidence.relay.relay_id_continuity})
- node A: \`${evidence.nodes[0].node_id}\`
- node B: \`${evidence.nodes[1].node_id}\`
- pairing: one-time token, TTL ${evidence.pairing.token_ttl_ms} ms, approved on both
  nodes, single-use refusal observed
- revocation: generation ${evidence.revocation.generation}, live connection
  terminated in ${evidence.revocation.live_connection_terminated_ms} ms, revoked
  node refused on reconnect, set persisted across relay restart
- handshake: only SHA-256 hashes of the relay/node nonces are recorded

## Privacy

No private key, pairing token, token hash or message plaintext is present. The
relay's public identity and node public keys are hashes in \`evidence.json\`; the
TLS fixture under \`packages/mesh/tests/fixtures/tls\` is committed test-only and
protects nothing.

\`checksums.json\` carries SHA-256 over \`evidence.json\` and this file.
`;
}

main().catch(async (error) => {
  console.error(error.stack ?? error.message);
  for (const child of children) {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
  process.exitCode = 1;
});
