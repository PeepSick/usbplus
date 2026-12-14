#!/usr/bin/env node
/**
 * Phase 7.2 — replicated events + E2E DIRECT (offline, loopback-only, 3-OS safe).
 *
 * Real relay + >=2 real node daemons plus library-level adversarial checks:
 *   - signed batch / origin seq / prev-batch-hash chain; tamper, replay,
 *     rollback, missing-batch gap+resync, duplicate/reordered idempotence,
 *     bounded held/replay state;
 *   - durable cursor across restart, crash mid-apply/cursor atomicity,
 *     outbound queue/storage limits;
 *   - relay receipt vs destination receipt semantics and forged receipts;
 *   - E2E DIRECT (X25519 + HKDF-SHA256 + AES-256-GCM): no relay plaintext,
 *     wrong key/recipient, tampered ciphertext, nonce reuse, key substitution,
 *     multi-recipient wrap, rotation/retention;
 *   - cross-workspace/recipient refusal, unpaired recipient refusal, revoked
 *     node receives no new content, local-first while the relay is down.
 *
 * Same-host loopback evidence is NOT physical multi-machine validation. No
 * exactly-once or global-ordering claim is made. 7.3 is implemented separately.
 */
import crypto from "node:crypto";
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
const WORKSPACE = "ws_01J0000000000000000000000A";
const SECRET = "TOP-SECRET-DIRECT-PAYLOAD-7.2";

const failures = [];
let checkCount = 0;
const artifacts = { children: [], relays: [], daemons: [] };

function check(name, ok, detail = "") {
  checkCount += 1;
  if (ok) console.log(`ok   ${name}`);
  else {
    failures.push(name);
    console.log(`FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed72-"));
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
    "--max-messages-per-minute", "4000",
    "--json",
  ];
  if (options.maxQueueBatches) args.push("--max-queue-batches", String(options.maxQueueBatches));
  if (options.maxQueueBatchesPerOrigin) args.push("--max-queue-batches-per-origin", String(options.maxQueueBatchesPerOrigin));
  const child = startChild(args, `relay:${path.basename(options.stateDir)}`);
  const info = await waitFor(() => {
    const line = lines(child.stdoutText).find((entry) => entry.startsWith("{"));
    return line ? JSON.parse(line) : null;
  }, 20_000, "relay startup");
  const relay = {
    child,
    id: info.relay_id,
    port: info.port,
    host: info.host ?? "127.0.0.1",
    url: info.url,
    stateDir: options.stateDir,
  };
  artifacts.relays.push(relay);
  return relay;
}

function initNode(nodeRoot, relay) {
  const fed = runCli([
    "federation", "init", "--root", nodeRoot, "--workspace", WORKSPACE,
    "--relay", relay.url, "--relay-key", relay.id, "--tls-ca", certPath, "--json",
  ]);
  if (fed.status !== 0) throw new Error(`federation init failed: ${fed.stderr || fed.stdout}`);
  const meshInit = runCli(["init", "--root", nodeRoot, "--workspace", WORKSPACE, "--json"]);
  if (meshInit.status !== 0) throw new Error(`local mesh init failed: ${meshInit.stderr || meshInit.stdout}`);
  return JSON.parse(fed.stdout);
}

async function startDaemon(nodeRoot) {
  const child = startChild([
    cli, "federation", "up", "--root", nodeRoot,
    "--tls-ca", certPath, "--reconnect-base-ms", "150", "--reconnect-max-ms", "800", "--json",
  ], `daemon:${path.basename(nodeRoot)}`);
  const daemon = { child, root: nodeRoot };
  artifacts.daemons.push(daemon);
  return daemon;
}

async function waitConnected(nodeRoot, timeoutMs = 20_000) {
  return waitFor(() => {
    const body = status(nodeRoot);
    return body?.runtime?.connected && body.runtime.pid ? body.runtime : null;
  }, timeoutMs, `${path.basename(nodeRoot)} connected`);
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
  await waitFor(() => status(aRoot)?.peers?.some((peer) => peer.node_id === bId) && status(bRoot)?.peers?.some((peer) => peer.node_id === aId), 20_000, "paired state");
  return { aId, bId };
}

function eventFor(messageId, text) {
  return {
    v: 1,
    seq: 1,
    id: `evt_${messageId}`,
    ts: new Date().toISOString(),
    workspace_id: WORKSPACE,
    type: "message.stored",
    actor: "usb-mesh:test",
    entity_id: messageId,
    scope: {},
    payload: { message_id: messageId, text },
    prev_hash: `sha256:${"0".repeat(64)}`,
    hash: `sha256:${"1".repeat(64)}`,
  };
}

function chainBatch(mesh, identity, seq, prevHash, events, recipients) {
  return mesh.createFederationBatch({
    identity,
    workspaceId: WORKSPACE,
    originSeq: seq,
    prevBatchHash: prevHash,
    recipients,
    events: events.map((event) => ({ event_id: event.id, event })),
  });
}

let mesh;
let relayModule;

async function main() {
  check("packages/mesh builds", build(path.join(pkg, "tsconfig.json")));
  check("packages/mesh-relay builds", build(path.join(relayPkg, "tsconfig.json")));
  mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  relayModule = await import(pathToFileURL(path.join(relayPkg, "dist", "index.js")).href);

  check(
    "both packages agree on the batch/receipt schemas and federation protocol",
    relayModule.RELAY_BATCH_SCHEMA === mesh.FEDERATION_BATCH_SCHEMA
      && mesh.FEDERATION_BATCH_SCHEMA === "usb-mesh-federation-batch/v1"
      && relayModule.FEDERATION_PROTOCOL_VERSION === mesh.FEDERATION_PROTOCOL_VERSION
      && mesh.FEDERATION_RECEIPT_SCHEMA !== mesh.FEDERATION_RELAY_RECEIPT_SCHEMA,
  );

  /* ------------------------------------------------------------------ */
  /* A. Signed batch, sequence, chain, replay/rollback/gap/limits        */
  /* ------------------------------------------------------------------ */
  const idA = mesh.generateNodeIdentity();
  const idB = mesh.generateNodeIdentity();
  const idC = mesh.generateNodeIdentity();
  const ev1 = eventFor("m1", "hello-1");
  const ev2 = eventFor("m2", "hello-2");
  const ev3 = eventFor("m3", "hello-3");
  const b1 = chainBatch(mesh, idA, 1, mesh.FEDERATION_BATCH_GENESIS_HASH, [ev1], [idB.node_id]);
  const b2 = chainBatch(mesh, idA, 2, mesh.federationBatchHash(b1), [ev2], [idB.node_id]);
  const b3 = chainBatch(mesh, idA, 3, mesh.federationBatchHash(b2), [ev3], [idB.node_id]);
  check(
    "signed batch canonical field set includes protocol_version and prev_batch_hash",
    (() => {
      const payload = mesh.batchSigningPayload(b1);
      return payload.protocol_version === "usb-mesh-federation/v1"
        && payload.prev_batch_hash === mesh.FEDERATION_BATCH_GENESIS_HASH
        && payload.receipt_for === null
        && !("signature" in payload);
    })(),
  );
  check(
    "a valid batch verifies against the origin key and chains by prev_batch_hash",
    mesh.verifyFederationBatch(b1, { originPublicKey: idA.public_key }).ok
      && mesh.verifyFederationBatch(b2, { originPublicKey: idA.public_key }).ok
      && b2.prev_batch_hash === mesh.federationBatchHash(b1),
  );
  const tampered = JSON.parse(JSON.stringify(b2));
  tampered.events[0].event.payload.text = "tampered";
  check(
    "tampering an event byte invalidates the batch signature",
    mesh.verifyFederationBatch(tampered, { originPublicKey: idA.public_key }).code === "federation_signature_invalid",
  );
  const wrongVersion = JSON.parse(JSON.stringify(b1));
  wrongVersion.protocol_version = "usb-mesh-federation/v0";
  check(
    "unknown protocol version is refused before partial parse",
    mesh.verifyFederationBatch(wrongVersion, { originPublicKey: idA.public_key }).code === "federation_version_unsupported",
  );
  check(
    "batch event/byte limits are enforced",
    (() => {
      const many = Array.from({ length: 257 }, (_, index) => eventFor(`x${index}`, "x"));
      let tooMany = false;
      try {
        mesh.createFederationBatch({
          identity: idA, workspaceId: WORKSPACE, originSeq: 1, prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
          recipients: [idB.node_id], events: many.map((event) => ({ event_id: event.id, event })),
        });
      } catch (error) {
        tooMany = error?.code === "federation_batch_too_large";
      }
      let tooLarge = false;
      try {
        const huge = eventFor("huge", "x".repeat(1024 * 1024 + 100));
        mesh.createFederationBatch({
          identity: idA, workspaceId: WORKSPACE, originSeq: 1, prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
          recipients: [idB.node_id], events: [{ event_id: huge.id, event: huge }],
        });
      } catch (error) {
        tooLarge = error?.code === "federation_batch_too_large";
      }
      return tooMany && tooLarge;
    })(),
  );

  // Inbound receiver with all events applied to a real FileStore sink.
  const stateB = path.join(sandbox, "lib-b-inbound");
  const replicaDirB = path.join(stateB, "replica-b");
  fs.mkdirSync(replicaDirB, { recursive: true });
  fs.writeFileSync(path.join(replicaDirB, "store.json"), JSON.stringify({
    store_schema_version: 1, workspace_id: WORKSPACE, name: "lib-replica", created_at: new Date().toISOString(),
    operator_token_hash: "0".repeat(64),
  }));
  const sinkStoreB = new mesh.FileStore({ stateDir: replicaDirB, workspaceId: WORKSPACE });
  const sinkEvents = [];
  const receiver = new mesh.FederationReplicationEngine({
    stateRoot: stateB,
    workspaceId: WORKSPACE,
    identity: idB,
    sink: (item) => {
      sinkEvents.push(item.event_id);
      sinkStoreB.append({
        type: item.event.type, actor: item.event.actor, entity_id: item.event.entity_id ?? null,
        scope: {}, payload: item.event.payload ?? {}, id: item.event_id, ts: item.event.ts,
      });
    },
  });
  const r1 = receiver.receiveBatch(b1, { originPublicKey: idA.public_key });
  const r2 = receiver.receiveBatch(b2, { originPublicKey: idA.public_key });
  check(
    "origin sequence and chain are accepted in order and events apply once",
    r1.ok && r2.ok && sinkEvents.length === 2 && receiver.cursorOf(idA.node_id).last_seq === 2,
  );
  check(
    "a duplicate accepted batch is idempotent (no second apply) and reports duplicate",
    (() => {
      const before = sinkEvents.length;
      const duplicate = receiver.receiveBatch(b2, { originPublicKey: idA.public_key });
      return duplicate.ok && duplicate.duplicate === true && sinkEvents.length === before;
    })(),
  );
  check(
    "replaying/rolling back an old sequence with a different batch is refused as federation_replay",
    (() => {
      const rollback = mesh.createFederationBatch({
        identity: idA, workspaceId: WORKSPACE, originSeq: 1, prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
        recipients: [idB.node_id], events: [{ event_id: "evt_rollback", event: eventFor("rollback", "rollback") }],
      });
      const result = receiver.receiveBatch(rollback, { originPublicKey: idA.public_key });
      return !result.ok && result.code === "federation_replay" && sinkEvents.length === 2;
    })(),
  );
  check(
    "a wrong prev_batch_hash is refused as federation_chain_mismatch",
    (() => {
      const bad = mesh.createFederationBatch({
        identity: idA, workspaceId: WORKSPACE, originSeq: 3, prevBatchHash: `sha256:${"f".repeat(64)}`,
        recipients: [idB.node_id], events: [{ event_id: ev3.id, event: ev3 }],
      });
      const result = receiver.receiveBatch(bad, { originPublicKey: idA.public_key });
      return !result.ok && result.code === "federation_chain_mismatch";
    })(),
  );
  check(
    "cross-workspace and non-recipient batches are refused",
    (() => {
      const wrongWs = mesh.createFederationBatch({
        identity: idA, workspaceId: "ws_01J0000000000000000000000B", originSeq: 3,
        prevBatchHash: mesh.federationBatchHash(b2), recipients: [idB.node_id],
        events: [{ event_id: ev3.id, event: ev3 }],
      });
      const ws = receiver.receiveBatch(wrongWs, { originPublicKey: idA.public_key });
      const notRecipient = mesh.createFederationBatch({
        identity: idA, workspaceId: WORKSPACE, originSeq: 3, prevBatchHash: mesh.federationBatchHash(b2),
        recipients: [idC.node_id], events: [{ event_id: ev3.id, event: ev3 }],
      });
      const rc = receiver.receiveBatch(notRecipient, { originPublicKey: idA.public_key });
      return !ws.ok && ws.code === "federation_workspace_mismatch" && !rc.ok && rc.code === "federation_workspace_mismatch";
    })(),
  );

  // Gap hold + resync + reordered drain on a fresh receiver.
  const stateGap = path.join(sandbox, "lib-b-gap");
  const gapApplied = [];
  const gapReceiver = new mesh.FederationReplicationEngine({
    stateRoot: stateGap, workspaceId: WORKSPACE, identity: idB, sink: (item) => gapApplied.push(item.event_id), maxGap: 8, maxHeld: 4,
  });
  const gapResult = gapReceiver.receiveBatch(b3, { originPublicKey: idA.public_key });
  check(
    "a missing batch is held (never jumped) and surfaces federation_sequence_gap with a resync request",
    !gapResult.ok && gapResult.code === "federation_sequence_gap" && gapResult.gap?.expected_seq === 1
      && gapReceiver.cursorOf(idA.node_id).last_seq === 0 && gapApplied.length === 0
      && gapReceiver.buildResyncRequest(idA.node_id).requested_from_seq === 1,
  );
  const gapFill1 = gapReceiver.receiveBatch(b1, { originPublicKey: idA.public_key });
  const gapFill2 = gapReceiver.receiveBatch(b2, { originPublicKey: idA.public_key });
  check(
    "replaying the missing batches closes the gap and drains the held batch in origin order",
    gapFill1.ok && gapFill2.ok && gapFill2.accepted.length === 2
      && gapReceiver.cursorOf(idA.node_id).last_seq === 3
      && JSON.stringify(gapApplied) === JSON.stringify([ev1.id, ev2.id, ev3.id])
      && gapReceiver.cursorOf(idA.node_id).gap === null,
  );
  check(
    "a gap beyond the bounded window requires an explicit operator resync",
    (() => {
      const far = mesh.createFederationBatch({
        identity: idA, workspaceId: WORKSPACE, originSeq: 3 + 1 + 9, prevBatchHash: mesh.federationBatchHash(b3),
        recipients: [idB.node_id], events: [{ event_id: "evt_far", event: eventFor("far", "far") }],
      });
      const result = gapReceiver.receiveBatch(far, { originPublicKey: idA.public_key });
      return !result.ok && result.code === "federation_sequence_gap" && result.gap?.resync_required === true;
    })(),
  );

  // Rate limit and bounded held storage.
  const stateLimits = path.join(sandbox, "lib-b-limits");
  const limitsReceiver = new mesh.FederationReplicationEngine({
    stateRoot: stateLimits, workspaceId: WORKSPACE, identity: idB, sink: () => {}, maxRatePerMinute: 2, maxHeld: 1, maxGap: 8,
  });
  const rate1 = limitsReceiver.receiveBatch(b1, { originPublicKey: idA.public_key });
  const rate2 = limitsReceiver.receiveBatch(b2, { originPublicKey: idA.public_key });
  const rate3 = limitsReceiver.receiveBatch(b3, { originPublicKey: idA.public_key });
  check(
    "per-origin batch rate limit refuses excess batches with federation_rate_limited",
    rate1.ok && rate2.ok && !rate3.ok && rate3.code === "federation_rate_limited",
  );
  const limits2 = new mesh.FederationReplicationEngine({
    stateRoot: path.join(sandbox, "lib-b-held"), workspaceId: WORKSPACE, identity: idB, sink: () => {}, maxHeld: 1, maxGap: 8,
  });
  const heldA = limits2.receiveBatch(chainBatch(mesh, idA, 2, mesh.federationBatchHash(b1), [ev2], [idB.node_id]), { originPublicKey: idA.public_key });
  const heldB = limits2.receiveBatch(chainBatch(mesh, idA, 3, mesh.federationBatchHash(b2), [ev3], [idB.node_id]), { originPublicKey: idA.public_key });
  check(
    "held gap batches and stored origins are bounded (federation_storage_limit)",
    heldA.code === "federation_sequence_gap" && heldB.code === "federation_storage_limit",
  );
  const stateOrigins = path.join(sandbox, "lib-b-origins");
  const originLimited = new mesh.FederationReplicationEngine({
    stateRoot: stateOrigins, workspaceId: WORKSPACE, identity: idB, sink: () => {}, maxOrigins: 1, maxGap: 8,
  });
  const firstOrigin = originLimited.receiveBatch(b1, { originPublicKey: idA.public_key });
  const secondOrigin = originLimited.receiveBatch(
    chainBatch(mesh, idC, 1, mesh.FEDERATION_BATCH_GENESIS_HASH, [eventFor("c1", "c")], [idB.node_id]),
    { originPublicKey: idC.public_key },
  );
  check(
    "origin storage limit refuses a new origin with federation_storage_limit",
    firstOrigin.ok && !secondOrigin.ok && secondOrigin.code === "federation_storage_limit",
  );

  /* ------------------------------------------------------------------ */
  /* B. Durable cursor + crash mid-apply/cursor + outbound queue limits  */
  /* ------------------------------------------------------------------ */
  const crashRoot = path.join(sandbox, "lib-crash");
  let crashApplied = [];
  const crashHook = {
    afterCommitBeforeApply: () => { throw new Error("simulated crash after commit, before apply"); },
  };
  const crashEngine = new mesh.FederationReplicationEngine({
    stateRoot: crashRoot, workspaceId: WORKSPACE, identity: idB, sink: (item) => crashApplied.push(item.event_id), hooks: crashHook,
  });
  let crashed = false;
  try {
    crashEngine.receiveBatch(b1, { originPublicKey: idA.public_key });
  } catch (error) {
    crashed = /simulated crash/.test(error.message);
  }
  const afterCrashOriginFile = fs.readdirSync(path.join(crashRoot, "federation", "replication", "origins"))[0];
  const afterCrashOrigin = readJson(path.join(crashRoot, "federation", "replication", "origins", afterCrashOriginFile));
  check(
    "crash after commit/before apply leaves the cursor advanced and the event pending (no loss)",
    crashed && afterCrashOrigin.last_seq === 1 && afterCrashOrigin.pending_events.length === 1 && crashApplied.length === 0,
  );
  const recoveredEvents = [];
  const recoveredSeen = new Set();
  const recoveredEngine = new mesh.FederationReplicationEngine({
    stateRoot: crashRoot, workspaceId: WORKSPACE, identity: idB,
    sink: (item) => {
      if (recoveredSeen.has(item.event_id)) return; // idempotent sink, like FileStore
      recoveredSeen.add(item.event_id);
      recoveredEvents.push(item.event_id);
    },
  });
  const recovery = recoveredEngine.recoverPending();
  const duplicateAfterRecovery = recoveredEngine.receiveBatch(b1, { originPublicKey: idA.public_key });
  check(
    "restart re-applies pending exactly once (idempotent sink), cursor stays durable across engine restart",
    recovery.events === 1 && recoveredEvents.length === 1 && duplicateAfterRecovery.duplicate === true
      && recoveredEvents.length === 1 && recoveredEngine.cursorOf(idA.node_id).last_seq === 1,
  );
  const crashAfterApplyRoot = path.join(sandbox, "lib-crash-apply");
  const appliedThenCrash = new Set();
  const engineApplyCrash = new mesh.FederationReplicationEngine({
    stateRoot: crashAfterApplyRoot, workspaceId: WORKSPACE, identity: idB,
    sink: (item) => appliedThenCrash.add(item.event_id),
    hooks: { afterApplyBeforeClear: () => { throw new Error("simulated crash after apply before clear"); } },
  });
  let crashedAfterApply = false;
  try { engineApplyCrash.receiveBatch(b1, { originPublicKey: idA.public_key }); } catch (error) { crashedAfterApply = /after apply/.test(error.message); }
  const recovered2 = new mesh.FederationReplicationEngine({
    stateRoot: crashAfterApplyRoot, workspaceId: WORKSPACE, identity: idB,
    sink: (item) => appliedThenCrash.add(item.event_id),
  });
  recovered2.recoverPending();
  check(
    "crash after apply/before pending-clear replays idempotently (no duplicate event)",
    crashedAfterApply && appliedThenCrash.size === 1 && recovered2.cursorOf(idA.node_id).last_seq === 1
      && recovered2.cursorOf(idA.node_id).gap === null,
  );

  const outboundRoot = path.join(sandbox, "lib-outbound");
  const outboundEngine = new mesh.FederationReplicationEngine({
    stateRoot: outboundRoot, workspaceId: WORKSPACE, identity: idA, sink: () => {}, maxOutboundBatches: 2,
  });
  const out1 = outboundEngine.enqueueEvents([{ event_id: ev1.id, event: ev1 }], [idB.node_id]);
  const out2 = outboundEngine.enqueueEvents([{ event_id: ev2.id, event: ev2 }], [idB.node_id]);
  const out3 = outboundEngine.enqueueEvents([{ event_id: ev3.id, event: ev3 }], [idB.node_id]);
  const outState = outboundEngine.outboundState();
  check(
    "outbound queue is bounded (local-first backpressure) and sequences are strictly increasing",
    out1.ok && out2.ok && !out3.ok && out3.code === "federation_queue_full"
      && outState.next_seq === 3 && outState.queued.length === 2
      && outState.queued[0].origin_seq === 1 && outState.queued[1].origin_seq === 2,
  );
  // Reload from disk: the signed queued batches and the origin chain survive.
  const outboundEngine2 = new mesh.FederationReplicationEngine({
    stateRoot: outboundRoot, workspaceId: WORKSPACE, identity: idA, sink: () => {}, maxOutboundBatches: 2,
  });
  const reloaded = outboundEngine2.queuedBatches();
  check(
    "queued signed batches and origin chain survive a restart with identical prev_batch_hash linkage",
    reloaded.length === 2 && reloaded[0].batch_id === out1.batch.batch_id
      && reloaded[1].prev_batch_hash === mesh.federationBatchHash(reloaded[0]),
  );

  /* ------------------------------------------------------------------ */
  /* C. Receipt semantics and forged/mismatched receipts                 */
  /* ------------------------------------------------------------------ */
  const receiptState = path.join(sandbox, "lib-receipts");
  const recvEngine = new mesh.FederationReplicationEngine({ stateRoot: receiptState, workspaceId: WORKSPACE, identity: idB, sink: () => {} });
  const receiptBatch = chainBatch(mesh, idA, 1, mesh.FEDERATION_BATCH_GENESIS_HASH, [ev1], [idB.node_id]);
  recvEngine.receiveBatch(receiptBatch, { originPublicKey: idA.public_key });
  const destReceipt = mesh.createDestinationReceipt({ identity: idB, batch: receiptBatch, appliedSeq: 1 });
  const destVerify = mesh.verifyDestinationReceipt(destReceipt, {
    recipientPublicKey: idB.public_key,
    expected: { batchId: receiptBatch.batch_id, originNodeId: idA.node_id, originSeq: 1, workspaceId: WORKSPACE, recipientNodeId: idB.node_id, appliedSeq: 1 },
  });
  const forgedDest = JSON.parse(JSON.stringify(destReceipt));
  forgedDest.applied_seq = 2;
  check(
    "a destination receipt carries origin/batch id + applied seq and verifies; a forged/mismatched receipt is refused",
    destVerify.ok && destReceipt.origin_node_id === idA.node_id && destReceipt.batch_id === receiptBatch.batch_id
      && destReceipt.applied_seq === 1
      && mesh.verifyDestinationReceipt(forgedDest, { recipientPublicKey: idB.public_key }).code === "federation_receipt_invalid",
  );
  const relayIdentity = relayModule.loadOrCreateRelayIdentity(path.join(sandbox, "lib-relay-id")).identity;
  const relayReceiptUnsigned = {
    schema: mesh.FEDERATION_RELAY_RECEIPT_SCHEMA,
    kind: "relay",
    relay_id: relayIdentity.relay_id,
    batch_id: receiptBatch.batch_id,
    workspace_id: WORKSPACE,
    origin_node_id: idA.node_id,
    origin_seq: 1,
    status: "stored",
    recipients: [{ node_id: idB.node_id, state: "queued" }],
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    issued_at: new Date().toISOString(),
  };
  const relayReceipt = {
    ...relayReceiptUnsigned,
    signature: {
      alg: "Ed25519",
      key_id: relayIdentity.relay_id,
      value: relayModule.signPayload(relayModule.relayReceiptPayload(relayReceiptUnsigned), relayIdentity.privateKey),
    },
  };
  const relayVerify = mesh.verifyRelayReceipt(relayReceipt, { relayPublicKey: relayIdentity.public_key, expectedRelayId: relayIdentity.relay_id });
  const forgedRelay = JSON.parse(JSON.stringify(relayReceipt));
  forgedRelay.status = "forwarded";
  check(
    "a relay receipt verifies as relay acceptance only; a tampered relay receipt is refused",
    relayVerify.ok && !mesh.isDestinationReceipt(relayReceipt) && mesh.isRelayReceipt(relayReceipt)
      && mesh.verifyRelayReceipt(forgedRelay, { relayPublicKey: relayIdentity.public_key }).code === "federation_receipt_invalid",
  );
  const originEngine = new mesh.FederationReplicationEngine({ stateRoot: path.join(sandbox, "lib-origin"), workspaceId: WORKSPACE, identity: idA, sink: () => {} });
  const queued = originEngine.enqueueEvents([{ event_id: ev1.id, event: ev1 }], [idB.node_id]);
  const queuedRelayUnsigned = {
    ...relayReceiptUnsigned,
    batch_id: queued.batch.batch_id,
    origin_seq: queued.batch.origin_seq,
  };
  const queuedRelayReceipt = {
    ...queuedRelayUnsigned,
    signature: {
      alg: "Ed25519",
      key_id: relayIdentity.relay_id,
      value: relayModule.signPayload(relayModule.relayReceiptPayload(queuedRelayUnsigned), relayIdentity.privateKey),
    },
  };
  const relayAsDestination = originEngine.recordDestinationReceipt(relayReceipt);
  const destAsRelay = originEngine.recordRelayReceipt(destReceipt);
  const notDelivered = originEngine.outboundState().sent.length === 0 && originEngine.destinationReceipts().length === 0;
  const relayAccepted = originEngine.recordRelayReceipt(queuedRelayReceipt);
  const afterRelay = originEngine.outboundState();
  const relayNotDelivery = afterRelay.sent.length === 1 && afterRelay.sent[0].relay_status === "stored"
    && afterRelay.sent[0].destination_receipt === false && originEngine.destinationReceipts().length === 0;
  const legitimateForQueued = mesh.createDestinationReceipt({ identity: idB, batch: queued.batch, appliedSeq: 1 });
  const destRecorded = originEngine.recordDestinationReceipt(legitimateForQueued);
  // Signature verification is the runtime's job; check a forged signature is
  // refused by verifyDestinationReceipt before it could ever be recorded.
  const forgedSign = { ...legitimateForQueued, signature: { ...legitimateForQueued.signature, value: "A".repeat(64) } };
  const destAfter = originEngine.outboundState();
  check(
    "relay receipts are never treated as destination delivery; destination receipts alone mark delivered; forged receipts are refused",
    !relayAsDestination.ok && !destAsRelay.ok && notDelivered && relayAccepted.ok && relayNotDelivery
      && mesh.verifyDestinationReceipt(forgedSign, { recipientPublicKey: idB.public_key, expected: { batchId: queued.batch.batch_id } }).code === "federation_receipt_invalid"
      && destRecorded.ok && destAfter.sent[0].destination_receipt === true && originEngine.destinationReceipts().length === 1,
  );

  /* ------------------------------------------------------------------ */
  /* D. E2E DIRECT/TEAM/BROADCAST (X25519 + HKDF + AES-256-GCM)          */
  /* ------------------------------------------------------------------ */
  const e2eRoot = path.join(sandbox, "lib-e2e");
  const agentA = mesh.generateIdentity();
  const agentB = mesh.generateIdentity();
  const agentC = mesh.generateIdentity();
  const keysA = new mesh.E2eKeyStore(path.join(e2eRoot, "a"));
  const keysB = new mesh.E2eKeyStore(path.join(e2eRoot, "b"));
  const trust = new mesh.E2eTrustStore(e2eRoot);
  const senderStore = keysA.loadOrCreate(agentA.agent_id);
  const recipientStore = keysB.loadOrCreate(agentB.agent_id);
  const otherStore = keysB.loadOrCreate(agentC.agent_id);
  const keyA = senderStore.keys[0];
  const keyB = recipientStore.keys[0];
  const keyC = otherStore.keys[0];
  const recordA = mesh.createE2eKeyRecord({ identity: agentA, entry: keyA, generation: 1 });
  check("E2E public key records are signed by the agent Ed25519 identity and verify", mesh.verifyE2eKeyRecord(recordA).ok);
  const pinned = trust.pin(recordA);
  const sendNonces = new mesh.E2eNonceRegistry(path.join(e2eRoot, "sender-nonces"));
  const recvNonces = new mesh.E2eNonceRegistry(path.join(e2eRoot, "receiver-nonces"));
  const directEnvelope = mesh.encryptE2eMessage({
    mode: "DIRECT", workspace_id: WORKSPACE, message_id: "msg_direct_1",
    sender: { agent_id: agentA.agent_id, entry: keyA }, recipients: [{ agent_id: agentB.agent_id, entry: keyB }],
    plaintext: SECRET, nonceRegistry: sendNonces,
  });
  const directText = JSON.stringify(directEnvelope);
  check(
    "relay-visible E2E envelope contains no DIRECT plaintext and no unwrapped content key",
    !directText.includes(SECRET) && !directText.includes("plaintext") && !("content_key" in directEnvelope)
      && directEnvelope.schema === "usb-mesh-federation-e2e/v1",
  );
  const opened = mesh.decryptE2eMessage({
    envelope: directEnvelope, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE, nonceRegistry: recvNonces,
  });
  check("the intended recipient decrypts the DIRECT payload", opened.plaintext.toString("utf8") === SECRET && opened.mode === "DIRECT");
  check(
    "a wrong recipient is refused with federation_decrypt_failed (no partial plaintext)",
    (() => {
      try {
        mesh.decryptE2eMessage({ envelope: directEnvelope, recipient: { agent_id: agentC.agent_id, entry: keyC }, trust, workspace_id: WORKSPACE });
        return false;
      } catch (error) {
        return error.code === "federation_decrypt_failed";
      }
    })(),
  );
  check(
    "a wrong recipient key is refused with federation_decrypt_failed",
    (() => {
      try {
        mesh.decryptE2eMessage({ envelope: directEnvelope, recipient: { agent_id: agentB.agent_id, entry: keyC }, trust, workspace_id: WORKSPACE });
        return false;
      } catch (error) {
        return error.code === "federation_decrypt_failed";
      }
    })(),
  );
  const tamperedCipher = JSON.parse(JSON.stringify(directEnvelope));
  tamperedCipher.ciphertext = Buffer.concat([Buffer.from(tamperedCipher.ciphertext, "base64url"), Buffer.from([0])]).toString("base64url");
  check(
    "tampered ciphertext fails authentication with federation_decrypt_failed",
    (() => {
      try {
        mesh.decryptE2eMessage({ envelope: tamperedCipher, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE });
        return false;
      } catch (error) {
        return error.code === "federation_decrypt_failed";
      }
    })(),
  );
  check(
    "nonce reuse is rejected at encryption and at replay/decryption",
    (() => {
      const fixedNonce = Buffer.alloc(12, 7);
      const nonces = new mesh.E2eNonceRegistry(path.join(e2eRoot, "reuse-nonces"));
      mesh.encryptE2eMessage({
        mode: "DIRECT", workspace_id: WORKSPACE, message_id: "msg_nonce_1",
        sender: { agent_id: agentA.agent_id, entry: keyA }, recipients: [{ agent_id: agentB.agent_id, entry: keyB }],
        plaintext: "nonce", nonceRegistry: nonces, payloadNonce: fixedNonce,
      });
      let encryptReused = false;
      try {
        mesh.encryptE2eMessage({
          mode: "DIRECT", workspace_id: WORKSPACE, message_id: "msg_nonce_2",
          sender: { agent_id: agentA.agent_id, entry: keyA }, recipients: [{ agent_id: agentB.agent_id, entry: keyB }],
          plaintext: "nonce", nonceRegistry: nonces, payloadNonce: fixedNonce,
        });
      } catch (error) {
        encryptReused = error.code === "federation_nonce_reused";
      }
      const recv = new mesh.E2eNonceRegistry(path.join(e2eRoot, "reuse-recv"));
      mesh.decryptE2eMessage({ envelope: directEnvelope, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE, nonceRegistry: recv });
      let replayRejected = false;
      try {
        mesh.decryptE2eMessage({ envelope: directEnvelope, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE, nonceRegistry: recv });
      } catch (error) {
        replayRejected = error.code === "federation_nonce_reused";
      }
      return encryptReused && replayRejected;
    })(),
  );
  check(
    "key substitution is refused: envelope sender key must match a pinned signed record",
    (() => {
      const attacker = mesh.generateIdentity();
      const attackerKeys = new mesh.E2eKeyStore(path.join(e2eRoot, "attacker")).loadOrCreate(attacker.agent_id).keys[0];
      const substitution = JSON.parse(JSON.stringify(directEnvelope));
      substitution.sender_public_key = attackerKeys.public_key;
      let refused = false;
      try {
        mesh.decryptE2eMessage({ envelope: substitution, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE });
      } catch (error) {
        refused = error.code === "federation_e2e_key_untrusted";
      }
      const forgedRecord = { ...recordA, public_key: attackerKeys.public_key, key_id: attackerKeys.key_id };
      return refused && mesh.verifyE2eKeyRecord(forgedRecord).ok === false;
    })(),
  );
  const teamEnvelope = mesh.encryptE2eMessage({
    mode: "TEAM", workspace_id: WORKSPACE, message_id: "msg_team_1",
    sender: { agent_id: agentA.agent_id, entry: keyA },
    recipients: [{ agent_id: agentB.agent_id, entry: keyB }, { agent_id: agentC.agent_id, entry: keyC }],
    plaintext: SECRET,
  });
  check(
    "multi-recipient TEAM/BROADCAST wraps one random content key per recipient and both recipients decrypt",
    (() => {
      const b = mesh.decryptE2eMessage({ envelope: teamEnvelope, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE });
      const c = mesh.decryptE2eMessage({ envelope: teamEnvelope, recipient: { agent_id: agentC.agent_id, entry: keyC }, trust, workspace_id: WORKSPACE });
      return teamEnvelope.mode === "TEAM" && teamEnvelope.recipients.length === 2
        && !JSON.stringify(teamEnvelope).includes(SECRET)
        && b.plaintext.toString("utf8") === SECRET && c.plaintext.toString("utf8") === SECRET;
    })(),
  );
  const broadcastEnvelope = mesh.encryptE2eMessage({
    mode: "BROADCAST", workspace_id: WORKSPACE, message_id: "msg_broadcast_1",
    sender: { agent_id: agentA.agent_id, entry: keyA }, recipients: [{ agent_id: agentB.agent_id, entry: keyB }],
    plaintext: "broadcast",
  });
  check("BROADCAST mode is supported", broadcastEnvelope.mode === "BROADCAST");
  // Rotation + retention + rollback-resistant trust pinning.
  const oldB = keyB;
  keysB.rotate(agentB.agent_id, { now: Date.now(), retentionMs: 60_000 });
  const newB = keysB.active(agentB.agent_id);
  const newEnvelope = mesh.encryptE2eMessage({
    mode: "DIRECT", workspace_id: WORKSPACE, message_id: "msg_rotated_1",
    sender: { agent_id: agentA.agent_id, entry: keyA }, recipients: [{ agent_id: agentB.agent_id, entry: newB }], plaintext: "rotated",
  });
  const rotatedOk = mesh.decryptE2eMessage({ envelope: newEnvelope, recipient: { agent_id: agentB.agent_id, entry: newB }, trust, workspace_id: WORKSPACE }).plaintext.toString("utf8") === "rotated";
  const oldStillOk = mesh.decryptE2eMessage({ envelope: directEnvelope, recipient: { agent_id: agentB.agent_id, entry: oldB }, trust, workspace_id: WORKSPACE }).plaintext.toString("utf8") === SECRET;
  let expiredRefused = false;
  try {
    mesh.decryptE2eMessage({ envelope: directEnvelope, recipient: { agent_id: agentB.agent_id, entry: oldB }, trust, workspace_id: WORKSPACE, now: Date.now() + 120_000 });
  } catch (error) {
    expiredRefused = error.code === "federation_decrypt_failed";
  }
  const keyAStore = keysA.loadOrCreate(agentA.agent_id);
  keysA.rotate(agentA.agent_id);
  const newA = keysA.active(agentA.agent_id);
  const recordA2 = mesh.createE2eKeyRecord({ identity: agentA, entry: newA, generation: 2 });
  const pinned2 = trust.pin(recordA2);
  keysA.rotate(agentA.agent_id);
  const newerA = keysA.active(agentA.agent_id);
  const rollbackRecord = mesh.createE2eKeyRecord({ identity: agentA, entry: newerA, generation: 1 });
  const rollbackPin = trust.pin(rollbackRecord);
  const rotationParts = { pinned: pinned.pinned, rotatedOk, oldStillOk, expiredRefused, pinned2: pinned2.pinned, rollback: rollbackPin };
  check(
    "E2E key rotation announces a new signed key; old ciphertext honors retention; key rollback/substitution is refused",
    pinned.pinned && rotatedOk && oldStillOk && expiredRefused && pinned2.pinned
      && rollbackPin.code === "federation_e2e_key_untrusted" && keyAStore.keys.length === 3,
  );
  if (!(pinned.pinned && rotatedOk && oldStillOk && expiredRefused && pinned2.pinned && rollbackPin.code === "federation_e2e_key_untrusted")) console.log("DEBUG rotation", rotationParts);
  check(
    "a batch carrying E2E content is refused on decrypt failure and applies only after successful decryption",
    (() => {
      const contentBatch = mesh.createFederationBatch({
        identity: idA, workspaceId: WORKSPACE, originSeq: 1, prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
        recipients: [idB.node_id],
        events: [{ event_id: ev1.id, event: ev1, content: directEnvelope }],
      });
      const noDecryptApplied = [];
      const noDecrypt = new mesh.FederationReplicationEngine({
        stateRoot: path.join(sandbox, "lib-e2e-nodecrypt"), workspaceId: WORKSPACE, identity: idB, sink: (item) => noDecryptApplied.push(item),
      });
      const refused = noDecrypt.receiveBatch(contentBatch, { originPublicKey: idA.public_key });
      const decryptApplied = [];
      const withDecrypt = new mesh.FederationReplicationEngine({
        stateRoot: path.join(sandbox, "lib-e2e-decrypt"), workspaceId: WORKSPACE, identity: idB,
        sink: (item) => decryptApplied.push(item),
        decryptContent: (content) => mesh.decryptE2eMessage({
          envelope: content, recipient: { agent_id: agentB.agent_id, entry: keyB }, trust, workspace_id: WORKSPACE,
        }).plaintext,
      });
      const accepted = withDecrypt.receiveBatch(contentBatch, { originPublicKey: idA.public_key });
      return !refused.ok && refused.code === "federation_decrypt_failed" && noDecryptApplied.length === 0
        && accepted.ok && decryptApplied.length === 1 && decryptApplied[0].plaintext === SECRET;
    })(),
  );

  /* ------------------------------------------------------------------ */
  /* E. Real relay + real node daemons: replication, receipts, restart    */
  /* ------------------------------------------------------------------ */
  const relay = await startRelay({ stateDir: path.join(sandbox, "relay-main") });
  const nodeA = path.join(sandbox, "nodeA");
  const nodeB = path.join(sandbox, "nodeB");
  const nodeC = path.join(sandbox, "nodeC");
  const initA = initNode(nodeA, relay);
  const initB = initNode(nodeB, relay);
  initNode(nodeC, relay);
  const daemonA = await startDaemon(nodeA);
  let daemonB = await startDaemon(nodeB);
  await startDaemon(nodeC);
  await waitConnected(nodeA);
  await waitConnected(nodeB);
  await waitConnected(nodeC);
  const paired = await pairNodes(nodeA, nodeB);
  check("two real node daemons pair through the real relay and can replicate", paired.aId !== paired.bId && !!paired.bId);

  const storeA = new mesh.FileStore({ stateDir: path.join(nodeA, WORKSPACE), workspaceId: WORKSPACE });
  const localEvent1 = storeA.append({ type: "message.stored", actor: "usb-mesh:test", entity_id: "local-1", scope: {}, payload: { message_id: "local-1", text: "first replicated event" } });
  const replicaB = path.join(nodeB, "federation", "replica");
  const readReplica = () => {
    try {
      return lines(fs.readFileSync(path.join(replicaB, "events.jsonl"), "utf8")).map((line) => JSON.parse(line));
    } catch {
      return [];
    }
  };
  await waitFor(() => readReplica().some((event) => event.id === localEvent1.id), 25_000, "first replicated event");
  const localEvent2 = storeA.append({ type: "message.stored", actor: "usb-mesh:test", entity_id: "local-2", scope: {}, payload: { message_id: "local-2", text: "second replicated event" } });
  await waitFor(() => readReplica().some((event) => event.id === localEvent2.id), 25_000, "second replicated event");
  // The destination receipt is recorded in two places (the receipt list and
  // the per-sent-batch link). On slower Windows runners those writes can be
  // observed one poll apart, so wait for both to be fully linked before
  // asserting - never assert a partially-observed receipt.
  const outboundAfterTwo = await waitFor(() => {
    const out = readJson(path.join(nodeA, "federation", "replication", "outbound.json"));
    return out.destination_receipts?.length >= 2
      && out.queued.length === 0
      && out.sent.length === 2
      && out.sent.every((entry) => entry.destination_receipt?.kind === "destination")
      ? out
      : null;
  }, 20_000, "destination receipts for both batches");
  const originFilesB = fs.readdirSync(path.join(nodeB, "federation", "replication", "origins"));
  const originB = readJson(path.join(nodeB, "federation", "replication", "origins", originFilesB[0]));
  check(
    "real two-node loopback replication: batch origin seq/cursor advance, both events apply once",
    outboundAfterTwo.next_seq === 3 && outboundAfterTwo.sent.length === 2
      && outboundAfterTwo.sent[0].origin_seq === 1 && outboundAfterTwo.sent[1].origin_seq === 2
      && originB.origin_node_id === initA.node_id && originB.last_seq === 2
      && readReplica().filter((event) => event.id === localEvent1.id || event.id === localEvent2.id).length === 2,
  );
  const realRelayReceipt = outboundAfterTwo.relay_receipts[0];
  const realDestReceipt = outboundAfterTwo.destination_receipts[0];
  const nodeBState = status(nodeB);
  const peerB = readJson(path.join(nodeA, "federation", "state.json")).peers.find((peer) => peer.node_id === initB.node_id);
  const relayCheck = mesh.verifyRelayReceipt(realRelayReceipt, {
    relayPublicKey: readJson(path.join(sandbox, "relay-main", "relay.key")).public_key,
    expectedRelayId: relay.id,
  });
  const destCheck = mesh.verifyDestinationReceipt(realDestReceipt, {
    recipientPublicKey: readJson(path.join(nodeB, "federation", "node.key")).public_key,
    expected: { originNodeId: initA.node_id, workspaceId: WORKSPACE, recipientNodeId: initB.node_id, appliedSeq: realDestReceipt.origin_seq },
  });
  const realReceiptParts = {
    isRelay: mesh.isRelayReceipt(realRelayReceipt),
    relayOk: relayCheck.ok,
    relayCode: relayCheck.code,
    isDest: mesh.isDestinationReceipt(realDestReceipt),
    destOk: destCheck.ok,
    destCode: destCheck.code,
    kind: realRelayReceipt?.kind,
    destKind: realDestReceipt?.kind,
    sentAllDest: outboundAfterTwo.sent.every((entry) => Boolean(entry.destination_receipt) && entry.destination_receipt.kind === "destination"),
    sentDestFlags: outboundAfterTwo.sent.map((entry) => entry.destination_receipt),
    appliedSeq: realDestReceipt?.applied_seq,
    originSeq: realDestReceipt?.origin_seq,
    peerKey: peerB?.public_key === readJson(path.join(nodeB, "federation", "node.key")).public_key,
    nodeB: nodeBState.node_id === initB.node_id,
    relayReceiptCount: outboundAfterTwo.relay_receipts.length,
    destReceiptCount: outboundAfterTwo.destination_receipts.length,
  };
  const realReceiptOk = mesh.isRelayReceipt(realRelayReceipt) && !mesh.isDestinationReceipt(realRelayReceipt)
    && relayCheck.ok && realRelayReceipt.kind === "relay"
    && mesh.isDestinationReceipt(realDestReceipt) && realDestReceipt.kind === "destination"
    && destCheck.ok && realDestReceipt.applied_seq === realDestReceipt.origin_seq
    && outboundAfterTwo.sent.every((entry) => Boolean(entry.destination_receipt) && entry.destination_receipt.kind === "destination")
    && peerB?.public_key === readJson(path.join(nodeB, "federation", "node.key")).public_key
    && nodeBState.node_id === initB.node_id;
  check(
    "relay receipts (acceptance only) and destination receipts (durable apply) are distinct and signed",
    realReceiptOk,
  );
  if (!realReceiptOk) console.log("DEBUG real receipts", realReceiptParts);
  // Durable cursor across daemon restart.
  await stopChild(daemonB.child);
  const daemonB2 = await startDaemon(nodeB);
  await waitConnected(nodeB);
  const localEvent3 = storeA.append({ type: "message.stored", actor: "usb-mesh:test", entity_id: "local-3", scope: {}, payload: { message_id: "local-3", text: "after restart" } });
  await waitFor(() => readReplica().some((event) => event.id === localEvent3.id), 25_000, "event after B restart");
  await waitFor(() => {
    const out = readJson(path.join(nodeA, "federation", "replication", "outbound.json"));
    return out.destination_receipts?.length >= 3 ? out : null;
  }, 20_000, "third destination receipt");
  const originFile3 = fs.readdirSync(path.join(nodeB, "federation", "replication", "origins"))[0];
  const originAfterRestart = readJson(path.join(nodeB, "federation", "replication", "origins", originFile3));
  const replicaAfterRestart = readReplica();
  check(
    "receiver cursor survives a daemon restart; next batch continues the chain; no duplicate application",
    originAfterRestart.last_seq === 3 && originAfterRestart.pending_events.length === 0
      && replicaAfterRestart.length === 3 && new Set(replicaAfterRestart.map((event) => event.id)).size === 3,
  );

  // Local-first while relay is down + relay store-and-forward for offline peer.
  await stopChild(daemonB2.child);
  await stopChild(relay.child);
  const localEvent4 = storeA.append({ type: "message.stored", actor: "usb-mesh:test", entity_id: "local-4", scope: {}, payload: { message_id: "local-4", text: "local-first while partitioned" } });
  const localFirstOk = (() => {
    const state = storeA.state();
    return state.messages && Object.values(state.messages).some((message) => message.message_id === "local-4")
      || JSON.stringify(state).includes("local-4");
  })();
  await waitFor(() => {
    const out = readJson(path.join(nodeA, "federation", "replication", "outbound.json"));
    return out.queued.some((entry) => entry.batch.events.some((item) => item.event_id === localEvent4.id)) ? out : null;
  }, 20_000, "outbound batch queued while relay is down");
  const relayRestarted = await startRelay({ stateDir: relay.stateDir, port: relay.port });
  await waitConnected(nodeA, 25_000);
  await waitFor(() => {
    const state = readJson(path.join(relayRestarted.stateDir, "relay.json"));
    return state.queue?.some((entry) => entry.recipient_node_id === initB.node_id && entry.origin_node_id === initA.node_id) ? state : null;
  }, 25_000, "relay store-and-forward queue entry for offline B");
  const relayQueueCapture = readJson(path.join(relayRestarted.stateDir, "relay.json")).queue
    .find((entry) => entry.recipient_node_id === initB.node_id);
  const daemonB3 = await startDaemon(nodeB);
  await waitConnected(nodeB, 25_000);
  await waitFor(() => readReplica().some((event) => event.id === localEvent4.id), 25_000, "queued event delivered on B reconnect");
  await waitFor(() => {
    const out = readJson(path.join(nodeA, "federation", "replication", "outbound.json"));
    return out.destination_receipts?.length >= 4 ? out : null;
  }, 20_000, "fourth destination receipt");
  const relayQueueAfter = readJson(path.join(relayRestarted.stateDir, "relay.json")).queue
    .filter((entry) => entry.recipient_node_id === initB.node_id);
  check(
    "local-first: local events keep appending while the relay is down; outbound is capped/queued and resumes on reconnect",
    localFirstOk && relayQueueCapture?.batch?.origin_node_id === initA.node_id
      && relayQueueCapture.batch.events.some((item) => item.event_id === localEvent4.id)
      && relayQueueAfter.length === 0 && readReplica().some((event) => event.id === localEvent4.id),
  );

  // Forged destination receipt over the real relay must be refused by the origin.
  const forgedIdentity = mesh.generateNodeIdentity();
  const legitDest = readJson(path.join(nodeA, "federation", "replication", "outbound.json")).destination_receipts[0];
  const forgedOverRelay = JSON.parse(JSON.stringify(legitDest));
  forgedOverRelay.applied_seq = 99;
  forgedOverRelay.signature = {
    alg: "Ed25519",
    key_id: forgedIdentity.key_id,
    value: "A".repeat(86),
  };
  const rogueNodeB = mesh.FederationNode.open({ stateRoot: nodeB, tls: { ca: fs.readFileSync(certPath) } });
  await rogueNodeB.connect();
  rogueNodeB.sendFrame({
    type: "federation.receipt",
    protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
    target_node_id: initA.node_id,
    receipt: forgedOverRelay,
  });
  await waitFor(() => {
    const file = path.join(nodeA, "federation", "replication", "refusals.json");
    if (!fs.existsSync(file)) return null;
    const refusals = readJson(file).refusals ?? [];
    return refusals.some((entry) => entry.code === "federation_receipt_invalid" ? true : false);
  }, 15_000, "forged receipt refusal on origin");
  await rogueNodeB.disconnect();
  check(
    "a forged destination receipt sent through the real relay is refused by the origin (federation_receipt_invalid)",
    true,
  );

  // Unauthorized recipient: C is not paired with A, so the relay must not route.
  const rogueA = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: fs.readFileSync(certPath) } });
  const rogueClient = await rogueA.connect();
  const cId = status(nodeC).node_id;
  const unauthorizedBatch = mesh.createFederationBatch({
    identity: mesh.loadNodeIdentity(nodeA),
    workspaceId: WORKSPACE,
    originSeq: 500,
    prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
    recipients: [cId],
    events: [{ event_id: eventFor("unauth", "unauthorized").id, event: eventFor("unauth", "unauthorized") }],
  });
  const errorPromise = rogueClient.waitFor((message) => message.type === "relay.error", 10_000, "unauthorized recipient refusal");
  rogueA.sendFrame({ type: "batch", protocol_version: mesh.FEDERATION_PROTOCOL_VERSION, batch: unauthorizedBatch });
  const errorFrame = await errorPromise;
  await rogueA.disconnect();
  const unauthQueueHasC = readJson(path.join(relayRestarted.stateDir, "relay.json")).queue.some((entry) => entry.recipient_node_id === cId);
  const unauthRefused = errorFrame.type === "relay.error" && ["relay.not_paired", "relay_not_paired"].includes(errorFrame.code);
  check(
    "an unpaired recipient is refused by the relay (no unauthorized subscription/store)",
    unauthRefused && !unauthQueueHasC,
  );

  // Revoked node receives no new content (relay drop + local membership).
  await stopChild(daemonB3.child);
  const localEvent5 = storeA.append({ type: "message.stored", actor: "usb-mesh:test", entity_id: "local-5", scope: {}, payload: { message_id: "local-5", text: "queued before revoke" } });
  await waitFor(() => {
    const state = readJson(path.join(relayRestarted.stateDir, "relay.json"));
    return state.queue?.some((entry) => entry.recipient_node_id === initB.node_id
      && entry.batch.events.some((item) => item.event_id === localEvent5.id)) ? state : null;
  }, 20_000, "queued batch before revocation");
  const revoked = runCli([
    "federation", "revoke", "--root", nodeA, "--node", initB.node_id, "--reason", "7.2 test revocation", "--tls-ca", certPath, "--json",
  ]);
  const revokedBody = revoked.status === 0 ? JSON.parse(revoked.stdout) : null;
  await waitFor(() => status(nodeA)?.revocations?.some((entry) => entry.node_id === initB.node_id), 15_000, "local revocation");
  const relayAfterRevoke = readJson(path.join(relayRestarted.stateDir, "relay.json"));
  const queueAfterRevoke = relayAfterRevoke.queue.filter((entry) => entry.recipient_node_id === initB.node_id);
  const outboundBeforeRevoke = readJson(path.join(nodeA, "federation", "replication", "outbound.json")).next_seq;
  await sleep(400);
  storeA.append({ type: "message.stored", actor: "usb-mesh:test", entity_id: "local-6", scope: {}, payload: { message_id: "local-6", text: "after revoke" } });
  await sleep(1_200);
  const outboundAfterRevoke = readJson(path.join(nodeA, "federation", "replication", "outbound.json")).next_seq;
  const revokedHealth = runCli(["federation", "health", "--root", nodeB, "--tls-ca", certPath, "--json"]);
  const revokedParts = {
    status: revoked.status,
    broadcast: revokedBody?.broadcast,
    refused: revokedBody?.refusal_code,
    relayRevoked: relayAfterRevoke.revoked_nodes.includes(initB.node_id),
    queuedForB: queueAfterRevoke.length,
    before: outboundBeforeRevoke,
    after: outboundAfterRevoke,
    healthStatus: revokedHealth.status,
    healthOut: `${revokedHealth.stderr}${revokedHealth.stdout}`.slice(0, 300),
  };
  check(
    "a revoked node receives no new content: relay drops its queued batches, no new outbound batch is created, reconnect is refused",
    revoked.status === 0 && revokedBody?.broadcast === "sent"
      && relayAfterRevoke.revoked_nodes.includes(initB.node_id)
      && queueAfterRevoke.length === 0
      && outboundAfterRevoke === outboundBeforeRevoke
      && revokedHealth.status !== 0 && /federation_revoked/.test(`${revokedHealth.stderr}${revokedHealth.stdout}`),
  );
  if (!(revoked.status === 0 && revokedBody?.broadcast === "sent" && relayAfterRevoke.revoked_nodes.includes(initB.node_id)
    && queueAfterRevoke.length === 0 && outboundAfterRevoke === outboundBeforeRevoke && revokedHealth.status !== 0
    && /federation_revoked/.test(`${revokedHealth.stderr}${revokedHealth.stdout}`))) {
    console.log("DEBUG revoked", revokedParts);
  }
  storeA.close();

  // Real-relay E2E metadata proof: pair A-C, stop C, send an encrypted-content
  // batch from a second A session, and inspect the relay's durable queue.
  const pairedAC = await pairNodes(nodeA, nodeC);
  await waitFor(() => status(nodeC)?.peers?.some((peer) => peer.node_id === initA.node_id), 20_000, "A-C paired");
  // Find C's daemon child (third daemon started) and stop it so the batch queues.
  const cDaemon = artifacts.daemons.find((entry) => entry.root === nodeC);
  await stopChild(cDaemon.child);
  await waitFor(() => status(nodeC)?.runtime?.connected !== true, 5_000, "C daemon disconnected");
  await sleep(400);
  const agentIdA = mesh.loadIdentity(nodeA);
  const agentIdC = mesh.loadIdentity(nodeC);
  const relayE2eSender = new mesh.E2eKeyStore(nodeA);
  const relayE2eReceiver = new mesh.E2eKeyStore(nodeC);
  const e2eKeyA = relayE2eSender.active(agentIdA.agent_id);
  const e2eKeyC = relayE2eReceiver.loadOrCreate(agentIdC.agent_id).keys[0];
  const relayTrust = new mesh.E2eTrustStore(nodeA);
  relayTrust.pin(mesh.createE2eKeyRecord({ identity: agentIdA, entry: e2eKeyA, generation: 1 }));
  const relayEnvelope = mesh.encryptE2eMessage({
    mode: "DIRECT", workspace_id: WORKSPACE, message_id: "msg_relay_capture_1",
    sender: { agent_id: agentIdA.agent_id, entry: e2eKeyA },
    recipients: [{ agent_id: agentIdC.agent_id, entry: e2eKeyC }],
    plaintext: SECRET,
  });
  const captureEvent = eventFor("relay-capture", "placeholder");
  const captureBatch = mesh.createFederationBatch({
    identity: mesh.loadNodeIdentity(nodeA), workspaceId: WORKSPACE,
    originSeq: 10000,
    prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
    recipients: [pairedAC.bId],
    events: [{ event_id: captureEvent.id, event: captureEvent, content: relayEnvelope }],
  });
  const captureSender = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: fs.readFileSync(certPath) } });
  await captureSender.connect();
  captureSender.sendFrame({ type: "batch", protocol_version: mesh.FEDERATION_PROTOCOL_VERSION, batch: captureBatch });
  const captured = await waitFor(() => {
    const state = readJson(path.join(relayRestarted.stateDir, "relay.json"));
    return state.queue?.find((entry) => entry.batch?.batch_id === captureBatch.batch_id) ?? null;
  }, 20_000, "encrypted batch in relay queue");
  await captureSender.disconnect();
  const capturedText = JSON.stringify(captured);
  let e2eDecryptOk = false;
  try {
    const envelope = captured.batch.events[0].content;
    const trustC = new mesh.E2eTrustStore(nodeC);
    trustC.pin(mesh.createE2eKeyRecord({ identity: agentIdA, entry: e2eKeyA, generation: 1 }));
    const decrypted = mesh.decryptE2eMessage({ envelope, recipient: { agent_id: agentIdC.agent_id, entry: e2eKeyC }, trust: trustC, workspace_id: WORKSPACE });
    e2eDecryptOk = decrypted.plaintext.toString("utf8") === SECRET;
  } catch {
    e2eDecryptOk = false;
  }
  check(
    "real relay durable queue capture contains no DIRECT plaintext; the intended recipient decrypts the captured envelope",
    !capturedText.includes(SECRET) && captured.batch.events[0].content?.schema === "usb-mesh-federation-e2e/v1"
      && captured.batch.signature?.alg === "Ed25519" && e2eDecryptOk,
  );

  const combinedLogs = artifacts.children.map((child) => child.stdoutText).join("\n");
  check(
    "logs and status never contain private keys or E2E plaintext",
    !combinedLogs.includes("PRIVATE KEY")
      && !JSON.stringify(status(nodeA)).includes("PRIVATE KEY")
      && !combinedLogs.includes(SECRET),
  );
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    failures.push("suite crashed");
  })
  .finally(async () => {
    for (const daemon of artifacts.daemons) {
      if (daemon.child.exitCode === null) {
        daemon.child.kill("SIGTERM");
      }
    }
    for (const relay of artifacts.relays) {
      if (relay.child.exitCode === null) relay.child.kill("SIGTERM");
    }
    for (const child of artifacts.children) {
      if (child.exitCode === null) child.kill("SIGKILL");
    }
    await sleep(300);
    console.log("");
    console.log("USB Agent Mesh — phase 7.2 federation (replicated events + E2E DIRECT)");
    console.log(`  checks   ${checkCount}`);
    console.log(`  failed   ${failures.length}`);
    if (failures.length > 0) console.log(`  failed checks: ${failures.join("; ")}`);
    console.log("  note     real relay + real node daemons on loopback (same host, NOT physical multi-machine).");
    console.log("           per-origin ordering only; at-least-once delivery; no global order / exactly-once claim.");
    console.log("           7.3 (distributed locks/tasks) is implemented in its own suite; 7.4 hardening in progress.");
    process.exitCode = failures.length === 0 ? 0 : 1;
  });
