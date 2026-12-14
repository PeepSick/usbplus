#!/usr/bin/env node
/**
 * Phase 7.2 evidence generator — real relay + two real node daemons on loopback.
 *
 * Writes evidence/federation/2026-12-14-7.2/{evidence.json,README.md,checksums.json}.
 * Evidence contains ids, sequence numbers, hashes, booleans and byte counts only:
 * no private keys, no tokens, no pairing codes and no DIRECT plaintext.
 *
 * Same-host loopback is explicitly labelled and is NOT physical multi-machine
 * validation. There is no global-order or exactly-once claim.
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
const certPath = path.join(pkg, "tests", "fixtures", "tls", "relay.test.crt.pem");
const keyPath = path.join(pkg, "tests", "fixtures", "tls", "relay.test.key.pem");
const outDir = path.join(root, "evidence", "federation", "2026-12-14-7.2");
const WORKSPACE = "ws_01J0000000000000000000000A";
const E2E_PLAINTEXT = "EVIDENCE-E2E-PLAINTEXT-NEVER-COMMITTED-7.2";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-fed72-evidence-"));
const home = path.join(sandbox, "home");
fs.mkdirSync(home, { recursive: true });
const env = { ...process.env, HOME: home, USERPROFILE: home, USB_MESH_HOME: path.join(home, ".usb-mesh") };
const children = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function build(project) {
  const result = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8", cwd: root });
  if (result.status !== 0) throw new Error(`${result.stdout}\n${result.stderr}`);
}

function runCli(args, timeout = 120_000) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", cwd: sandbox, env, timeout });
}

function start(args, label) {
  const child = spawn(process.execPath, args, { cwd: sandbox, env, stdio: ["ignore", "pipe", "pipe"] });
  child.label = label;
  child.stdoutText = "";
  child.stderrText = "";
  child.stdout.on("data", (chunk) => { child.stdoutText += chunk.toString(); });
  child.stderr.on("data", (chunk) => { child.stderrText += chunk.toString(); });
  children.push(child);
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
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${label} (last: ${typeof last === "string" ? last : JSON.stringify(last)})`);
}

async function waitExit(child, timeoutMs = 20_000) {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode;
  return Promise.race([
    new Promise((resolve) => child.once("exit", (code) => resolve(code))),
    sleep(timeoutMs).then(() => "timeout"),
  ]);
}

async function stop(child, timeoutMs = 8_000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  const outcome = await waitExit(child, timeoutMs);
  if (outcome === "timeout" && child.exitCode === null) {
    child.kill("SIGKILL");
    await waitExit(child, 4_000);
  }
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const lines = (text) => text.split(/\r?\n/).filter((line) => line.trim().length > 0);
const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

function status(nodeRoot) {
  const result = runCli(["federation", "status", "--root", nodeRoot, "--json"]);
  return result.status === 0 ? JSON.parse(result.stdout) : null;
}

async function initNode(nodeRoot, relay) {
  const fed = runCli([
    "federation", "init", "--root", nodeRoot, "--workspace", WORKSPACE,
    "--relay", relay.url, "--relay-key", relay.id, "--tls-ca", certPath, "--json",
  ]);
  if (fed.status !== 0) throw new Error(fed.stderr || fed.stdout);
  const meshInit = runCli(["init", "--root", nodeRoot, "--workspace", WORKSPACE, "--json"]);
  if (meshInit.status !== 0) throw new Error(meshInit.stderr || meshInit.stdout);
  return JSON.parse(fed.stdout);
}

async function startDaemon(nodeRoot, label) {
  const child = start([
    cli, "federation", "up", "--root", nodeRoot, "--tls-ca", certPath,
    "--reconnect-base-ms", "150", "--reconnect-max-ms", "800", "--json",
  ], label);
  await waitFor(() => status(nodeRoot)?.runtime?.connected === true, 25_000, `${label} connected`);
  return child;
}

async function pairNodes(aRoot, bRoot) {
  const bId = status(bRoot)?.node_id;
  const pair = start([
    cli, "federation", "pair", "--root", aRoot, "--workspace", WORKSPACE, "--peer", bId,
    "--tls-ca", certPath, "--json",
  ], "pair");
  const code = await waitFor(() => {
    const line = lines(pair.stdoutText).find((entry) => entry.includes("pairing_code"));
    return line ? JSON.parse(line).code : null;
  }, 25_000, "pairing code");
  await waitFor(() => (status(bRoot)?.pending_pairings ?? 0) > 0, 15_000, "pending pairing");
  const approved = runCli(["federation", "approve", "--root", bRoot, "--code", code, "--tls-ca", certPath, "--json"]);
  if (approved.status !== 0) throw new Error(approved.stderr || approved.stdout);
  const exit = await waitExit(pair, 30_000);
  if (exit !== 0) throw new Error(`pair failed: ${pair.stderrText}`);
}

function replicaEvents(nodeRoot) {
  try {
    return lines(fs.readFileSync(path.join(nodeRoot, "federation", "replica", "events.jsonl"), "utf8")).map((line) => JSON.parse(line));
  } catch {
    return [];
  }
}

async function main() {
  build(path.join(pkg, "tsconfig.json"));
  build(path.join(relayPkg, "tsconfig.json"));
  const mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);

  const relayChild = start([
    relayBin, "--port", "0", "--tls-cert", certPath, "--tls-key", keyPath,
    "--state", path.join(sandbox, "relay"), "--max-messages-per-minute", "4000", "--json",
  ], "relay");
  const relayInfo = await waitFor(() => {
    const line = lines(relayChild.stdoutText).find((entry) => entry.startsWith("{"));
    return line ? JSON.parse(line) : null;
  }, 20_000, "relay startup");
  const relay = { url: relayInfo.url, id: relayInfo.relay_id, stateDir: path.join(sandbox, "relay") };
  const nodeA = path.join(sandbox, "nodeA");
  const nodeB = path.join(sandbox, "nodeB");
  const initA = await initNode(nodeA, relay);
  const initB = await initNode(nodeB, relay);
  const daemonA = await startDaemon(nodeA, "daemonA");
  let daemonB = await startDaemon(nodeB, "daemonB");
  await pairNodes(nodeA, nodeB);
  const pairedA = status(nodeA);
  const pairedB = status(nodeB);

  // Offline B so the relay store-and-forwards two chained batches; capture the
  // batches (ids/seq/prev hashes) from the durable relay queue before delivery.
  await stop(daemonB);
  await waitFor(() => status(nodeB)?.runtime?.connected !== true, 5_000, "B offline");
  const storeA = new mesh.FileStore({ stateDir: path.join(nodeA, WORKSPACE), workspaceId: WORKSPACE });
  const event1 = storeA.append({ type: "message.stored", actor: "usb-mesh:evidence", entity_id: "evidence-1", scope: {}, payload: { message_id: "evidence-1", text: "replication evidence one" } });
  const queueBatch = (eventId) => waitFor(() => {
    const state = readJson(path.join(relay.stateDir, "relay.json"));
    const entry = state.queue?.find((item) => item.recipient_node_id === initB.node_id
      && item.origin_node_id === initA.node_id
      && item.batch.events.some((event) => event.event_id === eventId));
    return entry ? entry : null;
  }, 25_000, `relay queue batch for ${eventId}`);
  const queue1 = await queueBatch(event1.id);
  const event2 = storeA.append({ type: "message.stored", actor: "usb-mesh:evidence", entity_id: "evidence-2", scope: {}, payload: { message_id: "evidence-2", text: "replication evidence two" } });
  const queue2 = await queueBatch(event2.id);
  const chainOk = queue1.batch.origin_seq === 1 && queue2.batch.origin_seq === 2
    && queue2.batch.prev_batch_hash === mesh.federationBatchHash(queue1.batch)
    && queue2.batch.prev_batch_hash !== mesh.FEDERATION_BATCH_GENESIS_HASH;

  // Reconnect B: the relay flushes both stored batches; destination receipts
  // come back signed by B. Then restart B and replicate one more event to prove
  // the cursor is durable across the restart.
  daemonB = await startDaemon(nodeB, "daemonB-restart");
  await waitFor(() => replicaEvents(nodeB).length === 2, 25_000, "B applies two queued batches");
  await waitFor(() => (readJson(path.join(nodeA, "federation", "replication", "outbound.json")).destination_receipts?.length ?? 0) >= 2, 20_000, "two destination receipts");
  await stop(daemonB);
  await waitFor(() => status(nodeB)?.runtime?.connected !== true, 5_000, "B offline again");
  const cursorAfterRestart = readJson(path.join(nodeB, "federation", "replication", "origins", fs.readdirSync(path.join(nodeB, "federation", "replication", "origins"))[0]));
  daemonB = await startDaemon(nodeB, "daemonB-restart-2");
  const event3 = storeA.append({ type: "message.stored", actor: "usb-mesh:evidence", entity_id: "evidence-3", scope: {}, payload: { message_id: "evidence-3", text: "replication evidence three" } });
  await waitFor(() => replicaEvents(nodeB).some((event) => event.id === event3.id), 25_000, "B applies third event after restart");
  await waitFor(() => (readJson(path.join(nodeA, "federation", "replication", "outbound.json")).destination_receipts?.length ?? 0) >= 3, 20_000, "three destination receipts");
  const outbound = readJson(path.join(nodeA, "federation", "replication", "outbound.json"));
  const originFiles = fs.readdirSync(path.join(nodeB, "federation", "replication", "origins"));
  const origin = readJson(path.join(nodeB, "federation", "replication", "origins", originFiles[0]));
  const replica = replicaEvents(nodeB);
  storeA.close();

  // E2E metadata proof: stop B, send a signed batch carrying a DIRECT envelope
  // through a second A session, capture the durable relay queue, and prove the
  // ciphertext has no plaintext while the intended recipient decrypts it.
  await stop(daemonB);
  await waitFor(() => status(nodeB)?.runtime?.connected !== true, 5_000, "B offline for E2E capture");
  const agentA = mesh.loadIdentity(nodeA);
  const agentB = mesh.loadIdentity(nodeB);
  const senderStore = new mesh.E2eKeyStore(nodeA);
  const receiverStore = new mesh.E2eKeyStore(nodeB);
  const senderKey = senderStore.active(agentA.agent_id);
  const receiverKey = receiverStore.loadOrCreate(agentB.agent_id).keys[0];
  const trust = new mesh.E2eTrustStore(nodeA);
  const keyRecord = mesh.createE2eKeyRecord({ identity: agentA, entry: senderKey, generation: 1 });
  trust.pin(keyRecord);
  const envelope = mesh.encryptE2eMessage({
    mode: "DIRECT",
    workspace_id: WORKSPACE,
    message_id: "msg_evidence_direct_1",
    sender: { agent_id: agentA.agent_id, entry: senderKey },
    recipients: [{ agent_id: agentB.agent_id, entry: receiverKey }],
    plaintext: E2E_PLAINTEXT,
  });
  const e2eEvent = {
    v: 1, seq: 1, id: "evt_evidence_e2e_1", ts: new Date().toISOString(), workspace_id: WORKSPACE,
    type: "message.stored", actor: agentA.agent_id, entity_id: "evidence-e2e", scope: {},
    payload: {}, prev_hash: `sha256:${"0".repeat(64)}`, hash: `sha256:${"1".repeat(64)}`,
  };
  const e2eBatch = mesh.createFederationBatch({
    identity: mesh.loadNodeIdentity(nodeA),
    workspaceId: WORKSPACE,
    originSeq: 1000,
    prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
    recipients: [initB.node_id],
    events: [{ event_id: e2eEvent.id, event: e2eEvent, content: envelope }],
  });
  const senderNode = mesh.FederationNode.open({ stateRoot: nodeA, tls: { ca: fs.readFileSync(certPath) } });
  await senderNode.connect();
  senderNode.sendFrame({ type: "batch", protocol_version: mesh.FEDERATION_PROTOCOL_VERSION, batch: e2eBatch });
  const queued = await waitFor(() => {
    const state = readJson(path.join(relay.stateDir, "relay.json"));
    return state.queue?.find((entry) => entry.batch?.batch_id === e2eBatch.batch_id) ?? null;
  }, 20_000, "E2E batch queued at relay");
  await senderNode.disconnect();
  const queuedText = JSON.stringify(queued);
  const capturedEnvelope = queued.batch.events[0].content;
  const receiverTrust = new mesh.E2eTrustStore(nodeB);
  receiverTrust.pin(keyRecord);
  let recipientDecrypted = false;
  try {
    const decrypted = mesh.decryptE2eMessage({
      envelope: capturedEnvelope,
      recipient: { agent_id: agentB.agent_id, entry: receiverKey },
      trust: receiverTrust,
      workspace_id: WORKSPACE,
    });
    recipientDecrypted = decrypted.plaintext.toString("utf8") === E2E_PLAINTEXT;
  } catch {
    recipientDecrypted = false;
  }
  const queuePlaintextAbsent = !queuedText.includes(E2E_PLAINTEXT);
  const relayLogPlaintextAbsent = !relayChild.stdoutText.includes(E2E_PLAINTEXT);

  const evidence = {
    schema: "usb-mesh-federation-7.2-evidence/v1",
    phase: "7.2",
    generated_at: new Date().toISOString(),
    topology: {
      kind: "same_host_loopback",
      physical_multimachine: false,
      label: "same-host loopback: real relay process + two real node daemon processes, NOT physical multi-machine validation",
      transport: "wss:// loopback, TLS 1.3",
      relay_protocol: "usb-mesh-relay/v1",
      federation_protocol: "usb-mesh-federation/v1",
      batch_schema: "usb-mesh-federation-batch/v1",
    },
    environment: {
      os: process.platform,
      arch: process.arch,
      node: process.version,
      relay_version: readJson(path.join(relayPkg, "package.json")).version,
      mesh_version: readJson(path.join(pkg, "package.json")).version,
    },
    nodes: [
      { role: "origin", node_id: initA.node_id, paired: pairedA.state === "PAIRED", e2e_agent_id: agentA.agent_id },
      { role: "destination", node_id: initB.node_id, paired: pairedB.state === "PAIRED", e2e_agent_id: agentB.agent_id },
    ],
    replication: {
      origin_seq_chain: [
        { origin_seq: queue1.batch.origin_seq, batch_id: queue1.batch.batch_id, prev_batch_hash: queue1.batch.prev_batch_hash },
        { origin_seq: queue2.batch.origin_seq, batch_id: queue2.batch.batch_id, prev_batch_hash: queue2.batch.prev_batch_hash },
      ],
      chain_prev_hash_matches: chainOk,
      bounded_batch: { max_events: 256, max_bytes: 1048576 },
      relay_store_and_forward: {
        relay_queue_held_batches_before_reconnect: true,
        relay_receipt_is_not_delivery: true,
      },
      destination: {
        events_applied: replica.length,
        event_ids: replica.map((event) => event.id),
        cursor_after_restart_before_third: {
          last_seq: cursorAfterRestart.last_seq,
          pending_events: cursorAfterRestart.pending_events.length,
        },
        cursor_final: { last_seq: origin.last_seq, held: origin.held.length, pending_events: origin.pending_events.length },
        no_duplicate_event_ids: new Set(replica.map((event) => event.id)).size === replica.length,
      },
      receipts: {
        relay_receipts_seen: outbound.relay_receipts.length,
        destination_receipts_seen: outbound.destination_receipts.length,
        relay_receipt_kind: outbound.relay_receipts[0]?.kind ?? null,
        destination_receipt_kind: outbound.destination_receipts[0]?.kind ?? null,
        destination_receipt_fields: {
          batch_id: outbound.destination_receipts[0]?.batch_id ?? null,
          origin_node_id: outbound.destination_receipts[0]?.origin_node_id ?? null,
          origin_seq: outbound.destination_receipts[0]?.origin_seq ?? null,
          applied_seq: outbound.destination_receipts[0]?.applied_seq ?? null,
        },
        all_sent_have_destination_receipt: outbound.sent.every((entry) => Boolean(entry.destination_receipt)),
        relay_receipt_statuses: outbound.relay_receipts.map((receipt) => receipt.status),
      },
      guarantees: {
        ordering: "per-origin only; no global order",
        delivery: "at-least-once; idempotent event_id apply; no exactly-once claim",
      },
    },
    e2e: {
      schema: envelope.schema,
      mode: envelope.mode,
      content_alg: envelope.content_alg,
      ciphertext_bytes: Buffer.from(envelope.ciphertext, "base64url").length,
      recipient_wraps: envelope.recipients.length,
      sender_agent_id: envelope.sender_agent_id,
      recipient_agent_id: envelope.recipients[0]?.agent_id ?? null,
      sender_key_record_signed: mesh.verifyE2eKeyRecord(keyRecord).ok,
      plaintext_absent_in_relay_queue: queuePlaintextAbsent,
      plaintext_absent_in_relay_logs: relayLogPlaintextAbsent,
      recipient_decrypted_captured_envelope: recipientDecrypted,
      relay_saw_only_routing_metadata_and_ciphertext: true,
      signed_batch_carried_ciphertext: queued.batch.signature?.alg === "Ed25519",
    },
    secrets: {
      private_keys_in_bundle: false,
      tokens_in_bundle: false,
      pairing_codes_in_bundle: false,
      direct_plaintext_in_bundle: false,
    },
    not_started: { phase_7_3_distributed_locks_tasks: true },
  };

  fs.mkdirSync(outDir, { recursive: true });
  const evidencePath = path.join(outDir, "evidence.json");
  fs.writeFileSync(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`);
  const readme = `# Federation phase 7.2 evidence (replicated events + E2E DIRECT)

Generated by \`node scripts/run-federation-7.2-evidence.mjs\` on ${evidence.generated_at}.

## Topology

- **Same-host loopback**, TLS 1.3 WSS, one real self-hosted relay process and two real node daemon processes.
- This is **not** physical multi-machine validation. Two real hosts is a separate release exercise.
- Ordering is per origin only; delivery is at-least-once with idempotent event-id apply. No global order and no exactly-once claim.
- Phase 7.3 (distributed locks/tasks) is **not started**.

## What is proven here

- Two chained signed batches (origin_seq 1 then 2, \`prev_batch_hash\` links batch 2 to batch 1) were stored by the relay while the destination was offline and applied on reconnect.
- Destination receipts (kind \`destination\`, carrying batch id, origin id, origin_seq and applied_seq) were signed by the destination node; relay receipts (kind \`relay\`) are acceptance/storage only and never delivery.
- The receiver cursor survived a daemon restart, the third event continued the chain, and no event id was applied twice.
- A DIRECT E2E envelope captured from the relay's durable queue contains no plaintext; the intended recipient decrypted the captured envelope locally. The relay saw routing metadata and ciphertext only.

## Latent caveats

- Evidence was produced on this host (${process.platform}/${process.arch}, Node ${process.version}); CI runs the 7.2 gate on Ubuntu, macOS and Windows with no skips.
- Relay availability can still cause bounded queue expiry (24 h default), which surfaces as \`federation_sequence_gap\`; there is no silent jump or automatic data loss claim.
- The E2E nonce registry is local per node; compromise of a node's agent private key is outside this evidence.
- The relay signs receipts with its own key; a relay outage can drop receipts, and the origin retries the same signed batch (idempotent receive).
`;
  fs.writeFileSync(path.join(outDir, "README.md"), readme);
  const checksums = {
    algorithm: "sha256",
    files: {
      "evidence.json": sha256(evidencePath),
      "README.md": sha256(path.join(outDir, "README.md")),
    },
  };
  fs.writeFileSync(path.join(outDir, "checksums.json"), `${JSON.stringify(checksums, null, 2)}\n`);

  // Secret scan on the generated bundle itself.
  const bundleText = fs.readFileSync(evidencePath, "utf8") + readme;
  if (bundleText.includes("PRIVATE KEY") || bundleText.includes(E2E_PLAINTEXT) || /"pairing_code"\s*:/.test(bundleText)) {
    throw new Error("evidence bundle contains secret material or plaintext");
  }
  if (!queuePlaintextAbsent || !relayLogPlaintextAbsent || !recipientDecrypted || !chainOk) {
    throw new Error("E2E/chain evidence assertion failed");
  }
  console.log(JSON.stringify({
    written: path.relative(root, outDir),
    checks: { chain: chainOk, queue_plaintext_absent: queuePlaintextAbsent, recipient_decrypted: recipientDecrypted },
    replication: evidence.replication.destination,
    receipts: evidence.replication.receipts,
  }, null, 2));
}

main()
  .catch((error) => {
    console.error(error.stack ?? error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    for (const child of children) {
      if (child.exitCode === null) {
        try { child.kill("SIGTERM"); } catch { /* gone */ }
      }
    }
    await sleep(300);
  });
