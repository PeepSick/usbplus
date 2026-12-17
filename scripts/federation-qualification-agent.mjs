#!/usr/bin/env node
/**
 * Phase 7.4 multi-machine qualification worker (non-secret).
 *
 * One long-lived worker per node state root. The controller drives it with
 * newline-delimited JSON on stdin. Responses/events are prefixed with `@@` so
 * library noise cannot be mistaken for protocol output. It never prints private
 * keys, E2E private material, pairing codes except in the explicit pair event
 * consumed by the controller, or raw payloads unless asked for a non-secret
 * observation.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const mesh = await import(pathToFileURL(path.join(root, "packages", "mesh", "dist", "index.js")).href);

const argv = process.argv.slice(2);
function arg(name, fallback) {
  const index = argv.indexOf(`--${name}`);
  return index >= 0 && argv[index + 1] !== undefined ? argv[index + 1] : fallback;
}
const stateRoot = path.resolve(arg("root", ""));
const workspaceId = arg("workspace", "");
const tlsCaPath = arg("tls-ca", "");
if (!stateRoot || !workspaceId || !tlsCaPath) {
  process.stderr.write("usage: federation-qualification-agent.mjs --root DIR --workspace ws_... --tls-ca FILE\n");
  process.exit(2);
}
const ca = fs.readFileSync(tlsCaPath, "utf8");

function emit(kind, payload) {
  process.stdout.write(`@@${JSON.stringify({ kind, ...payload })}\n`);
}
function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}
function readText(file) {
  try { return fs.readFileSync(file, "utf8"); } catch { return ""; }
}
function readReplicaEvents() {
  const file = path.join(stateRoot, "federation", "replica", "events.jsonl");
  return readText(file).split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
}
function safeNodeIdentity() {
  const identity = mesh.loadNodeIdentity(stateRoot);
  return identity === null ? null : {
    node_id: identity.node_id,
    key_id: identity.key_id,
    public_key: identity.public_key,
    fingerprint: identity.fingerprint,
    key_generation: identity.key_generation,
    genesis_public_key: identity.genesis_public_key,
    rotation_chain: identity.rotation_chain,
  };
}
let node;
try {
  node = mesh.FederationNode.open({
    stateRoot,
    tls: { ca },
    log: () => undefined,
  });
} catch (error) {
  process.stderr.write(`agent open failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}

let coordination = null;
let replication = null;
let e2eReceiver = null;
let localStore = null;
let captured = [];
let capturedFile = path.join(stateRoot, "qualification-e2e-captured.json");

function operator() {
  const identity = mesh.loadOperatorIdentity(stateRoot);
  if (!identity) throw new Error("operator identity is missing");
  return identity;
}
function operatorAuthorized(publicKey) {
  const state = node.store.load();
  if (node.operator?.public_key === publicKey) return true;
  return state !== null && state.operator_keys.some((entry) => entry.public_key === publicKey && entry.workspace_id === workspaceId);
}
function status() {
  const body = node.status();
  const agentIdentity = mesh.loadIdentity(stateRoot);
  return {
    ...body,
    connected: node.connected,
    agent: { agent_id: agentIdentity.agent_id, key_id: agentIdentity.key_id, public_key: agentIdentity.public_key },
    node_public_key: node.identity.public_key,
  };
}
function writeCapture() {
  try {
    fs.writeFileSync(capturedFile, `${JSON.stringify(captured, null, 2)}\n`);
  } catch { /* best effort */ }
}
function buildDesignation(options = {}) {
  const authority = mesh.loadNodeIdentity(stateRoot);
  const e2e = node.coordinationE2ePublicKey();
  return mesh.createCoordinationAuthorityDesignation({
    operator: operator(),
    workspaceId,
    authorityNodeId: authority.node_id,
    authorityPublicKey: authority.public_key,
    authorityE2ePublicKey: e2e.public_key,
    authorityE2eKeyId: e2e.key_id,
    epoch: options.epoch ?? 1,
    generation: options.generation ?? 1,
    now: options.now ?? Date.now(),
    ttlMs: options.ttlMs ?? 10 * 60_000,
    nonce: options.nonce ?? undefined,
  });
}
function makeCheckpoint() {
  const loaded = mesh.loadCoordinationDesignation(node, workspaceId, Date.now());
  if (!loaded) throw new Error("no valid authority designation");
  const ledgerPath = mesh.coordinationPaths(stateRoot).ledger;
  const ledger = readJson(ledgerPath);
  const existing = mesh.readCoordinationCheckpointConfig(stateRoot);
  let checkpointSeq = 1;
  let previousCheckpointHash = null;
  if (existing !== null) {
    const verified = mesh.verifyCoordinationCheckpoint(existing, {
      expectedWorkspaceId: workspaceId,
      expectedAuthorityNodeId: loaded.designation.authority_node_id,
      expectedAuthorityPublicKey: loaded.designation.authority_public_key,
      expectedAuthorityEpoch: loaded.designation.epoch,
      expectedAuthorityGenesisPublicKey: loaded.designation.authority_genesis_public_key,
      expectedAuthorityKeyGeneration: loaded.designation.authority_key_generation,
      expectedAuthorityRotationChain: loaded.designation.authority_rotation_chain,
      isOperatorAuthorized: operatorAuthorized,
    });
    if (!verified.ok || !verified.checkpoint) throw new Error(`existing checkpoint does not verify: ${verified.detail}`);
    checkpointSeq = verified.checkpoint.checkpoint_seq + 1;
    previousCheckpointHash = mesh.coordinationCheckpointHash(verified.checkpoint);
  }
  const checkpoint = mesh.createCoordinationCheckpointFromLedger({
    ledger,
    authorityPublicKey: loaded.designation.authority_public_key,
    authorityEpoch: loaded.designation.epoch,
    ...(loaded.designation.authority_rotation_chain?.length ? {
      authorityGenesisPublicKey: loaded.designation.authority_genesis_public_key,
      authorityKeyGeneration: loaded.designation.authority_key_generation,
      authorityRotationChain: loaded.designation.authority_rotation_chain,
    } : {}),
    operator: operator(),
    checkpointSeq,
    previousCheckpointHash,
  });
  mesh.writeCoordinationCheckpointConfig(stateRoot, checkpoint);
  return checkpoint;
}
function startCoordination() {
  if (coordination) return { already: true, authority: coordination.authority !== null, designation: coordination.designation };
  const loaded = mesh.loadCoordinationDesignation(node, workspaceId, Date.now());
  if (!loaded) throw new Error("no valid authority designation");
  coordination = new mesh.FederationCoordinationRuntime({
    node,
    stateRoot,
    workspaceId,
    designation: loaded.designation,
    now: () => Date.now(),
    authorizeLocalAgent: () => ({ ok: true }),
    log: () => undefined,
  });
  return {
    authority: coordination.authority !== null,
    designation: coordination.designation,
    epoch: coordination.authority?.ledger.authority_epoch ?? null,
  };
}
function ensureLocalStore() {
  if (localStore) return localStore;
  localStore = new mesh.FileStore({ stateDir: path.join(stateRoot, workspaceId), workspaceId });
  return localStore;
}
function startReplication(options = {}) {
  if (replication) return { already: true, source: replication.sourceStateDir };
  const decrypt = options.decrypt === true ? (content) => {
    const agentIdentity = mesh.loadIdentity(stateRoot);
    const keys = new mesh.E2eKeyStore(stateRoot);
    const entry = keys.active(agentIdentity.agent_id);
    const trust = new mesh.E2eTrustStore(stateRoot);
    return mesh.decryptE2eMessage({
      envelope: content,
      recipient: { agent_id: agentIdentity.agent_id, entry },
      trust,
      workspace_id: workspaceId,
    }).plaintext;
  } : undefined;
  replication = new mesh.FederationReplicationRuntime({
    node,
    stateRoot,
    workspaceId,
    sourceStateDir: options.source === true ? path.join(stateRoot, workspaceId) : null,
    pollMs: options.pollMs ?? 150,
    now: () => Date.now(),
    decryptContent: decrypt,
    hooks: options.hooks ?? undefined,
  });
  return { source: replication.sourceStateDir, decrypt: options.decrypt === true };
}
function startE2eReceiver() {
  if (!node.setReplicationHandler) throw new Error("node does not support replication handlers");
  const agentIdentity = mesh.loadIdentity(stateRoot);
  const keys = new mesh.E2eKeyStore(stateRoot);
  const entry = keys.active(agentIdentity.agent_id);
  const trust = new mesh.E2eTrustStore(stateRoot);
  const engineRoot = path.join(stateRoot, "e2e-replication");
  const engine = new mesh.FederationReplicationEngine({
    stateRoot: engineRoot,
    workspaceId,
    identity: node.identity,
    sink: (item) => {
      const plaintext = item.plaintext ?? null;
      const record = {
        event_id: item.event_id,
        origin_event: item.event,
        plaintext_sha256: plaintext === null ? null : `sha256:${cryptoHashHex(plaintext)}`,
        plaintext_length: plaintext === null ? 0 : Buffer.byteLength(plaintext, "utf8"),
        at: new Date().toISOString(),
      };
      captured.push(record);
      writeCapture();
    },
    decryptContent: (content) => mesh.decryptE2eMessage({
      envelope: content,
      recipient: { agent_id: agentIdentity.agent_id, entry },
      trust,
      workspace_id: workspaceId,
    }).plaintext,
  });
  e2eReceiver = engine;
  node.setReplicationHandler((message) => {
    if (!message || message.type !== "batch" || !message.batch) return;
    const batch = message.batch;
    const origin = batch.origin_node_id;
    const auth = node.authorizePeer(origin);
    const result = engine.receiveBatch(batch, {
      originPublicKey: node.peerPublicKey(origin),
      originKeyring: node.peerKeyring(origin) ?? undefined,
      authorized: auth.ok ? { ok: true } : { ok: false, code: auth.code, detail: auth.detail },
      expectedWorkspaceId: batch.workspace_id,
      expectedRecipientNodeId: node.identity.node_id,
    });
    if (!result.ok || result.accepted.length === 0) return;
    for (const accepted of result.accepted) {
      const receipt = mesh.createDestinationReceipt({
        identity: node.identity,
        batch: accepted.batch,
        appliedSeq: accepted.applied_seq,
      });
      node.sendFrame({
        type: "federation.receipt",
        protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
        target_node_id: origin,
        receipt,
      });
    }
  });
  return { engine_root: engineRoot, agent_id: agentIdentity.agent_id };
}
function cryptoHashHex(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}
function eventFor(messageId, text) {
  return {
    v: 1,
    seq: 1,
    id: `evt_${messageId}`,
    ts: new Date().toISOString(),
    workspace_id: workspaceId,
    type: "message.stored",
    actor: "usb-mesh:qualification",
    entity_id: messageId,
    scope: {},
    payload: { message_id: messageId, text },
    prev_hash: `sha256:${"0".repeat(64)}`,
    hash: `sha256:${"1".repeat(64)}`,
  };
}

async function handle(message) {
  const { id, cmd, args = {} } = message ?? {};
  if (cmd === "status") {
    return status();
  }
  if (cmd === "connect") {
    await node.connect();
    return { connected: true, status: status() };
  }
  if (cmd === "disconnect") {
    await node.disconnect();
    return { connected: false };
  }
  if (cmd === "pair") {
    const result = await node.pair({
      workspaceId: args.workspaceId ?? workspaceId,
      peerNodeId: args.peerNodeId,
      ttlMs: args.ttlMs,
      waitMs: args.waitMs ?? 90_000,
      onCode: (code) => emit("pair_code", { id, code }),
    });
    return result;
  }
  if (cmd === "approve") {
    return node.approve({ code: args.code });
  }
  if (cmd === "revoke") {
    return node.revoke({ nodeId: args.nodeId, reason: args.reason });
  }
  if (cmd === "distrust") {
    return node.distrust({ nodeId: args.nodeId, reason: args.reason });
  }
  if (cmd === "setDesignation") {
    const designation = args.designation;
    mesh.writeCoordinationAuthorityConfig(stateRoot, designation);
    return { installed: true, designation };
  }
  if (cmd === "makeDesignation") {
    if (coordination) throw new Error("stop coordination before replacing the designation");
    const designation = buildDesignation({
      epoch: args.epoch,
      generation: args.generation,
      ttlMs: args.ttlMs,
      now: args.now,
      nonce: args.nonce,
    });
    mesh.writeCoordinationAuthorityConfig(stateRoot, designation);
    return { designation };
  }
  if (cmd === "startCoordination") {
    return startCoordination();
  }
  if (cmd === "stopCoordination") {
    if (coordination) {
      coordination.close();
      coordination = null;
    }
    return { stopped: true };
  }
  if (cmd === "coord") {
    if (!coordination) throw new Error("coordination is not started");
    const fn = coordination.coordinator[args.method];
    if (typeof fn !== "function") throw new Error(`unknown coordinator method: ${args.method}`);
    return await fn.call(coordination.coordinator, args.args ?? {});
  }
  if (cmd === "makeCheckpoint") {
    return { checkpoint: makeCheckpoint() };
  }
  if (cmd === "setCheckpoint") {
    mesh.writeCoordinationCheckpointConfig(stateRoot, args.checkpoint);
    return { installed: true, checkpoint: args.checkpoint };
  }
  if (cmd === "authorityInfo") {
    const ledgerPath = mesh.coordinationPaths(stateRoot).ledger;
    const ledger = fs.existsSync(ledgerPath) ? readJson(ledgerPath) : null;
    return {
      designation: mesh.readCoordinationAuthorityConfig(stateRoot),
      checkpoint: mesh.readCoordinationCheckpointConfig(stateRoot),
      ledger: ledger === null ? null : {
        schema: ledger.schema,
        workspace_id: ledger.workspace_id,
        authority_node_id: ledger.authority_node_id,
        authority_epoch: ledger.authority_epoch,
        fences: ledger.fences,
        lock_count: Object.keys(ledger.locks ?? {}).length,
        task_count: Object.keys(ledger.tasks ?? {}).length,
        seen_request_count: ledger.seen_requests?.length ?? 0,
        event_count: ledger.events?.length ?? 0,
      },
      identity: safeNodeIdentity(),
    };
  }
  if (cmd === "startReplication") {
    return startReplication(args);
  }
  if (cmd === "stopReplication") {
    if (replication) {
      replication.close();
      replication = null;
    }
    return { stopped: true };
  }
  if (cmd === "appendEvent") {
    const store = ensureLocalStore();
    const appended = store.append({
      type: args.type ?? "message.stored",
      actor: args.actor ?? "usb-mesh:qualification",
      entity_id: args.messageId,
      scope: {},
      payload: { message_id: args.messageId, text: args.text ?? "qualification event" },
    });
    if (replication) replication.tick();
    return { event: appended };
  }
  if (cmd === "replica") {
    return { events: readReplicaEvents(), captured, captured_file: capturedFile };
  }
  if (cmd === "sendRawBatch") {
    if (!args.batch) throw new Error("sendRawBatch requires a batch");
    const sent = node.sendFrame({
      type: "batch",
      protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
      batch: args.batch,
    });
    return { sent, batch_id: args.batch.batch_id, origin_seq: args.batch.origin_seq };
  }
  if (cmd === "replicationInfo") {
    const base = path.join(stateRoot, "federation", "replication");
    const outbound = fs.existsSync(path.join(base, "outbound.json")) ? readJson(path.join(base, "outbound.json")) : null;
    const originsDir = path.join(base, "origins");
    const origins = fs.existsSync(originsDir)
      ? fs.readdirSync(originsDir).filter((name) => name.endsWith(".json")).map((name) => readJson(path.join(originsDir, name)))
      : [];
    return {
      outbound: outbound === null ? null : {
        next_seq: outbound.next_seq,
        queued: outbound.queued?.length ?? 0,
        sent: (outbound.sent ?? []).map((entry) => ({
          batch_id: entry.batch_id,
          origin_seq: entry.origin_seq,
          recipients: entry.recipients,
          relay_status: entry.relay_status,
          has_destination_receipt: entry.destination_receipt !== null,
        })),
        destination_receipts: outbound.destination_receipts ?? [],
      },
      origins: origins.map((origin) => ({
        origin_node_id: origin.origin_node_id,
        last_seq: origin.last_seq,
        seen_events: origin.seen_event_ids?.length ?? 0,
        accepted_batches: origin.accepted_batches?.length ?? 0,
      })),
    };
  }
  if (cmd === "e2eKey") {
    const agentIdentity = mesh.loadIdentity(stateRoot);
    const keys = new mesh.E2eKeyStore(stateRoot);
    const active = keys.active(agentIdentity.agent_id);
    const record = mesh.createE2eKeyRecord({ identity: agentIdentity, entry: active, generation: args.generation ?? 1 });
    return {
      agent_id: agentIdentity.agent_id,
      record,
      public_entry: {
        key_id: active.key_id,
        public_key: active.public_key,
        created_at: active.created_at,
        retired_at: null,
        not_after: active.not_after,
        private_key_pem: "",
      },
    };
  }
  if (cmd === "e2eTrust") {
    const trust = new mesh.E2eTrustStore(stateRoot);
    trust.pin(args.record);
    return { pinned: args.record?.agent_id ?? null, key_id: args.record?.key_id ?? null };
  }
  if (cmd === "startE2eReceiver") {
    return startE2eReceiver();
  }
  if (cmd === "stopE2eReceiver") {
    if (e2eReceiver) {
      e2eReceiver = null;
      node.setReplicationHandler(null);
    }
    return { stopped: true };
  }
  if (cmd === "e2eCaptured") {
    return { captured, captured_file: capturedFile };
  }
  if (cmd === "sendE2eBatch") {
    const agentIdentity = mesh.loadIdentity(stateRoot);
    const keys = new mesh.E2eKeyStore(stateRoot);
    const senderEntry = keys.active(agentIdentity.agent_id);
    const envelope = mesh.encryptE2eMessage({
      mode: "DIRECT",
      workspace_id: workspaceId,
      message_id: args.messageId,
      sender: { agent_id: agentIdentity.agent_id, entry: senderEntry },
      recipients: [{ agent_id: args.receiverAgentId, entry: args.receiverPublicEntry }],
      plaintext: args.plaintext,
    });
    const event = eventFor(args.messageId, "encrypted qualification event");
    const batch = mesh.createFederationBatch({
      identity: mesh.loadNodeIdentity(stateRoot),
      workspaceId,
      originSeq: args.originSeq ?? 1,
      prevBatchHash: args.prevBatchHash ?? mesh.FEDERATION_BATCH_GENESIS_HASH,
      recipients: [args.receiverNodeId],
      events: [{ event_id: event.id, event, content: envelope }],
    });
    if (!node.sendFrame({ type: "batch", protocol_version: mesh.FEDERATION_PROTOCOL_VERSION, batch })) {
      throw new Error("node is not connected; batch was not sent");
    }
    return {
      batch_id: batch.batch_id,
      origin_node_id: batch.origin_node_id,
      event_id: event.id,
      envelope_schema: envelope.schema,
      plaintext_sha256: `sha256:${cryptoHashHex(args.plaintext)}`,
    };
  }
  if (cmd === "close") {
    if (coordination) coordination.close();
    if (replication) replication.close();
    if (e2eReceiver) e2eReceiver = null;
    await node.disconnect();
    return { closed: true };
  }
  throw new Error(`unknown command: ${cmd}`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let chain = Promise.resolve();
rl.on("line", (line) => {
  if (!line.trim()) return;
  chain = chain.then(async () => {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      emit("error", { error: "invalid json command" });
      return;
    }
    try {
      const result = await handle(message);
      emit("response", { id: message.id, ok: true, result });
    } catch (error) {
      emit("response", {
        id: message.id,
        ok: false,
        error: error instanceof Error ? { message: error.message, code: error.code ?? null } : { message: String(error) },
      });
    }
  });
});
rl.on("close", () => {
  chain.finally(async () => {
    try {
      if (coordination) coordination.close();
      if (replication) replication.close();
      await node.disconnect();
    } catch { /* best effort */ }
    process.exit(0);
  });
});
