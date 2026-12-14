#!/usr/bin/env node
/**
 * Generate deterministic, language-independent vectors for usb-mesh-federation/v1.
 * Seeds are TEST-ONLY vector material; no production key is derived from them.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const outDir = path.join(root, "docs", "agent-mesh", "federation", "spec", "vectors");
const WORKSPACE = "ws_01J0000000000000000000000A";
const NOW = Date.parse("2026-12-14T00:00:00.000Z");
const ED25519_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");

const mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
const agentKeys = await import(pathToFileURL(path.join(pkg, "dist", "identity", "keys.js")).href);

function rawPublic(keyObject) {
  return keyObject.export({ format: "der", type: "spki" }).subarray(-32);
}

function keyFromSeed(seedHex, kind) {
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([kind === "ed25519" ? ED25519_PKCS8 : X25519_PKCS8, Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const publicB64 = rawPublic(publicKey).toString("base64url");
  return { privateKey, publicKey, public_key: publicB64 };
}

function nodeIdentity(seedHex) {
  const k = keyFromSeed(seedHex, "ed25519");
  const derived = mesh.nodeIdFromPublicKeyB64(k.public_key);
  return {
    seed_hex: seedHex,
    public_key: k.public_key,
    key_id: derived.key_id,
    node_id: derived.node_id,
    fingerprint: derived.fingerprint,
    identity: {
      node_id: derived.node_id,
      fingerprint: derived.fingerprint,
      key_id: derived.key_id,
      public_key: k.public_key,
      privateKey: k.privateKey,
      publicKey: k.publicKey,
    },
  };
}

function agentIdentity(seedHex) {
  const k = keyFromSeed(seedHex, "ed25519");
  const identity = agentKeys.identityFromKeys(k.publicKey, k.privateKey);
  return { seed_hex: seedHex, identity };
}

function x25519Entry(seedHex) {
  const k = keyFromSeed(seedHex, "x25519");
  return {
    seed_hex: seedHex,
    key_id: mesh.e2eKeyIdFromPublicKeyB64(k.public_key),
    public_key: k.public_key,
    private_key_pem: k.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: new Date(NOW).toISOString(),
    retired_at: null,
    not_after: null,
  };
}

const nodeA = nodeIdentity("11".repeat(32));
const nodeB = nodeIdentity("22".repeat(32));
const operator = nodeIdentity("33".repeat(32));
const senderAgent = agentIdentity("44".repeat(32));
const recipientAgent = agentIdentity("55".repeat(32));
const senderX = x25519Entry("66".repeat(32));
const recipientX = x25519Entry("77".repeat(32));

const canonicalCases = [
  {
    name: "key-sorting-and-undefined",
    input: { b: 1, a: [2, { d: true, c: null }], skip: undefined },
    expected: "{\"a\":[2,{\"c\":null,\"d\":true}],\"b\":1}",
  },
  {
    name: "array-undefined-becomes-null",
    input: [undefined, 1, { b: 2, a: 1 }],
    expected: "[null,1,{\"a\":1,\"b\":2}]",
  },
  {
    name: "unicode-and-escapes",
    input: { z: "line\nquote\"", a: "caf\u00e9" },
    expected: "{\"a\":\"caf\u00e9\",\"z\":\"line\\nquote\\\"\"}",
  },
];

const helloPayload = {
  type: "node.hello",
  protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
  workspace_id: WORKSPACE,
  node_id: nodeA.node_id,
  nonce: "vector-nonce-1",
  issued_at: new Date(NOW).toISOString(),
};
const signatureCases = [
  {
    name: "node-hello",
    key: "nodeA",
    payload: helloPayload,
    canonical: mesh.canonicalJson(helloPayload),
    signature: mesh.signNodePayload(helloPayload, nodeA.identity),
  },
  {
    name: "operator-scope-simple",
    key: "operator",
    payload: { type: "vector.operator", workspace_id: WORKSPACE, action: "vector" },
    canonical: mesh.canonicalJson({ type: "vector.operator", workspace_id: WORKSPACE, action: "vector" }),
    signature: mesh.signOperatorPayload(
      { type: "vector.operator", workspace_id: WORKSPACE, action: "vector" },
      { ...operator.identity, operator_id: `usb-mesh-operator:${operator.fingerprint}` },
    ),
  },
];

function eventFor(id, type = "message.stored", text = "vector") {
  return {
    v: 1,
    seq: 1,
    id,
    ts: new Date(NOW).toISOString(),
    workspace_id: WORKSPACE,
    type,
    actor: "usb-mesh:vector",
    entity_id: id,
    scope: {},
    payload: { message_id: id, text },
    prev_hash: `sha256:${"0".repeat(64)}`,
    hash: `sha256:${"1".repeat(64)}`,
  };
}

const event1 = eventFor("evt_vector_1");
const event2 = eventFor("evt_vector_2");
const batch1 = mesh.createFederationBatch({
  identity: nodeA.identity,
  workspaceId: WORKSPACE,
  batchId: "fb_01J0000000000000000000000D",
  originSeq: 1,
  prevBatchHash: mesh.FEDERATION_BATCH_GENESIS_HASH,
  recipients: [nodeB.node_id],
  events: [{ event_id: event1.id, event: event1 }],
  now: NOW,
});
const batch2 = mesh.createFederationBatch({
  identity: nodeA.identity,
  workspaceId: WORKSPACE,
  batchId: "fb_01J0000000000000000000000E",
  originSeq: 2,
  prevBatchHash: mesh.federationBatchHash(batch1),
  recipients: [nodeB.node_id],
  events: [{ event_id: event2.id, event: event2 }],
  now: NOW + 1_000,
});

const coordinationRequest = mesh.signCoordinationRequest({
  schema: mesh.FEDERATION_COORDINATION_REQUEST_SCHEMA,
  request_id: "cr_01J0000000000000000000000B",
  request_seq: 1,
  workspace_id: WORKSPACE,
  authority_node_id: nodeB.node_id,
  requester_node_id: nodeA.node_id,
  action: "lock.acquire",
  payload: { resource: "file:src/auth.ts", mode: "WRITE", agent_id: "agent-a", lease_ms: 1_000 },
  issued_at: new Date(NOW).toISOString(),
  expires_at: new Date(NOW + 60_000).toISOString(),
  protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
}, nodeA.identity);

const senderRecord = mesh.createE2eKeyRecord({ identity: senderAgent.identity, entry: senderX, generation: 1, now: NOW });
const e2ePlaintext = "USB Agent Mesh federation interoperability vector v1\n";
const e2eEnvelope = mesh.encryptE2eMessage({
  mode: "DIRECT",
  workspace_id: WORKSPACE,
  message_id: "msg_01J0000000000000000000000A",
  sender: { agent_id: senderAgent.identity.agent_id, entry: senderX },
  recipients: [{ agent_id: recipientAgent.identity.agent_id, entry: recipientX }],
  plaintext: e2ePlaintext,
  now: NOW,
  payloadNonce: Buffer.from("dd".repeat(12), "hex"),
  contentKey: Buffer.from("88".repeat(32), "hex"),
  wrapSalts: [Buffer.from("99".repeat(32), "hex")],
  wrapNonces: [Buffer.from("bb".repeat(12), "hex")],
});

const vectors = {
  schema: "usb-mesh-federation-test-vectors/v1",
  protocol_version: mesh.FEDERATION_PROTOCOL_VERSION,
  generated_at: new Date(NOW).toISOString(),
  note: "TEST-ONLY seeds and keys. Never use these in a real workspace.",
  workspace_id: WORKSPACE,
  keys: {
    nodeA: { seed_hex: nodeA.seed_hex, public_key: nodeA.public_key, key_id: nodeA.key_id, node_id: nodeA.node_id, fingerprint: nodeA.fingerprint },
    nodeB: { seed_hex: nodeB.seed_hex, public_key: nodeB.public_key, key_id: nodeB.key_id, node_id: nodeB.node_id, fingerprint: nodeB.fingerprint },
    operator: { seed_hex: operator.seed_hex, public_key: operator.public_key, key_id: operator.key_id, node_id: operator.node_id, fingerprint: operator.fingerprint },
    senderAgent: { seed_hex: senderAgent.seed_hex, agent_id: senderAgent.identity.agent_id, public_key: senderAgent.identity.public_key },
    recipientAgent: { seed_hex: recipientAgent.seed_hex, agent_id: recipientAgent.identity.agent_id, public_key: recipientAgent.identity.public_key },
    senderX25519: { seed_hex: senderX.seed_hex, key_id: senderX.key_id, public_key: senderX.public_key },
    recipientX25519: { seed_hex: recipientX.seed_hex, key_id: recipientX.key_id, public_key: recipientX.public_key },
  },
  canonical_json: canonicalCases,
  ed25519_signatures: signatureCases,
  batch_chain: {
    genesis_hash: mesh.FEDERATION_BATCH_GENESIS_HASH,
    batch1,
    batch2,
    batch1_hash: mesh.federationBatchHash(batch1),
    batch2_hash: mesh.federationBatchHash(batch2),
    batch1_signing_payload_canonical: mesh.canonicalJson(mesh.batchSigningPayload(batch1)),
  },
  coordination_request: {
    request: coordinationRequest,
    canonical_signing_payload: mesh.canonicalJson(mesh.coordinationRequestSigningPayload(coordinationRequest)),
  },
  e2e_direct: {
    plaintext: e2ePlaintext,
    sender_key_record: senderRecord,
    envelope: e2eEnvelope,
    deterministic_inputs: {
      message_id: "msg_01J0000000000000000000000A",
      payload_nonce_hex: "dd".repeat(12),
      content_key_hex: "88".repeat(32),
      wrap_salts_hex: ["99".repeat(32)],
      wrap_nonces_hex: ["bb".repeat(12)],
    },
  },
};

fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, "federation-v1-vectors.json");
fs.writeFileSync(outFile, `${JSON.stringify(vectors, null, 2)}\n`);
process.stdout.write(`wrote ${outFile}\n`);
