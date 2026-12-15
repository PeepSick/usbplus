#!/usr/bin/env node
/**
 * Validate the committed language-independent federation vectors against the
 * implementation. This is a conformance self-check, not multi-machine evidence.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "mesh");
const vectorFile = path.join(root, "docs", "agent-mesh", "federation", "spec", "vectors", "federation-v1-vectors.json");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
const ED25519_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const failures = [];
let checks = 0;

function check(name, ok, detail = "") {
  checks += 1;
  if (ok) console.log(`ok   ${name}`);
  else {
    failures.push(name);
    console.log(`FAIL ${name}${detail ? ` - ${detail}` : ""}`);
  }
}

function rawPublic(key) {
  return key.export({ format: "der", type: "spki" }).subarray(-32);
}

function keyFromSeed(seedHex, kind) {
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([kind === "ed25519" ? ED25519_PKCS8 : X25519_PKCS8, Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = crypto.createPublicKey(privateKey);
  return { privateKey, publicKey, public_key: rawPublic(publicKey).toString("base64url") };
}

async function main() {
  const build = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], { encoding: "utf8", cwd: root });
  check("packages/mesh builds for vector verification", build.status === 0, build.stderr || build.stdout);
  const mesh = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  const agentKeys = await import(pathToFileURL(path.join(pkg, "dist", "identity", "keys.js")).href);
  const vectors = JSON.parse(fs.readFileSync(vectorFile, "utf8"));
  check("vector bundle schema/version", vectors.schema === "usb-mesh-federation-test-vectors/v1"
    && vectors.protocol_version === mesh.FEDERATION_PROTOCOL_VERSION
    && vectors.workspace_id === "ws_01J0000000000000000000000A");

  // Every committed wire schema must parse and declare draft 2020-12 + $id.
  const schemaDir = path.join(root, "docs", "agent-mesh", "federation", "spec", "schemas");
  const schemaFiles = fs.readdirSync(schemaDir).filter((name) => name.endsWith(".schema.json")).sort();
  let schemasOk = schemaFiles.length >= 8;
  for (const name of schemaFiles) {
    try {
      const schema = JSON.parse(fs.readFileSync(path.join(schemaDir, name), "utf8"));
      if (schema.$schema !== "https://json-schema.org/draft/2020-12/schema" || typeof schema.$id !== "string" || !schema.$id.startsWith("https://")) {
        schemasOk = false;
      }
    } catch {
      schemasOk = false;
    }
  }
  check("committed wire schemas parse with draft 2020-12 $id", schemasOk);

  for (const item of vectors.canonical_json) {
    check(`canonical JSON: ${item.name}`, mesh.canonicalJson(item.input) === item.expected);
  }

  const nodeAKey = keyFromSeed(vectors.keys.nodeA.seed_hex, "ed25519");
  const nodeBKey = keyFromSeed(vectors.keys.nodeB.seed_hex, "ed25519");
  const operatorKey = keyFromSeed(vectors.keys.operator.seed_hex, "ed25519");
  const nodeAId = mesh.nodeIdFromPublicKeyB64(nodeAKey.public_key);
  const nodeBId = mesh.nodeIdFromPublicKeyB64(nodeBKey.public_key);
  check("test-vector node keys derive the committed node ids/key ids", nodeAId.node_id === vectors.keys.nodeA.node_id
    && nodeAId.key_id === vectors.keys.nodeA.key_id && nodeBId.node_id === vectors.keys.nodeB.node_id
    && operatorKey.public_key === vectors.keys.operator.public_key);

  for (const item of vectors.ed25519_signatures) {
    const publicKey = item.key === "nodeA" ? nodeAKey.public_key : item.key === "nodeB" ? nodeBKey.public_key : operatorKey.public_key;
    check(`signature canonical payload: ${item.name}`, mesh.canonicalJson(item.payload) === item.canonical);
    check(`Ed25519 signature verifies: ${item.name}`, mesh.verifyNodePayload(item.payload, item.signature, publicKey));
  }

  const nodeA = { ...nodeAId, public_key: nodeAKey.public_key, privateKey: nodeAKey.privateKey, publicKey: nodeAKey.publicKey };
  const batches = vectors.batch_chain;
  // The vectors are fixed test artifacts; verify them at their own creation
  // time, not at wall-clock time, so the replay-window check does not become
  // time-dependent after 24 hours.
  const batch1Verified = mesh.verifyFederationBatch(batches.batch1, {
    originPublicKey: nodeA.public_key,
    expectedOriginNodeId: nodeA.node_id,
    expectedWorkspaceId: vectors.workspace_id,
    expectedRecipientNodeId: vectors.keys.nodeB.node_id,
    now: Date.parse(batches.batch1.created_at),
  });
  const batch2Verified = mesh.verifyFederationBatch(batches.batch2, {
    originPublicKey: nodeA.public_key,
    expectedOriginNodeId: nodeA.node_id,
    expectedWorkspaceId: vectors.workspace_id,
    expectedRecipientNodeId: vectors.keys.nodeB.node_id,
    now: Date.parse(batches.batch2.created_at),
  });
  check("batch1 signature/chain/hash", batch1Verified.ok === true
    && mesh.federationBatchHash(batches.batch1) === batches.batch1_hash
    && mesh.canonicalJson(mesh.batchSigningPayload(batches.batch1)) === batches.batch1_signing_payload_canonical);
  check("batch2 links to batch1 hash and verifies", batch2Verified.ok === true
    && batches.batch2.prev_batch_hash === batches.batch1_hash
    && mesh.federationBatchHash(batches.batch2) === batches.batch2_hash);

  const request = vectors.coordination_request.request;
  const requestVerified = mesh.verifyCoordinationRequestSignature(request, nodeA.public_key);
  check("coordination request signature and canonical payload", requestVerified.ok === true
    && mesh.canonicalJson(mesh.coordinationRequestSigningPayload(request)) === vectors.coordination_request.canonical_signing_payload);

  // E2E vector: rebuild deterministic X25519/Ed25519 entries from test seeds.
  const senderKey = keyFromSeed(vectors.keys.senderX25519.seed_hex, "x25519");
  const recipientKey = keyFromSeed(vectors.keys.recipientX25519.seed_hex, "x25519");
  const senderAgentKey = keyFromSeed(vectors.keys.senderAgent.seed_hex, "ed25519");
  const senderAgent = agentKeys.identityFromKeys(senderAgentKey.publicKey, senderAgentKey.privateKey);
  const senderEntry = {
    key_id: mesh.e2eKeyIdFromPublicKeyB64(senderKey.public_key),
    public_key: senderKey.public_key,
    private_key_pem: senderKey.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: vectors.e2e_direct.sender_key_record.created_at,
    retired_at: null,
    not_after: null,
  };
  const recipientEntry = {
    key_id: mesh.e2eKeyIdFromPublicKeyB64(recipientKey.public_key),
    public_key: recipientKey.public_key,
    private_key_pem: recipientKey.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    created_at: vectors.e2e_direct.sender_key_record.created_at,
    retired_at: null,
    not_after: null,
  };
  const e2e = vectors.e2e_direct;
  check("E2E vector key record verifies", mesh.verifyE2eKeyRecord(e2e.sender_key_record).ok === true
    && e2e.sender_key_record.agent_id === senderAgent.agent_id
    && e2e.sender_key_record.key_id === senderEntry.key_id);
  const deterministicInputs = e2e.deterministic_inputs;
  const reenvelope = mesh.encryptE2eMessage({
    mode: "DIRECT",
    workspace_id: vectors.workspace_id,
    message_id: deterministicInputs.message_id,
    sender: { agent_id: senderAgent.agent_id, entry: senderEntry },
    recipients: [{ agent_id: vectors.keys.recipientAgent.agent_id, entry: recipientEntry }],
    plaintext: e2e.plaintext,
    now: Date.parse(e2e.sender_key_record.created_at),
    payloadNonce: Buffer.from(deterministicInputs.payload_nonce_hex, "hex"),
    contentKey: Buffer.from(deterministicInputs.content_key_hex, "hex"),
    wrapSalts: deterministicInputs.wrap_salts_hex.map((hex) => Buffer.from(hex, "hex")),
    wrapNonces: deterministicInputs.wrap_nonces_hex.map((hex) => Buffer.from(hex, "hex")),
  });
  check("deterministic E2E encryption reproduces the committed envelope", JSON.stringify(reenvelope) === JSON.stringify(e2e.envelope));
  check("E2E envelope contains no plaintext", !JSON.stringify(e2e.envelope).includes(e2e.plaintext));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-vector-e2e-"));
  try {
    const trust = new mesh.E2eTrustStore(tmp);
    check("E2E vector sender record pins/verifies", trust.pin(e2e.sender_key_record).pinned === true);
    const decrypted = mesh.decryptE2eMessage({
      envelope: e2e.envelope,
      recipient: { agent_id: vectors.keys.recipientAgent.agent_id, entry: recipientEntry },
      trust,
      workspace_id: vectors.workspace_id,
      now: Date.parse(e2e.sender_key_record.created_at),
    });
    check("E2E vector decrypts to the committed plaintext", decrypted.plaintext.toString("utf8") === e2e.plaintext);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  console.log("");
  console.log("USB Agent Mesh - federation test vectors");
  console.log(`  checks ${checks}`);
  console.log(`  failed ${failures.length}`);
  if (failures.length > 0) console.log(`  failed: ${failures.join("; ")}`);
  process.exitCode = failures.length === 0 ? 0 : 1;
}

main().catch((error) => {
  console.error(error.stack ?? error.message);
  process.exitCode = 1;
});
