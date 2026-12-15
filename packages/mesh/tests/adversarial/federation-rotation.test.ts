/**
 * Phase 7.4 A foundation: stable node identity + dual-signed operator-authorized
 * node signing-key rotation chain. This suite tests record/chain verification;
 * relay/peer integration is covered by later rotation work.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import {
  FEDERATION_NODE_KEY_ROTATION_SCHEMA,
  createNodeKeyRotationRecord,
  keyRotationAcceptedKeys,
  keyRotationRecordHash,
  keyRotationSigningPayload,
  keyRotationScopeSigningPayload,
  resolveKeyRotationKey,
  verifyNodeKeyRotationChain,
  verifyNodeKeyRotationRecord,
  generateNodeIdentity,
  generateOperatorIdentity,
  createRotatedNodeIdentity,
  writeNodeIdentity,
  loadNodeIdentity,
  nodeIdentityFromFile,
  nodeIdentityToFile,
  loadOrCreateNodeIdentity,
  loadOrCreateOperatorIdentity,
  FederationNode,
  FederationStateStore,
  createInitialFederationState,
  pinOperatorKey,
  upsertPeer,
  createFederationBatch,
  FEDERATION_BATCH_GENESIS_HASH,
  verifyFederationBatch,
  createDestinationReceipt,
  verifyDestinationReceipt,
  signCoordinationRequest,
  verifyCoordinationRequestSignature,
  FEDERATION_COORDINATION_REQUEST_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  createRevocation,
  verifyRevocationRecord,
  createCoordinationAuthorityDesignation,
  verifyCoordinationAuthorityDesignation,
  coordinationPaths,
  writeCoordinationAuthorityConfig,
  writeCoordinationCheckpointConfig,
  readCoordinationAuthorityConfig,
  readCoordinationCheckpointConfig,
  createCoordinationCheckpointFromLedger,
  verifyCoordinationCheckpoint,
  coordinationCheckpointHash,
  CoordinationAuthority,
  authorityCurrentKeyring,
  signCoordinationResponse,
  coordinationResponseSigningPayload,
  type CoordinationLockRecord,
  verifyCoordinationResponse,
  FEDERATION_COORDINATION_LEDGER_SCHEMA,
  FEDERATION_COORDINATION_RESPONSE_SCHEMA,
  FEDERATION_COORDINATION_GRANT_SCHEMA,
  signNodePayload,
  verifyNodePayload,
  fencingTokenSigningPayload,
  FencedKvAdapter,
  createPairingRequest,
  createPairingApproval,
  verifyPairingRequest,
  verifyPairingApproval,
  generateIdentity,
  E2eKeyStore,
  E2eTrustStore,
  E2eNonceRegistry,
  createE2eKeyRecord,
  encryptE2eMessage,
  decryptE2eMessage,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000C";
const NOW = 1_800_000_000_000;

function material(identity: ReturnType<typeof generateNodeIdentity>) {
  return { public_key: identity.public_key, privateKey: identity.privateKey };
}

function setup() {
  const genesis = generateNodeIdentity();
  const second = generateNodeIdentity();
  const third = generateNodeIdentity();
  const operator = generateOperatorIdentity();
  const authorize = (publicKey: string) => publicKey === operator.public_key;
  const record1 = createNodeKeyRotationRecord({
    operator,
    workspaceId: WORKSPACE,
    nodeId: genesis.node_id,
    generation: 1,
    previousRecordHash: null,
    oldKey: material(genesis),
    newKey: material(second),
    now: NOW,
    notBefore: NOW,
    notAfter: NOW + 24 * 60 * 60_000,
    reason: "test rotation 1",
    nonce: "rotation-nonce-0001",
  });
  const record2 = createNodeKeyRotationRecord({
    operator,
    workspaceId: WORKSPACE,
    nodeId: genesis.node_id,
    generation: 2,
    previousRecordHash: keyRotationRecordHash(record1),
    oldKey: material(second),
    newKey: material(third),
    now: NOW + 1000,
    notBefore: NOW + 1000,
    notAfter: NOW + 1000 + 24 * 60 * 60_000,
    reason: "test rotation 2",
    nonce: "rotation-nonce-0002",
  });
  return { genesis, second, third, operator, authorize, record1, record2 };
}

describe("phase 7.4 node signing-key rotation record", () => {
  it("accepts a dual-signed, operator-authorized rotation and rejects forgery", () => {
    const { operator, authorize, record1 } = setup();
    expect(record1.schema).toBe(FEDERATION_NODE_KEY_ROTATION_SCHEMA);
    expect(verifyNodeKeyRotationRecord(record1, {
      expectedWorkspaceId: WORKSPACE,
      expectedNodeId: record1.node_id,
      expectedGeneration: 1,
      expectedOldKeyId: record1.old_key_id,
      expectedOldPublicKey: record1.old_public_key,
      expectedPreviousRecordHash: null,
      isOperatorAuthorized: authorize,
    }).ok).toBe(true);
    expect(verifyNodeKeyRotationRecord({ ...record1, old_key_signature: "AA" }, { isOperatorAuthorized: authorize }).ok).toBe(false);
    expect(verifyNodeKeyRotationRecord({ ...record1, new_key_signature: "AA" }, { isOperatorAuthorized: authorize }).ok).toBe(false);
    expect(verifyNodeKeyRotationRecord({ ...record1, reason: "tampered" }, { isOperatorAuthorized: authorize }).ok).toBe(false);
    expect(verifyNodeKeyRotationRecord(record1, { isOperatorAuthorized: () => false }).code).toBe("federation_operator_not_authorized");
    expect(verifyNodeKeyRotationRecord(record1, { isOperatorAuthorized: authorize, expectedGeneration: 2 }).code).toBe("federation_key_rotation_stale");
    expect(operator.operator_id).toBeTruthy();
  });

  it("requires the operator scope to bind the record and the old/new key ids", () => {
    const { authorize, record1 } = setup();
    const missingScope = { ...record1 } as Record<string, unknown>;
    delete missingScope.operator_scope;
    expect(verifyNodeKeyRotationRecord(missingScope, { isOperatorAuthorized: authorize }).ok).toBe(false);
    const badScope = {
      ...record1,
      operator_scope: { ...record1.operator_scope, new_key_id: record1.old_key_id },
    };
    expect(verifyNodeKeyRotationRecord(badScope, { isOperatorAuthorized: authorize }).ok).toBe(false);
    expect(keyRotationScopeSigningPayload(record1.operator_scope)).toMatchObject({ action: "rotate", generation: 1 });
    expect(keyRotationSigningPayload(record1)).toMatchObject({ node_id: record1.node_id, generation: 1 });
  });

  it("verifies a contiguous chain, keeps a stable node id, and enforces the grace windows", () => {
    const { genesis, second, third, authorize, record1, record2 } = setup();
    const chain = verifyNodeKeyRotationChain([record1, record2], {
      genesisPublicKey: genesis.public_key,
      expectedNodeId: genesis.node_id,
      expectedWorkspaceId: WORKSPACE,
      isOperatorAuthorized: authorize,
    });
    expect(chain.ok).toBe(true);
    expect(chain.node_id).toBe(genesis.node_id);
    expect(chain.generation).toBe(2);
    expect(chain.current_public_key).toBe(third.public_key);
    expect(chain.current_key_id).toBe(third.key_id);
    expect(chain.keys.map((entry) => entry.public_key)).toEqual([genesis.public_key, second.public_key, third.public_key]);

    const duringGrace = keyRotationAcceptedKeys(chain, NOW + 2000);
    expect(duringGrace.map((entry) => entry.key_id)).toEqual([genesis.key_id, second.key_id, third.key_id]);
    const afterFirstGrace = keyRotationAcceptedKeys(chain, NOW + 24 * 60 * 60_000);
    expect(afterFirstGrace.map((entry) => entry.key_id)).toEqual([second.key_id, third.key_id]);
    const afterAll = keyRotationAcceptedKeys(chain, NOW + 26 * 60 * 60_000);
    expect(afterAll.map((entry) => entry.key_id)).toEqual([third.key_id]);
    expect(resolveKeyRotationKey(chain, genesis.key_id, NOW + 26 * 60 * 60_000)).toBeNull();
    expect(resolveKeyRotationKey(chain, third.key_id, NOW + 26 * 60 * 60_000)?.public_key).toBe(third.public_key);
  });

  it("rotates a local identity twice, preserves node_id and persists the chain", () => {
    const genesis = generateNodeIdentity();
    const second = generateNodeIdentity();
    const third = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-rotation-"));
    const first = createRotatedNodeIdentity({
      current: genesis,
      newKey: second,
      operator,
      workspaceId: WORKSPACE,
      now: NOW,
      notBefore: NOW,
      notAfter: NOW + 24 * 60 * 60_000,
      reason: "local rotation 1",
      nonce: "local-nonce-0001",
    });
    expect(first.identity.node_id).toBe(genesis.node_id);
    expect(first.identity.public_key).toBe(second.public_key);
    expect(first.identity.key_generation).toBe(1);
    writeNodeIdentity(root, first.identity);
    const loaded1 = loadNodeIdentity(root);
    expect(loaded1?.node_id).toBe(genesis.node_id);
    expect(loaded1?.rotation_chain).toHaveLength(1);
    const secondRotation = createRotatedNodeIdentity({
      current: loaded1!,
      newKey: third,
      operator,
      workspaceId: WORKSPACE,
      now: NOW + 1000,
      notBefore: NOW + 1000,
      notAfter: NOW + 1000 + 24 * 60 * 60_000,
      reason: "local rotation 2",
      nonce: "local-nonce-0002",
    });
    writeNodeIdentity(root, secondRotation.identity);
    const loaded2 = loadNodeIdentity(root);
    expect(loaded2?.node_id).toBe(genesis.node_id);
    expect(loaded2?.public_key).toBe(third.public_key);
    expect(loaded2?.key_generation).toBe(2);
    expect(loaded2?.rotation_chain.map((entry) => entry.new_key_id)).toEqual([second.key_id, third.key_id]);
    expect(loaded2?.genesis_public_key).toBe(genesis.public_key);
  });

  it("persists a rotated identity as a verified v2 key file and rejects chain tampering", () => {
    const { genesis, third, authorize, record1, record2 } = setup();
    const rotated = {
      ...third,
      node_id: genesis.node_id,
      fingerprint: genesis.fingerprint,
      key_generation: 2,
      rotation_chain: [record1, record2],
      genesis_public_key: genesis.public_key,
    };
    const file = nodeIdentityToFile(rotated);
    expect(file.schema).toBe("usb-mesh-federation-node-key/v2");
    if (file.schema !== "usb-mesh-federation-node-key/v2") throw new Error("expected v2 node key file");
    const loaded = nodeIdentityFromFile(file);
    expect(loaded.node_id).toBe(genesis.node_id);
    expect(loaded.public_key).toBe(third.public_key);
    expect(loaded.key_generation).toBe(2);
    expect(loaded.rotation_chain).toHaveLength(2);
    expect(loaded.genesis_public_key).toBe(genesis.public_key);
    expect(authorize(record2.operator_signature.operator_public_key)).toBe(true);

    const tamperedChain = {
      ...file,
      rotation_chain: [
        record1,
        { ...record2, reason: "tampered after signing" },
      ],
    };
    expect(() => nodeIdentityFromFile(tamperedChain)).toThrowError(expect.objectContaining({ code: "federation_key_rotation_invalid" }));
    expect(() => nodeIdentityFromFile({ ...file, key_generation: 1 })).toThrowError(expect.objectContaining({ code: "federation_key_chain_invalid" }));
  });

  it("applies a relay-delivered key.rotate chain to a paired peer and refuses rollback/fork", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-rotation-peer-"));
    const local = loadOrCreateNodeIdentity(root).identity;
    loadOrCreateOperatorIdentity(root);
    const peerGenesis = generateNodeIdentity();
    const peerNext = generateNodeIdentity();
    const peerThird = generateNodeIdentity();
    const peerOperator = generateOperatorIdentity();
    const store = new FederationStateStore(root, local.node_id);
    const initial = createInitialFederationState({
      nodeId: local.node_id,
      workspaceId: WORKSPACE,
      relayUrl: "wss://127.0.0.1:1",
      relayFingerprint: "usb-mesh-relay:test",
    });
    store.save(initial);
    store.update((state) => {
      state.state = "PAIRED";
      pinOperatorKey(state, {
        operator_id: peerOperator.operator_id,
        public_key: peerOperator.public_key,
        workspace_id: WORKSPACE,
        source_node_id: peerGenesis.node_id,
        pinned_at: new Date(NOW).toISOString(),
      });
      upsertPeer(state, {
        node_id: peerGenesis.node_id,
        public_key: peerGenesis.public_key,
        workspace_id: WORKSPACE,
        relay_url: "wss://127.0.0.1:1",
        state: "PAIRED",
        paired_at: new Date(NOW).toISOString(),
        updated_at: new Date(NOW).toISOString(),
        pairing_token_hash: "a".repeat(64),
        last_seen_at: null,
        genesis_public_key: peerGenesis.public_key,
        key_generation: 0,
        key_id: peerGenesis.key_id,
        rotation_chain: [],
      });
    });
    const node = FederationNode.open({ stateRoot: root });
    const rotation = createRotatedNodeIdentity({
      current: peerGenesis, newKey: peerNext, operator: peerOperator,
      workspaceId: WORKSPACE, now: NOW, notBefore: NOW,
      notAfter: NOW + 24 * 60 * 60_000, nonce: "peer-rotate-nonce-1",
    });
    node.handleMessage({
      type: "key.rotate",
      protocol_version: "usb-mesh-federation/v1",
      node_id: peerGenesis.node_id,
      workspace_id: WORKSPACE,
      genesis_public_key: peerGenesis.public_key,
      key_generation: 1,
      rotation_chain: rotation.identity.rotation_chain,
    });
    let peer = store.require().peers.find((entry) => entry.node_id === peerGenesis.node_id);
    expect(peer?.public_key).toBe(peerNext.public_key);
    expect(peer?.key_generation).toBe(1);
    expect(peer?.rotation_chain).toHaveLength(1);

    // Rollback to the pre-rotation chain is ignored.
    node.handleMessage({
      type: "key.rotate",
      protocol_version: "usb-mesh-federation/v1",
      node_id: peerGenesis.node_id,
      workspace_id: WORKSPACE,
      genesis_public_key: peerGenesis.public_key,
      key_generation: 0,
      rotation_chain: [],
    });
    peer = store.require().peers.find((entry) => entry.node_id === peerGenesis.node_id);
    expect(peer?.public_key).toBe(peerNext.public_key);

    // A different successor at the same generation is a fork and must not replace the head.
    const fork = createRotatedNodeIdentity({
      current: peerGenesis, newKey: peerThird, operator: peerOperator,
      workspaceId: WORKSPACE, now: NOW + 1000, notBefore: NOW + 1000,
      notAfter: NOW + 1000 + 24 * 60 * 60_000, nonce: "peer-rotate-nonce-fork",
    });
    node.handleMessage({
      type: "key.rotate",
      protocol_version: "usb-mesh-federation/v1",
      node_id: peerGenesis.node_id,
      workspace_id: WORKSPACE,
      genesis_public_key: peerGenesis.public_key,
      key_generation: 1,
      rotation_chain: fork.identity.rotation_chain,
    });
    peer = store.require().peers.find((entry) => entry.node_id === peerGenesis.node_id);
    expect(peer?.public_key).toBe(peerNext.public_key);

    const duringGrace = node.peerKeyring(peerGenesis.node_id, NOW + 2000);
    expect(duringGrace?.keys.map((entry) => entry.key_id)).toEqual([peerGenesis.key_id, peerNext.key_id]);
    const oldBatch = createFederationBatch({
      identity: peerGenesis, workspaceId: WORKSPACE, originSeq: 1,
      prevBatchHash: FEDERATION_BATCH_GENESIS_HASH, recipients: [local.node_id],
      events: [{ event_id: "evt_rotation_old", event: { id: "evt_rotation_old" } }],
      now: NOW + 2000,
    });
    const newBatch = createFederationBatch({
      identity: rotation.identity, workspaceId: WORKSPACE, originSeq: 1,
      prevBatchHash: FEDERATION_BATCH_GENESIS_HASH, recipients: [local.node_id],
      events: [{ event_id: "evt_rotation_new", event: { id: "evt_rotation_new" } }],
      now: NOW + 2001,
    });
    expect(verifyFederationBatch(oldBatch, { originKeyring: duringGrace ?? undefined, now: NOW + 3000 }).ok).toBe(true);
    expect(verifyFederationBatch(newBatch, { originKeyring: duringGrace ?? undefined, now: NOW + 3000 }).ok).toBe(true);
    const afterGrace = node.peerKeyring(peerGenesis.node_id, NOW + 25 * 60 * 60_000);
    expect(afterGrace?.keys.map((entry) => entry.key_id)).toEqual([peerNext.key_id]);
    expect(verifyFederationBatch(oldBatch, { originKeyring: afterGrace ?? undefined, now: NOW + 3000 }).code).toBe("federation_key_retired");
    expect(verifyFederationBatch(newBatch, { originKeyring: afterGrace ?? undefined, now: NOW + 3000 }).ok).toBe(true);

    const outbound = createFederationBatch({
      identity: local, workspaceId: WORKSPACE, originSeq: 1,
      prevBatchHash: FEDERATION_BATCH_GENESIS_HASH, recipients: [peerGenesis.node_id],
      events: [{ event_id: "evt_receipt_rotation", event: { id: "evt_receipt_rotation" } }],
      now: NOW + 2000,
    });
    const oldReceipt = createDestinationReceipt({ identity: peerGenesis, batch: outbound, appliedSeq: 1, now: NOW + 2002 });
    const newReceipt = createDestinationReceipt({ identity: rotation.identity, batch: outbound, appliedSeq: 1, now: NOW + 2003 });
    expect(verifyDestinationReceipt(oldReceipt, { recipientKeyring: duringGrace ?? undefined, now: NOW + 3000 }).ok).toBe(true);
    expect(verifyDestinationReceipt(newReceipt, { recipientKeyring: duringGrace ?? undefined, now: NOW + 3000 }).ok).toBe(true);
    expect(verifyDestinationReceipt(oldReceipt, { recipientKeyring: afterGrace ?? undefined, now: NOW + 3000 }).code).toBe("federation_key_retired");
    expect(verifyDestinationReceipt(newReceipt, { recipientKeyring: afterGrace ?? undefined, now: NOW + 3000 }).ok).toBe(true);

    const authorityId = generateNodeIdentity().node_id;
    const requestInput = {
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: "cr_01J00000000000000000000000",
      request_seq: 1,
      workspace_id: WORKSPACE,
      authority_node_id: authorityId,
      requester_node_id: peerGenesis.node_id,
      action: "lock.acquire" as const,
      payload: {},
      issued_at: new Date(NOW + 2000).toISOString(),
      expires_at: new Date(NOW + 62_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    };
    const oldRequest = signCoordinationRequest(requestInput, peerGenesis);
    const newRequest = signCoordinationRequest({ ...requestInput, request_id: "cr_01J00000000000000000000001", request_seq: 2 }, rotation.identity);
    expect(verifyCoordinationRequestSignature(oldRequest, peerGenesis.public_key, duringGrace).ok).toBe(true);
    expect(verifyCoordinationRequestSignature(newRequest, peerNext.public_key, duringGrace).ok).toBe(true);
    expect(verifyCoordinationRequestSignature(oldRequest, peerGenesis.public_key, afterGrace).code).toBe("federation_key_retired");
    expect(verifyCoordinationRequestSignature(newRequest, peerNext.public_key, afterGrace).ok).toBe(true);

    const targetId = generateNodeIdentity().node_id;
    const oldRevocation = createRevocation({
      identity: peerGenesis, operator: peerOperator, targetNodeId: targetId,
      workspaceId: WORKSPACE, reason: "old-key revocation", generation: 1,
      now: NOW + 2000, scopeNonce: "revoke-nonce-old",
    });
    const newRevocation = createRevocation({
      identity: rotation.identity, operator: peerOperator, targetNodeId: targetId,
      workspaceId: WORKSPACE, reason: "new-key revocation", generation: 1,
      now: NOW + 2000, scopeNonce: "revoke-nonce-new",
    });
    const authorized = (operatorPublicKey: string) => operatorPublicKey === peerOperator.public_key;
    expect(verifyRevocationRecord({ revocation: oldRevocation, now: NOW + 3000, signerKeyring: duringGrace, isOperatorAuthorized: authorized }).ok).toBe(true);
    expect(verifyRevocationRecord({ revocation: newRevocation, now: NOW + 3000, signerKeyring: duringGrace, isOperatorAuthorized: authorized }).ok).toBe(true);
    expect(verifyRevocationRecord({ revocation: oldRevocation, now: NOW + 3000, signerKeyring: afterGrace, isOperatorAuthorized: authorized }).code).toBe("federation_key_retired");
    expect(verifyRevocationRecord({ revocation: newRevocation, now: NOW + 3000, signerKeyring: afterGrace, isOperatorAuthorized: authorized }).ok).toBe(true);
  });

  it("rotates via the rotate-node CLI and writes the v2 chain", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-rotate-cli-"));
    const own = loadOrCreateNodeIdentity(root).identity;
    const operator = loadOrCreateOperatorIdentity(root).identity;
    const peer = generateNodeIdentity();
    const store = new FederationStateStore(root, own.node_id);
    store.save(createInitialFederationState({
      nodeId: own.node_id, workspaceId: WORKSPACE,
      relayUrl: "wss://127.0.0.1:1", relayFingerprint: "usb-mesh-relay:test",
    }));
    store.update((state) => {
      state.state = "PAIRED";
      pinOperatorKey(state, {
        operator_id: operator.operator_id, public_key: operator.public_key,
        workspace_id: WORKSPACE, source_node_id: own.node_id,
        pinned_at: new Date(NOW).toISOString(),
      });
      upsertPeer(state, {
        node_id: peer.node_id, public_key: peer.public_key, workspace_id: WORKSPACE,
        relay_url: "wss://127.0.0.1:1", state: "PAIRED",
        paired_at: new Date(NOW).toISOString(), updated_at: new Date(NOW).toISOString(),
        pairing_token_hash: "b".repeat(64), last_seen_at: null,
      });
    });
    const cli = path.resolve("packages/mesh/bin/usb-mesh.mjs");
    const result = spawnSync(process.execPath, [
      cli, "federation", "rotate-node", "--root", root, "--reason", "cli-test", "--json",
    ], { encoding: "utf8" });
    expect(result.status, result.stderr || result.stdout).toBe(0);
    const body = JSON.parse(result.stdout);
    expect(body.rotated).toBe(true);
    expect(body.node_id).toBe(own.node_id);
    expect(body.key_generation).toBe(1);
    const loaded = loadNodeIdentity(root);
    expect(loaded?.node_id).toBe(own.node_id);
    expect(loaded?.key_generation).toBe(1);
    expect(loaded?.rotation_chain).toHaveLength(1);
    expect(loaded?.rotation_chain[0].reason).toBe("cli-test");
    const reopened = FederationNode.open({ stateRoot: root });
    expect(reopened.identity.node_id).toBe(own.node_id);
    expect(reopened.identity.key_id).toBe(body.new_key_id);
    expect(reopened.identity.key_generation).toBe(1);
    expect(reopened.identity.rotation_chain).toHaveLength(1);
  });

  it("pairs a rotated requester with a rotated target using stable node ids", () => {
    const pairingNow = Date.now();
    const requesterGenesis = generateNodeIdentity();
    const requesterNext = generateNodeIdentity();
    const requesterOperator = generateOperatorIdentity();
    const targetGenesis = generateNodeIdentity();
    const targetNext = generateNodeIdentity();
    const targetOperator = generateOperatorIdentity();
    const requester = createRotatedNodeIdentity({
      current: requesterGenesis, newKey: requesterNext, operator: requesterOperator,
      workspaceId: WORKSPACE, now: pairingNow - 1000, notBefore: pairingNow - 1000,
      notAfter: pairingNow - 1000 + 24 * 60 * 60_000, nonce: "pair-requester-rotation",
    }).identity;
    const target = createRotatedNodeIdentity({
      current: targetGenesis, newKey: targetNext, operator: targetOperator,
      workspaceId: WORKSPACE, now: pairingNow - 1000, notBefore: pairingNow - 1000,
      notAfter: pairingNow - 1000 + 24 * 60 * 60_000, nonce: "pair-target-rotation",
    }).identity;
    const request = createPairingRequest({
      identity: requester, operator: requesterOperator, workspaceId: WORKSPACE,
      targetNodeId: target.node_id, tokenHash: "c".repeat(64),
      expiresAt: new Date(pairingNow + 5 * 60_000).toISOString(),
      now: pairingNow, nonce: "pair-request-nonce-0001",
    });
    const verifiedRequest = verifyPairingRequest(request, { now: pairingNow });
    expect(verifiedRequest.ok, verifiedRequest.ok ? "" : verifiedRequest.detail).toBe(true);
    if (!verifiedRequest.ok) return;
    expect(verifiedRequest.value.requester_node_id).toBe(requesterGenesis.node_id);
    expect(verifiedRequest.value.requester_key_generation).toBe(1);

    const differentChainOperator = generateOperatorIdentity();
    const badRequester = createRotatedNodeIdentity({
      current: requesterGenesis, newKey: generateNodeIdentity(), operator: differentChainOperator,
      workspaceId: WORKSPACE, now: pairingNow - 1000, notBefore: pairingNow - 1000,
      notAfter: pairingNow - 1000 + 24 * 60 * 60_000, nonce: "pair-requester-wrong-operator",
    }).identity;
    const badRequest = createPairingRequest({
      identity: badRequester, operator: requesterOperator, workspaceId: WORKSPACE,
      targetNodeId: target.node_id, tokenHash: "d".repeat(64),
      expiresAt: new Date(pairingNow + 5 * 60_000).toISOString(),
      now: pairingNow, nonce: "pair-request-nonce-bad",
    });
    expect(verifyPairingRequest(badRequest, { now: pairingNow }).code).toBe("federation_operator_not_authorized");
    const approval = createPairingApproval({
      identity: target, operator: targetOperator, request: verifiedRequest.value,
      now: pairingNow + 1000, nonce: "pair-approve-nonce-0001",
    });
    const verifiedApproval = verifyPairingApproval(approval, {
      now: pairingNow + 1000,
      expectedRequesterNodeId: requesterGenesis.node_id,
      expectedTargetNodeId: targetGenesis.node_id,
      expectedTokenHash: "c".repeat(64),
      expectedRequestNonce: "pair-request-nonce-0001",
    });
    expect(verifiedApproval.ok, verifiedApproval.ok ? "" : verifiedApproval.detail).toBe(true);
    if (verifiedApproval.ok) {
      expect(verifiedApproval.value.target_node_id).toBe(targetGenesis.node_id);
      expect(verifiedApproval.value.approver_key_generation).toBe(1);
    }
  });

  it("keeps agent E2E content compatible with a rotated node signature", () => {
    const e2eRoot = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-rotation-e2e-"));
    const agentA = generateIdentity();
    const agentB = generateIdentity();
    const keysA = new E2eKeyStore(path.join(e2eRoot, "a"));
    const keysB = new E2eKeyStore(path.join(e2eRoot, "b"));
    const trust = new E2eTrustStore(e2eRoot);
    const senderEntry = keysA.loadOrCreate(agentA.agent_id).keys[0];
    const recipientEntry = keysB.loadOrCreate(agentB.agent_id).keys[0];
    trust.pin(createE2eKeyRecord({ identity: agentA, entry: senderEntry, generation: 1 }));
    const sendNonces = new E2eNonceRegistry(path.join(e2eRoot, "sender-nonces"));
    const receiveNonces = new E2eNonceRegistry(path.join(e2eRoot, "receiver-nonces"));
    const secret = "rotated node E2E compatibility";
    const envelope = encryptE2eMessage({
      mode: "DIRECT", workspace_id: WORKSPACE, message_id: "msg_rot_e2e_1",
      sender: { agent_id: agentA.agent_id, entry: senderEntry },
      recipients: [{ agent_id: agentB.agent_id, entry: recipientEntry }],
      plaintext: secret, nonceRegistry: sendNonces,
    });
    const genesis = generateNodeIdentity();
    const next = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const rotation = createRotatedNodeIdentity({
      current: genesis, newKey: next, operator, workspaceId: WORKSPACE,
      now: NOW, notBefore: NOW, notAfter: NOW + 24 * 60 * 60_000,
      nonce: "rotated-e2e-nonce",
    });
    const targetNodeId = generateNodeIdentity().node_id;
    const batch = createFederationBatch({
      identity: rotation.identity, workspaceId: WORKSPACE, originSeq: 1,
      prevBatchHash: FEDERATION_BATCH_GENESIS_HASH, recipients: [targetNodeId],
      events: [{ event_id: "evt_rot_e2e", event: { id: "evt_rot_e2e" }, content: envelope }],
      now: NOW + 2000,
    });
    expect(verifyFederationBatch(batch, {
      originKeyring: {
        node_id: genesis.node_id,
        keys: [
          { key_id: genesis.key_id, public_key: genesis.public_key },
          { key_id: next.key_id, public_key: next.public_key },
        ],
      },
      now: NOW + 3000,
    }).ok).toBe(true);
    const opened = decryptE2eMessage({
      envelope, recipient: { agent_id: agentB.agent_id, entry: recipientEntry },
      trust, workspace_id: WORKSPACE, nonceRegistry: receiveNonces,
    });
    expect(opened.plaintext.toString("utf8")).toBe(secret);
  });

  it("rotates an authority key with an operator-signed higher epoch while preserving fences and rejecting old-key grants", () => {
    const authorityNow = Date.now();
    const authorityGenesis = generateNodeIdentity();
    const authorityNext = generateNodeIdentity();
    const authorityOperator = generateOperatorIdentity();
    const rotated = createRotatedNodeIdentity({
      current: authorityGenesis, newKey: authorityNext, operator: authorityOperator,
      workspaceId: WORKSPACE, now: authorityNow - 1000, notBefore: authorityNow - 1000,
      notAfter: authorityNow - 1000 + 24 * 60 * 60_000, nonce: "authority-rotation-nonce",
    });
    const oldDesignation = createCoordinationAuthorityDesignation({
      operator: authorityOperator, workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id, authorityPublicKey: authorityGenesis.public_key,
      epoch: 1, generation: 1, now: authorityNow, ttlMs: 10 * 60_000, nonce: "authority-designation-old",
    });
    const newDesignation = createCoordinationAuthorityDesignation({
      operator: authorityOperator, workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id, authorityPublicKey: rotated.identity.public_key,
      epoch: 2, generation: 2, now: authorityNow, ttlMs: 10 * 60_000, nonce: "authority-designation-new",
      authorityGenesisPublicKey: authorityGenesis.public_key,
      authorityKeyGeneration: 1,
      authorityRotationChain: rotated.identity.rotation_chain,
      previousEpoch: 1,
      previousAuthorityNodeId: authorityGenesis.node_id,
      previousAuthorityPublicKey: authorityGenesis.public_key,
    });
    const operatorAuthorized = (publicKey: string) => publicKey === authorityOperator.public_key;
    expect(verifyCoordinationAuthorityDesignation(oldDesignation, {
      now: authorityNow, expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: authorityGenesis.node_id,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(true);
    expect(verifyCoordinationAuthorityDesignation(newDesignation, {
      now: authorityNow, expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: authorityGenesis.node_id,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(true);
    const tamperedPrevious = { ...newDesignation, previous_authority_public_key: rotated.identity.public_key };
    expect(verifyCoordinationAuthorityDesignation(tamperedPrevious, {
      now: authorityNow, expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: authorityGenesis.node_id,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(false);
    const legacyStyleRotated = { ...newDesignation };
    delete (legacyStyleRotated as Record<string, unknown>).authority_genesis_public_key;
    delete (legacyStyleRotated as Record<string, unknown>).authority_key_generation;
    delete (legacyStyleRotated as Record<string, unknown>).authority_rotation_chain;
    expect(verifyCoordinationAuthorityDesignation(legacyStyleRotated, {
      now: authorityNow, expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: authorityGenesis.node_id,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(false);
    // Compromised-authority recovery is a separate path: a new authority node
    // identity at a higher operator-signed epoch (fresh ledger/checkpoint).
    const replacement = generateNodeIdentity();
    const replacementDesignation = createCoordinationAuthorityDesignation({
      operator: authorityOperator, workspaceId: WORKSPACE,
      authorityNodeId: replacement.node_id, authorityPublicKey: replacement.public_key,
      epoch: 2, generation: 2, now: authorityNow, ttlMs: 10 * 60_000,
      nonce: "authority-replacement-designation",
      previousEpoch: 1,
      previousAuthorityNodeId: authorityGenesis.node_id,
      previousAuthorityPublicKey: authorityGenesis.public_key,
    });
    expect(verifyCoordinationAuthorityDesignation(replacementDesignation, {
      now: authorityNow, expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: replacement.node_id,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(true);

    const holderNodeId = generateNodeIdentity().node_id;
    const lock = {
      schema: FEDERATION_COORDINATION_GRANT_SCHEMA,
      authority_node_id: authorityGenesis.node_id,
      authority_epoch: 1,
      workspace_id: WORKSPACE,
      canonical_resource_id: "custom:authority-rotation",
      lock_id: "lck_01J00000000000000000000000",
      holder_node_id: holderNodeId,
      holder_agent_id: "agent-a",
      task_id: null,
      mode: "WRITE",
      fence: 7,
      lease_generation: 2,
      status: "ACTIVE",
      acquired_at: new Date(authorityNow).toISOString(),
      expires_at: new Date(authorityNow + 300_000).toISOString(),
      expires_at_ms: authorityNow + 300_000,
      lease_duration_ms: 300_000,
      enforcement: "advisory",
      fencing_note: "test lock",
      enforcement_adapter_id: null,
      enforcement_contract_version: null,
      enforcement_identity: null,
      token_signature: "",
      renewals: 0,
      status_changed_at: new Date(authorityNow).toISOString(),
      release_reason: null,
    };
    lock.token_signature = signNodePayload(fencingTokenSigningPayload(lock), authorityGenesis);
    const cachedGrant = signCoordinationResponse({
      schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
      request_id: "cr_01J00000000000000000000000",
      request_seq: 1,
      workspace_id: WORKSPACE,
      authority_node_id: authorityGenesis.node_id,
      requester_node_id: holderNodeId,
      action: "lock.acquire",
      ok: true,
      result: { lock },
      error: null,
      authority_epoch: 1,
      issued_at: new Date(authorityNow).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    }, authorityGenesis);
    const ledger = {
      schema: FEDERATION_COORDINATION_LEDGER_SCHEMA,
      workspace_id: WORKSPACE,
      authority_node_id: authorityGenesis.node_id,
      authority_epoch: 1,
      event_seq: 0,
      last_observed_at_ms: authorityNow,
      fences: { "custom:authority-rotation": { fence_high_water: 7, lease_generation_high_water: 2 } },
      locks: { "custom:authority-rotation": lock },
      tasks: {},
      request_high_water: {},
      seen_requests: [{
        request_id: "cr_01J00000000000000000000000",
        requester_node_id: holderNodeId,
        action: "lock.acquire",
        request_seq: 1,
        response: cachedGrant,
      }],
      seen_operator_nonces: [],
      events: [],
    };
    const ledgerPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-authority-rot-")), "authority-ledger.json");
    fs.writeFileSync(ledgerPath, JSON.stringify(ledger));
    const oldCheckpoint = createCoordinationCheckpointFromLedger({
      ledger, authorityPublicKey: authorityGenesis.public_key, authorityEpoch: 1,
      operator: authorityOperator, checkpointSeq: 1, previousCheckpointHash: null,
      now: authorityNow, nonce: "authority-checkpoint-old",
    });
    const newCheckpoint = createCoordinationCheckpointFromLedger({
      ledger, authorityPublicKey: rotated.identity.public_key, authorityEpoch: 2,
      authorityGenesisPublicKey: authorityGenesis.public_key,
      authorityKeyGeneration: 1,
      authorityRotationChain: rotated.identity.rotation_chain,
      operator: authorityOperator, checkpointSeq: 2,
      previousCheckpointHash: coordinationCheckpointHash(oldCheckpoint),
      now: authorityNow, nonce: "authority-checkpoint-new",
    });
    expect(verifyCoordinationCheckpoint(newCheckpoint, {
      expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: authorityGenesis.node_id,
      expectedAuthorityPublicKey: rotated.identity.public_key, expectedAuthorityEpoch: 2,
      expectedAuthorityGenesisPublicKey: authorityGenesis.public_key,
      expectedAuthorityKeyGeneration: 1,
      expectedAuthorityRotationChain: rotated.identity.rotation_chain,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(true);
    expect(verifyCoordinationCheckpoint(oldCheckpoint, {
      expectedWorkspaceId: WORKSPACE, expectedAuthorityNodeId: authorityGenesis.node_id,
      expectedAuthorityPublicKey: rotated.identity.public_key, expectedAuthorityEpoch: 2,
      expectedAuthorityGenesisPublicKey: authorityGenesis.public_key,
      expectedAuthorityKeyGeneration: 1,
      expectedAuthorityRotationChain: rotated.identity.rotation_chain,
      isOperatorAuthorized: operatorAuthorized,
    }).ok).toBe(false);

    const requesterNodeId = generateNodeIdentity().node_id;
    const responseBase = {
      schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
      request_id: "cr_01J00000000000000000000000",
      request_seq: 1,
      workspace_id: WORKSPACE,
      authority_node_id: authorityGenesis.node_id,
      requester_node_id: requesterNodeId,
      action: "lock.acquire" as const,
      ok: true,
      result: null,
      error: null,
      issued_at: new Date(authorityNow).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    };
    const oldResponse = signCoordinationResponse({ ...responseBase, authority_epoch: 1 }, authorityGenesis);
    const newResponse = signCoordinationResponse({ ...responseBase, authority_epoch: 2 }, rotated.identity);
    const expectedNew = {
      authorityPublicKey: rotated.identity.public_key,
      authorityNodeId: authorityGenesis.node_id,
      workspaceId: WORKSPACE,
      requesterNodeId,
      requestId: responseBase.request_id,
      requestSeq: 1,
      action: "lock.acquire" as const,
      authorityKeyring: authorityCurrentKeyring(newDesignation),
    };
    expect(verifyCoordinationResponse(oldResponse, expectedNew).code).toBe("federation_key_retired");
    expect(verifyCoordinationResponse(newResponse, expectedNew).ok).toBe(true);
    expect(verifyCoordinationResponse(newResponse, {
      ...expectedNew,
      authorityPublicKey: authorityGenesis.public_key,
      authorityKeyring: authorityCurrentKeyring(oldDesignation),
    }).ok).toBe(false);

    const authority = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id,
      identity: rotated.identity,
      authorityEpoch: 2,
      ledgerPath,
      now: () => authorityNow,
      resolveRequester: () => ({ ok: true, publicKey: holderNodeId }),
      isOperatorAuthorized: operatorAuthorized,
    });
    expect(authority.ledger.authority_epoch).toBe(2);
    expect(authority.ledger.fences["custom:authority-rotation"]).toEqual({ fence_high_water: 7, lease_generation_high_water: 2 });
    const migratedLock = authority.ledger.locks["custom:authority-rotation"];
    expect(migratedLock.fence).toBe(7);
    expect(migratedLock.authority_epoch).toBe(2);
    expect(verifyNodePayload(fencingTokenSigningPayload(migratedLock), migratedLock.token_signature, rotated.identity.public_key)).toBe(true);
    expect(verifyNodePayload(fencingTokenSigningPayload(migratedLock), migratedLock.token_signature, authorityGenesis.public_key)).toBe(false);
    const migratedResponse = authority.ledger.seen_requests[0]?.response;
    expect(migratedResponse?.authority_epoch).toBe(2);
    expect(migratedResponse?.signature.key_id).toBe(rotated.identity.key_id);
    expect(verifyNodePayload(
      coordinationResponseSigningPayload(migratedResponse!),
      migratedResponse!.signature.value,
      rotated.identity.public_key,
    )).toBe(true);
    const cachedLock = migratedResponse?.result?.lock as CoordinationLockRecord | undefined;
    expect(cachedLock?.lock_id).toBe(lock.lock_id);
    expect(cachedLock?.authority_epoch).toBe(2);
    expect(cachedLock?.token_signature).toBe(migratedLock.token_signature);
    expect(() => new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id,
      identity: rotated.identity,
      authorityEpoch: 1,
      ledgerPath,
      now: () => authorityNow,
      resolveRequester: () => ({ ok: true, publicKey: holderNodeId }),
      isOperatorAuthorized: operatorAuthorized,
    })).toThrowError(expect.objectContaining({ code: "federation_authority_rollback" }));
    const staleAuthority = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id,
      identity: rotated.identity,
      authorityEpoch: 2,
      ledgerPath,
      now: () => authorityNow,
      resolveRequester: () => ({ ok: true, publicKey: holderNodeId }),
      isOperatorAuthorized: operatorAuthorized,
      isCurrent: () => false,
    });
    const staleResponse = staleAuthority.handleRequest({});
    expect(staleResponse.ok).toBe(false);
    expect(staleResponse.error?.code).toBe("federation_authority_rollback");
    const adapter = new FencedKvAdapter({
      dataDir: fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-authority-adapter-")),
      workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id,
      authorityPublicKey: rotated.identity.public_key,
      authorityGenesisPublicKey: authorityGenesis.public_key,
      authorityKeyGeneration: 1,
      authorityRotationChain: rotated.identity.rotation_chain,
    });
    expect(adapter.authorityNodeId).toBe(authorityGenesis.node_id);
    expect(() => new FencedKvAdapter({
      dataDir: fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-authority-adapter-old-")),
      workspaceId: WORKSPACE,
      authorityNodeId: authorityGenesis.node_id,
      authorityPublicKey: authorityGenesis.public_key,
      authorityGenesisPublicKey: authorityGenesis.public_key,
      authorityKeyGeneration: 1,
      authorityRotationChain: rotated.identity.rotation_chain,
    })).toThrowError(expect.objectContaining({ code: "federation_fence_unenforceable" }));
  });

  it("rotates the authority through the authority rotate CLI and advances the checkpoint chain", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-authority-cli-"));
    const now = Date.now();
    const authority = loadOrCreateNodeIdentity(root).identity;
    const operator = loadOrCreateOperatorIdentity(root).identity;
    const store = new FederationStateStore(root, authority.node_id);
    store.save(createInitialFederationState({
      nodeId: authority.node_id, workspaceId: WORKSPACE,
      relayUrl: "wss://127.0.0.1:1", relayFingerprint: "usb-mesh-relay:test",
    }));
    store.update((state) => {
      pinOperatorKey(state, {
        operator_id: operator.operator_id, public_key: operator.public_key,
        workspace_id: WORKSPACE, source_node_id: authority.node_id,
        pinned_at: new Date(now).toISOString(),
      });
    });
    const ledger = {
      schema: FEDERATION_COORDINATION_LEDGER_SCHEMA,
      workspace_id: WORKSPACE,
      authority_node_id: authority.node_id,
      authority_epoch: 1,
      event_seq: 0,
      last_observed_at_ms: now,
      fences: { "custom:authority-cli": { fence_high_water: 3, lease_generation_high_water: 1 } },
      locks: {},
      tasks: {},
      request_high_water: {},
      seen_requests: [],
      seen_operator_nonces: [],
      events: [],
    };
    const paths = coordinationPaths(root);
    fs.mkdirSync(path.dirname(paths.ledger), { recursive: true });
    fs.writeFileSync(paths.ledger, JSON.stringify(ledger));
    const designation = createCoordinationAuthorityDesignation({
      operator, workspaceId: WORKSPACE, authorityNodeId: authority.node_id,
      authorityPublicKey: authority.public_key, epoch: 1, generation: 1,
      now, ttlMs: 10 * 60_000, nonce: "authority-cli-old-designation",
    });
    writeCoordinationAuthorityConfig(root, designation);
    const checkpoint = createCoordinationCheckpointFromLedger({
      ledger, authorityPublicKey: authority.public_key, authorityEpoch: 1,
      operator, checkpointSeq: 1, previousCheckpointHash: null,
      now, nonce: "authority-cli-old-checkpoint",
    });
    writeCoordinationCheckpointConfig(root, checkpoint);
    const cli = path.resolve("packages/mesh/bin/usb-mesh.mjs");
    const runtimeFile = path.join(root, "federation", "runtime.json");
    fs.writeFileSync(runtimeFile, JSON.stringify({
      schema: "usb-mesh-federation-runtime/v1", pid: process.pid, node_id: authority.node_id,
      relay_url: null, connected: false, started_at: new Date(now).toISOString(),
      updated_at: new Date(now).toISOString(), reconnect_attempts: 0,
      last_error: null, session_id: null, tls_version: null,
    }));
    const blocked = spawnSync(process.execPath, [
      cli, "federation", "authority", "rotate", "--root", root, "--json",
    ], { encoding: "utf8" });
    expect(blocked.status).not.toBe(0);
    expect(`${blocked.stderr}\n${blocked.stdout}`).toContain("stop the authority federation daemon");
    fs.rmSync(runtimeFile);
    const result = spawnSync(process.execPath, [
      cli, "federation", "authority", "rotate", "--root", root, "--reason", "authority-cli-test", "--json",
    ], { encoding: "utf8" });
    expect(result.status, result.stderr || result.stdout).toBe(0);
    const body = JSON.parse(result.stdout);
    expect(body.rotated).toBe(true);
    expect(body.authority_node_id).toBe(authority.node_id);
    expect(body.epoch).toBe(2);
    expect(body.authority_key_generation).toBe(1);
    expect(body.checkpoint_seq).toBe(2);
    expect(body.previous_epoch).toBe(1);
    const loadedIdentity = loadNodeIdentity(root);
    expect(loadedIdentity?.node_id).toBe(authority.node_id);
    expect(loadedIdentity?.key_generation).toBe(1);
    const rawDesignation = readCoordinationAuthorityConfig(root);
    const newDesignation = verifyCoordinationAuthorityDesignation(rawDesignation, {
      now: Date.now(),
      expectedWorkspaceId: WORKSPACE,
      expectedAuthorityNodeId: authority.node_id,
      isOperatorAuthorized: (publicKey) => publicKey === operator.public_key,
    });
    expect(newDesignation.ok, newDesignation.detail).toBe(true);
    if (newDesignation.ok && newDesignation.designation) {
      expect(newDesignation.designation.authority_public_key).toBe(loadedIdentity?.public_key);
      expect(newDesignation.designation.authority_key_generation).toBe(1);
      expect(newDesignation.designation.previous_epoch).toBe(1);
      expect(newDesignation.designation.previous_authority_public_key).toBe(authority.public_key);
    }
    const rawCheckpoint = readCoordinationCheckpointConfig(root);
    const newCheckpoint = verifyCoordinationCheckpoint(rawCheckpoint, {
      expectedWorkspaceId: WORKSPACE,
      expectedAuthorityNodeId: authority.node_id,
      expectedAuthorityPublicKey: loadedIdentity?.public_key,
      expectedAuthorityEpoch: 2,
      expectedAuthorityGenesisPublicKey: authority.public_key,
      expectedAuthorityKeyGeneration: 1,
      expectedAuthorityRotationChain: loadedIdentity?.rotation_chain,
      isOperatorAuthorized: (publicKey) => publicKey === operator.public_key,
    });
    expect(newCheckpoint.ok, newCheckpoint.detail).toBe(true);
    if (newCheckpoint.ok && newCheckpoint.checkpoint) {
      expect(newCheckpoint.checkpoint.checkpoint_seq).toBe(2);
      expect(newCheckpoint.checkpoint.previous_checkpoint_hash).toBe(coordinationCheckpointHash(checkpoint));
    }
  });

  it("rejects broken links, forks, generation gaps and wrong genesis keys", () => {
    const { genesis, operator, authorize, record1 } = setup();
    const forkGenesis = generateNodeIdentity();
    const forkSecond = generateNodeIdentity();
    const fork = createNodeKeyRotationRecord({
      operator,
      workspaceId: WORKSPACE,
      nodeId: forkGenesis.node_id,
      generation: 1,
      previousRecordHash: null,
      oldKey: material(forkGenesis),
      newKey: material(forkSecond),
      now: NOW,
      notBefore: NOW,
      notAfter: NOW + 24 * 60 * 60_000,
      nonce: "rotation-nonce-fork",
    });
    expect(verifyNodeKeyRotationChain([record1, fork], {
      genesisPublicKey: genesis.public_key,
      expectedNodeId: genesis.node_id,
      expectedWorkspaceId: WORKSPACE,
      isOperatorAuthorized: authorize,
    }).ok).toBe(false);
    expect(verifyNodeKeyRotationChain([fork], {
      genesisPublicKey: genesis.public_key,
      expectedNodeId: genesis.node_id,
      expectedWorkspaceId: WORKSPACE,
      isOperatorAuthorized: authorize,
    }).ok).toBe(false);
    expect(verifyNodeKeyRotationChain([record1], {
      genesisPublicKey: forkGenesis.public_key,
      expectedNodeId: genesis.node_id,
      expectedWorkspaceId: WORKSPACE,
      isOperatorAuthorized: authorize,
    }).ok).toBe(false);
    expect(verifyNodeKeyRotationChain([], {
      genesisPublicKey: genesis.public_key,
      expectedNodeId: genesis.node_id,
      expectedWorkspaceId: WORKSPACE,
      isOperatorAuthorized: authorize,
    }).generation).toBe(0);
  });
});
