/**
 * Adversarial suite (phase 7.4.1): operator-signed authority checkpoints,
 * safe bootstrap of a fresh client, checkpoint-chain continuity/rollback and
 * designation epoch rollback. The local-latch and designation deletion /
 * downgrade attacks are exercised by scripts/check-federation-7.3.mjs against
 * a real local mesh daemon.
 *
 * No skips. No vendor/model calls.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CoordinationAuthority,
  FEDERATION_COORDINATION_LEDGER_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  FederationCoordinator,
  FederationError,
  createCoordinationAuthorityDesignation,
  createCoordinationCheckpointFromLedger,
  generateCoordinationE2eKeyEntry,
  generateNodeIdentity,
  generateOperatorIdentity,
  readCoordinationCheckpointConfig,
  readCoordinationClientState,
  verifyCoordinationCheckpoint,
  coordinationCheckpointHash,
  writeCoordinationCheckpointConfig,
  writeCoordinationClientState,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000C";
const BASE_NOW = 1_800_000_000_000;

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-checkpoint-"));
}

function ledger(workspace: string, authorityNodeId: string, fences: Record<string, number>, taskClaims: Record<string, number> = {}) {
  return {
    schema: FEDERATION_COORDINATION_LEDGER_SCHEMA,
    workspace_id: workspace,
    authority_node_id: authorityNodeId,
    authority_epoch: 1,
    event_seq: 0,
    last_observed_at_ms: BASE_NOW,
    fences: Object.fromEntries(Object.entries(fences).map(([resource, fence]) => [
      resource,
      { fence_high_water: fence, lease_generation_high_water: fence },
    ])),
    locks: {},
    tasks: Object.fromEntries(Object.entries(taskClaims).map(([taskId, fence]) => [
      taskId,
      { task_id: taskId, claim_fence_high_water: fence },
    ])),
    request_high_water: {},
    seen_requests: [],
    seen_operator_nonces: [],
    events: [],
  } as never;
}

function fakeNode(identity: ReturnType<typeof generateNodeIdentity>, stateRoot: string, operator: ReturnType<typeof generateOperatorIdentity>, pinnedOperators: string[] = []) {
  const state = {
    state: "PAIRED",
    workspace_id: WORKSPACE,
    revocations: [] as unknown[],
    operator_keys: pinnedOperators.map((publicKey) => ({
      operator_id: "op_test",
      public_key: publicKey,
      workspace_id: WORKSPACE,
      source_node_id: "usb-mesh-node:test",
      pinned_at: new Date(BASE_NOW).toISOString(),
    })),
  };
  return {
    stateRoot,
    identity,
    operator,
    connected: false,
    store: { load: () => state },
    setCoordinationHandler: () => undefined,
    onRevocation: () => () => undefined,
    sendFrame: () => false,
  } as never;
}

const e2eByNode = new Map<string, ReturnType<typeof generateCoordinationE2eKeyEntry>>();
function e2eFor(authority: ReturnType<typeof generateNodeIdentity>) {
  let entry = e2eByNode.get(authority.node_id);
  if (!entry) {
    entry = generateCoordinationE2eKeyEntry(BASE_NOW);
    e2eByNode.set(authority.node_id, entry);
  }
  return entry;
}

function designationFor(operator: ReturnType<typeof generateOperatorIdentity>, authority: ReturnType<typeof generateNodeIdentity>) {
  const e2e = e2eFor(authority);
  return createCoordinationAuthorityDesignation({
    operator,
    workspaceId: WORKSPACE,
    authorityNodeId: authority.node_id,
    authorityPublicKey: authority.public_key,
    authorityE2ePublicKey: e2e.public_key,
    authorityE2eKeyId: e2e.key_id,
    epoch: 1,
    now: BASE_NOW,
  });
}

describe("phase 7.4.1 safe authority bootstrap and checkpoint continuity", () => {
  it("refuses a fresh client without an operator-signed checkpoint and seeds high-water from a valid checkpoint", () => {
    const root = tempRoot();
    const authority = generateNodeIdentity();
    const client = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const nodeOperator = generateOperatorIdentity();
    const designation = designationFor(operator, authority);
    const checkpoint = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 3 }, { "task_a": 2 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 1,
      previousCheckpointHash: null,
      now: BASE_NOW,
    });
    const node = fakeNode(client, root, nodeOperator, [operator.public_key]);

    expect(() => new FederationCoordinator({
      node,
      workspaceId: WORKSPACE,
      designation,
      now: () => BASE_NOW,
    })).toThrowError(expect.objectContaining({ code: "federation_authority_bootstrap_required" }));
    expect(readCoordinationClientState(root)).toBeNull();

    writeCoordinationCheckpointConfig(root, checkpoint);
    const coordinator = new FederationCoordinator({
      node,
      workspaceId: WORKSPACE,
      designation,
      now: () => BASE_NOW,
    });
    const clientState = readCoordinationClientState(root);
    expect(clientState?.checkpoint_seq_high_water).toBe(1);
    expect(clientState?.checkpoint_hash).toBe(coordinationCheckpointHash(checkpoint));
    expect(clientState?.authority_epoch_high_water).toBe(1);
    expect(clientState?.fence_high_water["file:a.ts"]).toBe(3);
    expect(clientState?.task_claim_fence_high_water.task_a).toBe(2);
    coordinator.close();
  });

  it("rejects tampered, wrong-workspace, wrong-authority, wrong-epoch and unpinned-operator checkpoints", () => {
    const authority = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const otherOperator = generateOperatorIdentity();
    const checkpoint = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 2 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 1,
      previousCheckpointHash: null,
      now: BASE_NOW,
    });
    const tampered = { ...checkpoint, fence_high_water: { "file:a.ts": 99 } };
    expect(verifyCoordinationCheckpoint(tampered).code).toBe("federation_authority_checkpoint_invalid");
    expect(verifyCoordinationCheckpoint(checkpoint, { expectedWorkspaceId: "ws_01J0000000000000000000000D" }).code).toBe("federation_workspace_mismatch");
    expect(verifyCoordinationCheckpoint(checkpoint, { expectedAuthorityPublicKey: generateNodeIdentity().public_key }).code).toBe("federation_operator_scope_invalid");
    expect(verifyCoordinationCheckpoint(checkpoint, { expectedAuthorityEpoch: 2 }).code).toBe("federation_authority_epoch_mismatch");
    expect(verifyCoordinationCheckpoint(checkpoint, { isOperatorAuthorized: () => false }).code).toBe("federation_operator_not_authorized");
    const otherCheckpoint = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 2 }),
      authorityPublicKey: authority.public_key,
      operator: otherOperator,
      checkpointSeq: 1,
      previousCheckpointHash: null,
      now: BASE_NOW,
    });
    expect(verifyCoordinationCheckpoint(otherCheckpoint, {
      isOperatorAuthorized: (publicKey) => publicKey === operator.public_key,
    }).code).toBe("federation_operator_not_authorized");
  });

  it("requires a contiguous signed checkpoint chain and rejects rollback or a same-sequence fork", () => {
    const root = tempRoot();
    const authority = generateNodeIdentity();
    const client = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const nodeOperator = generateOperatorIdentity();
    const designation = designationFor(operator, authority);
    const node = fakeNode(client, root, nodeOperator, [operator.public_key]);
    const cp1 = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 2 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 1,
      previousCheckpointHash: null,
      now: BASE_NOW,
    });
    const hash1 = coordinationCheckpointHash(cp1);
    const cp2 = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 3 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 2,
      previousCheckpointHash: hash1,
      now: BASE_NOW,
    });
    const hash2 = coordinationCheckpointHash(cp2);
    const cp2Fork = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 99 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 2,
      previousCheckpointHash: hash1,
      now: BASE_NOW,
    });
    const cp3BadPrev = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 4 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 3,
      previousCheckpointHash: `sha256:${"0".repeat(64)}`,
      now: BASE_NOW,
    });
    const cp3 = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authority.node_id, { "file:a.ts": 4 }),
      authorityPublicKey: authority.public_key,
      operator,
      checkpointSeq: 3,
      previousCheckpointHash: hash2,
      now: BASE_NOW,
    });

    writeCoordinationCheckpointConfig(root, cp1);
    const c1 = new FederationCoordinator({ node, workspaceId: WORKSPACE, designation, now: () => BASE_NOW });
    c1.close();
    writeCoordinationCheckpointConfig(root, cp2);
    const c2 = new FederationCoordinator({ node, workspaceId: WORKSPACE, designation, now: () => BASE_NOW });
    c2.close();
    expect(readCoordinationClientState(root)?.checkpoint_seq_high_water).toBe(2);
    expect(readCoordinationClientState(root)?.checkpoint_hash).toBe(hash2);

    writeCoordinationCheckpointConfig(root, cp1);
    expect(() => new FederationCoordinator({ node, workspaceId: WORKSPACE, designation, now: () => BASE_NOW }))
      .toThrowError(expect.objectContaining({ code: "federation_authority_checkpoint_rollback" }));
    writeCoordinationCheckpointConfig(root, cp2Fork);
    expect(() => new FederationCoordinator({ node, workspaceId: WORKSPACE, designation, now: () => BASE_NOW }))
      .toThrowError(expect.objectContaining({ code: "federation_authority_checkpoint_rollback" }));
    writeCoordinationCheckpointConfig(root, cp3BadPrev);
    expect(() => new FederationCoordinator({ node, workspaceId: WORKSPACE, designation, now: () => BASE_NOW }))
      .toThrowError(expect.objectContaining({ code: "federation_authority_checkpoint_rollback" }));

    writeCoordinationCheckpointConfig(root, cp3);
    const c3 = new FederationCoordinator({ node, workspaceId: WORKSPACE, designation, now: () => BASE_NOW });
    c3.close();
    expect(readCoordinationClientState(root)?.checkpoint_seq_high_water).toBe(3);
    expect(readCoordinationClientState(root)?.fence_high_water["file:a.ts"]).toBe(4);
  });

  it("rejects designation epoch rollback and requires a checkpoint when the authority node changes", () => {
    const operator = generateOperatorIdentity();
    const authorityA = generateNodeIdentity();
    const authorityB = generateNodeIdentity();
    const client = generateNodeIdentity();
    const nodeOperator = generateOperatorIdentity();
    const designationA = designationFor(operator, authorityA);
    const designationB = designationFor(operator, authorityB);

    const rootA = tempRoot();
    writeCoordinationClientState(rootA, {
      schema: "usb-mesh-coordination-cache/v1",
      workspace_id: WORKSPACE,
      node_id: client.node_id,
      authority_node_id: authorityA.node_id,
      next_request_seq: 2,
      authority_epoch_high_water: 2,
      fence_high_water: {},
      task_claim_fence_high_water: {},
      last_sync_at: null,
      checkpoint_seq_high_water: 0,
      checkpoint_hash: null,
    });
    expect(() => new FederationCoordinator({
      node: fakeNode(client, rootA, nodeOperator),
      workspaceId: WORKSPACE,
      designation: designationA,
      now: () => BASE_NOW,
    })).toThrowError(expect.objectContaining({ code: "federation_authority_rollback" }));

    const rootB = tempRoot();
    writeCoordinationClientState(rootB, {
      schema: "usb-mesh-coordination-cache/v1",
      workspace_id: WORKSPACE,
      node_id: client.node_id,
      authority_node_id: authorityA.node_id,
      next_request_seq: 2,
      authority_epoch_high_water: 1,
      fence_high_water: { "file:a.ts": 2 },
      task_claim_fence_high_water: {},
      last_sync_at: null,
      checkpoint_seq_high_water: 0,
      checkpoint_hash: null,
    });
    expect(() => new FederationCoordinator({
      node: fakeNode(client, rootB, nodeOperator),
      workspaceId: WORKSPACE,
      designation: designationB,
      now: () => BASE_NOW,
    })).toThrowError(expect.objectContaining({ code: "federation_authority_bootstrap_required" }));

    const checkpointB = createCoordinationCheckpointFromLedger({
      ledger: ledger(WORKSPACE, authorityB.node_id, { "file:a.ts": 7 }),
      authorityPublicKey: authorityB.public_key,
      operator,
      checkpointSeq: 1,
      previousCheckpointHash: null,
      now: BASE_NOW,
    });
    writeCoordinationCheckpointConfig(rootB, checkpointB);
    const coordinator = new FederationCoordinator({
      node: fakeNode(client, rootB, nodeOperator, [operator.public_key]),
      workspaceId: WORKSPACE,
      designation: designationB,
      now: () => BASE_NOW,
    });
    coordinator.close();
    expect(readCoordinationClientState(rootB)?.authority_node_id).toBe(authorityB.node_id);
    expect(readCoordinationClientState(rootB)?.fence_high_water["file:a.ts"]).toBe(7);
    expect(readCoordinationClientState(rootB)?.next_request_seq).toBe(1);
  });

  it("seeds the designated authority node from its own durable ledger without an external checkpoint", () => {
    const root = tempRoot();
    const authorityIdentity = generateNodeIdentity();
    const operator = generateOperatorIdentity();
    const ledgerPath = path.join(root, "ledger.json");
    const authority = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: authorityIdentity.node_id,
      identity: authorityIdentity,
      authorityEpoch: 1,
      ledgerPath,
      coordinationE2eKey: e2eFor(authorityIdentity),
      now: () => BASE_NOW,
    });
    authority.ledger.fences["file:local.ts"] = { fence_high_water: 5, lease_generation_high_water: 5 };
    const designation = designationFor(operator, authorityIdentity);
    const node = fakeNode(authorityIdentity, root, generateOperatorIdentity());
    const coordinator = new FederationCoordinator({
      node,
      workspaceId: WORKSPACE,
      designation,
      localAuthority: authority,
      now: () => BASE_NOW,
    });
    coordinator.close();
    expect(readCoordinationClientState(root)?.fence_high_water["file:local.ts"]).toBe(5);
    expect(readCoordinationCheckpointConfig(root)).toBeNull();
    void readCoordinationCheckpointConfig;
  });
});
