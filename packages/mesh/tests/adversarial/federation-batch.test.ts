/**
 * Adversarial suite (phase 7.2): signed federation batches, origin chains,
 * replay/rollback/gap handling, durable cursor crash recovery, receipts and
 * access-control gates.
 *
 * Real node crypto (Ed25519), real FederationReplicationEngine state files and
 * real FileStore applications; no relay process is needed for these protocol
 * attacks (the real-relay/two-daemon integration lives in
 * scripts/check-federation-7.2.mjs). No skips, no vendor/model calls.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  FEDERATION_BATCH_GENESIS_HASH,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_RELAY_RECEIPT_SCHEMA,
  FederationReplicationEngine,
  batchSigningPayload,
  createDestinationReceipt,
  createFederationBatch,
  encodeBase32,
  federationBatchHash,
  generateNodeIdentity,
  isDestinationReceipt,
  isRelayReceipt,
  relayReceiptSigningPayload,
  signNodePayload,
  verifyDestinationReceipt,
  verifyFederationBatch,
  verifyRelayReceipt,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000A";

function makeEvent(messageId: string) {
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
    payload: { message_id: messageId, text: `text-${messageId}` },
    prev_hash: `sha256:${"0".repeat(64)}`,
    hash: `sha256:${"1".repeat(64)}`,
  };
}

function batch(identity: ReturnType<typeof generateNodeIdentity>, seq: number, prev: string, messageId: string, recipients: string[]) {
  const event = makeEvent(messageId);
  return createFederationBatch({
    identity,
    workspaceId: WORKSPACE,
    originSeq: seq,
    prevBatchHash: prev,
    recipients,
    events: [{ event_id: event.id, event }],
  });
}

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-batch-"));
}

describe("federation batch integrity and replay", () => {
  it("refuses tampered, wrong-version, oversized and wrong-workspace batches without partial apply", () => {
    const origin = generateNodeIdentity();
    const receiverId = generateNodeIdentity();
    const valid = batch(origin, 1, FEDERATION_BATCH_GENESIS_HASH, "m1", [receiverId.node_id]);

    const tampered = JSON.parse(JSON.stringify(valid));
    tampered.events[0].event.payload.text = "tampered";
    expect(verifyFederationBatch(tampered, { originPublicKey: origin.public_key }).code).toBe("federation_signature_invalid");

    const wrongVersion = JSON.parse(JSON.stringify(valid));
    wrongVersion.protocol_version = "usb-mesh-federation/v0";
    expect(verifyFederationBatch(wrongVersion, { originPublicKey: origin.public_key }).code).toBe("federation_version_unsupported");

    const root = tempRoot();
    const applied: string[] = [];
    const engine = new FederationReplicationEngine({
      stateRoot: root,
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: (item) => applied.push(item.event_id),
    });
    const badWorkspace = createFederationBatch({
      identity: origin,
      workspaceId: "ws_01J0000000000000000000000B",
      originSeq: 1,
      prevBatchHash: FEDERATION_BATCH_GENESIS_HASH,
      recipients: [receiverId.node_id],
      events: [{ event_id: "evt_x", event: makeEvent("x") }],
    });
    expect(engine.receiveBatch(badWorkspace, { originPublicKey: origin.public_key }).code).toBe("federation_workspace_mismatch");
    expect(applied).toHaveLength(0);
    expect(engine.receiveBatch(valid, { originPublicKey: origin.public_key }).ok).toBe(true);
    expect(applied).toEqual(["evt_m1"]);

    const tooMany = Array.from({ length: 257 }, (_, index) => {
      const event = makeEvent(`bulk-${index}`);
      return { event_id: event.id, event };
    });
    expect(() => createFederationBatch({
      identity: origin,
      workspaceId: WORKSPACE,
      originSeq: 2,
      prevBatchHash: federationBatchHash(valid),
      recipients: [receiverId.node_id],
      events: tooMany,
    })).toThrowError(/federation_batch_too_large/);
    expect(batchSigningPayload(valid).protocol_version).toBe(FEDERATION_PROTOCOL_VERSION);
  });

  it("rejects replay/rollback, holds gaps, drains reordered batches once, and bounds held state", () => {
    const origin = generateNodeIdentity();
    const receiverId = generateNodeIdentity();
    const b1 = batch(origin, 1, FEDERATION_BATCH_GENESIS_HASH, "m1", [receiverId.node_id]);
    const b2 = batch(origin, 2, federationBatchHash(b1), "m2", [receiverId.node_id]);
    const b3 = batch(origin, 3, federationBatchHash(b2), "m3", [receiverId.node_id]);
    const root = tempRoot();
    const applied: string[] = [];
    const engine = new FederationReplicationEngine({
      stateRoot: root,
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: (item) => applied.push(item.event_id),
    });
    expect(engine.receiveBatch(b1, { originPublicKey: origin.public_key }).ok).toBe(true);
    expect(engine.receiveBatch(b2, { originPublicKey: origin.public_key }).ok).toBe(true);
    const duplicate = engine.receiveBatch(b2, { originPublicKey: origin.public_key });
    expect(duplicate.ok && duplicate.duplicate).toBe(true);
    expect(applied).toEqual(["evt_m1", "evt_m2"]);

    const rollback = batch(origin, 1, FEDERATION_BATCH_GENESIS_HASH, "rollback", [receiverId.node_id]);
    expect(engine.receiveBatch(rollback, { originPublicKey: origin.public_key }).code).toBe("federation_replay");
    expect(applied).toEqual(["evt_m1", "evt_m2"]);

    // Reordered: b3 arrives first, held, then b2 is not replayed; a fresh
    // receiver sees b3, b1, then b2 fills the gap and drains b3 in order.
    const gapRoot = tempRoot();
    const gapApplied: string[] = [];
    const gapEngine = new FederationReplicationEngine({
      stateRoot: gapRoot,
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: (item) => gapApplied.push(item.event_id),
      maxGap: 8,
      maxHeld: 2,
    });
    const gap = gapEngine.receiveBatch(b3, { originPublicKey: origin.public_key });
    expect(gap.code).toBe("federation_sequence_gap");
    expect(gapEngine.cursorOf(origin.node_id).last_seq).toBe(0);
    expect(gapApplied).toHaveLength(0);
    expect(gapEngine.receiveBatch(b1, { originPublicKey: origin.public_key }).ok).toBe(true);
    const drain = gapEngine.receiveBatch(b2, { originPublicKey: origin.public_key });
    expect(drain.ok).toBe(true);
    expect(drain.accepted.map((entry) => entry.batch.origin_seq)).toEqual([2, 3]);
    expect(gapApplied).toEqual(["evt_m1", "evt_m2", "evt_m3"]);
    expect(gapEngine.buildResyncRequest(origin.node_id).requested_from_seq).toBe(4);

    const limited = new FederationReplicationEngine({
      stateRoot: tempRoot(),
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: () => {},
      maxGap: 8,
      maxHeld: 1,
    });
    const b2b = batch(origin, 2, federationBatchHash(b1), "m2b", [receiverId.node_id]);
    const b3b = batch(origin, 3, federationBatchHash(b2), "m3b", [receiverId.node_id]);
    expect(limited.receiveBatch(b2b, { originPublicKey: origin.public_key }).code).toBe("federation_sequence_gap");
    expect(limited.receiveBatch(b3b, { originPublicKey: origin.public_key }).code).toBe("federation_storage_limit");
  });

  it("persists the cursor atomically with pending application across a simulated crash", () => {
    const origin = generateNodeIdentity();
    const receiverId = generateNodeIdentity();
    const b1 = batch(origin, 1, FEDERATION_BATCH_GENESIS_HASH, "m1", [receiverId.node_id]);
    const root = tempRoot();
    const appliedAfterCrash: string[] = [];
    const crashing = new FederationReplicationEngine({
      stateRoot: root,
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: (item) => appliedAfterCrash.push(item.event_id),
      hooks: { afterCommitBeforeApply: () => { throw new Error("simulated crash"); } },
    });
    expect(() => crashing.receiveBatch(b1, { originPublicKey: origin.public_key })).toThrowError(/simulated crash/);
    expect(appliedAfterCrash).toHaveLength(0);

    const seen = new Set<string>();
    const recovered = new FederationReplicationEngine({
      stateRoot: root,
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: (item) => { if (!seen.has(item.event_id)) { seen.add(item.event_id); appliedAfterCrash.push(item.event_id); } },
    });
    expect(recovered.recoverPending().events).toBe(1);
    expect(appliedAfterCrash).toEqual(["evt_m1"]);
    const duplicate = recovered.receiveBatch(b1, { originPublicKey: origin.public_key });
    expect(duplicate.duplicate).toBe(true);
    expect(appliedAfterCrash).toEqual(["evt_m1"]);
    expect(recovered.cursorOf(origin.node_id).last_seq).toBe(1);
  });

  it("refuses unauthorized/distrusted origins and keeps relay receipts distinct from destination receipts", () => {
    const origin = generateNodeIdentity();
    const receiverId = generateNodeIdentity();
    const b1 = batch(origin, 1, FEDERATION_BATCH_GENESIS_HASH, "m1", [receiverId.node_id]);
    const engine = new FederationReplicationEngine({
      stateRoot: tempRoot(),
      workspaceId: WORKSPACE,
      identity: receiverId,
      sink: () => {},
    });
    expect(engine.receiveBatch(b1, {
      originPublicKey: origin.public_key,
      authorized: { ok: false, code: "federation_distrusted", detail: "local distrust" },
    }).code).toBe("federation_distrusted");
    expect(engine.receiveBatch(b1, {
      originPublicKey: origin.public_key,
      authorized: { ok: false, code: "federation_revoked", detail: "revoked" },
    }).code).toBe("federation_revoked");
    expect(engine.cursorOf(origin.node_id).last_seq).toBe(0);

    const accept = engine.receiveBatch(b1, { originPublicKey: origin.public_key });
    expect(accept.ok).toBe(true);
    const dest = createDestinationReceipt({ identity: receiverId, batch: b1, appliedSeq: 1 });
    expect(verifyDestinationReceipt(dest, {
      recipientPublicKey: receiverId.public_key,
      expected: { batchId: b1.batch_id, originNodeId: origin.node_id, originSeq: 1, workspaceId: WORKSPACE },
    }).ok).toBe(true);
    const forged = { ...dest, applied_seq: 2 };
    expect(verifyDestinationReceipt(forged, { recipientPublicKey: receiverId.public_key }).code).toBe("federation_receipt_invalid");

    // A relay receipt can be minted only by the relay key; it is never delivery.
    const relayIdentity = generateNodeIdentity();
    const relayId = `usb-mesh-relay:${encodeBase32(
      crypto.createHash("sha256").update(Buffer.from(relayIdentity.public_key, "base64url")).digest(),
    )}`;
    const unsigned = {
      schema: FEDERATION_RELAY_RECEIPT_SCHEMA,
      kind: "relay" as const,
      relay_id: relayId,
      batch_id: b1.batch_id,
      workspace_id: WORKSPACE,
      origin_node_id: origin.node_id,
      origin_seq: 1,
      status: "stored" as const,
      recipients: [{ node_id: receiverId.node_id, state: "queued" as const }],
      protocol_version: FEDERATION_PROTOCOL_VERSION,
      issued_at: new Date().toISOString(),
    };
    const relayReceipt = {
      ...unsigned,
      signature: { alg: "Ed25519" as const, key_id: relayId, value: signNodePayload(relayReceiptSigningPayload(unsigned), relayIdentity) },
    };
    expect(verifyRelayReceipt(relayReceipt, { relayPublicKey: relayIdentity.public_key, expectedRelayId: relayId }).ok).toBe(true);
    expect(isRelayReceipt(relayReceipt)).toBe(true);
    expect(isDestinationReceipt(relayReceipt)).toBe(false);
    const forgedRelay = { ...relayReceipt, status: "forwarded" as const };
    expect(verifyRelayReceipt(forgedRelay, { relayPublicKey: relayIdentity.public_key }).code).toBe("federation_receipt_invalid");

    const originEngine = new FederationReplicationEngine({
      stateRoot: tempRoot(), workspaceId: WORKSPACE, identity: origin, sink: () => {},
    });
    const queued = originEngine.enqueueEvents([{ event_id: "evt_out", event: makeEvent("out") }], [receiverId.node_id]);
    expect(queued.ok).toBe(true);
    expect(originEngine.recordDestinationReceipt(relayReceipt).ok).toBe(false);
    const relayForQueuedUnsigned = { ...unsigned, batch_id: queued.ok ? queued.batch.batch_id : "missing", origin_seq: 1 };
    const relayForQueued = {
      ...relayForQueuedUnsigned,
      signature: { alg: "Ed25519" as const, key_id: relayId, value: signNodePayload(relayReceiptSigningPayload(relayForQueuedUnsigned), relayIdentity) },
    };
    expect(originEngine.recordRelayReceipt(relayForQueued).ok).toBe(true);
    expect(originEngine.outboundState().sent[0].destination_receipt).toBe(false);
    expect(originEngine.destinationReceipts()).toHaveLength(0);
    if (queued.ok) {
      const destForQueued = createDestinationReceipt({ identity: receiverId, batch: queued.batch, appliedSeq: 1 });
      expect(originEngine.recordDestinationReceipt(destForQueued).ok).toBe(true);
      expect(originEngine.destinationReceipts()).toHaveLength(1);
    }
  });
});

