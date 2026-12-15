/**
 * Adversarial suite (phase 7.4 durability / soak): ENOSPC and torn-write
 * injection must not create a false authority grant, advance an
 * unacknowledged replication cursor, or corrupt the last durable state.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  CoordinationAuthority,
  FEDERATION_BATCH_GENESIS_HASH,
  FEDERATION_COORDINATION_REQUEST_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  FederationReplicationEngine,
  createFederationBatch,
  generateNodeIdentity,
  signCoordinationRequest,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000C";
const NOW = 1_800_000_000_000;

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-durability-"));
}

function setWriteFault(mode: "enospc" | "partial-write", match: string): void {
  process.env.USB_MESH_TEST_FAULT_WRITE = mode;
  process.env.USB_MESH_TEST_FAULT_WRITE_MATCH = match;
}

function clearWriteFault(): void {
  delete process.env.USB_MESH_TEST_FAULT_WRITE;
  delete process.env.USB_MESH_TEST_FAULT_WRITE_MATCH;
}

afterEach(() => clearWriteFault());

function authorityFixture() {
  const root = tempRoot();
  const authority = generateNodeIdentity();
  const requester = generateNodeIdentity();
  const ledgerPath = path.join(root, "federation", "coordination", "authority-ledger.json");
  const instance = new CoordinationAuthority({
    workspaceId: WORKSPACE,
    authorityNodeId: authority.node_id,
    identity: authority,
    authorityEpoch: 1,
    ledgerPath,
    now: () => NOW,
    resolveRequester: (nodeId) => nodeId === requester.node_id
      ? { ok: true, publicKey: requester.public_key }
      : { ok: false, code: "federation_not_paired", detail: "unknown requester", publicKey: null },
    isOperatorAuthorized: () => true,
  });
  let seq = 0;
  const request = () => {
    seq += 1;
    return signCoordinationRequest({
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: "cr_01J0000000000000000000000B",
      request_seq: seq,
      workspace_id: WORKSPACE,
      authority_node_id: authority.node_id,
      requester_node_id: requester.node_id,
      action: "lock.acquire",
      payload: { resource: "custom:durability/lock", mode: "WRITE", agent_id: "agent-durability", lease_ms: 30_000 },
      issued_at: new Date(NOW).toISOString(),
      expires_at: new Date(NOW + 60_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    }, requester);
  };
  return { instance, ledgerPath, request };
}

function readinessBatch(origin: ReturnType<typeof generateNodeIdentity>, recipient: ReturnType<typeof generateNodeIdentity>) {
  const batchNow = Date.now();
  const event = {
    v: 1,
    seq: 1,
    id: "evt_durability_1",
    ts: new Date(batchNow).toISOString(),
    workspace_id: WORKSPACE,
    type: "message.stored",
    actor: "usb-mesh:test",
    entity_id: "evt_durability_1",
    scope: {},
    payload: { message_id: "evt_durability_1", text: "durability" },
    prev_hash: `sha256:${"0".repeat(64)}`,
    hash: `sha256:${"1".repeat(64)}`,
  };
  return createFederationBatch({
    identity: origin,
    workspaceId: WORKSPACE,
    originSeq: 1,
    prevBatchHash: FEDERATION_BATCH_GENESIS_HASH,
    recipients: [recipient.node_id],
    events: [{ event_id: event.id, event }],
    now: batchNow,
  });
}

describe("phase 7.4 durability fault injection", () => {
  it("ENOSPC on the authority ledger does not grant or cache a false lock grant", () => {
    const { instance, ledgerPath, request } = authorityFixture();
    const req = request();
    setWriteFault("enospc", "authority-ledger.json");
    const failed = instance.handleRequest(req);
    clearWriteFault();
    expect(failed.ok).toBe(false);
    expect(Object.keys(instance.ledger.locks)).toEqual([]);
    const durable = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
    expect(Object.keys(durable.locks)).toEqual([]);
    expect(durable.seen_requests).toEqual([]);

    // After the disk recovers, the same request can be safely retried.
    const recovered = instance.handleRequest(req);
    expect(recovered.ok).toBe(true);
    const lock = (recovered.result as { lock?: { fence?: number } }).lock;
    expect(lock?.fence).toBe(1);
    const after = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
    expect(Object.keys(after.locks)).toHaveLength(1);
  });

  it("torn temp write / ENOSPC keeps the last durable ledger and never reports success", () => {
    const { instance, ledgerPath, request } = authorityFixture();
    const req = request();
    setWriteFault("partial-write", "authority-ledger.json");
    const failed = instance.handleRequest(req);
    clearWriteFault();
    expect(failed.ok).toBe(false);
    expect(instance.ledger.locks).toEqual({});
    const durable = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
    expect(durable.locks).toEqual({});
    // The truncated temp artifact must not become the authority ledger.
    expect(fs.existsSync(`${ledgerPath}.tmp`)).toBe(true);
    expect(durable.schema).toBe("usb-mesh-coordination-ledger/v1");
    const recovered = instance.handleRequest(req);
    expect(recovered.ok).toBe(true);
  });

  it("ENOSPC before the replication origin commit neither applies nor ACKs the batch", () => {
    const root = tempRoot();
    const origin = generateNodeIdentity();
    const recipient = generateNodeIdentity();
    const batch = readinessBatch(origin, recipient);
    const applied: string[] = [];
    const engine = new FederationReplicationEngine({
      stateRoot: root,
      workspaceId: WORKSPACE,
      identity: recipient,
      sink: (item) => { applied.push(item.event_id); },
    });
    const originDirectory = path.join(root, "federation", "replication", "origins");
    setWriteFault("enospc", originDirectory);
    let threw = false;
    try {
      engine.receiveBatch(batch, { originPublicKey: origin.public_key });
    } catch {
      threw = true;
    }
    clearWriteFault();
    expect(threw).toBe(true);
    expect(applied).toEqual([]);
    expect(fs.existsSync(originDirectory) ? fs.readdirSync(originDirectory) : []).toEqual([]);

    const recovered = engine.receiveBatch(batch, { originPublicKey: origin.public_key });
    expect(recovered.ok).toBe(true);
    expect(applied).toEqual(["evt_durability_1"]);
  });
});
