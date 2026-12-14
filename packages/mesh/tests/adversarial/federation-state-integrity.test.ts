/**
 * Adversarial suite (phase 7.4.3): corrupt/truncated federation state must
 * fail closed, never silently reset cursors, fences, trust pins or nonce
 * registries to genesis. Missing state still initializes normally.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CoordinationAuthority,
  E2eKeyStore,
  E2eNonceRegistry,
  E2eTrustStore,
  FEDERATION_COORDINATION_LEDGER_SCHEMA,
  FederationReplicationEngine,
  createE2eKeyRecord,
  generateIdentity,
  generateNodeIdentity,
  readCoordinationClientState,
  readCoordinationCheckpointConfig,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000C";

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-state-"));
}

describe("phase 7.4.3 corrupt federation state fails closed", () => {
  it("does not reset a corrupt authority ledger to an empty fence namespace", () => {
    const root = tempRoot();
    const identity = generateNodeIdentity();
    const ledgerPath = path.join(root, "ledger.json");
    const options = {
      workspaceId: WORKSPACE,
      authorityNodeId: identity.node_id,
      identity,
      authorityEpoch: 1,
      ledgerPath,
      now: () => 1_800_000_000_000,
    };
    const authority = new CoordinationAuthority(options);
    expect(authority.ledger.schema).toBe(FEDERATION_COORDINATION_LEDGER_SCHEMA);
    fs.writeFileSync(ledgerPath, "{corrupt-ledger");
    expect(() => new CoordinationAuthority(options)).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));
  });

  it("does not reset a corrupt client high-water state", () => {
    const root = tempRoot();
    const dir = path.join(root, "federation", "coordination");
    fs.mkdirSync(dir, { recursive: true });
    expect(readCoordinationClientState(root)).toBeNull();
    fs.writeFileSync(path.join(dir, "client-state.json"), "{corrupt-client-state");
    expect(() => readCoordinationClientState(root)).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));
  });

  it("does not reset corrupt checkpoint/enforcement registry files to absent", () => {
    const root = tempRoot();
    const dir = path.join(root, "federation", "coordination");
    fs.mkdirSync(dir, { recursive: true });
    expect(readCoordinationCheckpointConfig(root)).toBeNull();
    fs.writeFileSync(path.join(dir, "checkpoint.json"), "{corrupt-checkpoint");
    expect(() => readCoordinationCheckpointConfig(root)).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));
  });

  it("does not reset corrupt replication origin cursors or outbound sequence state", () => {
    const root = tempRoot();
    const engine = new FederationReplicationEngine({
      stateRoot: root,
      workspaceId: WORKSPACE,
      identity: generateNodeIdentity(),
    });
    expect(engine.listOriginCursors()).toEqual([]);
    expect(engine.queuedBatches()).toEqual([]);
    const repl = path.join(root, "federation", "replication");
    const origins = path.join(repl, "origins");
    fs.mkdirSync(origins, { recursive: true });
    fs.writeFileSync(path.join(origins, "corrupt.json"), "{corrupt-origin");
    expect(() => engine.listOriginCursors()).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));
    fs.rmSync(path.join(origins, "corrupt.json"));
    fs.writeFileSync(path.join(repl, "outbound.json"), "{corrupt-outbound");
    expect(() => engine.queuedBatches()).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));
  });

  it("does not reset corrupt E2E trust pins or nonce replay state", () => {
    const root = tempRoot();
    const e2eDir = path.join(root, "federation", "e2e");
    fs.mkdirSync(e2eDir, { recursive: true });
    const agent = generateIdentity();
    const keys = new E2eKeyStore(root);
    const entry = keys.loadOrCreate(agent.agent_id).keys[0];
    const record = createE2eKeyRecord({ identity: agent, entry, generation: 1 });
    // Missing trust state initializes normally.
    expect(new E2eTrustStore(root).pin(record).pinned).toBe(true);
    fs.writeFileSync(path.join(e2eDir, "trust.json"), "{corrupt-trust");
    expect(() => new E2eTrustStore(root).pin(record)).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));

    const nonces = new E2eNonceRegistry(root);
    expect(nonces.record("scope", "nonce-1")).toBe(true);
    fs.writeFileSync(path.join(e2eDir, "nonces.json"), "{corrupt-nonces");
    const fresh = new E2eNonceRegistry(root);
    expect(() => fresh.record("scope", "nonce-2")).toThrowError(expect.objectContaining({ code: "federation_state_corrupt" }));
  });
});
