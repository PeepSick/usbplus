/**
 * Adversarial suite (phase 7.3): explicit distributed lock authority, leases
 * and fencing, distributed task state machine, revocation and replay.
 *
 * Real Ed25519 node/operator crypto and real durable authority/client state
 * files. The real-relay + two-daemon integration (including a partition and a
 * malicious relay frame probe) lives in scripts/check-federation-7.3.mjs.
 *
 * No skips. No vendor/model calls.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  COORDINATION_TASK_TERMINAL,
  CoordinationAuthority,
  FEDERATION_COORDINATION_LEDGER_SCHEMA,
  FEDERATION_COORDINATION_REQUEST_SCHEMA,
  FEDERATION_COORDINATION_RESPONSE_SCHEMA,
  FEDERATION_PROTOCOL_VERSION,
  FederationCoordinator,
  FederationError,
  createCoordinationAuthorityDesignation,
  createCoordinationOperatorAuthorization,
  decryptCoordinationE2ePayload,
  encryptCoordinationE2ePayload,
  generateCoordinationE2eKeyEntry,
  generateNodeIdentity,
  generateOperatorIdentity,
  signCoordinationRequest,
  signNodePayload,
  ulid,
  verifyCoordinationRequestSignature,
  verifyCoordinationResponse,
  writeCoordinationClientState,
  readCoordinationClientState,
  coordinationResponseSigningPayload,
  canonicalCoordinationResource,
  requestE2eContext,
  signCoordinationResponse,
} from "../../dist/index.js";

const WORKSPACE = "ws_01J0000000000000000000000A";
const OTHER_WORKSPACE = "ws_01J0000000000000000000000B";
const BASE_NOW = 1_800_000_000_000;

interface Clock {
  now: number;
}

function tempRoot(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-fed-coord-"));
}

function setup(clock: Clock, ledgerPath = path.join(tempRoot(), "ledger.json")) {
  const authorityIdentity = generateNodeIdentity();
  const nodeA = generateNodeIdentity();
  const nodeB = generateNodeIdentity();
  const nodeC = generateNodeIdentity();
  const operator = generateOperatorIdentity();
  const identities = new Map<string, typeof operator>([
    [authorityIdentity.node_id, authorityIdentity],
    [nodeA.node_id, nodeA],
    [nodeB.node_id, nodeB],
    [nodeC.node_id, nodeC],
  ]);
  const revoked = new Set<string>();
  const authorityE2e = generateCoordinationE2eKeyEntry(clock.now);
  const authority = new CoordinationAuthority({
    workspaceId: WORKSPACE,
    authorityNodeId: authorityIdentity.node_id,
    identity: authorityIdentity,
    authorityEpoch: 1,
    ledgerPath,
    coordinationE2eKey: authorityE2e,
    now: () => clock.now,
    resolveRequester: (nodeId) => {
      if (revoked.has(nodeId)) return { ok: false, code: "federation_revoked", detail: "node revoked", publicKey: null };
      const identity = identities.get(nodeId);
      if (!identity) return { ok: false, code: "federation_not_paired", detail: "not paired", publicKey: null };
      return { ok: true, publicKey: identity.public_key };
    },
    isOperatorAuthorized: () => true,
  });
  const seq = new Map<string, number>();
  function request(
    identity: ReturnType<typeof generateNodeIdentity>,
    action: Parameters<CoordinationAuthority["handleRequest"]>[0] extends never ? never : string,
    payload: Record<string, unknown> = {},
    operatorAction?: { action: "coordination.lock_revoke" | "coordination.task_cancel" | "coordination.task_reconcile"; targetId: string },
  ) {
    const next = (seq.get(identity.node_id) ?? 0) + 1;
    seq.set(identity.node_id, next);
    const requestId = `cr_${ulid(clock.now)}`;
    const withPayload = { ...payload };
    if (operatorAction) {
      withPayload.operator_authorization = createCoordinationOperatorAuthorization({
        operator,
        workspaceId: WORKSPACE,
        authorityNodeId: authorityIdentity.node_id,
        action: operatorAction.action,
        targetId: operatorAction.targetId,
        requestId,
        now: clock.now,
      });
    }
    return signCoordinationRequest({
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: requestId,
      request_seq: next,
      workspace_id: WORKSPACE,
      authority_node_id: authorityIdentity.node_id,
      requester_node_id: identity.node_id,
      action: action as never,
      payload: withPayload,
      issued_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 60_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    }, identity);
  }
  return { authority, authorityE2e, authorityIdentity, nodeA, nodeB, nodeC, operator, identities, revoked, request, ledgerPath, clock };
}

function ok(response: ReturnType<CoordinationAuthority["handleRequest"]>) {
  expect(response.error, response.error?.detail).toBeNull();
  expect(response.ok, response.error?.detail).toBe(true);
  return response.result as Record<string, unknown>;
}

function errorCode(response: ReturnType<CoordinationAuthority["handleRequest"]>) {
  expect(response.ok).toBe(false);
  return response.error?.code;
}

function fakeNode(identity: ReturnType<typeof generateNodeIdentity>, stateRoot: string, clock: Clock) {
  const state = { state: "PAIRED", workspace_id: WORKSPACE, revocations: [] as unknown[] };
  return {
    stateRoot,
    identity,
    operator: generateOperatorIdentity(),
    connected: false,
    store: { load: () => state },
    setCoordinationHandler: () => undefined,
    onRevocation: () => () => undefined,
    sendFrame: () => false,
    now: () => clock.now,
  } as never;
}

describe("distributed lock authority: fencing, lease expiry and rollback", () => {
  it("grants one concurrent WRITE winner, binds canonical resource aliases and never reuses a fence across restart", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const resource = "file:src/app.ts";
    const first = ok(env.authority.handleRequest(env.request(env.nodeA, "lock.acquire", {
      resource: "file:./src//app.ts",
      mode: "WRITE",
      agent_id: "agent-a",
      lease_ms: 10_000,
    })));
    const lock = first.lock as { lock_id: string; fence: number; canonical_resource_id: string; enforcement: string };
    expect(lock.canonical_resource_id).toBe(resource);
    expect(lock.fence).toBe(1);
    expect(lock.enforcement).toBe("advisory");
    expect(canonicalCoordinationResource("file:./src//app.ts")).toBe(resource);

    // A different node using another alias gets a conflict, not a second grant.
    const conflict = env.authority.handleRequest(env.request(env.nodeB, "lock.acquire", {
      resource: "file:src/app.ts",
      mode: "EXCLUSIVE",
      agent_id: "agent-b",
      lease_ms: 10_000,
    }));
    expect(errorCode(conflict)).toBe("federation_lock_conflict");

    // A node-prefixed alias is not a resource identity at all.
    expect(errorCode(env.authority.handleRequest(env.request(env.nodeB, "lock.acquire", {
      resource: "node-b:file:src/app.ts",
      mode: "WRITE",
      agent_id: "agent-b",
    })))).toBe("federation_request_invalid");

    // Release and re-acquire; fence advances and survives an authority restart.
    ok(env.authority.handleRequest(env.request(env.nodeA, "lock.release", {
      resource: "file:src/app.ts",
      lock_id: lock.lock_id,
      agent_id: "agent-a",
    })));
    const second = ok(env.authority.handleRequest(env.request(env.nodeC, "lock.acquire", {
      resource: "file:src/app.ts",
      mode: "WRITE",
      agent_id: "agent-c",
      lease_ms: 10_000,
    })));
    expect((second.lock as { fence: number }).fence).toBe(2);

    const restarted = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      identity: env.authorityIdentity,
      authorityEpoch: 1,
      ledgerPath: env.ledgerPath,
      now: () => clock.now,
      resolveRequester: () => ({ ok: true, publicKey: env.nodeA.public_key }),
      isOperatorAuthorized: () => true,
    });
    const secondTry = restarted.handleRequest(env.request(env.nodeA, "lock.acquire", {
      resource: "file:src/app.ts",
      mode: "WRITE",
      agent_id: "agent-a",
      lease_ms: 10_000,
    }));
    expect(errorCode(secondTry)).toBe("federation_lock_conflict");
    clock.now += 11_000;
    const third = ok(restarted.handleRequest(env.request(env.nodeA, "lock.acquire", {
      resource: "file:src/app.ts",
      mode: "WRITE",
      agent_id: "agent-a",
      lease_ms: 10_000,
    })));
    expect((third.lock as { fence: number }).fence).toBe(3);
  });

  it("refuses stale/expired renewals, expired holders and release after lease loss", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const resource = "port:4242";
    const acquired = ok(env.authority.handleRequest(env.request(env.nodeA, "lock.acquire", {
      resource,
      mode: "WRITE",
      agent_id: "agent-a",
      lease_ms: 1_000,
    })));
    const lock = acquired.lock as { lock_id: string; fence: number };
    expect((ok(env.authority.handleRequest(env.request(env.nodeA, "lock.renew", {
      resource, lock_id: lock.lock_id, fence: lock.fence, agent_id: "agent-a", lease_ms: 1_000,
    }))).lock as { expires_at: string }).expires_at > new Date(clock.now).toISOString()).toBe(true);

    clock.now += 1_001;
    expect(errorCode(env.authority.handleRequest(env.request(env.nodeA, "lock.renew", {
      resource, lock_id: lock.lock_id, fence: lock.fence, agent_id: "agent-a", lease_ms: 1_000,
    })))).toBe("federation_lock_expired");
    expect(errorCode(env.authority.handleRequest(env.request(env.nodeA, "lock.release", {
      resource, lock_id: lock.lock_id, agent_id: "agent-a",
    })))).toBe("federation_lock_expired");

    // A new holder gets a new fence; the stale holder cannot renew with it.
    const replacement = ok(env.authority.handleRequest(env.request(env.nodeB, "lock.acquire", {
      resource, mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000,
    })));
    const replacementLock = replacement.lock as { lock_id: string; fence: number };
    expect(replacementLock.fence).toBe(lock.fence + 1);
    expect(errorCode(env.authority.handleRequest(env.request(env.nodeA, "lock.renew", {
      resource, lock_id: lock.lock_id, fence: lock.fence, agent_id: "agent-a", lease_ms: 1_000,
    })))).toBe("federation_lock_expired");
    expect(errorCode(env.authority.handleRequest(env.request(env.nodeA, "lock.renew", {
      resource, lock_id: replacementLock.lock_id, fence: replacementLock.fence, agent_id: "agent-a", lease_ms: 1_000,
    })))).toBe("federation_lock_denied");
  });
});

describe("authority clock and state rollback", () => {
  it("uses a monotonic authority clock across rollback and restart", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    ok(env.authority.handleRequest(env.request(env.nodeA, "lock.acquire", {
      resource: "file:clock.txt", mode: "WRITE", agent_id: "agent-a", lease_ms: 5_000,
    })));
    clock.now -= 60_000;
    expect(env.authority.effectiveNow()).toBeGreaterThanOrEqual(BASE_NOW);
    const snapshot = env.authority.snapshot() as { clock: { rollback_detected: boolean; effective_now: string } };
    expect(snapshot.clock.rollback_detected).toBe(true);
    // Still not expired: the wall-clock rollback did not move lease time back.
    expect((env.authority.snapshot() as { active_locks: unknown[] }).active_locks).toHaveLength(1);

    const restarted = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      identity: env.authorityIdentity,
      authorityEpoch: 1,
      ledgerPath: env.ledgerPath,
      now: () => clock.now,
      resolveRequester: () => ({ ok: true, publicKey: env.nodeA.public_key }),
      isOperatorAuthorized: () => true,
    });
    // The persisted monotonic clock still protects the lease after restart.
    expect(restarted.effectiveNow()).toBeGreaterThanOrEqual(BASE_NOW);
    expect((restarted.snapshot() as { active_locks: unknown[] }).active_locks).toHaveLength(1);
    clock.now = BASE_NOW + 5_001;
    expect((restarted.snapshot() as { active_locks: unknown[] }).active_locks).toHaveLength(0);
  });

  it("rejects a rolled-back authority via the client's persisted fence/epoch high-water", async () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const root = tempRoot();
    // Three grants; the client observes fence 3. Save the ledger after fence 1.
    const resource = "file:rollback.txt";
    let saved: Buffer | null = null;
    let firstId = "";
    for (let cycle = 0; cycle < 3; cycle += 1) {
      const result = ok(env.authority.handleRequest(env.request(env.nodeB, "lock.acquire", {
        resource, mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000,
      })));
      const lock = result.lock as { lock_id: string; fence: number };
      if (cycle === 0) firstId = lock.lock_id;
      ok(env.authority.handleRequest(env.request(env.nodeB, "lock.release", {
        resource, lock_id: lock.lock_id, agent_id: "agent-b",
      })));
      if (cycle === 0) {
        saved = fs.readFileSync(env.ledgerPath);
        expect(saved).not.toBeNull();
        void firstId;
      }
    }
    // Simulate an authority restored from its older ledger (fence high-water 1).
    fs.writeFileSync(env.ledgerPath, saved as Buffer);
    const rolledBack = new CoordinationAuthority({
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      identity: env.authorityIdentity,
      authorityEpoch: 1,
      ledgerPath: env.ledgerPath,
      coordinationE2eKey: env.authorityE2e,
      now: () => clock.now,
      resolveRequester: (nodeId) => ({ ok: true, publicKey: (env.identities.get(nodeId) as { public_key: string }).public_key }),
      isOperatorAuthorized: () => true,
    });
    const designation = createCoordinationAuthorityDesignation({
      operator: env.operator,
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      authorityPublicKey: env.authorityIdentity.public_key,
      authorityE2ePublicKey: env.authorityE2e.public_key,
      authorityE2eKeyId: env.authorityE2e.key_id,
      epoch: 1,
      now: clock.now,
    });
    const clientNode = fakeNode(env.nodeB, root, clock);
    // The client had already observed fence 3 and a later request sequence.
    writeCoordinationClientState(root, {
      schema: "usb-mesh-coordination-cache/v1",
      workspace_id: WORKSPACE,
      node_id: env.nodeB.node_id,
      authority_node_id: env.authorityIdentity.node_id,
      next_request_seq: 100,
      authority_epoch_high_water: 1,
      fence_high_water: { [resource]: 3 },
      task_claim_fence_high_water: {},
      last_sync_at: null,
    });
    const coordinator = new FederationCoordinator({
      node: clientNode,
      workspaceId: WORKSPACE,
      designation,
      localAuthority: rolledBack,
      now: () => clock.now,
      authorizeLocalAgent: () => ({ ok: true }),
    });
    await expect(coordinator.acquireLock({
      resource, mode: "WRITE", agentId: "agent-b", leaseMs: 10_000,
    })).rejects.toMatchObject({ code: "federation_authority_rollback" });
    const clientState = readCoordinationClientState(root);
    expect(clientState?.fence_high_water[resource]).toBe(3);
  });
});

describe("authority authentication, relay and workspace isolation", () => {
  it("rejects forged requests, forged relay responses, request replay and cross-workspace requests", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const validRequest = env.request(env.nodeB, "lock.acquire", {
      resource: "file:auth.txt", mode: "WRITE", agent_id: "agent-b",
    });

    // Relay (or any non-requester key) cannot mint a request.
    const forgedRequest = { ...validRequest, request_id: `cr_${ulid(clock.now)}` };
    const relayKey = generateNodeIdentity();
    forgedRequest.signature = {
      alg: "Ed25519",
      key_id: relayKey.key_id,
      value: signNodePayload(
        Object.fromEntries(Object.entries(forgedRequest).filter(([key]) => key !== "signature")),
        relayKey,
      ),
    };
    expect(verifyCoordinationRequestSignature(
      forgedRequest as typeof validRequest,
      env.nodeB.public_key,
    ).code).toBe("federation_signature_invalid");
    expect(errorCode(env.authority.handleRequest(forgedRequest))).toBe("federation_signature_invalid");

    // A valid signed grant forged by another Ed25519 key is rejected.
    const authority = env.authority;
    const response = authority.handleRequest(validRequest);
    expect(response.ok).toBe(true);
    const forgedResponse = {
      ...response,
      request_id: `cr_${ulid(clock.now)}`,
      signature: { alg: "Ed25519", key_id: relayKey.key_id, value: signNodePayload(
        coordinationResponseSigningPayload({ ...response, request_id: `cr_${ulid(clock.now)}` }),
        relayKey,
      ) },
    };
    expect(verifyCoordinationResponse(forgedResponse, {
      authorityPublicKey: env.authorityIdentity.public_key,
      authorityNodeId: env.authorityIdentity.node_id,
      workspaceId: WORKSPACE,
      requesterNodeId: env.nodeB.node_id,
      requestId: forgedResponse.request_id,
      requestSeq: forgedResponse.request_seq,
      action: forgedResponse.action,
    }).code).toBe("federation_signature_invalid");

    // Exact request replay is idempotent; a different request with the same
    // sequence is refused as replay.
    const sequencer = env.request(env.nodeA, "lock.inspect", { resource: "file:auth.txt" });
    expect(ok(authority.handleRequest(sequencer))).toBeTruthy();
    const { signature: _oldSignature, ...sequencerBody } = sequencer;
    const replayWithNewId = signCoordinationRequest({
      ...sequencerBody,
      request_id: `cr_${ulid(clock.now)}`,
    }, env.nodeA);
    const replayed = authority.handleRequest(replayWithNewId);
    expect(errorCode(replayed)).toBe("federation_replay");

    // Cross-workspace requests are rejected before any state change.
    const cross = signCoordinationRequest({
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: `cr_${ulid(clock.now)}`,
      request_seq: 999,
      workspace_id: OTHER_WORKSPACE,
      authority_node_id: env.authorityIdentity.node_id,
      requester_node_id: env.nodeB.node_id,
      action: "lock.acquire",
      payload: { resource: "file:auth.txt", mode: "WRITE", agent_id: "agent-b" },
      issued_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 60_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    }, env.nodeB);
    expect(errorCode(authority.handleRequest(cross))).toBe("federation_workspace_mismatch");
  });

  it("keeps workspaces and node namespaces isolated and labels every lock advisory", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const otherAuthorityIdentity = generateNodeIdentity();
    const otherLedger = path.join(tempRoot(), "other-ledger.json");
    const other = new CoordinationAuthority({
      workspaceId: OTHER_WORKSPACE,
      authorityNodeId: otherAuthorityIdentity.node_id,
      identity: otherAuthorityIdentity,
      authorityEpoch: 1,
      ledgerPath: otherLedger,
      now: () => clock.now,
      resolveRequester: (nodeId) => ({ ok: true, publicKey: nodeId === otherAuthorityIdentity.node_id ? otherAuthorityIdentity.public_key : env.nodeB.public_key }),
      isOperatorAuthorized: () => true,
    });
    const request = signCoordinationRequest({
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: `cr_${ulid(clock.now)}`,
      request_seq: 1,
      workspace_id: OTHER_WORKSPACE,
      authority_node_id: otherAuthorityIdentity.node_id,
      requester_node_id: env.nodeB.node_id,
      action: "lock.acquire",
      payload: { resource: "file:shared-name.txt", mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000 },
      issued_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 60_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    }, env.nodeB);
    const otherGrant = ok(other.handleRequest(request));
    expect((otherGrant.lock as { fence: number; workspace_id: string }).fence).toBe(1);
    expect((otherGrant.lock as { workspace_id: string }).workspace_id).toBe(OTHER_WORKSPACE);

    const ownGrant = ok(env.authority.handleRequest(env.request(env.nodeA, "lock.acquire", {
      resource: "file:shared-name.txt", mode: "WRITE", agent_id: "agent-a", lease_ms: 10_000,
    })));
    expect((ownGrant.lock as { fence: number }).fence).toBe(1);
    expect((ownGrant.lock as { enforcement: string; fencing_note: string }).enforcement).toBe("advisory");
    expect((ownGrant.lock as { fencing_note: string }).fencing_note).toContain("real resource adapters");
  });
});

describe("distributed tasks: authority transitions, attempts and ambiguity", () => {
  function createAssigned(env: ReturnType<typeof setup>, clock: Clock, irreversible = false) {
    const task = ok(env.authority.handleRequest(env.request(env.nodeA, "task.create", {
      title: "task", irreversible, required_capability: "repo-write", agent_id: "agent-a",
    }))).task as { task_id: string; version: number };
    const assigned = ok(env.authority.handleRequest(env.request(env.nodeA, "task.assign", {
      task_id: task.task_id,
      assignee_node_id: env.nodeB.node_id,
      assignee_agent_id: "agent-b",
      expected_version: task.version,
    }))).task as { task_id: string; version: number };
    return { taskId: task.task_id, version: assigned.version };
  }

  it("rejects duplicate assignment, stale/duplicate claims and stale completions; accepts one claim lease", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const { taskId, version } = createAssigned(env, clock);
    const duplicate = env.authority.handleRequest(env.request(env.nodeA, "task.assign", {
      task_id: taskId,
      assignee_node_id: env.nodeC.node_id,
      assignee_agent_id: "agent-c",
      expected_version: version,
    }));
    expect(errorCode(duplicate)).toBe("federation_task_already_assigned");

    const wrongNode = env.authority.handleRequest(env.request(env.nodeC, "task.claim", {
      task_id: taskId, agent_id: "agent-c", expected_version: version,
    }));
    expect(errorCode(wrongNode)).toBe("federation_lock_denied");

    const claim = ok(env.authority.handleRequest(env.request(env.nodeB, "task.claim", {
      task_id: taskId, agent_id: "agent-b", expected_version: version, lease_ms: 5_000,
    })));
    const taskAfterClaim = claim.task as { version: number; state: string };
    const attempt = claim.attempt as { attempt_id: string; claim_fence: number };
    expect(taskAfterClaim.state).toBe("CLAIMED");

    const duplicateClaim = env.authority.handleRequest(env.request(env.nodeB, "task.claim", {
      task_id: taskId, agent_id: "agent-b", expected_version: taskAfterClaim.version, lease_ms: 5_000,
    }));
    expect(errorCode(duplicateClaim)).toBe("federation_task_invalid_transition");

    const ack = ok(env.authority.handleRequest(env.request(env.nodeB, "task.acknowledge", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: taskAfterClaim.version, lease_ms: 5_000,
    })));
    const progress = ok(env.authority.handleRequest(env.request(env.nodeB, "task.progress", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: (ack.task as { version: number }).version, lease_ms: 5_000,
    })));
    const completed = ok(env.authority.handleRequest(env.request(env.nodeB, "task.complete", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: (progress.task as { version: number }).version, result: { ok: true },
    })));
    expect((completed.task as { state: string }).state).toBe("COMPLETED");

    const stale = env.authority.handleRequest(env.request(env.nodeB, "task.complete", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: (completed.task as { version: number }).version,
    }));
    expect(["federation_task_stale_attempt", "federation_task_invalid_transition"]).toContain(errorCode(stale));
  });

  it("keeps an ambiguous irreversible outcome UNKNOWN, refuses auto-retry, and reconciles only via operator scope", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const { taskId, version } = createAssigned(env, clock, true);
    const claim = ok(env.authority.handleRequest(env.request(env.nodeB, "task.claim", {
      task_id: taskId, agent_id: "agent-b", expected_version: version, lease_ms: 1_000,
    })));
    const attempt = claim.attempt as { attempt_id: string; claim_fence: number };
    const progress = ok(env.authority.handleRequest(env.request(env.nodeB, "task.progress", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: (claim.task as { version: number }).version, lease_ms: 1_000, irreversible_action_started: true,
    })));
    expect((progress.task as { state: string }).state).toBe("IN_PROGRESS");

    // The agent crashes: the claim lease expires and no automatic retry/claim is created.
    clock.now += 1_001;
    const snapshot = env.authority.snapshot() as { tasks: Array<{ task_id: string; state: string; reconciliation_required: boolean; version: number }> };
    const unknown = snapshot.tasks.find((task) => task.task_id === taskId);
    expect(unknown?.state).toBe("UNKNOWN");
    expect(unknown?.reconciliation_required).toBe(true);

    const staleComplete = env.authority.handleRequest(env.request(env.nodeB, "task.complete", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: unknown!.version,
    }));
    expect(errorCode(staleComplete)).toBe("federation_task_stale_attempt");

    const reclaim = env.authority.handleRequest(env.request(env.nodeB, "task.claim", {
      task_id: taskId, agent_id: "agent-b", expected_version: unknown!.version,
    }));
    expect(["federation_task_invalid_transition", "federation_task_reconciliation_required"]).toContain(errorCode(reclaim));

    // Cannot silently cancel ambiguity.
    expect(errorCode(env.authority.handleRequest(env.request(env.nodeA, "task.cancel", {
      task_id: taskId,
    }, { action: "coordination.task_cancel", targetId: taskId })))).toBe("federation_task_reconciliation_required");

    const reconciled = ok(env.authority.handleRequest(env.request(env.nodeA, "task.reconcile", {
      task_id: taskId,
      decision: "FAILED",
      expected_version: unknown!.version,
    }, { action: "coordination.task_reconcile", targetId: taskId })));
    expect((reconciled.task as { state: string }).state).toBe("FAILED");
  });

  it("requires local execution permission in addition to assignment", async () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const root = tempRoot();
    const designation = createCoordinationAuthorityDesignation({
      operator: env.operator,
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      authorityPublicKey: env.authorityIdentity.public_key,
      authorityE2ePublicKey: env.authorityE2e.public_key,
      authorityE2eKeyId: env.authorityE2e.key_id,
      epoch: 1,
      now: clock.now,
    });
    const agentNode = fakeNode(env.nodeB, root, clock);
    let permission = "deny" as "deny" | "allow";
    const coordinator = new FederationCoordinator({
      node: agentNode,
      workspaceId: WORKSPACE,
      designation,
      localAuthority: env.authority,
      now: () => clock.now,
      authorizeLocalAgent: (input) => {
        if (permission === "allow" && input.agentId === "agent-b") return { ok: true };
        return { ok: false, detail: "capability repo-write not granted to this agent" };
      },
    });
    // Authority accepts assignment from the authority node. It does not mean
    // the assigned agent is authorized to execute locally.
    const task = ok(env.authority.handleRequest(env.request(env.nodeA, "task.create", {
      title: "perm", required_capability: "repo-write",
    }))).task as { task_id: string; version: number };
    const assigned = ok(env.authority.handleRequest(env.request(env.nodeA, "task.assign", {
      task_id: task.task_id,
      assignee_node_id: env.nodeB.node_id,
      assignee_agent_id: "agent-b",
      expected_version: task.version,
    }))).task as { version: number };

    await expect(coordinator.claimTask({
      taskId: task.task_id, agentId: "agent-b", expectedVersion: assigned.version,
    })).rejects.toMatchObject({ code: "federation_permission_required" });
    const inspected = ok(env.authority.handleRequest(env.request(env.nodeA, "task.inspect", { task_id: task.task_id }))).task as { state: string; version: number };
    expect(inspected.state).toBe("ASSIGNED");
    expect(inspected.version).toBe(assigned.version);

    permission = "allow";
    const claimed = await coordinator.claimTask({
      taskId: task.task_id, agentId: "agent-b", expectedVersion: assigned.version,
    });
    expect((claimed.task as { state: string }).state).toBe("CLAIMED");
  });

  it("revokes active leases/tasks on node revocation and refuses new work from the revoked node", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const lockResult = ok(env.authority.handleRequest(env.request(env.nodeB, "lock.acquire", {
      resource: "file:revoked.txt", mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000,
    })));
    const lock = lockResult.lock as { lock_id: string; fence: number };
    const task = ok(env.authority.handleRequest(env.request(env.nodeA, "task.create", { title: "revoke" }))).task as { task_id: string; version: number };
    const assigned = ok(env.authority.handleRequest(env.request(env.nodeA, "task.assign", {
      task_id: task.task_id,
      assignee_node_id: env.nodeB.node_id,
      assignee_agent_id: "agent-b",
      expected_version: task.version,
    }))).task as { version: number };

    env.revoked.add(env.nodeB.node_id);
    const revoked = env.authority.applyRevocation(env.nodeB.node_id);
    expect(revoked.revoked_lock_ids).toContain(lock.lock_id);
    expect(revoked.affected_task_ids).toContain(task.task_id);

    const renew = env.authority.handleRequest(env.request(env.nodeB, "lock.renew", {
      resource: "file:revoked.txt", lock_id: lock.lock_id, fence: lock.fence, agent_id: "agent-b",
    }));
    expect(errorCode(renew)).toBe("federation_revoked");
    const claim = env.authority.handleRequest(env.request(env.nodeB, "task.claim", {
      task_id: task.task_id, agent_id: "agent-b", expected_version: assigned.version,
    }));
    expect(errorCode(claim)).toBe("federation_revoked");

    const snapshot = env.authority.snapshot() as { tasks: Array<{ task_id: string; state: string }>; active_locks: unknown[] };
    expect(snapshot.active_locks).toHaveLength(0);
    expect(snapshot.tasks.find((entry) => entry.task_id === task.task_id)?.state).toBe("QUEUED");
  });

  it("cancellation and handoff invalidate attempts and revoke task-scoped locks", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const { taskId, version } = createAssigned(env, clock);
    const claim = ok(env.authority.handleRequest(env.request(env.nodeB, "task.claim", {
      task_id: taskId, agent_id: "agent-b", expected_version: version, lease_ms: 10_000,
    })));
    const attempt = claim.attempt as { attempt_id: string; claim_fence: number };
    const lock = ok(env.authority.handleRequest(env.request(env.nodeB, "lock.acquire", {
      resource: "file:task-lock.txt", mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000, task_id: taskId,
    }))).lock as { lock_id: string };
    const handoff = ok(env.authority.handleRequest(env.request(env.nodeB, "task.handoff", {
      task_id: taskId,
      to_node_id: env.nodeC.node_id,
      to_agent_id: "agent-c",
      expected_version: (claim.task as { version: number }).version,
    })));
    expect((handoff.task as { state: string }).state).toBe("ASSIGNED");
    expect((handoff.task as { assigned_node_id: string }).assigned_node_id).toBe(env.nodeC.node_id);
    expect(handoff.revoked_lock_ids).toContain(lock.lock_id);
    const staleComplete = env.authority.handleRequest(env.request(env.nodeB, "task.complete", {
      task_id: taskId, agent_id: "agent-b", attempt_id: attempt.attempt_id, claim_fence: attempt.claim_fence,
      expected_version: (handoff.task as { version: number }).version,
    }));
    expect(["federation_task_stale_attempt", "federation_task_invalid_transition"]).toContain(errorCode(staleComplete));

    const newLock = ok(env.authority.handleRequest(env.request(env.nodeC, "lock.acquire", {
      resource: "file:task-lock-2.txt", mode: "WRITE", agent_id: "agent-c", lease_ms: 10_000, task_id: taskId,
    }))).lock as { lock_id: string };
    const cancelled = ok(env.authority.handleRequest(env.request(env.nodeA, "task.cancel", {
      task_id: taskId,
    }, { action: "coordination.task_cancel", targetId: taskId })));
    expect((cancelled.task as { state: string }).state).toBe("CANCELLED");
    expect(cancelled.revoked_lock_ids).toContain(newLock.lock_id);
    expect((env.authority.snapshot() as { tasks: Array<{ task_id: string; state: string }> }).tasks.find((t) => t.task_id === taskId)?.state).toBe("CANCELLED");
  });
});

describe("idempotent delivery and partition fail-closed", () => {
  it("returns the cached signed response for a duplicate request (lost acknowledgement) without re-applying", () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const created = ok(env.authority.handleRequest(env.request(env.nodeA, "task.create", { title: "ack-loss" }))).task as { task_id: string; version: number };
    const assigned = ok(env.authority.handleRequest(env.request(env.nodeA, "task.assign", {
      task_id: created.task_id,
      assignee_node_id: env.nodeB.node_id,
      assignee_agent_id: "agent-b",
      expected_version: created.version,
    }))).task as { version: number };
    const claimRequest = env.request(env.nodeB, "task.claim", {
      task_id: created.task_id, agent_id: "agent-b", expected_version: assigned.version, lease_ms: 5_000,
    });
    const first = env.authority.handleRequest(claimRequest);
    expect(first.ok).toBe(true);
    // The acknowledgement response is "lost"; the sender retries the exact
    // same signed request. It must receive the cached response, not a new claim.
    const retry = env.authority.handleRequest(claimRequest);
    expect(retry).toEqual(first);
    const task = ok(env.authority.handleRequest(env.request(env.nodeA, "task.inspect", { task_id: created.task_id }))).task as { version: number; attempt: { attempt_id: string } };
    expect(task.version).toBe((first.result?.task as { version: number }).version);
    expect(task.attempt.attempt_id).toBe((first.result?.attempt as { attempt_id: string }).attempt_id);
  });

  it("fails closed when the designated authority is unreachable (no local grant, no queued authority request)", async () => {
    const clock = { now: BASE_NOW };
    const env = setup(clock);
    const root = tempRoot();
    const designation = createCoordinationAuthorityDesignation({
      operator: env.operator,
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      authorityPublicKey: env.authorityIdentity.public_key,
      authorityE2ePublicKey: env.authorityE2e.public_key,
      authorityE2eKeyId: env.authorityE2e.key_id,
      epoch: 1,
      now: clock.now,
    });
    const remoteAuthority = fakeNode(env.authorityIdentity, tempRoot(), clock);
    void remoteAuthority;
    const caller = fakeNode(env.nodeB, root, clock);
    // Existing 7.3-era client with local high-water may operate without a new
    // checkpoint (backward compatibility); it still fails closed when the
    // authority is unreachable.
    writeCoordinationClientState(root, {
      schema: "usb-mesh-coordination-cache/v1",
      workspace_id: WORKSPACE,
      node_id: env.nodeB.node_id,
      authority_node_id: env.authorityIdentity.node_id,
      next_request_seq: 1,
      authority_epoch_high_water: 1,
      fence_high_water: {},
      task_claim_fence_high_water: {},
      last_sync_at: null,
      checkpoint_seq_high_water: 0,
      checkpoint_hash: null,
    });
    const coordinator = new FederationCoordinator({
      node: caller,
      workspaceId: WORKSPACE,
      designation,
      localAuthority: null,
      now: () => clock.now,
      timeoutMs: 100,
      authorizeLocalAgent: () => ({ ok: true }),
    });
    await expect(coordinator.acquireLock({
      resource: "file:partition.txt", mode: "WRITE", agentId: "agent-b",
    })).rejects.toMatchObject({ code: "federation_authority_unavailable" });
  });
});

describe("coordination payload/result E2E confidentiality (7.4 C)", () => {
  function designationWithE2e(env: ReturnType<typeof setup>, includeE2e = true) {
    return createCoordinationAuthorityDesignation({
      operator: env.operator,
      workspaceId: WORKSPACE,
      authorityNodeId: env.authorityIdentity.node_id,
      authorityPublicKey: env.authorityIdentity.public_key,
      ...(includeE2e ? {
        authorityE2ePublicKey: env.authorityE2e.public_key,
        authorityE2eKeyId: env.authorityE2e.key_id,
      } : {}),
      epoch: 1,
      now: env.clock.now,
    });
  }

  function requestMetadata(env: ReturnType<typeof setup>, requestId: string, requestSeq: number, action = "lock.acquire") {
    return {
      schema: FEDERATION_COORDINATION_REQUEST_SCHEMA,
      request_id: requestId,
      request_seq: requestSeq,
      workspace_id: WORKSPACE,
      authority_node_id: env.authorityIdentity.node_id,
      requester_node_id: env.nodeB.node_id,
      action,
      payload: {},
      issued_at: new Date(env.clock.now).toISOString(),
      expires_at: new Date(env.clock.now + 60_000).toISOString(),
      protocol_version: FEDERATION_PROTOCOL_VERSION,
    };
  }

  function encryptedRequest(
    env: ReturnType<typeof setup>,
    entry: ReturnType<typeof generateCoordinationE2eKeyEntry>,
    requestId: string,
    requestSeq: number,
    payload: Record<string, unknown>,
    action = "lock.acquire",
  ) {
    const metadata = requestMetadata(env, requestId, requestSeq, action);
    const envelope = encryptCoordinationE2ePayload({
      kind: "request",
      context: requestE2eContext(metadata),
      sender: entry,
      recipientPublicKey: env.authorityE2e.public_key,
      recipientKeyId: env.authorityE2e.key_id,
      plaintext: JSON.stringify(payload),
      now: env.clock.now,
    });
    return signCoordinationRequest({ ...metadata, payload_e2e: envelope }, env.nodeB);
  }

  it("binds payload/result envelopes to signed metadata and rejects tamper, wrong keys and wrong kind", () => {
    const env = setup({ now: BASE_NOW });
    const entry = generateCoordinationE2eKeyEntry(BASE_NOW);
    const requestId = `cr_${ulid(BASE_NOW)}`;
    const metadata = requestMetadata(env, requestId, 1);
    const sentinel = "COORD-E2E-PAYLOAD-SENTINEL-4f3a";
    const envelope = encryptCoordinationE2ePayload({
      kind: "request",
      context: requestE2eContext(metadata),
      sender: entry,
      recipientPublicKey: env.authorityE2e.public_key,
      recipientKeyId: env.authorityE2e.key_id,
      plaintext: JSON.stringify({ sentinel }),
      now: BASE_NOW,
    });
    expect(JSON.stringify(envelope)).not.toContain(sentinel);
    const opened = decryptCoordinationE2ePayload({
      envelope,
      kind: "request",
      context: requestE2eContext(metadata),
      recipient: env.authorityE2e,
    });
    expect(JSON.parse(opened.toString("utf8"))).toEqual({ sentinel });

    const wrongContext = requestE2eContext({ ...metadata, action: "task.create" });
    expect(() => decryptCoordinationE2ePayload({
      envelope, kind: "request", context: wrongContext, recipient: env.authorityE2e,
    })).toThrowError(/federation_decrypt_failed/);
    const tamperedCiphertext = Buffer.from(envelope.ciphertext, "base64url");
    tamperedCiphertext[0] ^= 0x01;
    const tampered = { ...envelope, ciphertext: tamperedCiphertext.toString("base64url") };
    expect(() => decryptCoordinationE2ePayload({
      envelope: tampered, kind: "request", context: requestE2eContext(metadata), recipient: env.authorityE2e,
    })).toThrowError(/federation_decrypt_failed/);
    const wrongRecipient = generateCoordinationE2eKeyEntry(BASE_NOW + 1);
    expect(() => decryptCoordinationE2ePayload({
      envelope, kind: "request", context: requestE2eContext(metadata), recipient: wrongRecipient,
    })).toThrowError(/federation_decrypt_failed/);
    expect(() => decryptCoordinationE2ePayload({
      envelope, kind: "response", context: requestE2eContext(metadata), recipient: env.authorityE2e,
    })).toThrowError(/federation_decrypt_failed/);
    expect(() => decryptCoordinationE2ePayload({
      envelope, kind: "request", context: requestE2eContext(metadata), recipient: env.authorityE2e,
      expectedSenderPublicKey: generateCoordinationE2eKeyEntry(BASE_NOW + 2).public_key,
    })).toThrowError(/federation_coordination_e2e_key_mismatch/);
  });

  it("wraps payload and result so the wire carries no sentinel; cached retries re-encrypt a fresh response", () => {
    const env = setup({ now: BASE_NOW });
    const sentinel = "COORD-E2E-WIRE-SENTINEL-91b7";
    const payload = {
      resource: "file:secret-project/plan.md",
      mode: "WRITE",
      agent_id: `agent-${sentinel}`,
      lease_ms: 10_000,
    };
    const requestId = `cr_${ulid(BASE_NOW)}`;
    const entry = generateCoordinationE2eKeyEntry(BASE_NOW);
    const request = encryptedRequest(env, entry, requestId, 1, payload);
    const response = env.authority.handleRequest(request, { requireE2e: true });
    expect(response.ok).toBe(false);
    expect(response.result).toBeNull();
    expect(response.result_e2e).toBeDefined();
    expect(JSON.stringify(request)).not.toContain(sentinel);
    expect(JSON.stringify(response)).not.toContain(sentinel);
    const inner = JSON.parse(decryptCoordinationE2ePayload({
      envelope: response.result_e2e!,
      kind: "response",
      context: {
        kind: "response",
        schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
        workspace_id: response.workspace_id,
        protocol_version: response.protocol_version,
        request_id: response.request_id,
        request_seq: response.request_seq,
        action: response.action,
        authority_node_id: response.authority_node_id,
        requester_node_id: response.requester_node_id,
        authority_epoch: response.authority_epoch,
        issued_at: response.issued_at,
      },
      recipient: entry,
      expectedSenderPublicKey: env.authorityE2e.public_key,
      expectedSenderKeyId: env.authorityE2e.key_id,
    }).toString("utf8"));
    expect(inner.ok).toBe(true);
    expect((inner.result.lock as { holder_agent_id: string }).holder_agent_id).toBe(`agent-${sentinel}`);
    expect(Object.keys(env.authority.ledger.locks)).toHaveLength(1);
    expect(JSON.stringify(request.payload)).toBe("{}");

    // A retry gets the same cached grant but a fresh ephemeral key and fresh
    // ciphertext; the authority never stores or returns the plaintext on wire.
    const retryEntry = generateCoordinationE2eKeyEntry(BASE_NOW + 1);
    const retry = encryptedRequest(env, retryEntry, requestId, 1, payload);
    const retryResponse = env.authority.handleRequest(retry, { requireE2e: true });
    expect(retryResponse.result_e2e).toBeDefined();
    expect(retryResponse.result_e2e!.ciphertext).not.toBe(response.result_e2e!.ciphertext);
    const retryInner = JSON.parse(decryptCoordinationE2ePayload({
      envelope: retryResponse.result_e2e!,
      kind: "response",
      context: {
        kind: "response",
        schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
        workspace_id: retryResponse.workspace_id,
        protocol_version: retryResponse.protocol_version,
        request_id: retryResponse.request_id,
        request_seq: retryResponse.request_seq,
        action: retryResponse.action,
        authority_node_id: retryResponse.authority_node_id,
        requester_node_id: retryResponse.requester_node_id,
        authority_epoch: retryResponse.authority_epoch,
        issued_at: retryResponse.issued_at,
      },
      recipient: retryEntry,
      expectedSenderPublicKey: env.authorityE2e.public_key,
      expectedSenderKeyId: env.authorityE2e.key_id,
    }).toString("utf8"));
    expect(retryInner.ok).toBe(true);
    expect(Object.keys(env.authority.ledger.locks)).toHaveLength(1);
  });

  it("fails closed on plaintext requests, missing designation E2E keys and plaintext responses", async () => {
    const env = setup({ now: BASE_NOW });
    const slack = env.request(env.nodeB, "lock.acquire", {
      resource: "file:plaintext.txt", mode: "WRITE", agent_id: "agent-b", lease_ms: 10_000,
    });
    const rejected = env.authority.handleRequest(slack, { requireE2e: true });
    expect(rejected.ok).toBe(false);
    expect(rejected.error?.code).toBe("federation_coordination_e2e_required");
    expect(Object.keys(env.authority.ledger.locks)).toHaveLength(0);

    const malformed = signCoordinationRequest({
      ...requestMetadata(env, `cr_${ulid(env.clock.now + 1)}`, 2),
      payload: {},
      payload_e2e: { schema: "not-a-coordination-e2e-envelope" } as never,
    }, env.nodeB);
    const malformedResponse = env.authority.handleRequest(malformed, { requireE2e: true });
    expect(malformedResponse.ok).toBe(false);
    expect(malformedResponse.error?.code).toBe("federation_decrypt_failed");
    expect(Object.keys(env.authority.ledger.locks)).toHaveLength(0);

    expect(() => new FederationCoordinator({
      node: fakeNode(env.nodeB, tempRoot(), env.clock),
      workspaceId: WORKSPACE,
      designation: designationWithE2e(env, false),
      localAuthority: env.authority,
      now: () => env.clock.now,
    })).toThrowError(expect.objectContaining({ code: "federation_coordination_e2e_required" }));

    const designation = designationWithE2e(env);
    const legacyAuthority = {
      authorityNodeId: env.authorityIdentity.node_id,
      workspaceId: WORKSPACE,
      ledger: { authority_epoch: 1, fences: {}, tasks: {}, locks: {}, seen_requests: [] },
      handleRequest(request: { request_id: string; request_seq: number; requester_node_id: string; action: "lock.acquire" }) {
        return signCoordinationResponse({
          schema: FEDERATION_COORDINATION_RESPONSE_SCHEMA,
          request_id: request.request_id,
          request_seq: request.request_seq,
          workspace_id: WORKSPACE,
          authority_node_id: env.authorityIdentity.node_id,
          requester_node_id: request.requester_node_id,
          action: request.action,
          ok: true,
          result: {
            lock: {
              lock_id: "lck_fake",
              canonical_resource_id: "file:plaintext-response.txt",
              fence: 1,
              holder_agent_id: "agent-b",
            },
          },
          error: null,
          authority_epoch: 1,
          issued_at: new Date(env.clock.now).toISOString(),
          protocol_version: FEDERATION_PROTOCOL_VERSION,
        }, env.authorityIdentity);
      },
    };
    const root = tempRoot();
    writeCoordinationClientState(root, {
      schema: "usb-mesh-coordination-cache/v1",
      workspace_id: WORKSPACE,
      node_id: env.nodeB.node_id,
      authority_node_id: env.authorityIdentity.node_id,
      next_request_seq: 1,
      authority_epoch_high_water: 1,
      fence_high_water: {},
      task_claim_fence_high_water: {},
      last_sync_at: null,
    });
    const coordinator = new FederationCoordinator({
      node: fakeNode(env.nodeB, root, env.clock),
      workspaceId: WORKSPACE,
      designation,
      localAuthority: legacyAuthority as never,
      now: () => env.clock.now,
      authorizeLocalAgent: () => ({ ok: true }),
    });
    await expect(coordinator.acquireLock({
      resource: "file:plaintext-response.txt", mode: "WRITE", agentId: "agent-b",
    })).rejects.toMatchObject({ code: "federation_coordination_e2e_required" });
    expect(readCoordinationClientState(root)?.fence_high_water).toEqual({});
  });
});
