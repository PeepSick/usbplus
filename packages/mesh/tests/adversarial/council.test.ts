/**
 * Adversarial suite: decisions and the Council (phase 4, PR E).
 *
 * Attacks the real decision registry and the operator-managed Council through
 * the real loopback HTTP transport and the real `FileStore` event log:
 * append-only versioning, one vote per member per version, session-only identity,
 * quorum/threshold math, retained minority opinions, and the hard non-bypass
 * rules — a Council never changes trust, never grants a resource, never overrides
 * an operator denial and never executes an action.
 *
 * Real daemon, real store, real audit chain. The peers are simulated transport
 * clients, not Claude Code, Codex or any vendor agent.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MeshApiError, MeshClient } from "../../dist/client.js";
import {
  generateIdentity,
  initWorkspace,
  startDaemon,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-council-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");

const savedEnv = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  USB_MESH_HOME: process.env.USB_MESH_HOME,
};

let workspace: ReturnType<typeof initWorkspace>;
let daemon: MeshDaemon;
let clientA: MeshClient;
let clientB: MeshClient;
let clientC: MeshClient;
let clientD: MeshClient;
const identityA: AgentIdentity = generateIdentity();
const identityB: AgentIdentity = generateIdentity();
const identityC: AgentIdentity = generateIdentity();
const identityD: AgentIdentity = generateIdentity();
let councilCounter = 0;

function restoreEnv(): void {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

async function expectApiError(promise: Promise<unknown>): Promise<MeshApiError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof MeshApiError) return error;
    throw error;
  }
  throw new Error("expected a MeshApiError, but the call succeeded");
}

function state(): ReturnType<MeshDaemon["state"]> {
  return daemon.store.state();
}

function alternatives() {
  return [
    { option_id: "retry", description: "retry once", tradeoffs: "slower" },
    { option_id: "fail", description: "fail fast", tradeoffs: "less resilient" },
  ];
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-council" });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 60_000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (council suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (council suite)",
  });
  clientC = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityC,
    displayName: "simulated transport client C (council suite)",
  });
  clientD = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityD,
    displayName: "simulated transport client D (council suite, non-member)",
  });
  for (const client of [clientA, clientB, clientC, clientD]) {
    await client.heartbeat("ONLINE");
  }
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await clientC?.close().catch(() => undefined);
  await clientD?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

async function createCouncil(
  members: string[],
  options: { threshold?: "MAJORITY" | "UNANIMOUS"; quorum?: number; name?: string } = {},
) {
  councilCounter += 1;
  return clientA.createCouncil({
    name: options.name ?? `council ${councilCounter}`,
    members,
    threshold: options.threshold,
    quorum: options.quorum,
  });
}

async function propose(councilId: string, title = "decision under test") {
  return clientA.proposeDecision({
    title,
    statement: "retry once, then fail",
    alternatives: alternatives(),
    councilId,
  });
}

describe("Council membership is operator-managed", () => {
  it("creates a Council with fixed members, threshold and quorum, and refuses an agent join/leave", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId, clientC.agentId]);
    expect(council.members).toHaveLength(3);
    expect(council.threshold).toBe("MAJORITY");
    expect(council.quorum).toBe(3);
    expect(state().councils[council.council_id].members).toEqual(
      [clientA.agentId, clientB.agentId, clientC.agentId].sort(),
    );
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "council.created" && entry.entity_id === council.council_id,
    )).toBe(true);

    for (const action of ["join", "leave"] as const) {
      const response = await fetch(
        `${daemon.httpUrl}/mesh/v1/councils/${encodeURIComponent(council.council_id)}/${action}`,
        {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${clientD.sessionToken}` },
          body: JSON.stringify({ agent_id: clientD.agentId }),
        },
      );
      expect(response.status).toBe(403);
    }
    expect(state().councils[council.council_id].members).not.toContain(clientD.agentId);
  });

  it("refuses a non-member proposal and a non-member vote", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const proposeRefusal = await expectApiError(clientD.proposeDecision({
      title: "outsider",
      statement: "a non-member must not propose",
      alternatives: [{ description: "nothing" }],
      councilId: council.council_id,
    }));
    expect(proposeRefusal.status).toBe(403);
    expect(proposeRefusal.detail).toBe("not_council_member");

    const decision = await propose(council.council_id);
    const voteRefusal = await expectApiError(
      clientD.voteDecision(decision.decision_id, "ACKNOWLEDGE"),
    );
    expect(voteRefusal.status).toBe(403);
    expect(voteRefusal.detail).toBe("not_council_member");
    expect(state().decisions[decision.decision_id][0].votes).toHaveLength(0);
  });

  it("lets the operator add and remove a member, which changes who may vote", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const joined = await clientA.councilMembership(council.council_id, "join", clientD.agentId);
    expect(joined.members).toContain(clientD.agentId);

    const decision = await propose(council.council_id);
    const outsiderVote = await clientD.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    expect(outsiderVote.acks).toContain(clientD.agentId);

    const left = await clientA.councilMembership(council.council_id, "leave", clientD.agentId);
    expect(left.members).not.toContain(clientD.agentId);
    const afterLeave = await expectApiError(clientD.voteDecision(decision.decision_id, "OBJECT", {
      statement: "now an outsider",
    }));
    expect(afterLeave.detail).toBe("not_council_member");
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "council.member_added" && entry.entity_id === council.council_id,
    )).toBe(true);
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "council.member_removed" && entry.entity_id === council.council_id,
    )).toBe(true);
  });
});

describe("one vote per member per version", () => {
  it("counts one acknowledgement per member and refuses a duplicate or replay", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId, clientC.agentId]);
    const decision = await propose(council.council_id);
    const first = await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    expect(first.acks).toEqual([clientA.agentId]);

    const duplicate = await expectApiError(clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE"));
    expect(duplicate.status).toBe(409);
    expect(duplicate.detail).toBe("duplicate_vote");
    const duplicateObjection = await expectApiError(clientA.voteDecision(decision.decision_id, "OBJECT", {
      statement: "changed my mind",
    }));
    expect(duplicateObjection.detail).toBe("duplicate_vote");
    expect(state().decisions[decision.decision_id][0].votes).toHaveLength(1);
  });

  it("takes the voter's identity from the session, never from the request body", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId, clientC.agentId]);
    const decision = await propose(council.council_id);

    const response = await fetch(
      `${daemon.httpUrl}/mesh/v1/decisions/${encodeURIComponent(decision.decision_id)}/vote`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${clientB.sessionToken}` },
        body: JSON.stringify({ vote: "ACKNOWLEDGE", agent_id: clientA.agentId }),
      },
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as { decision: { acks: string[] } };
    expect(body.decision.acks).toEqual([clientB.agentId]);
    expect(body.decision.acks).not.toContain(clientA.agentId);

    // A non-member cannot borrow a member's identity either.
    const forged = await fetch(
      `${daemon.httpUrl}/mesh/v1/decisions/${encodeURIComponent(decision.decision_id)}/vote`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${clientD.sessionToken}` },
        body: JSON.stringify({ vote: "ACKNOWLEDGE", agent_id: clientA.agentId }),
      },
    );
    expect(forged.status).toBe(403);
    expect(state().decisions[decision.decision_id][0].acks).toEqual([clientB.agentId]);
  });

  it("refuses a vote aimed at a stale version", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const decision = await propose(council.council_id);
    const stale = await expectApiError(clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE", {
      version: 9,
    }));
    expect(stale.status).toBe(409);
    expect(stale.detail).toBe("decision_version_stale");
  });
});

describe("quorum, threshold and minority opinions", () => {
  it("passes a MAJORITY decision at quorum and refuses UNANIMOUS until every member votes", async () => {
    const majority = await createCouncil([clientA.agentId, clientB.agentId, clientC.agentId]);
    const majorityDecision = await propose(majority.council_id);
    await clientA.voteDecision(majorityDecision.decision_id, "ACKNOWLEDGE");
    const oneAck = state().decisions[majorityDecision.decision_id][0];
    expect(oneAck.passed).toBe(false);
    await clientB.voteDecision(majorityDecision.decision_id, "ACKNOWLEDGE");
    const twoAcks = state().decisions[majorityDecision.decision_id][0];
    expect(twoAcks.passed).toBe(false); // quorum is 3 by default
    const passed = await clientC.voteDecision(majorityDecision.decision_id, "ACKNOWLEDGE");
    expect(passed.passed).toBe(true);
    expect(passed.status).toBe("ACKNOWLEDGED");

    const unanimous = await createCouncil(
      [clientA.agentId, clientB.agentId],
      { threshold: "UNANIMOUS" },
    );
    const unanimousDecision = await propose(unanimous.council_id);
    const partial = await clientA.voteDecision(unanimousDecision.decision_id, "ACKNOWLEDGE");
    expect(partial.passed).toBe(false);
    const full = await clientB.voteDecision(unanimousDecision.decision_id, "ACKNOWLEDGE");
    expect(full.passed).toBe(true);
  });

  it("honours a quorum lower than the member count", async () => {
    const council = await createCouncil(
      [clientA.agentId, clientB.agentId, clientC.agentId],
      { quorum: 2 },
    );
    const decision = await propose(council.council_id);
    await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    const passed = await clientB.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    expect(passed.passed).toBe(true);
    expect(passed.votes).toHaveLength(2);
    expect(state().councils[council.council_id].quorum).toBe(2);
  });

  it("retains an objection as a minority opinion and renders the decision disputed", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId, clientC.agentId]);
    const decision = await propose(council.council_id);
    await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    await clientB.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    const objected = await clientC.voteDecision(decision.decision_id, "OBJECT", {
      statement: "fail-fast must stay available for batch runs",
    });
    expect(objected.status).toBe("DISPUTED");
    expect(objected.passed).toBe(true);
    expect(objected.objections).toHaveLength(1);
    expect(objected.objections[0].agent_id).toBe(clientC.agentId);
    expect(objected.minority_opinions).toHaveLength(1);
    expect(objected.minority_opinions[0].statement).toMatch(/fail-fast/);
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "decision.objected"
        && entry.detail.minority_retained === true,
    )).toBe(true);

    const emptyObjection = await expectApiError(clientD.voteDecision(decision.decision_id, "OBJECT"));
    expect(emptyObjection.status).toBe(403);
  });
});

describe("append-only versioning", () => {
  it("supersedes with a new version and keeps the previous version and its minority opinion", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId, clientC.agentId]);
    const decision = await propose(council.council_id);
    await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    await clientB.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    const objected = await clientC.voteDecision(decision.decision_id, "OBJECT", {
      statement: "keep the batch path",
    });
    expect(objected.objections).toHaveLength(1);

    const superseded = await clientA.supersedeDecision(decision.decision_id, {
      statement: "retry once, then fail; batch mode keeps fail-fast",
      note: "accepts C's objection",
    });
    expect(superseded.version).toBe(2);
    expect(superseded.supersedes).toBe(`${decision.decision_id}@v1`);
    expect(superseded.status).toBe("PROPOSED");
    expect(superseded.passed).toBe(false);
    expect(superseded.minority_opinions).toHaveLength(1);
    expect(superseded.minority_opinions[0].inherited).toBe(true);

    const history = await clientA.getDecision(decision.decision_id);
    expect(history.history).toHaveLength(2);
    const versionOne = history.history[0];
    expect(versionOne.status).toBe("SUPERSEDED");
    expect(versionOne.superseded_by).toBe(`${decision.decision_id}@v2`);
    expect(versionOne.statement).toBe(decision.statement);
    expect(versionOne.objections).toHaveLength(1);
    expect(versionOne.objections[0].inherited).toBe(false);

    const events = daemon.store.readAfter(0).filter(
      (event) => event.payload.decision_id === decision.decision_id,
    );
    expect(events.filter((event) => event.type === "decision.superseded")).toHaveLength(1);
    // Only append-only events: no rewriting of the proposal is possible.
    expect(events.every(
      (event) => event.type === "decision.proposed"
        || event.type === "decision.voted"
        || event.type === "decision.superseded",
    )).toBe(true);

    const staleVote = await expectApiError(clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE", {
      version: 1,
    }));
    expect(staleVote.detail).toBe("decision_version_stale");
  });
});

describe("Council non-bypass", () => {
  it("stores record-only authority flags on every version", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const decision = await propose(council.council_id);
    const version = state().decisions[decision.decision_id][0];
    expect(version.authority).toEqual({
      record_only: true,
      grants_trust: false,
      grants_resources: false,
      overrides_operator: false,
      executes_action: false,
    });
  });

  it("refuses a proposal that requests trust, resources, an override, a member, a threshold or an action", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const forbidden = [
      { trust_level: "TRUSTED" },
      { grant_resources: ["file:src/auth.ts"] },
      { override_operator: true },
      { add_member: clientD.agentId },
      { threshold: "UNANIMOUS" },
      { execute: "deploy" },
      { approvals: ["apr_00000000000000000000000000"] },
      { alternatives: [{ description: "x", trust_level: "TRUSTED" }] },
    ];
    for (const extra of forbidden) {
      const response = await fetch(`${daemon.httpUrl}/mesh/v1/decisions`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${clientA.sessionToken}` },
        body: JSON.stringify({
          title: "authority bypass",
          statement: "try to obtain authority",
          alternatives: [{ description: "none" }],
          council_id: council.council_id,
          ...extra,
        }),
      });
      expect(response.status).toBe(400);
      const body = (await response.json()) as { error: { detail: string } };
      expect(body.error.detail).toBe("council_authority_denied");
    }
    expect(Object.values(state().decisions).flat().every(
      (version) => version.title !== "authority bypass",
    )).toBe(true);
  });

  it("changes no trust level and grants no resource when a decision passes", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const trustBefore = Object.fromEntries(
      Object.values(state().agents).map((agent) => [agent.agent_id, agent.trust_level]),
    );
    const resourcesBefore = Object.keys(state().resources).length;
    const locksBefore = Object.keys(state().locks).length;
    const tasksBefore = Object.keys(state().tasks).length;

    const decision = await propose(council.council_id);
    await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    const passed = await clientB.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    expect(passed.passed).toBe(true);

    expect(Object.fromEntries(
      Object.values(state().agents).map((agent) => [agent.agent_id, agent.trust_level]),
    )).toEqual(trustBefore);
    expect(Object.keys(state().resources).length).toBe(resourcesBefore);
    expect(Object.keys(state().locks).length).toBe(locksBefore);
    expect(Object.keys(state().tasks).length).toBe(tasksBefore);
  });

  it("cannot override an operator denial: a cancelled task stays cancelled", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const task = await clientA.createTask({ title: "operator-denied task" });
    const denied = await clientA.cancelTask(task.task_id, "operator denial for the suite");
    expect(denied.status).toBe("CANCELLED");

    const decision = await clientA.proposeDecision({
      title: "reopen the denied task",
      statement: "the council wants the cancelled task reopened",
      alternatives: [{ description: "reopen" }],
      councilId: council.council_id,
      taskId: task.task_id,
    });
    await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    const passed = await clientB.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    expect(passed.passed).toBe(true);
    expect(passed.task_id).toBe(task.task_id);

    // The decision is a record: the task is still cancelled and still terminal.
    expect(state().tasks[task.task_id].status).toBe("CANCELLED");
    const move = await expectApiError(clientA.setTaskStatus(task.task_id, "IN_PROGRESS"));
    expect(move.detail).toBe("task_terminal");
  });

  it("executes nothing: a passed decision appends only decision events", async () => {
    const council = await createCouncil([clientA.agentId, clientB.agentId]);
    const decision = await propose(council.council_id);
    const seqBefore = daemon.store.lastSeq();
    await clientA.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    await clientB.voteDecision(decision.decision_id, "ACKNOWLEDGE");
    const appended = daemon.store.readAfter(seqBefore);
    expect(appended.length).toBeGreaterThan(0);
    expect(appended.every((event) => event.type.startsWith("decision."))).toBe(true);
    expect(appended.some((event) => event.type === "decision.voted")).toBe(true);
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "decision.acknowledged" && entry.entity_id === decision.decision_id,
    )).toBe(true);
  });
});
