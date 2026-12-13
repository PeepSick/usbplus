/**
 * Adversarial suite: task execution, ownership and handoff (phase 4, PR D).
 *
 * Attacks the real task registry through the real loopback HTTP transport and
 * the real `FileStore` event log: a dependency DAG that must refuse a cycle, one
 * assignee per task, owner-only status moves, false completion, the eight-part
 * handoff packet, wrong-receiver acceptance, expired offers, and the recorded
 * `on_agent_lost: BLOCKED` policy (a lost owner is never silently reassigned).
 *
 * Real daemon, real store, real audit chain. The peers are simulated transport
 * clients, not Claude Code, Codex or any vendor agent; passing this suite is not
 * a vendor-support claim.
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

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-tasks-"));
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
const identityA: AgentIdentity = generateIdentity();
const identityB: AgentIdentity = generateIdentity();
const identityC: AgentIdentity = generateIdentity();

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(predicate: () => boolean, timeoutMs: number, label: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(25);
  }
  throw new Error(`${label} timed out after ${timeoutMs}ms`);
}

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

function packet(label = "A") {
  return {
    task_context: `${label}: the parser work is half done`,
    completed_work: `${label}: tokenizer written`,
    remaining_work: `${label}: reporter wiring`,
    modified_files: ["src/parser.ts"],
    relevant_decisions: [] as string[],
    known_issues: ["last token dropped on empty input"],
    required_resources: ["file:src/parser.ts"],
    next_recommended_action: "start at src/reporter.ts",
  };
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-task-execution" });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 60_000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (task suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (task suite)",
  });
  clientC = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityC,
    displayName: "simulated transport client C (task suite)",
  });
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
  await clientC.heartbeat("ONLINE");
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await clientC?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("the dependency DAG", () => {
  it("blocks a dependent task and unblocks it event-driven when its dependency completes", async () => {
    const parent = await clientA.createTask({ title: "dag parent" });
    const child = await clientA.createTask({ title: "dag child", dependencies: [parent.task_id] });
    expect(parent.status).toBe("QUEUED");
    expect(child.status).toBe("BLOCKED");
    expect(child.blocking_reason).toBe("dependencies_unmet");

    const refusal = await expectApiError(clientA.assignTask(child.task_id, clientB.agentId));
    expect(refusal.status).toBe(409);
    expect(refusal.detail).toBe("dependency_unmet");

    await clientA.assignTask(parent.task_id, clientA.agentId);
    await clientA.setTaskStatus(parent.task_id, "IN_PROGRESS");
    await clientA.setTaskStatus(parent.task_id, "COMPLETED", { result: { summary: "parent done" } });

    expect(state().tasks[child.task_id].status).toBe("QUEUED");
    expect(state().tasks[child.task_id].blocking_reason).toBeNull();
    const unblock = daemon.store
      .readAfter(0)
      .find((event) => event.type === "task.transitioned"
        && event.payload.task_id === child.task_id
        && event.payload.to === "QUEUED");
    expect(unblock).toBeDefined();
  });

  it("refuses an edge that would close a cycle and a self-dependency", async () => {
    const first = await clientA.createTask({ title: "cycle first" });
    const second = await clientA.createTask({
      title: "cycle second",
      dependencies: [first.task_id],
    });
    const cycle = await expectApiError(clientA.addTaskDependency(first.task_id, second.task_id));
    expect(cycle.status).toBe(409);
    expect(cycle.code).toBe("conflict");
    expect(cycle.detail).toBe("dependency_cycle");
    expect(state().tasks[first.task_id].dependencies).toHaveLength(0);

    const selfId = `task_${"0".repeat(26)}`;
    const self = await expectApiError(
      clientA.createTask({ title: "self edge", taskId: selfId, dependencies: [selfId] }),
    );
    expect(self.detail).toBe("dependency_cycle");
  });

  it("refuses an edge that targets an unknown task and an edge added after work started", async () => {
    const task = await clientA.createTask({ title: "edge discipline" });
    const unknown = await expectApiError(
      clientA.addTaskDependency(task.task_id, `task_${"1".repeat(26)}`),
    );
    expect(unknown.detail).toBe("unknown_dependency");

    const parent = await clientA.createTask({ title: "edge discipline parent" });
    await clientA.assignTask(task.task_id, clientA.agentId);
    await clientA.setTaskStatus(task.task_id, "IN_PROGRESS");
    const locked = await expectApiError(clientA.addTaskDependency(task.task_id, parent.task_id));
    expect(locked.detail).toBe("dependency_locked");
  });
});

describe("ownership", () => {
  it("accepts exactly one claim and refuses a duplicate claim or assignment", async () => {
    const task = await clientA.createTask({ title: "claimed once" });
    const claimed = await clientB.claimTask(task.task_id);
    expect(claimed.assigned_agent).toBe(clientB.agentId);
    expect(claimed.status).toBe("ASSIGNED");

    const secondClaim = await expectApiError(clientC.claimTask(task.task_id));
    expect(secondClaim.status).toBe(409);
    expect(secondClaim.detail).toBe("task_already_assigned");

    const secondAssign = await expectApiError(clientA.assignTask(task.task_id, clientC.agentId));
    expect(secondAssign.detail).toBe("task_already_assigned");
    expect(state().tasks[task.task_id].assigned_agent).toBe(clientB.agentId);
  });

  it("refuses a non-owner status move and any agent move on the operator routes", async () => {
    const task = await clientA.createTask({ title: "owner only" });
    await clientA.assignTask(task.task_id, clientB.agentId);

    const foreign = await expectApiError(clientC.setTaskStatus(task.task_id, "IN_PROGRESS"));
    expect(foreign.status).toBe(403);
    expect(foreign.detail).toBe("not_assignee");

    const response = await fetch(`${daemon.httpUrl}/mesh/v1/tasks/${encodeURIComponent(task.task_id)}/cancel`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${clientB.sessionToken}` },
      body: JSON.stringify({}),
    });
    expect(response.status).toBe(403);
    const body = (await response.json()) as { error: { code: string } };
    expect(body.error.code).toBe("unauthorized");

    const cancelled = await clientA.cancelTask(task.task_id, "operator cancel");
    expect(cancelled.status).toBe("CANCELLED");
  });

  it("refuses false completion: no result, wrong state, or a terminal task", async () => {
    const task = await clientA.createTask({ title: "false completion" });
    await clientA.assignTask(task.task_id, clientB.agentId);

    const tooEarly = await expectApiError(clientB.setTaskStatus(task.task_id, "COMPLETED", {
      result: { summary: "pretend" },
    }));
    expect(tooEarly.status).toBe(409);

    await clientB.setTaskStatus(task.task_id, "IN_PROGRESS");
    const noResult = await expectApiError(clientB.setTaskStatus(task.task_id, "COMPLETED"));
    expect(noResult.status).toBe(400);
    expect(noResult.detail).toBe("result_required");

    const completed = await clientB.setTaskStatus(task.task_id, "COMPLETED", {
      result: { summary: "honest completion" },
    });
    expect(completed.status).toBe("COMPLETED");
    expect(completed.result?.summary).toBe("honest completion");

    const terminal = await expectApiError(clientB.setTaskStatus(task.task_id, "IN_PROGRESS"));
    expect(terminal.detail).toBe("task_terminal");
  });

  it("refuses an operator reassignment once the task is in progress (handoff is the mechanism)", async () => {
    const task = await clientA.createTask({ title: "reassignment boundary" });
    await clientA.assignTask(task.task_id, clientB.agentId);
    await clientB.setTaskStatus(task.task_id, "IN_PROGRESS");

    const refused = await expectApiError(
      clientA.assignTask(task.task_id, clientC.agentId, { reassign: true }),
    );
    expect(refused.status).toBe(409);
    expect(refused.detail).toBe("task_not_reassignable");
    expect(state().tasks[task.task_id].assigned_agent).toBe(clientB.agentId);
  });
});

describe("handoff", () => {
  it("requires the complete eight-part packet before OFFERED", async () => {
    const task = await clientA.createTask({ title: "packet completeness" });
    await clientA.assignTask(task.task_id, clientB.agentId);
    await clientB.setTaskStatus(task.task_id, "IN_PROGRESS");

    const packetWithoutIssues = { ...packet("B") } as Record<string, unknown>;
    delete packetWithoutIssues.known_issues;
    const incomplete = await expectApiError(clientB.offerHandoff(
      task.task_id,
      clientC.agentId,
      packetWithoutIssues as never,
    ));
    expect(incomplete.status).toBe(400);
    expect(incomplete.detail).toBe("handoff_packet_known_issues_required");
    expect(Object.values(state().handoffs)).toHaveLength(0);

    const blank = await expectApiError(clientB.offerHandoff(task.task_id, clientC.agentId, {
      ...packet("B"),
      task_context: "   ",
    }));
    expect(blank.detail).toBe("handoff_packet_task_context_required");

    const foreign = await expectApiError(clientA.offerHandoff(task.task_id, clientC.agentId, packet("A")));
    expect(foreign.status).toBe(403);
    expect(foreign.detail).toBe("not_assignee");
  });

  it("moves ownership only when the named receiver accepts, with an audit entry and no privilege", async () => {
    const task = await clientA.createTask({ title: "handoff ownership" });
    await clientA.assignTask(task.task_id, clientB.agentId);
    await clientB.setTaskStatus(task.task_id, "IN_PROGRESS");
    const trustBefore = state().agents[clientC.agentId].trust_level;
    const locksBefore = Object.keys(state().locks).length;

    const offer = await clientB.offerHandoff(task.task_id, clientC.agentId, packet("B"), "onward");
    expect(offer.phase).toBe("OFFERED");
    expect(state().tasks[task.task_id].assigned_agent).toBe(clientB.agentId);

    const wrongReceiver = await expectApiError(clientA.acceptHandoff(task.task_id, offer.handoff_id));
    expect(wrongReceiver.status).toBe(403);
    expect(wrongReceiver.detail).toBe("not_handoff_target");

    // A second open offer for the same task is a conflict.
    const secondOffer = await expectApiError(clientB.offerHandoff(task.task_id, clientA.agentId, packet("B")));
    expect(secondOffer.detail).toBe("handoff_already_open");

    const accepted = await clientC.acceptHandoff(task.task_id, offer.handoff_id);
    expect(accepted.task.assigned_agent).toBe(clientC.agentId);
    expect(accepted.task.status).toBe("IN_PROGRESS");
    expect(accepted.handoff.phase).toBe("ACCEPTED");
    expect(accepted.handoff.final_packet_hash).toMatch(/^sha256:[a-f0-9]{64}$/);

    const auditEntry = daemon.audit
      .readAll()
      .find((entry) => entry.action === "task.handoff_accepted" && entry.entity_id === offer.handoff_id);
    expect(auditEntry).toBeDefined();
    expect(auditEntry?.detail.ownership_transferred).toBe(true);

    expect(state().agents[clientC.agentId].trust_level).toBe(trustBefore);
    expect(Object.keys(state().locks).length).toBe(locksBefore);
    const previousOwner = await expectApiError(clientB.setTaskStatus(task.task_id, "REVIEW"));
    expect(previousOwner.detail).toBe("not_assignee");
  });

  it("expires an unanswered offer without transferring anything", async () => {
    const expiryRoot = path.join(sandbox, "expiry-root");
    const expiryWorkspace = initWorkspace({ stateRoot: expiryRoot, name: "adversarial-handoff-expiry" });
    const expiryDaemon = await startDaemon({
      stateDir: expiryWorkspace.state_dir,
      heartbeatTtlMs: 60_000,
      heartbeatSweepMs: 250,
      handoffTtlMs: 120,
    });
    const owner = await MeshClient.connect({
      stateDir: expiryWorkspace.state_dir,
      identity: generateIdentity(),
      displayName: "simulated transport client owner (handoff expiry)",
    });
    const receiver = await MeshClient.connect({
      stateDir: expiryWorkspace.state_dir,
      identity: generateIdentity(),
      displayName: "simulated transport client receiver (handoff expiry)",
    });
    try {
      await owner.heartbeat("ONLINE");
      await receiver.heartbeat("ONLINE");
      const task = await owner.createTask({ title: "expiring handoff" });
      await owner.assignTask(task.task_id, owner.agentId);
      await owner.setTaskStatus(task.task_id, "IN_PROGRESS");
      const offer = await owner.offerHandoff(task.task_id, receiver.agentId, packet("owner"));
      await sleep(250);
      const view = await owner.getTask(task.task_id);
      expect(view.handoff).toBeNull();
      expect(view.handoffs[0]?.phase).toBe("EXPIRED");
      expect(view.task.assigned_agent).toBe(owner.agentId);
      expect(expiryDaemon.audit.readAll().some(
        (entry) => entry.action === "task.handoff_expired" && entry.entity_id === offer.handoff_id,
      )).toBe(true);
      const lateAccept = await expectApiError(receiver.acceptHandoff(task.task_id, offer.handoff_id));
      expect(lateAccept.status).toBe(409);
    } finally {
      await owner.close().catch(() => undefined);
      await receiver.close().catch(() => undefined);
      await expiryDaemon.stop().catch(() => undefined);
    }
  }, 30_000);

  it("blocks a task whose owner disappears mid-task and never reassigns it", async () => {
    const policyRoot = path.join(sandbox, "policy-root");
    const policyWorkspace = initWorkspace({ stateRoot: policyRoot, name: "adversarial-agent-lost" });
    const policyDaemon = await startDaemon({
      stateDir: policyWorkspace.state_dir,
      heartbeatTtlMs: 1200,
      heartbeatSweepMs: 60,
    });
    const doomed = await MeshClient.connect({
      stateDir: policyWorkspace.state_dir,
      identity: generateIdentity(),
      displayName: "simulated transport client doomed (agent lost)",
    });
    const survivor = await MeshClient.connect({
      stateDir: policyWorkspace.state_dir,
      identity: generateIdentity(),
      displayName: "simulated transport client survivor (agent lost)",
    });
    try {
      await doomed.heartbeat("ONLINE");
      await survivor.heartbeat("ONLINE");
      const task = await survivor.createTask({ title: "owner will vanish" });
      await survivor.assignTask(task.task_id, doomed.agentId);
      await doomed.setTaskStatus(task.task_id, "IN_PROGRESS");
      await doomed.close();
      await waitFor(
        () => policyDaemon.store.state().tasks[task.task_id].status === "BLOCKED",
        8_000,
        "agent-lost BLOCKED",
      );
      const blocked = policyDaemon.store.state().tasks[task.task_id];
      expect(blocked.blocking_reason).toBe("agent_lost");
      expect(blocked.agent_lost).toBe(true);
      expect(blocked.on_agent_lost).toBe("BLOCKED");
      expect(blocked.assigned_agent).toBe(doomed.agentId);
      expect(policyDaemon.audit.readAll().some(
        (entry) => entry.action === "task.agent_lost"
          && entry.entity_id === task.task_id
          && entry.detail.policy === "BLOCKED",
      )).toBe(true);

      // The survivor can only take the task through an operator reassignment or
      // a handoff; nothing silently changed the owner.
      const reassigned = await survivor.assignTask(task.task_id, survivor.agentId, { reassign: true });
      expect(reassigned.assigned_agent).toBe(survivor.agentId);
      expect(reassigned.status).toBe("ASSIGNED");
    } finally {
      await doomed.close().catch(() => undefined);
      await survivor.close().catch(() => undefined);
      await policyDaemon.stop().catch(() => undefined);
    }
  }, 30_000);
});

describe("recorded facts", () => {
  it("keeps every task, handoff and transition inside this workspace and its audit chain", async () => {
    const tasks = state().tasks;
    expect(Object.keys(tasks).length).toBeGreaterThan(0);
    expect(Object.values(tasks).every((task) => task.workspace_id === workspace.workspace_id)).toBe(true);
    expect(Object.values(state().handoffs).every(
      (handoff) => state().tasks[handoff.task_id] !== undefined,
    )).toBe(true);
    expect(daemon.audit.verify().ok).toBe(true);
    const actions = new Set(daemon.audit.readAll().map((entry) => entry.action));
    for (const action of [
      "task.created",
      "task.assigned",
      "task.claimed",
      "task.started",
      "task.completed",
      "task.handoff_offered",
      "task.handoff_accepted",
    ]) {
      expect(actions.has(action)).toBe(true);
    }
  });

  it("replays the task projection to the same state after a restart", async () => {
    const before = JSON.stringify(state().tasks);
    await daemon.stop();
    daemon = await startDaemon({
      stateDir: workspace.state_dir,
      heartbeatTtlMs: 60_000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    });
    expect(JSON.stringify(daemon.store.state().tasks)).toBe(before);
  }, 30_000);
});
