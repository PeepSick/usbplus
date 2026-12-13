/**
 * Adversarial suite: resource locks, leases, fencing and conflicts (phase 3).
 *
 * Attacks the real daemon's lock manager through the real loopback HTTP/WS
 * transport and the real FileStore event log: two agents contend for one WRITE
 * lock, SHARED/READ coexist, EXCLUSIVE is single-holder and trust-gated,
 * simultaneous requests must have exactly one winner, an expired lease releases
 * lazily, a stale holder cannot renew, conflicts are recorded/emitted/resolved,
 * force-unlock is operator-only and a resource id cannot smuggle a path.
 *
 * Real daemon, real store, real audit chain. The peers are simulated transport
 * clients, not Claude Code, Codex or any vendor agent; passing this suite is not
 * a vendor-support claim.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { MeshApiError, MeshClient } from "../../dist/client.js";
import {
  agentDirName,
  generateIdentity,
  initWorkspace,
  parseResourceId,
  startDaemon,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-locks-"));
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
const identityA: AgentIdentity = generateIdentity();
const identityB: AgentIdentity = generateIdentity();

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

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

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-resource-locks" });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (resource-locks suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (resource-locks suite)",
  });
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("the phase-3 gate: two writers on one file", () => {
  it("refuses the second WRITE and names the holder in the refusal", async () => {
    const resourceId = "file:src/auth.ts";
    const granted = await clientA.lock(resourceId, { mode: "WRITE", leaseMs: 60_000 });
    expect(granted.lock.owner_agent_id).toBe(clientA.agentId);
    expect(granted.lock.lock_mode).toBe("WRITE");

    const error = await expectApiError(clientB.lock(resourceId, { mode: "WRITE", leaseMs: 60_000 }));
    expect(error.status).toBe(409);
    expect(error.code).toBe("conflict");
    const body = error.body as Record<string, unknown>;
    expect(body.holder_agent_id).toBe(clientA.agentId);
    expect((body.holders as Array<{ agent_id: string }>)[0].agent_id).toBe(clientA.agentId);
    expect((body.conflict as { holders: Array<{ agent_id: string }> }).holders[0].agent_id).toBe(clientA.agentId);

    const resources = await clientB.resources();
    const visible = resources.resources.find((resource) => resource.resource_id === resourceId);
    expect(visible?.locks).toHaveLength(1);
    expect(visible?.locks[0]).toMatchObject({ owner_agent_id: clientA.agentId, lock_mode: "WRITE", fence: 1 });

    await clientA.unlock(resourceId);
  });

  it("lets SHARED and READ coexist while WRITE excludes both", async () => {
    const resourceId = "file:docs/readme.md";
    await clientA.lock(resourceId, { mode: "SHARED", leaseMs: 60_000 });
    await clientB.lock(resourceId, { mode: "READ", leaseMs: 60_000 });
    const shared = state().locks;
    const held = Object.values(shared).filter((lock) => lock.resource_id === resourceId && lock.status === "GRANTED");
    expect(held).toHaveLength(2);

    const error = await expectApiError(clientA.lock(resourceId, { mode: "WRITE", leaseMs: 60_000 }));
    expect(error.status).toBe(409);
    expect((error.body as Record<string, unknown>).holders).toHaveLength(2);

    await clientA.unlock(resourceId);
    await clientB.unlock(resourceId);
  });
});

describe("trust gates EXCLUSIVE", () => {
  it("refuses EXCLUSIVE for an UNTRUSTED agent, refuses self-service, and allows it after operator elevation", async () => {
    const resourceId = "file:owned/exclusive.txt";
    const untrusted = await expectApiError(clientA.lock(resourceId, { mode: "EXCLUSIVE", leaseMs: 60_000 }));
    expect(untrusted.status).toBe(403);
    expect(untrusted.code).toBe("unauthorized");
    expect(untrusted.detail).toBe("trust_level_insufficient");

    // Self-service trust is not a route: the agent token is refused.
    const response = await fetch(`${daemon.httpUrl}/mesh/v1/agents/${encodeURIComponent(clientA.agentId)}/trust`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${clientA.sessionToken}` },
      body: JSON.stringify({ trust_level: "VERIFIED" }),
    });
    expect(response.status).toBe(403);
    expect(((await response.json()) as { error: { code: string } }).error.code).toBe("unauthorized");

    const elevated = await clientA.setTrust(clientA.agentId, "VERIFIED");
    expect(elevated.trust_level).toBe("VERIFIED");
    expect(state().agents[clientA.agentId].trust_level).toBe("VERIFIED");

    const granted = await clientA.lock(resourceId, { mode: "EXCLUSIVE", leaseMs: 60_000 });
    expect(granted.lock.lock_mode).toBe("EXCLUSIVE");

    // A second agent is refused by trust first, then by the live holder once it
    // is VERIFIED itself.
    const untrustedB = await expectApiError(clientB.lock(resourceId, { mode: "EXCLUSIVE", leaseMs: 60_000 }));
    expect(untrustedB.status).toBe(403);
    expect(untrustedB.detail).toBe("trust_level_insufficient");

    await clientB.setTrust(clientB.agentId, "VERIFIED");
    const heldByA = await expectApiError(clientB.lock(resourceId, { mode: "EXCLUSIVE", leaseMs: 60_000 }));
    expect(heldByA.status).toBe(409);
    expect((heldByA.body as Record<string, unknown>).holder_agent_id).toBe(clientA.agentId);

    await clientA.unlock(resourceId);
  });

  it("keeps WRITE available to a freshly registered UNTRUSTED agent because it is lease-bound", async () => {
    const identityU = generateIdentity();
    const clientU = await MeshClient.connect({
      stateDir: workspace.state_dir,
      identity: identityU,
      displayName: "simulated transport client U (untrusted WRITE probe)",
    });
    try {
      expect(state().agents[identityU.agent_id].trust_level).toBe("UNTRUSTED");
      const resourceId = "file:shared/write-open.txt";
      const granted = await clientU.lock(resourceId, { mode: "WRITE", leaseMs: 60_000 });
      expect(granted.lock.owner_agent_id).toBe(identityU.agent_id);
      expect(granted.lock.lock_mode).toBe("WRITE");
      await clientU.unlock(resourceId);
    } finally {
      await clientU.close().catch(() => undefined);
    }
  });
});

describe("leases and fencing", () => {
  it("expires a lease lazily exactly once and refuses a stale holder's renew", async () => {
    const resourceId = "file:src/fence.txt";
    const first = await clientA.lock(resourceId, { mode: "WRITE", leaseMs: 100 });
    await sleep(250);

    // No background reaper: the next lock operation observes the deadline.
    const second = await clientB.lock(resourceId, { mode: "WRITE", leaseMs: 60_000 });
    expect(second.lock.fence).toBeGreaterThan(first.lock.fence);
    expect(state().locks[first.lock.lock_id].status).toBe("EXPIRED");

    const stale = await expectApiError(clientA.renew(resourceId, {
      lockId: first.lock.lock_id,
      leaseMs: 60_000,
    }));
    expect(stale.status).toBe(409);
    expect(stale.code).toBe("lease_expired");
    expect(stale.detail).toBe("stale_holder");

    const expiryEvents = daemon.store
      .readAfter(0)
      .filter((event) => event.type === "lock.expired" && event.payload.lock_id === first.lock.lock_id);
    expect(expiryEvents).toHaveLength(1);

    const renewed = await clientB.renew(resourceId, {
      lockId: second.lock.lock_id,
      fence: second.lock.fence,
      leaseMs: 60_000,
    });
    expect(renewed.fence).toBe(second.lock.fence);

    const staleFence = await expectApiError(clientB.renew(resourceId, {
      lockId: second.lock.lock_id,
      fence: first.lock.fence,
    }));
    expect(staleFence.detail).toBe("fence_stale");

    await clientB.unlock(resourceId, { lockId: second.lock.lock_id });
  });

  it("grants exactly one of many simultaneous requests", async () => {
    const resourceId = "file:src/race.txt";
    const attempts = Array.from({ length: 10 }, (_, index) => (
      (index % 2 === 0 ? clientA : clientB)
        .lock(resourceId, { mode: "WRITE", leaseMs: 60_000 })
        .then((grant) => ({ ok: true as const, grant }))
        .catch((error) => ({ ok: false as const, error }))
    ));
    const results = await Promise.all(attempts);
    const winners = results.filter((result) => result.ok);
    const losers = results.filter((result) => !result.ok);
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(9);
    for (const loser of losers) {
      expect(loser.error).toBeInstanceOf(MeshApiError);
      expect((loser.error as MeshApiError).status).toBe(409);
    }
    const winner = winners[0] as { grant: { lock: { owner_agent_id: string; lock_id: string } } };
    const winnerClient = winner.grant.lock.owner_agent_id === clientA.agentId ? clientA : clientB;
    await winnerClient.unlock(resourceId, { lockId: winner.grant.lock.lock_id });
  });
});

describe("conflicts", () => {
  it("records a conflict, emits CONFLICT to the holder and lets the operator revoke the holder", async () => {
    const resourceId = "file:docs/conflict.txt";
    const hold = await clientA.lock(resourceId, { mode: "SHARED", leaseMs: 60_000 });
    const refusal = await expectApiError(clientB.lock(resourceId, { mode: "WRITE", leaseMs: 60_000 }));
    const conflict = (refusal.body as { conflict: { conflict_id: string } }).conflict;

    const conflictMessages = Object.values(state().messages).filter(
      (record) => record.message_type === "CONFLICT"
        && record.recipient_agent_id === clientA.agentId
        && record.envelope?.payload.resource_id === resourceId,
    );
    expect(conflictMessages).toHaveLength(1);
    expect(conflictMessages[0].envelope?.payload.resolution).toBe("REFUSED");

    const conflicts = await clientA.conflicts();
    const open = conflicts.find((record) => record.conflict_id === conflict.conflict_id);
    expect(open).toMatchObject({
      status: "OPEN",
      resource_id: resourceId,
      requester_agent_id: clientB.agentId,
    });
    expect(open?.holders[0].agent_id).toBe(clientA.agentId);

    const resolved = await clientA.resolveConflict(conflict.conflict_id, "revoke_holder");
    expect(resolved.status).toBe("RESOLVED");
    expect(resolved.resolution).toBe("REVOKE_HOLDER");
    expect(state().locks[hold.lock.lock_id].status).toBe("REVOKED");
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "conflict.resolved" && entry.entity_id === conflict.conflict_id,
    )).toBe(true);
  });

  it("records `deny` and `queue` resolutions without granting the requester", async () => {
    const denyResource = "file:docs/deny.txt";
    await clientA.lock(denyResource, { mode: "SHARED", leaseMs: 60_000 });
    const denyRefusal = await expectApiError(clientB.lock(denyResource, { mode: "WRITE", leaseMs: 60_000 }));
    const denied = await clientA.resolveConflict(
      (denyRefusal.body as { conflict: { conflict_id: string } }).conflict.conflict_id,
      "deny",
    );
    expect(denied.status).toBe("DENIED");
    expect(denied.resolution).toBe("DENY");
    const requesterLocks = Object.values(state().locks).filter(
      (lock) => lock.resource_id === denyResource
        && lock.owner_agent_id === clientB.agentId
        && (lock.status === "GRANTED" || lock.status === "RENEWED"),
    );
    expect(requesterLocks).toHaveLength(0);

    const queueResource = "file:docs/queue.txt";
    await clientA.lock(queueResource, { mode: "SHARED", leaseMs: 60_000 });
    const queueRefusal = await expectApiError(clientB.lock(queueResource, { mode: "WRITE", leaseMs: 60_000 }));
    const queued = await clientA.resolveConflict(
      (queueRefusal.body as { conflict: { conflict_id: string } }).conflict.conflict_id,
      "queue",
    );
    expect(queued.status).toBe("QUEUED");
    expect(queued.resolution).toBe("QUEUE");
    await clientA.unlock(denyResource);
    await clientA.unlock(queueResource);
  });

  it("keeps force-unlock operator-only and audits the revocation", async () => {
    const resourceId = "directory:locked-dir";
    await clientA.setTrust(clientA.agentId, "VERIFIED");
    const hold = await clientA.lock(resourceId, { mode: "EXCLUSIVE", leaseMs: 60_000 });

    const agentForce = await fetch(
      `${daemon.httpUrl}/mesh/v1/resources/${encodeURIComponent(resourceId)}/force-unlock`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${clientB.sessionToken}` },
        body: JSON.stringify({ reason: "agent cannot force" }),
      },
    );
    expect(agentForce.status).toBe(403);

    const revoked = await clientA.forceUnlock(resourceId, "adversarial suite");
    expect(revoked.map((lock) => lock.lock_id)).toContain(hold.lock.lock_id);
    expect(state().locks[hold.lock.lock_id].status).toBe("REVOKED");
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "resource.force_unlock" && entry.entity_id === resourceId,
    )).toBe(true);
  });
});

describe("resource identity is fail-closed", () => {
  it("binds all ten kinds and refuses traversal, absolute paths and a symlink escape", async () => {
    const kinds = [
      "file:ten/a.txt",
      "directory:ten/dir",
      "port:3200",
      "process:pid:4242",
      "database:app/public",
      "git-branch:feat/mesh",
      "worktree:ten/wt",
      "test-environment:node-20",
      "build-environment:ci-linux",
      "custom:design-doc",
    ] as const;
    for (const resourceId of kinds) {
      const parsed = parseResourceId(resourceId);
      expect(parsed.resource_id).toBe(resourceId);
      const grant = await clientA.lock(resourceId, { mode: "SHARED", leaseMs: 60_000 });
      expect(grant.lock.resource_type).toBe(parsed.resource_type);
      await clientA.unlock(resourceId);
    }

    for (const [resourceId, detail] of [
      ["file:../secret.txt", "resource_path_traversal_refused"],
      ["file:/etc/passwd", "resource_path_absolute_refused"],
      ["directory:../../etc", "resource_path_traversal_refused"],
      ["port:99999", "resource_port_out_of_range"],
      ["git-branch:../evil", "resource_git_branch_invalid"],
      ["custom:../evil", "resource_locator_invalid"],
    ] as const) {
      const error = await expectApiError(clientA.lock(resourceId, { mode: "SHARED" }));
      expect(error.status).toBe(400);
      expect(error.detail).toBe(detail);
      expect(state().resources[resourceId]).toBeUndefined();
    }
  });

  it("refuses a resource path that traverses a symlink out of the workspace", async () => {
    const agentRoot = path.join(workspace.state_dir, "agents", agentDirName(clientA.agentId));
    const outside = path.join(sandbox, "outside-locks");
    fs.mkdirSync(outside, { recursive: true });
    const link = path.join(agentRoot, "escape");
    try {
      fs.symlinkSync(outside, link, process.platform === "win32" ? "junction" : "dir");
    } catch {
      fs.symlinkSync(outside, link);
    }
    const error = await expectApiError(clientA.lock("file:escape/secret.txt", { mode: "SHARED" }));
    expect(error.status).toBe(400);
    expect(error.detail).toBe("resource_path_symlink_refused");
  });
});

describe("WebSocket lock frames", () => {
  it("acquires, renews and releases over lock/unlock/renew frames", async () => {
    const socket = new WebSocket(daemon.wsUrl, {
      headers: { authorization: `Bearer ${clientA.sessionToken}` },
    });
    const frames: Array<Record<string, unknown>> = [];
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("socket open timed out")), 5000);
      socket.on("open", () => {
        clearTimeout(timer);
        resolve();
      });
      socket.on("error", reject);
    });
    socket.on("message", (raw) => {
      frames.push(JSON.parse(raw.toString("utf8")) as Record<string, unknown>);
    });
    const waitFor = async (predicate: (frame: Record<string, unknown>) => boolean): Promise<Record<string, unknown>> => {
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const found = frames.find(predicate);
        if (found) return found;
        await sleep(20);
      }
      throw new Error(`frame not received; got ${JSON.stringify(frames)}`);
    };
    socket.send(JSON.stringify({ frame: "hello", protocol_version: "usb-mesh-protocol/v1" }));
    await waitFor((frame) => frame.frame === "welcome");
    socket.send(JSON.stringify({ frame: "subscribe", scopes: [{ kind: "LOCK" }] }));
    await waitFor((frame) => frame.frame === "subscribed");

    socket.send(JSON.stringify({
      frame: "lock",
      resource_id: "file:ws/socket.txt",
      mode: "WRITE",
      lease_ms: 60_000,
    }));
    const granted = await waitFor((frame) => frame.frame === "lock_result");
    expect(granted.ok).toBe(true);
    const lock = granted.lock as { lock_id: string; fence: number; owner_agent_id: string };
    expect(lock.owner_agent_id).toBe(clientA.agentId);
    await waitFor((frame) => frame.frame === "event"
      && (frame.event as { type: string }).type === "lock.granted");

    socket.send(JSON.stringify({
      frame: "renew",
      resource_id: "file:ws/socket.txt",
      lock_id: lock.lock_id,
      lease_ms: 60_000,
    }));
    const renewed = await waitFor((frame) => frame.frame === "renew_result");
    expect(renewed.ok).toBe(true);
    expect((renewed.lock as { fence: number }).fence).toBe(lock.fence);

    socket.send(JSON.stringify({
      frame: "unlock",
      resource_id: "file:ws/socket.txt",
      lock_id: lock.lock_id,
    }));
    const released = await waitFor((frame) => frame.frame === "unlock_result");
    expect(released.ok).toBe(true);
    expect((released.lock as { status: string }).status).toBe("RELEASED");

    socket.close();
  });
});
