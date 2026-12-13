/**
 * Adversarial suite: agent workspace isolation and managed transfers (phase 3).
 *
 * Attacks the real workspace manager and the real daemon: path traversal,
 * absolute paths, symlinked components, cross-agent scope checks, transfer
 * manifest integrity (SHA-256 + size), atomic placement, recipient accept and
 * cross-workspace refusal.
 *
 * Real daemon, real store, real filesystem under a sandboxed HOME. Peers are
 * simulated transport clients, not vendor agents; no vendor support is claimed.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MeshApiError, MeshClient } from "../../dist/client.js";
import {
  agentDirName,
  generateIdentity,
  initWorkspace,
  startDaemon,
  TRANSFER_MAX_BYTES,
  WorkspaceConfinementError,
  WorkspaceManager,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-workspace-"));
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
let manager: WorkspaceManager;
let rootA: string;
let rootB: string;
const identityA: AgentIdentity = generateIdentity();
const identityB: AgentIdentity = generateIdentity();

function restoreEnv(): void {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

function sha256(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function confinementCode(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof WorkspaceConfinementError) return error.code;
    throw error;
  }
  return "no_error";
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

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-workspace-isolation" });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (workspace suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (workspace suite)",
  });
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");
  manager = new WorkspaceManager(workspace.state_dir);
  rootA = path.join(workspace.state_dir, "agents", agentDirName(identityA.agent_id));
  rootB = path.join(workspace.state_dir, "agents", agentDirName(identityB.agent_id));
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("per-agent workspace registration", () => {
  it("records one private workspace per agent and a shared directory, never another agent's root", async () => {
    const viewA = await clientA.workspace();
    const viewB = await clientB.workspace();
    expect(viewA.workspace?.path).toBe(rootA);
    expect(viewB.workspace?.path).toBe(rootB);
    expect(viewA.workspace?.path).not.toBe(viewB.workspace?.path);
    expect(viewA.shared_path).toBe(path.join(workspace.state_dir, "shared"));
    expect(fs.existsSync(rootA)).toBe(true);
    expect(fs.existsSync(rootB)).toBe(true);
    if (process.platform !== "win32") {
      expect(fs.statSync(rootA).mode & 0o777).toBe(0o700);
      expect(fs.statSync(viewA.shared_path).mode & 0o777).toBe(0o700);
    }

    const state = daemon.store.state();
    expect(state.workspaces[identityA.agent_id]).toMatchObject({ path: rootA });
    expect(state.workspaces[identityB.agent_id]).toMatchObject({ path: rootB });
    const events = daemon.store.readAfter(0).filter((event) => event.type === "workspace.registered");
    expect(events).toHaveLength(2);
    expect(daemon.audit.readAll().filter((entry) => entry.action === "workspace.registered")).toHaveLength(2);
  });

  it("refuses traversal, absolute paths and another agent's root", () => {
    expect(confinementCode(() => manager.readAgentFile(identityA.agent_id, `../${agentDirName(identityB.agent_id)}/store.json`)))
      .toBe("traversal_refused");
    expect(confinementCode(() => manager.readAgentFile(identityA.agent_id, "/etc/passwd")))
      .toBe("absolute_path_refused");
    expect(confinementCode(() => manager.writeAgentFile(identityA.agent_id, "..\\escape.txt", "x")))
      .toBe("traversal_refused");
    expect(confinementCode(() => manager.assertAgentScope(identityA.agent_id, rootB)))
      .toBe("cross_workspace_read_refused");
    expect(confinementCode(() => manager.readAgentFile(identityA.agent_id, "a\0b")))
      .toBe("nul_byte_refused");
  });

  it("refuses a symlinked component that escapes the workspace, for reads and writes", () => {
    const outside = path.join(sandbox, "outside-workspace");
    fs.mkdirSync(outside, { recursive: true });
    fs.writeFileSync(path.join(outside, "secret.txt"), "outside\n");
    const link = path.join(rootA, "escape");
    try {
      fs.symlinkSync(outside, link, process.platform === "win32" ? "junction" : "dir");
    } catch {
      fs.symlinkSync(outside, link);
    }
    expect(confinementCode(() => manager.readAgentFile(identityA.agent_id, "escape/secret.txt")))
      .toBe("symlink_refused");
    expect(confinementCode(() => manager.writeAgentFile(identityA.agent_id, "escape/written.txt", "x")))
      .toBe("symlink_refused");
    expect(fs.existsSync(path.join(outside, "written.txt"))).toBe(false);
  });

  it("does not expose another agent's entries on the workspace route", async () => {
    manager.writeAgentFile(identityA.agent_id, "private/only-a.txt", "A only\n");
    const viewB = await clientB.workspace();
    expect(viewB.entries.some((entry) => entry.relative_path === "private/only-a.txt")).toBe(false);
    expect(viewB.entries.some((entry) => entry.relative_path.startsWith("private"))).toBe(false);
  });
});

describe("managed transfers", () => {
  it("writes a usb-mesh-transfer/v1 manifest and an atomic copy with the right hash and size", async () => {
    const payload = Buffer.from("adversarial transfer payload\n");
    manager.writeAgentFile(identityA.agent_id, "outbox/report.txt", payload);

    const [transfer] = await clientA.transferSend({
      recipients: [identityB.agent_id],
      path: "outbox/report.txt",
      name: "report.txt",
    });
    expect(transfer.schema).toBe("usb-mesh-transfer/v1");
    expect(transfer.sender_agent_id).toBe(identityA.agent_id);
    expect(transfer.recipient_agent_ids).toEqual([identityB.agent_id]);
    expect(transfer.recipient_agent_id).toBe(identityB.agent_id);
    expect(transfer.original_name).toBe("report.txt");
    expect(transfer.size).toBe(payload.length);
    expect(transfer.sha256).toBe(sha256(payload));
    expect(transfer.message_id).toBe(transfer.manifest_id);
    expect(Date.parse(transfer.created_at)).toBeGreaterThan(0);

    const copyPath = path.join(rootB, "incoming", transfer.transfer_id, "report.txt");
    const manifestPath = path.join(rootB, "incoming", transfer.transfer_id, "usb-mesh-transfer.json");
    expect(fs.readFileSync(copyPath).equals(payload)).toBe(true);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
    expect(manifest).toMatchObject({
      schema: "usb-mesh-transfer/v1",
      sha256: sha256(payload),
      size: payload.length,
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: identityB.agent_id,
      original_name: "report.txt",
    });
    const leftovers = fs.readdirSync(path.dirname(copyPath)).filter((name) => name.includes(".tmp-"));
    expect(leftovers).toHaveLength(0);
    expect(daemon.store.readAfter(0).some(
      (event) => event.type === "transfer.created" && event.entity_id === transfer.transfer_id,
    )).toBe(true);
  });

  it("lets the recipient list and accept, and records both events", async () => {
    const payload = Buffer.from("accept me\n");
    manager.writeAgentFile(identityA.agent_id, "outbox/accept.txt", payload);
    const [transfer] = await clientA.transferSend({
      recipients: [identityB.agent_id],
      path: "outbox/accept.txt",
    });
    const inbox = await clientB.transferList({ box: "inbox" });
    expect(inbox.transfers.some(
      (item) => item.transfer_id === transfer.transfer_id && item.status === "CREATED",
    )).toBe(true);

    const accepted = await clientB.acceptTransfer(transfer.transfer_id);
    expect(accepted.status).toBe("ACCEPTED");
    expect(accepted.accepted_by).toBe(identityB.agent_id);
    expect(accepted.accepted_at).not.toBeNull();
    expect(daemon.store.readAfter(0).some(
      (event) => event.type === "transfer.accepted" && event.entity_id === transfer.transfer_id,
    )).toBe(true);
    expect(daemon.audit.readAll().some(
      (entry) => entry.action === "transfer.accepted" && entry.entity_id === transfer.transfer_id,
    )).toBe(true);
  });

  it("refuses a foreign recipient and a source outside the sender workspace", async () => {
    manager.writeAgentFile(identityA.agent_id, "outbox/guard.txt", "guard\n");
    const foreign = await expectApiError(clientA.transferSend({
      recipients: [generateIdentity().agent_id],
      path: "outbox/guard.txt",
    }));
    expect(foreign.status).toBe(403);
    expect(foreign.code).toBe("not_member");
    expect(foreign.detail).toBe("unknown_recipient");

    const escape = await expectApiError(clientA.transferSend({
      recipients: [identityB.agent_id],
      path: "../outside-workspace/secret.txt",
    }));
    expect(escape.status).toBe(400);
    expect(escape.detail).toBe("transfer_traversal_refused");

    const absolute = await expectApiError(clientA.transferSend({
      recipients: [identityB.agent_id],
      path: "/etc/passwd",
    }));
    expect(absolute.status).toBe(400);
    expect(absolute.detail).toBe("transfer_absolute_path_refused");
  });

  it("refuses a transfer above the 25 MB limit instead of truncating it", async () => {
    manager.writeAgentFile(identityA.agent_id, "outbox/oversized.bin", Buffer.alloc(16));
    const oversized = path.join(rootA, "outbox", "oversized.bin");
    const fd = fs.openSync(oversized, "r+");
    try {
      fs.ftruncateSync(fd, TRANSFER_MAX_BYTES + 1);
    } finally {
      fs.closeSync(fd);
    }
    const error = await expectApiError(clientA.transferSend({
      recipients: [identityB.agent_id],
      path: "outbox/oversized.bin",
    }));
    expect(error.status).toBe(413);
    expect(error.code).toBe("payload_too_large");
    expect(error.detail).toBe("transfer_too_large");
    fs.rmSync(oversized, { force: true });
  });
});
