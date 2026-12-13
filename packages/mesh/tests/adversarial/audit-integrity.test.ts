/**
 * Adversarial suite: audit integrity (USB+ Agent Mesh, PR B).
 *
 * Attacks the real SHA-256 audit chain on disk: a modified record, a deleted
 * line, and operator-token leakage into audit/event/discovery files. The live
 * chain is verified before tampering so the test cannot pass by having nothing
 * to verify. Real in-process daemon and real files; simulated transport clients
 * only, no vendor agent support claimed and no model calls. This is a USB+ mesh
 * suite, not the frozen AEL baseline.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MeshClient } from "../../dist/client.js";
import {
  AuditChain,
  generateIdentity,
  initWorkspace,
  startDaemon,
  verifyAuditFile,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-audit-"));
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

function restoreEnv(): void {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

function readLines(file: string): string[] {
  return fs.readFileSync(file, "utf8").split("\n").filter((line) => line.length > 0);
}

/** Every persisted text file that could plausibly carry a secret. */
function persistedFiles(stateDir: string): string[] {
  const files: string[] = [];
  for (const name of fs.readdirSync(stateDir)) {
    const full = path.join(stateDir, name);
    if (!fs.statSync(full).isFile()) continue;
    // `operator.token` is the secret itself; every other persisted file must not
    // contain it.
    if (/\.(json|jsonl)$/.test(name)) files.push(full);
  }
  const indexesDir = path.join(stateDir, "indexes");
  if (fs.existsSync(indexesDir)) {
    for (const name of fs.readdirSync(indexesDir)) {
      files.push(path.join(indexesDir, name));
    }
  }
  return files.filter((file) => file.endsWith(".json") || file.endsWith(".jsonl"));
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-audit", createIdentity: true });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (audit suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (audit suite)",
  });
  await clientA.heartbeat("ONLINE");
  await clientB.heartbeat("ONLINE");

  // Generate real audited actions: accepted message, acknowledgement, refusal.
  const accepted = await clientA.sendMessage({
    recipient_agent_id: identityB.agent_id,
    message_type: "MESSAGE",
    payload: { text: "audited and acknowledged" },
    acknowledgement_required: true,
  });
  await clientB.ack(accepted.message_id, "RECEIVED");
  const bad = await clientA.sendMessage({
    recipient_agent_id: generateIdentity().agent_id,
    message_type: "MESSAGE",
    payload: { text: "unknown recipient, audited refusal" },
  }).catch(() => null);
  void bad; // the refusal is what matters below, not the throw shape
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("audit chain tamper detection", () => {
  it("verifies clean before tampering and covers acceptance, ACK and refusal", () => {
    const verification = daemon.audit.verify();
    const records = daemon.audit.readAll();
    expect(verification.ok).toBe(true);
    expect(verification.entries).toBe(records.length);
    expect(records.length).toBeGreaterThanOrEqual(6);
    expect(records.every((record, index) => record.seq === index + 1)).toBe(true);
    expect(records.some((record) => record.action === "message.accepted")).toBe(true);
    expect(records.some((record) => record.action === "message.acked")).toBe(true);
    expect(records.some((record) => record.action === "message.refused")).toBe(true);
  });

  it("detects a modified audit record as hash_mismatch at the right seq", () => {
    const auditPath = path.join(workspace.state_dir, "audit.jsonl");
    const tamperedPath = path.join(sandbox, "audit-modified.jsonl");
    const lines = readLines(auditPath);
    const index = Math.floor(lines.length / 2);
    const original = JSON.parse(lines[index]) as Record<string, unknown>;
    const seq = Number(original.seq);
    // Change a field without recomputing the hash: exactly what an attacker
    // with file access would try.
    original.actor = "usb-mesh:operator";
    lines[index] = JSON.stringify(original);
    fs.writeFileSync(tamperedPath, `${lines.join("\n")}\n`, { mode: 0o600 });

    const verification = verifyAuditFile(tamperedPath);
    expect(verification.ok).toBe(false);
    expect(verification.broken_at).toBe(seq);
    expect(verification.reason).toBe("hash_mismatch");

    let openRefused = false;
    try {
      new AuditChain({ file: tamperedPath }).close();
    } catch {
      openRefused = true;
    }
    expect(openRefused).toBe(true);
    // The live chain was never modified and must still verify.
    expect(daemon.audit.verify().ok).toBe(true);
  });

  it("detects a deleted audit line as a break at the missing seq", () => {
    const auditPath = path.join(workspace.state_dir, "audit.jsonl");
    const tamperedPath = path.join(sandbox, "audit-deleted.jsonl");
    const lines = readLines(auditPath);
    const index = Math.floor(lines.length / 2);
    const removedSeq = Number((JSON.parse(lines[index]) as Record<string, unknown>).seq);
    lines.splice(index, 1);
    fs.writeFileSync(tamperedPath, `${lines.join("\n")}\n`, { mode: 0o600 });

    const verification = verifyAuditFile(tamperedPath);
    expect(verification.ok).toBe(false);
    expect(verification.broken_at).toBe(removedSeq);
    expect(verification.reason ?? "").toMatch(/seq_gap|prev_hash_mismatch/);
    expect(daemon.audit.verify().ok).toBe(true);
  });

  it("never persists the operator token in audit, event or discovery files", () => {
    const files = persistedFiles(workspace.state_dir);
    expect(files.some((file) => file.endsWith("audit.jsonl"))).toBe(true);
    expect(files.some((file) => file.endsWith("events.jsonl"))).toBe(true);
    expect(files.some((file) => file.endsWith("daemon.json"))).toBe(true);

    const leaks = files.filter((file) => fs.readFileSync(file, "utf8").includes(workspace.operator_token));
    expect(leaks).toEqual([]);

    // daemon.json may carry only the operator token hash, never the secret.
    const daemonInfo = JSON.parse(fs.readFileSync(path.join(workspace.state_dir, "daemon.json"), "utf8")) as Record<string, unknown>;
    expect(typeof daemonInfo.token_hash).toBe("string");
    expect(daemonInfo.token_hash).not.toBe(workspace.operator_token);
    expect(JSON.stringify(daemonInfo)).not.toContain(workspace.operator_token);
  });
});
