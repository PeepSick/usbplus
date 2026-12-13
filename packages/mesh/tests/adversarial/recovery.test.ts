/**
 * Adversarial suite: crash recovery (USB+ Agent Mesh, PR B).
 *
 * Attacks restart/replay, a real SIGKILL of a daemon child mid-life, at-least-
 * once delivery deduped on message_id, and a torn event-log tail. Real daemon,
 * real FileStore and real files throughout; the killed process is a real child
 * process running the built package. Simulated transport clients only, no vendor
 * agent support claimed and no model calls. This is a USB+ mesh suite, not the
 * frozen AEL baseline.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { MeshClient } from "../../dist/client.js";
import {
  createEnvelope,
  generateIdentity,
  initWorkspace,
  openFileStore,
  signEnvelope,
  snapshotChecksum,
  startDaemon,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-recovery-"));
const distIndex = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "dist", "index.js");

const savedEnv = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  USB_MESH_HOME: process.env.USB_MESH_HOME,
};

const daemons: MeshDaemon[] = [];
const clients: MeshClient[] = [];
let child: ReturnType<typeof spawn> | null = null;

function restoreEnv(): void {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

function sandboxHome(label: string): { home: string; stateRoot: string } {
  const dir = path.join(sandbox, label);
  const userHome = path.join(dir, "home");
  fs.mkdirSync(userHome, { recursive: true });
  return { home: userHome, stateRoot: path.join(userHome, ".usb-mesh") };
}

function useHome(userHome: string, stateRoot: string): void {
  process.env.HOME = userHome;
  process.env.USERPROFILE = userHome;
  process.env.USB_MESH_HOME = stateRoot;
}

async function track<T extends MeshDaemon>(daemon: T): Promise<T> {
  daemons.push(daemon);
  return daemon;
}

async function connect(
  stateDir: string,
  identity: AgentIdentity,
  label: string,
): Promise<MeshClient> {
  const client = await MeshClient.connect({ stateDir, identity, displayName: label });
  clients.push(client);
  return client;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface ChildHandle {
  child: ReturnType<typeof spawn>;
  waitReady: Promise<void>;
  output: () => string;
}

function startDaemonChild(stateDir: string, userHome: string): ChildHandle {
  const script = path.join(sandbox, "daemon-child.mjs");
  fs.writeFileSync(script, `
import path from "node:path";
import { pathToFileURL } from "node:url";
const [dist, stateDir] = process.argv.slice(2);
const mesh = await import(pathToFileURL(dist).href);
await mesh.startDaemon({ stateDir, heartbeatTtlMs: 5000, heartbeatSweepMs: 250, idleAfterMs: 60000 });
process.stdout.write("READY\\n");
setInterval(() => {}, 1000);
`, { mode: 0o600 });

  const proc = spawn(process.execPath, [script, distIndex, stateDir], {
    env: { ...process.env, HOME: userHome, USERPROFILE: userHome, USB_MESH_HOME: path.dirname(stateDir) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  proc.stdout?.on("data", (chunk) => { stdout += chunk.toString(); });
  proc.stderr?.on("data", (chunk) => { stderr += chunk.toString(); });
  const waitReady = new Promise<void>((resolve, reject) => {
    const deadline = Date.now() + 20_000;
    const poll = setInterval(() => {
      if (stdout.includes("READY")) {
        clearInterval(poll);
        resolve();
        return;
      }
      if (proc.exitCode !== null) {
        clearInterval(poll);
        reject(new Error(`daemon child exited early (code ${String(proc.exitCode)}): ${stderr.slice(-800)}`));
        return;
      }
      if (Date.now() > deadline) {
        clearInterval(poll);
        reject(new Error(`daemon child did not become ready: ${stderr.slice(-800)}`));
      }
    }, 25);
  });
  return { child: proc, waitReady, output: () => `${stdout}\n${stderr}` };
}

async function killChild(handle: ChildHandle): Promise<void> {
  const proc = handle.child;
  if (proc.exitCode !== null) return;
  const exited = new Promise<void>((resolve) => proc.once("exit", () => resolve()));
  try {
    proc.kill("SIGKILL");
  } catch {
    // Fall through to the wait; a process that already died reports exitCode.
  }
  await Promise.race([exited, sleep(10_000)]);
  if (proc.exitCode === null) {
    proc.kill();
    await Promise.race([exited, sleep(5000)]);
  }
}

afterAll(async () => {
  if (child !== null) await killChild(child).catch(() => undefined);
  for (const client of clients) await client.close().catch(() => undefined);
  for (const daemon of daemons) await daemon.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("restart replay", () => {
  it("replays the log to the identical snapshot/state after a clean restart", async () => {
    const { home: userHome, stateRoot } = sandboxHome("restart");
    useHome(userHome, stateRoot);
    const workspace = initWorkspace({ stateRoot, name: "adversarial-recovery-restart" });
    const origin = await track(await startDaemon({
      stateDir: workspace.state_dir,
      heartbeatTtlMs: 5000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    }));
    const identityA = generateIdentity();
    const identityB = generateIdentity();
    const clientA = await connect(workspace.state_dir, identityA, "simulated A (restart suite)");
    const clientB = await connect(workspace.state_dir, identityB, "simulated B (restart suite)");
    await clientA.sendMessage({
      recipient_agent_id: identityB.agent_id,
      message_type: "MESSAGE",
      payload: { text: "before restart 1" },
      acknowledgement_required: true,
    });
    await clientB.inbox();
    await clientA.sendMessage({
      recipient_agent_id: identityB.agent_id,
      message_type: "MESSAGE",
      payload: { text: "before restart 2" },
    });

    const boundary = origin.store.lastSeq();
    const stateBefore = origin.store.state(boundary);
    const snapshotBefore = origin.store.writeSnapshot();
    expect(snapshotBefore.snapshot_seq).toBe(boundary);

    await clientA.close();
    await clientB.close();
    await origin.stop();

    const reopened = openFileStore({ stateDir: workspace.state_dir });
    const stateAfterOpen = reopened.state(boundary);
    expect(stateAfterOpen).toEqual(stateBefore);
    expect(reopened.verifyChain().ok).toBe(true);
    expect(reopened.lastSeq()).toBeGreaterThanOrEqual(boundary);
    const snapshot = reopened.latestSnapshot();
    expect(snapshot).not.toBeNull();
    // `stop()` appends its shutdown events and writes one final snapshot, so the
    // latest verified snapshot covers the whole recovered log.
    expect(snapshot?.snapshot_seq).toBe(reopened.lastSeq());
    expect(snapshot === null ? "" : snapshotChecksum(snapshot)).toBe(snapshot?.checksum_sha256);
    reopened.close();

    const restarted = await track(await startDaemon({
      stateDir: workspace.state_dir,
      heartbeatTtlMs: 5000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    }));
    expect(restarted.store.state(boundary)).toEqual(stateBefore);
    expect(restarted.store.verifyChain().ok).toBe(true);
    expect(restarted.status().audit.ok).toBe(true);
  });
});

describe("kill and resend", () => {
  it("survives a SIGKILL, redelivers the unacked message and dedupes a resend", async () => {
    const { home: userHome, stateRoot } = sandboxHome("kill");
    const workspace = initWorkspace({ stateRoot, name: "adversarial-recovery-kill" });
    const identityA = generateIdentity();
    const identityB = generateIdentity();

    const handle = startDaemonChild(workspace.state_dir, userHome);
    child = handle.child;
    await handle.waitReady;

    let clientA = await connect(workspace.state_dir, identityA, "simulated A (kill suite)");
    let clientB = await connect(workspace.state_dir, identityB, "simulated B (kill suite)");
    const envelope = signEnvelope(createEnvelope({
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: identityB.agent_id,
      workspace_id: workspace.workspace_id,
      message_type: "MESSAGE",
      payload: { text: "must survive a SIGKILL" },
      acknowledgement_required: true,
    }), identityA);
    const firstSend = await clientA.send(envelope);
    expect(firstSend.deduped).toBe(false);
    const firstInbox = await clientB.inbox();
    const firstCopy = firstInbox.items.find((item) => item.message_id === envelope.message_id);
    expect(firstCopy).toBeDefined();
    expect(firstCopy?.delivery_status).toBe("DELIVERED");
    expect(firstCopy?.attempts).toBe(1);

    await killChild(handle);
    child = null;
    await clientA.close().catch(() => undefined);
    await clientB.close().catch(() => undefined);

    const restarted = await track(await startDaemon({
      stateDir: workspace.state_dir,
      heartbeatTtlMs: 5000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    }));
    const persisted = restarted.store.state().messages[envelope.message_id];
    expect(persisted).toBeDefined();
    expect(persisted.sender_agent_id).toBe(identityA.agent_id);
    expect(persisted.delivery_status).not.toBe("ACKED");
    expect(Object.values(restarted.store.state().messages)
      .filter((record) => record.message_id === envelope.message_id)).toHaveLength(1);
    expect(restarted.store
      .readAfter(0, 100000)
      .filter((event) => event.type === "message.stored" && event.entity_id === envelope.message_id)).toHaveLength(1);

    // New sessions after restart; the daemon's persisted delivery state, not a
    // client claim, is what recovers the message.
    clientA = await connect(workspace.state_dir, identityA, "simulated A after SIGKILL");
    clientB = await connect(workspace.state_dir, identityB, "simulated B after SIGKILL");
    const secondInbox = await clientB.inbox();
    const secondCopies = secondInbox.items.filter((item) => item.message_id === envelope.message_id);
    expect(secondCopies).toHaveLength(1);
    expect(secondCopies[0].delivery_status).toBe("DELIVERED");
    expect(secondCopies[0].attempts).toBeGreaterThanOrEqual(2);

    const seqBeforeResend = restarted.store.lastSeq();
    const resend = await fetch(`${restarted.httpUrl}/mesh/v1/messages`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${clientA.sessionToken}`,
      },
      body: JSON.stringify(envelope),
    });
    const resendBody = await resend.json() as Record<string, unknown>;
    expect(resend.status).toBe(200);
    expect(resendBody.deduped).toBe(true);
    expect(restarted.store.lastSeq()).toBe(seqBeforeResend);

    const thirdInbox = await clientB.inbox();
    const processed = new Set<string>();
    for (const page of [firstInbox, secondInbox, thirdInbox]) {
      for (const item of page.items) {
        if (item.message_id === envelope.message_id) processed.add(item.message_id);
      }
    }
    expect(processed.size).toBe(1);
    expect(thirdInbox.items.filter((item) => item.message_id === envelope.message_id)).toHaveLength(1);

    const ack = await clientB.ack(envelope.message_id, "RECEIVED");
    expect(ack.delivery_status).toBe("ACKED");
    const repeatedAck = await clientB.ack(envelope.message_id, "RECEIVED");
    expect(repeatedAck.deduped).toBe(true);
    expect(restarted.store.state().messages[envelope.message_id].delivery_status).toBe("ACKED");
  }, 30_000);
});

describe("torn tail", () => {
  it("truncates a torn append and keeps the store consistent", async () => {
    const { home: userHome, stateRoot } = sandboxHome("torn");
    useHome(userHome, stateRoot);
    const workspace = initWorkspace({ stateRoot, name: "adversarial-recovery-torn" });

    const store = openFileStore({ stateDir: workspace.state_dir });
    for (let index = 0; index < 3; index += 1) {
      store.append({ type: "burst.event", actor: "usb-mesh:daemon", payload: { index } });
    }
    expect(store.lastSeq()).toBe(3);
    store.close();

    const eventsPath = path.join(workspace.state_dir, "events.jsonl");
    const committed = fs.statSync(eventsPath).size;
    fs.appendFileSync(eventsPath, '{"v":1,"seq":4,"id":"evt_torn_fragment","payload":{"torn":', { mode: 0o600 });

    const daemon = await track(await startDaemon({
      stateDir: workspace.state_dir,
      heartbeatTtlMs: 5000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    }));
    const status = daemon.status();
    expect(status.store.tail_truncated).toBe(true);
    expect(status.audit.ok).toBe(true);
    expect(daemon.store.verifyChain().ok).toBe(true);
    const truncationAudit = daemon.audit.readAll().find((record) => record.action === "store.tail_truncated");
    expect(truncationAudit).toBeDefined();
    expect(Number(truncationAudit?.detail.truncated_bytes)).toBeGreaterThan(0);
    expect(Number(truncationAudit?.detail.at_seq)).toBe(4);
    expect(daemon.store
      .readAfter(0, 100000)
      .some((event) => event.payload.torn === true || event.id === "evt_torn_fragment")).toBe(false);
    await daemon.stop();

    const reopened = openFileStore({ stateDir: workspace.state_dir });
    expect(reopened.tailTruncated).toBeNull();
    expect(reopened.verifyChain().ok).toBe(true);
    // The file on disk is a sequence of complete newline-terminated records.
    const text = fs.readFileSync(eventsPath, "utf8");
    expect(text.endsWith("\n")).toBe(true);
    expect(fs.statSync(eventsPath).size).toBeGreaterThanOrEqual(committed);
    const beforeAppend = reopened.lastSeq();
    reopened.append({ type: "after.recovery", actor: "usb-mesh:daemon", payload: {} });
    expect(reopened.lastSeq()).toBe(beforeAppend + 1);
    expect(reopened.state().seq).toBe(reopened.lastSeq());
    expect(reopened.verifyChain().ok).toBe(true);
    reopened.close();
  });
});
