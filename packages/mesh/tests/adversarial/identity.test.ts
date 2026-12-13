/**
 * Adversarial suite: identity (USB+ Agent Mesh, PR B).
 *
 * Attacks the real runtime — real in-process daemon, real FileStore, real
 * Ed25519 registration and envelope signatures over real loopback HTTP/WS.
 * Simulated transport clients only; no vendor agent is present or claimed and
 * no model is called. This is a USB+ mesh suite, not the frozen AEL baseline.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MeshClient } from "../../dist/client.js";
import {
  createEnvelope,
  createRegistrationProof,
  generateIdentity,
  initWorkspace,
  signEnvelope,
  startDaemon,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-identity-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");
const stateRootB = path.join(sandbox, "home-b", ".usb-mesh");

const savedEnv = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  USB_MESH_HOME: process.env.USB_MESH_HOME,
};

let workspace: ReturnType<typeof initWorkspace>;
let workspaceB: ReturnType<typeof initWorkspace>;
let daemon: MeshDaemon;
let daemonB: MeshDaemon | null = null;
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

interface HttpResult {
  status: number;
  body: unknown;
  text: string;
}

async function httpJson(
  baseUrl: string,
  method: string,
  pathname: string,
  options: { token?: string; body?: unknown } = {},
): Promise<HttpResult> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  const response = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: response.status, body, text };
}

function errorOf(body: unknown): { code?: string; detail?: string } {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return {};
  const error = (body as Record<string, unknown>).error;
  if (typeof error !== "object" || error === null || Array.isArray(error)) return {};
  const record = error as Record<string, unknown>;
  return {
    code: typeof record.code === "string" ? record.code : undefined,
    detail: typeof record.detail === "string" ? record.detail : undefined,
  };
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-identity", createIdentity: true });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (identity suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (identity suite)",
  });
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  await daemonB?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("identity provenance and enrolment", () => {
  it("refuses a forged registration proof and creates no agent", async () => {
    const forged = generateIdentity();
    const proof = createRegistrationProof(forged, "simulated forged registrant");
    // Keep the shape valid, replace the Ed25519 proof with bytes the attacker
    // cannot have produced: the daemon must verify, not trust the claim.
    proof.signature = Buffer.alloc(64, 0x41).toString("base64url");

    const response = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/agents/register", { body: proof });
    expect(response.status).toBe(403);
    expect(errorOf(response.body)).toMatchObject({
      code: "unauthorized",
      detail: "registration_signature_invalid",
    });
    expect(daemon.store.state().agents[forged.agent_id]).toBeUndefined();
    expect(daemon.store.state().counts.agents).toBe(2); // A and B only
  });

  it("refuses a tampered message signature and stores neither the message nor an event", async () => {
    const envelope = signEnvelope(createEnvelope({
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: identityB.agent_id,
      workspace_id: workspace.workspace_id,
      message_type: "MESSAGE",
      payload: { text: "signed bytes that will be edited" },
    }), identityA);
    envelope.payload.text = "tampered after signing";

    const seqBefore = daemon.store.lastSeq();
    const response = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
      token: clientA.sessionToken,
      body: envelope,
    });
    expect(response.status).toBe(403);
    expect(errorOf(response.body)).toMatchObject({ code: "unauthorized", detail: "signature_invalid" });
    expect(daemon.store.state().messages[envelope.message_id]).toBeUndefined();
    expect(daemon.store.lastSeq()).toBe(seqBefore);
    expect(daemon.store.state().counts.messages).toBe(0);
    expect(daemon.store
      .readAfter(0, 100000)
      .some((event) => event.type === "message.stored" && event.entity_id === envelope.message_id)).toBe(false);
    expect(daemon.audit.readAll().some(
      (record) => record.action === "message.refused" && record.detail.detail === "signature_invalid",
    )).toBe(true);
  });

  it("derives distinct fingerprints and agent ids for distinct Ed25519 keys", () => {
    const third = generateIdentity();
    expect(identityA.fingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(identityA.agent_id).toMatch(/^usb-mesh:[A-Z2-7]{52}$/);
    expect(new Set([
      identityA.fingerprint,
      identityB.fingerprint,
      third.fingerprint,
    ]).size).toBe(3);
    expect(new Set([
      identityA.agent_id,
      identityB.agent_id,
      third.agent_id,
    ]).size).toBe(3);
    expect(identityA.agent_id).not.toBe(identityB.agent_id);

    const state = daemon.store.state();
    expect(state.agents[identityA.agent_id].fingerprint).toBe(identityA.fingerprint);
    expect(state.agents[identityB.agent_id].fingerprint).toBe(identityB.fingerprint);
    expect(state.agents[identityA.agent_id].fingerprint).not.toBe(state.agents[identityB.agent_id].fingerprint);
  });

  it("does not create a second identity or grant privilege on duplicate registration", async () => {
    const before = daemon.store.state();
    const publicKeyBefore = before.agents[identityA.agent_id].public_key;
    const trustBefore = before.agents[identityA.agent_id].trust_level;
    const agentCountBefore = before.counts.agents;

    const duplicate = createRegistrationProof(identityA, "simulated transport client A (re-registered)");
    const response = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/agents/register", { body: duplicate });
    expect(response.status).toBe(201);

    const after = daemon.store.state();
    expect(after.counts.agents).toBe(agentCountBefore);
    expect(after.agents[identityA.agent_id].public_key).toBe(publicKeyBefore);
    expect(after.agents[identityA.agent_id].trust_level).toBe(trustBefore);
    expect(after.agents[identityA.agent_id].trust_level).toBe("UNTRUSTED");
    const sameFingerprintRows = Object.values(after.agents)
      .filter((agent) => agent.fingerprint === identityA.fingerprint);
    expect(sameFingerprintRows).toHaveLength(1);
  });

  it("refuses a proof that claims another agent id with a different key (no privilege swap)", async () => {
    const attacker = generateIdentity();
    const before = daemon.store.state();
    const victimPublicKey = before.agents[identityA.agent_id].public_key;

    const proof = createRegistrationProof(attacker, "simulated attacker claiming A");
    proof.agent_id = identityA.agent_id; // claim the victim identity, keep attacker key/signature
    const response = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/agents/register", { body: proof });
    expect(response.status).toBe(403);
    expect(errorOf(response.body)).toMatchObject({ code: "unauthorized", detail: "agent_id_key_mismatch" });

    const after = daemon.store.state();
    expect(after.agents[identityA.agent_id].public_key).toBe(victimPublicKey);
    expect(after.agents[attacker.agent_id]).toBeUndefined();
    expect(after.counts.agents).toBe(before.counts.agents);
  });

  it("rejects a session and an envelope bound to another workspace", async () => {
    fs.mkdirSync(path.join(sandbox, "home-b"), { recursive: true });
    workspaceB = initWorkspace({ stateRoot: stateRootB, name: "adversarial-identity-b" });
    daemonB = await startDaemon({
      stateDir: workspaceB.state_dir,
      heartbeatTtlMs: 5000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    });
    expect(workspaceB.workspace_id).not.toBe(workspace.workspace_id);

    // Registering the same key in workspace B is a B-scoped session; workspace
    // A's session token must never authenticate against B (no cross-workspace
    // session, no implicit registration in the other tenant).
    const proofB = createRegistrationProof(identityA, "simulated A in workspace B");
    const registeredB = await httpJson(daemonB.httpUrl, "POST", "/mesh/v1/agents/register", { body: proofB });
    expect(registeredB.status).toBe(201);
    const bodyB = registeredB.body as Record<string, unknown>;
    expect(bodyB.workspace_id).toBe(workspaceB.workspace_id);
    const sessionB = String(bodyB.session_token ?? "");

    const crossSession = await httpJson(daemonB.httpUrl, "GET", "/mesh/v1/messages?box=inbox", {
      token: clientA.sessionToken,
    });
    expect(crossSession.status).toBe(403);
    expect(errorOf(crossSession.body)).toMatchObject({ code: "unauthorized", detail: "session_token_invalid" });

    // The reverse direction is closed too: B's freshly issued session is not a
    // credential for workspace A.
    const reverseSession = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/messages?box=inbox", {
      token: sessionB,
    });
    expect(reverseSession.status).toBe(403);
    expect(errorOf(reverseSession.body)).toMatchObject({ code: "unauthorized", detail: "session_token_invalid" });
    expect(daemon.store.state().agents[identityA.agent_id].agent_id).toBe(identityA.agent_id);
    expect(daemonB.store.state().agents[identityA.agent_id].fingerprint).toBe(identityA.fingerprint);
    expect(daemon.store.state().workspace_id).toBe(workspace.workspace_id);
    expect(daemonB.store.state().workspace_id).toBe(workspaceB.workspace_id);

    const crossEnvelope = signEnvelope(createEnvelope({
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: identityB.agent_id,
      workspace_id: workspace.workspace_id, // workspace A, sent to daemon B
      message_type: "MESSAGE",
      payload: { text: "cross-workspace message" },
    }), identityA);
    const cross = await httpJson(daemonB.httpUrl, "POST", "/mesh/v1/messages", {
      token: sessionB,
      body: crossEnvelope,
    });
    expect(cross.status).toBe(403);
    expect(errorOf(cross.body)).toMatchObject({ code: "not_member", detail: "cross_workspace" });
    expect(daemonB.store.state().messages[crossEnvelope.message_id]).toBeUndefined();
    expect(daemon.store.state().messages[crossEnvelope.message_id]).toBeUndefined();
  });
});
