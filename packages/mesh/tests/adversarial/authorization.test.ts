/**
 * Adversarial suite: authorization (USB+ Agent Mesh, PR B).
 *
 * Attacks the real daemon's operator/agent separation, acknowledgement
 * recipient check, session/sender binding and WebSocket upgrade authorization.
 * Real in-process daemon, real store, real loopback transport; simulated
 * transport clients only, no vendor agent support claimed and no model calls.
 * This is a USB+ mesh suite, not the frozen AEL baseline.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { MeshClient } from "../../dist/client.js";
import {
  createEnvelope,
  generateIdentity,
  initWorkspace,
  newWorkspaceId,
  signEnvelope,
  startDaemon,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-authorization-"));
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

function wsAttempt(url: string, authorization?: string): Promise<string> {
  return new Promise((resolve) => {
    const headers: Record<string, string> = {};
    if (authorization) headers.authorization = authorization;
    const socket = new WebSocket(url, { headers });
    const timer = setTimeout(() => {
      socket.terminate();
      resolve("timeout");
    }, 5000);
    socket.on("open", () => {
      clearTimeout(timer);
      socket.close();
      resolve("open");
    });
    socket.on("unexpected-response", (_request, response) => {
      clearTimeout(timer);
      resolve(`http_${response.statusCode}`);
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      resolve(`error_${error.message}`);
    });
  });
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-authorization" });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (authorization suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (authorization suite)",
  });
  clientC = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityC,
    displayName: "simulated transport client C (authorization probe)",
  });
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await clientC?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("operator authority is separate from agent sessions", () => {
  it("requires the operator token on operator routes and refuses an agent session token", async () => {
    const anonymous = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/state");
    const agentToken = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/state", { token: clientA.sessionToken });
    const operatorToken = await httpJson(daemon.httpUrl, "GET", "/mesh/v1/state", {
      token: workspace.operator_token,
    });
    expect(anonymous.status).toBe(401);
    expect(errorOf(anonymous.body)).toMatchObject({ code: "unauthorized", detail: "operator_token_required" });
    expect(agentToken.status).toBe(403);
    expect(errorOf(agentToken.body)).toMatchObject({ code: "unauthorized", detail: "operator_token_invalid" });
    expect(operatorToken.status).toBe(200);
    expect((operatorToken.body as Record<string, unknown>).schema).toBe("usb-mesh-state/v1");

    const snapshotAgent = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/operator/snapshot", {
      token: clientB.sessionToken,
    });
    const snapshotOperator = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/operator/snapshot", {
      token: workspace.operator_token,
    });
    expect(snapshotAgent.status).toBe(403);
    expect(snapshotOperator.status).toBe(200);
    expect(typeof (snapshotOperator.body as Record<string, unknown>).checksum_sha256).toBe("string");
  });
});

describe("acknowledgement and sender/recipient binding", () => {
  it("refuses an ACK from a third party and from the sender", async () => {
    const message = await clientA.sendMessage({
      recipient_agent_id: identityB.agent_id,
      message_type: "MESSAGE",
      payload: { text: "only B may acknowledge this" },
      acknowledgement_required: true,
    });

    const foreignAck = await httpJson(
      daemon.httpUrl,
      "POST",
      `/mesh/v1/messages/${message.message_id}/ack`,
      { token: clientC.sessionToken, body: { status: "RECEIVED" } },
    );
    expect(foreignAck.status).toBe(403);
    expect(errorOf(foreignAck.body)).toMatchObject({ code: "not_member", detail: "not_a_recipient" });

    const senderAck = await httpJson(
      daemon.httpUrl,
      "POST",
      `/mesh/v1/messages/${message.message_id}/ack`,
      { token: clientA.sessionToken, body: { status: "RECEIVED" } },
    );
    expect(senderAck.status).toBe(403);
    expect(errorOf(senderAck.body)).toMatchObject({ code: "not_member", detail: "not_a_recipient" });

    const recordBefore = daemon.store.state().messages[message.message_id];
    expect(recordBefore.acks[identityC.agent_id]).toBeUndefined();
    expect(recordBefore.delivery_status).not.toBe("ACKED");

    const realAck = await clientB.ack(message.message_id, "RECEIVED");
    expect(realAck.delivery_status).toBe("ACKED");
    expect(daemon.store.state().messages[message.message_id].acks[identityB.agent_id].status).toBe("RECEIVED");
  });

  it("refuses a sender/session mismatch, an unknown recipient and a foreign heartbeat agent", async () => {
    // B's envelope presented under A's session: the session, not the envelope,
    // decides who is speaking.
    const forgedSender = signEnvelope(createEnvelope({
      sender_agent_id: identityB.agent_id,
      recipient_agent_id: identityA.agent_id,
      workspace_id: workspace.workspace_id,
      message_type: "MESSAGE",
      payload: { text: "sent under someone else's session" },
    }), identityB);
    const mismatch = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
      token: clientA.sessionToken,
      body: forgedSender,
    });
    expect(mismatch.status).toBe(403);
    expect(errorOf(mismatch.body)).toMatchObject({ code: "unauthorized", detail: "sender_session_mismatch" });
    expect(daemon.store.state().messages[forgedSender.message_id]).toBeUndefined();

    const phantomRecipient = generateIdentity().agent_id;
    const phantomEnvelope = signEnvelope(createEnvelope({
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: phantomRecipient,
      workspace_id: workspace.workspace_id,
      message_type: "MESSAGE",
      payload: { text: "to an unregistered recipient" },
    }), identityA);
    const phantom = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
      token: clientA.sessionToken,
      body: phantomEnvelope,
    });
    expect(phantom.status).toBe(403);
    expect(errorOf(phantom.body)).toMatchObject({ code: "not_member", detail: "unknown_recipient" });
    expect(daemon.store.state().messages[phantomEnvelope.message_id]).toBeUndefined();

    const foreignHeartbeat = await httpJson(
      daemon.httpUrl,
      "POST",
      `/mesh/v1/agents/${encodeURIComponent(identityB.agent_id)}/heartbeat`,
      { token: clientA.sessionToken, body: { presence_state: "ONLINE" } },
    );
    expect(foreignHeartbeat.status).toBe(403);
    expect(errorOf(foreignHeartbeat.body)).toMatchObject({ code: "not_member", detail: "session_agent_mismatch" });
  });
});

describe("WebSocket upgrade authorization", () => {
  it("requires a session and refuses a foreign workspace", async () => {
    const anonymous = await wsAttempt(daemon.wsUrl);
    const invalid = await wsAttempt(daemon.wsUrl, "Bearer not-a-real-session-token");
    const foreignWorkspace = newWorkspaceId();
    const foreignUrl = `ws://${daemon.host}:${daemon.port}/mesh/v1/socket?workspace=${foreignWorkspace}`;
    const foreign = await wsAttempt(foreignUrl, `Bearer ${clientA.sessionToken}`);
    const authorized = await wsAttempt(daemon.wsUrl, `Bearer ${clientA.sessionToken}`);

    expect(anonymous).toBe("http_401");
    expect(invalid).toBe("http_401");
    expect(foreign).toBe("http_403");
    expect(authorized).toBe("open");
  });
});
