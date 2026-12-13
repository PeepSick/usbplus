/**
 * Adversarial suite: event replay and ordering (USB+ Agent Mesh, PR B).
 *
 * Attacks cursor replay, message_id idempotency, tampered-envelope storage and
 * the claim that ordering is scoped rather than global. Real in-process daemon,
 * real FileStore and real loopback HTTP/WS; simulated transport clients only,
 * no vendor agent support claimed and no model calls. This is a USB+ mesh suite,
 * not the frozen AEL baseline.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MeshClient } from "../../dist/client.js";
import {
  createEnvelope,
  decodeCursor,
  encodeCursor,
  generateIdentity,
  initWorkspace,
  signEnvelope,
  startDaemon,
  type AgentIdentity,
  type MeshDaemon,
} from "../../dist/index.js";

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-replay-"));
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

function recordOf(body: unknown): Record<string, unknown> {
  return typeof body === "object" && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : {};
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;

  workspace = initWorkspace({ stateRoot, name: "adversarial-replay" });
  daemon = await startDaemon({
    stateDir: workspace.state_dir,
    heartbeatTtlMs: 5000,
    heartbeatSweepMs: 250,
    idleAfterMs: 60_000,
  });
  clientA = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityA,
    displayName: "simulated transport client A (replay suite)",
  });
  clientB = await MeshClient.connect({
    stateDir: workspace.state_dir,
    identity: identityB,
    displayName: "simulated transport client B (replay suite)",
  });
}, 30_000);

afterAll(async () => {
  await clientA?.close().catch(() => undefined);
  await clientB?.close().catch(() => undefined);
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("cursor replay", () => {
  it("replays exactly the ordered event slice after the cursor", async () => {
    const boundary = daemon.store.lastSeq();
    const sent = [];
    for (let index = 0; index < 3; index += 1) {
      sent.push(await clientA.sendMessage({
        recipient_agent_id: identityB.agent_id,
        message_type: "MESSAGE",
        payload: { text: `replay slice ${index}` },
      }));
    }

    const cursor = encodeCursor(boundary);
    const page = daemon.store.replay(cursor);
    const after = daemon.store.readAfter(boundary, 500);
    expect(page.items.map((event) => event.seq)).toEqual(after.map((event) => event.seq));
    expect(page.items).toHaveLength(3);
    expect(page.items.map((event) => event.seq)).toEqual([boundary + 1, boundary + 2, boundary + 3]);
    expect(page.items.every((event) => event.seq > decodeCursor(cursor))).toBe(true);
    expect(page.items.every((event, index) => event.type === "message.stored" && event.entity_id === sent[index].message_id)).toBe(true);
    expect(page.cursor).toBe(encodeCursor(daemon.store.lastSeq()));
    expect(page.has_more).toBe(false);

    // A cursor from the future must not invent history.
    const future = daemon.store.replay(encodeCursor(daemon.store.lastSeq() + 1000));
    expect(future.items).toEqual([]);
    expect(future.cursor).toBe(encodeCursor(daemon.store.lastSeq()));
  });
});

describe("message_id idempotency", () => {
  it("dedupes a resent message_id and appends no second event", async () => {
    const envelope = signEnvelope(createEnvelope({
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: identityB.agent_id,
      workspace_id: workspace.workspace_id,
      message_type: "MESSAGE",
      payload: { text: "resend me twice" },
    }), identityA);

    const messagesBefore = daemon.store.state().counts.messages;
    const seqBefore = daemon.store.lastSeq();
    const first = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
      token: clientA.sessionToken,
      body: envelope,
    });
    expect(first.status).toBe(200);
    expect(recordOf(first.body).deduped).toBe(false);
    const seqAfterFirst = daemon.store.lastSeq();
    const second = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
      token: clientA.sessionToken,
      body: envelope,
    });
    expect(second.status).toBe(200);
    expect(recordOf(second.body).deduped).toBe(true);

    const seqAfterSecond = daemon.store.lastSeq();
    expect(seqAfterSecond).toBe(seqAfterFirst);
    expect(seqAfterFirst).toBeGreaterThan(seqBefore);
    expect(daemon.store.state().counts.messages).toBe(messagesBefore + 1);
    const storedEvents = daemon.store
      .readAfter(0, 100000)
      .filter((event) => event.type === "message.stored" && event.entity_id === envelope.message_id);
    expect(storedEvents).toHaveLength(1);

    const inbox = await clientB.inbox();
    expect(inbox.items.filter((item) => item.message_id === envelope.message_id)).toHaveLength(1);
  });
});

describe("tampered envelopes never reach the store", () => {
  it("refuses a signature-invalid envelope without storing it or appending message.stored", async () => {
    const envelope = signEnvelope(createEnvelope({
      sender_agent_id: identityA.agent_id,
      recipient_agent_id: identityB.agent_id,
      workspace_id: workspace.workspace_id,
      message_type: "MESSAGE",
      payload: { text: "will be tampered" },
    }), identityA);
    envelope.payload.text = "tampered payload";
    const seqBefore = daemon.store.lastSeq();
    const messagesBefore = daemon.store.state().counts.messages;

    const response = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/messages", {
      token: clientA.sessionToken,
      body: envelope,
    });
    expect(response.status).toBe(403);
    expect(errorOf(response.body)).toMatchObject({ code: "unauthorized", detail: "signature_invalid" });
    expect(daemon.store.state().messages[envelope.message_id]).toBeUndefined();
    expect(daemon.store.state().counts.messages).toBe(messagesBefore);
    expect(daemon.store.lastSeq()).toBe(seqBefore);
    expect(daemon.store
      .readAfter(0, 100000)
      .some((event) => event.entity_id === envelope.message_id && event.type === "message.stored")).toBe(false);
    expect(daemon.audit.readAll().some(
      (record) => record.action === "message.refused" && record.detail.detail === "signature_invalid",
    )).toBe(true);
  });
});

describe("ordering scopes", () => {
  it("keeps scope_seq per channel instead of imposing a global order", async () => {
    const channels: string[] = [];
    for (const title of ["scope one", "scope two"]) {
      const created = await httpJson(daemon.httpUrl, "POST", "/mesh/v1/channels", {
        token: clientA.sessionToken,
        body: { kind: "TEAM_CHANNEL", title, members: [identityB.agent_id] },
      });
      expect(created.status).toBe(201);
      channels.push(String(recordOf(recordOf(created.body).channel).channel_id));
    }
    expect(new Set(channels).size).toBe(2);

    const sent: Array<{ messageId: string; channelId: string }> = [];
    for (let round = 0; round < 3; round += 1) {
      for (const channelId of channels) {
        const receipt = await clientA.sendMessage({
          recipient_agent_id: `team:${channelId}`,
          channel_id: channelId,
          message_type: "MESSAGE",
          payload: { text: `channel ${channelId} round ${round}` },
        });
        sent.push({ messageId: receipt.message_id, channelId });
      }
    }

    const state = daemon.store.state();
    const perChannel = channels.map((channelId) => Object.values(state.messages)
      .filter((record) => record.channel_id === channelId)
      .sort((left, right) => left.log_seq - right.log_seq));
    expect(perChannel[0].map((record) => record.scope_seq)).toEqual([1, 2, 3]);
    expect(perChannel[1].map((record) => record.scope_seq)).toEqual([1, 2, 3]);
    expect(perChannel[0].map((record) => record.message_id)).toEqual(
      sent.filter((entry) => entry.channelId === channels[0]).map((entry) => entry.messageId),
    );
    expect(perChannel[1].map((record) => record.message_id)).toEqual(
      sent.filter((entry) => entry.channelId === channels[1]).map((entry) => entry.messageId),
    );

    // log_seq is global and monotonic; scope_seq repeats across the two scopes,
    // so it is not a global order.
    const ordered = Object.values(state.messages).sort((left, right) => left.log_seq - right.log_seq);
    for (let index = 1; index < ordered.length; index += 1) {
      expect(ordered[index].log_seq).toBeGreaterThan(ordered[index - 1].log_seq);
    }
    const scoped = ordered.filter((record) => record.channel_id !== null && channels.includes(record.channel_id));
    const scopeSeqs = scoped.map((record) => record.scope_seq);
    expect(scopeSeqs.filter((value) => value === 1)).toHaveLength(2);
    expect(new Set(scoped.map((record) => record.scope_key)).size).toBe(2);
    // The daemon persisted independent per-scope counters, not one global one.
    expect(state.scope_seqs[`channel:${channels[0]}`]).toBe(3);
    expect(state.scope_seqs[`channel:${channels[1]}`]).toBe(3);
  });
});
