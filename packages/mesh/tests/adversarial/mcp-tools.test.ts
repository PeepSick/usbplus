/**
 * Adversarial suite: MCP access surface (USB+ Agent Mesh, PR B).
 *
 * Spawns the real `packages/mesh/bin/mesh-mcp.mjs` server over real stdio
 * JSON-RPC (through the same `runMeshMcpServer` export the shipped
 * `usb-mesh.mjs mcp` entrypoint uses), against the real loopback daemon.
 * Simulated MCP client only; no vendor agent support claimed and no model
 * calls. This is a USB+ mesh suite, not the frozen AEL baseline.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  generateIdentity,
  initWorkspace,
  startDaemon,
  type MeshDaemon,
} from "../../dist/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const meshPackage = path.join(here, "..", "..");
const distIndex = path.join(meshPackage, "dist", "index.js");
const distClient = path.join(meshPackage, "dist", "client.js");
const mcpModule = path.join(meshPackage, "bin", "mesh-mcp.mjs");

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "usb-mesh-adv-mcp-"));
const home = path.join(sandbox, "home");
const stateRoot = path.join(home, ".usb-mesh");

const savedEnv = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  USB_MESH_HOME: process.env.USB_MESH_HOME,
};

const EXPECTED_TOOLS = [
  "mesh_ack",
  "mesh_council_create",
  "mesh_council_list",
  "mesh_decision_list",
  "mesh_decision_propose",
  "mesh_decision_vote",
  "mesh_heartbeat",
  "mesh_inbox",
  "mesh_lock",
  "mesh_register",
  "mesh_renew",
  "mesh_resources",
  "mesh_send",
  "mesh_status",
  "mesh_task_assign",
  "mesh_task_create",
  "mesh_task_handoff",
  "mesh_task_handoff_accept",
  "mesh_task_list",
  "mesh_task_update",
  "mesh_transfer_list",
  "mesh_transfer_send",
  "mesh_unlock",
];

let workspace: ReturnType<typeof initWorkspace>;
let daemon: MeshDaemon | null = null;
let mcp: McpClient;

function restoreEnv(): void {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

interface JsonRpcMessage {
  id?: number | string | null;
  result?: Record<string, unknown>;
  error?: { code?: number; message?: string };
}

interface Pending {
  resolve: (value: JsonRpcMessage) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
}

interface McpClient {
  request: (method: string, params?: unknown) => Promise<JsonRpcMessage>;
  notify: (method: string, params?: unknown) => void;
  callTool: (name: string, args?: Record<string, unknown>) => Promise<{ value: Record<string, unknown>; isError: boolean; text: string }>;
  rawOutput: () => string;
  stderr: () => string;
  close: () => void;
}

/** Real stdio MCP client for the real server process (frames only, no mocks). */
function startMcp(): McpClient {
  const bootstrap = path.join(sandbox, "mcp-bootstrap.mjs");
  fs.writeFileSync(bootstrap, `
import { pathToFileURL } from "node:url";
const [distIndex, distClient, mcpModule, label, root] = process.argv.slice(2);
const runtime = await import(pathToFileURL(distIndex).href);
const clientModule = await import(pathToFileURL(distClient).href);
const { runMeshMcpServer } = await import(pathToFileURL(mcpModule).href);
await runMeshMcpServer({ runtime, clientModule, label, stateRoot: root });
`, { mode: 0o600 });

  const child = spawn(process.execPath, [
    bootstrap,
    distIndex,
    distClient,
    mcpModule,
    "mcp-sim",
    stateRoot,
  ], {
    env: { ...process.env, HOME: home, USERPROFILE: home, USB_MESH_HOME: stateRoot },
    stdio: ["pipe", "pipe", "pipe"],
  });

  let buffer = "";
  let stderr = "";
  const lines: string[] = [];
  let nextId = 1;
  const pending = new Map<number, Pending>();

  child.stderr?.on("data", (chunk) => { stderr += chunk.toString(); });
  child.stdout?.on("data", (chunk) => {
    buffer += chunk.toString();
    let newline = buffer.indexOf("\n");
    while (newline >= 0) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      newline = buffer.indexOf("\n");
      if (line.length === 0) continue;
      lines.push(line);
      let message: JsonRpcMessage;
      try {
        message = JSON.parse(line) as JsonRpcMessage;
      } catch {
        continue;
      }
      if (typeof message.id === "number" && pending.has(message.id)) {
        const entry = pending.get(message.id) as Pending;
        pending.delete(message.id);
        clearTimeout(entry.timer);
        entry.resolve(message);
      }
    }
  });

  const request = (method: string, params?: unknown): Promise<JsonRpcMessage> => new Promise((resolve, reject) => {
    const id = nextId;
    nextId += 1;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`mcp ${method} timed out (stderr: ${stderr.slice(-500)})`));
    }, 15_000);
    pending.set(id, { resolve, reject, timer });
    child.stdin?.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });

  const notify = (method: string, params?: unknown): void => {
    child.stdin?.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  };

  const callTool = async (
    name: string,
    args: Record<string, unknown> = {},
  ): Promise<{ value: Record<string, unknown>; isError: boolean; text: string }> => {
    const response = await request("tools/call", { name, arguments: args });
    if (response.error) throw new Error(JSON.stringify(response.error));
    const content = response.result?.content;
    const first = Array.isArray(content) ? content[0] as Record<string, unknown> | undefined : undefined;
    const text = typeof first?.text === "string" ? first.text : "null";
    let value: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        value = parsed as Record<string, unknown>;
      }
    } catch {
      value = {};
    }
    return { value, isError: response.result?.isError === true, text };
  };

  return {
    request,
    notify,
    callTool,
    rawOutput: () => lines.join("\n"),
    stderr: () => stderr,
    close: () => {
      try { child.stdin?.end(); } catch { /* already closed */ }
      try { child.kill(); } catch { /* already gone */ }
    },
  };
}

function errorMessage(value: Record<string, unknown>): string {
  const error = value.error;
  if (typeof error === "object" && error !== null && !Array.isArray(error)) {
    const message = (error as Record<string, unknown>).message;
    if (typeof message === "string") return message;
  }
  return "";
}

beforeAll(async () => {
  fs.mkdirSync(home, { recursive: true });
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.USB_MESH_HOME = stateRoot;
  workspace = initWorkspace({ stateRoot, name: "adversarial-mcp" });
  // No daemon yet: the MCP server must start and fail closed while the daemon
  // is genuinely offline.
  mcp = startMcp();
  const initialized = await mcp.request("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "adversarial-mcp-suite", version: "0.0.0" },
  });
  expect((initialized.result?.serverInfo as Record<string, unknown> | undefined)?.name).toBe("usb-mesh");
  mcp.notify("notifications/initialized", {});
}, 30_000);

afterAll(async () => {
  mcp?.close();
  await daemon?.stop().catch(() => undefined);
  restoreEnv();
  fs.rmSync(sandbox, { recursive: true, force: true });
}, 30_000);

describe("MCP tool surface", () => {
  it("exposes exactly the twenty-three mesh_* tools and no usb_* tool", async () => {
    const response = await mcp.request("tools/list", {});
    const tools = Array.isArray(response.result?.tools) ? response.result.tools : [];
    const names = tools.map((tool) => String((tool as Record<string, unknown>).name));
    expect(names).toHaveLength(23);
    expect([...names].sort()).toEqual([...EXPECTED_TOOLS].sort());
    expect(names.every((name) => name.startsWith("mesh_"))).toBe(true);
    expect(names.some((name) => name.startsWith("usb_"))).toBe(false);
    expect(tools.every((tool) => {
      const record = tool as Record<string, unknown>;
      return typeof record.description === "string"
        && typeof record.inputSchema === "object"
        && record.inputSchema !== null;
    })).toBe(true);

    // An `usb_*` tool that does not exist on the mesh surface must fail rather
    // than alias a mutating USB+ capability.
    const usbTool = await mcp.callTool("usb_install", {});
    expect(usbTool.isError).toBe(true);
    expect(usbTool.text).toMatch(/unknown tool/i);

    // A phase-5 tool must not exist yet: the surface is additive per phase.
    const futureTool = await mcp.callTool("mesh_ui_state", {});
    expect(futureTool.isError).toBe(true);
    expect(futureTool.text).toMatch(/unknown tool/i);

    // The operator-authority tools are exposed but fail closed in this process:
    // no operator authority was delegated, so no task or Council is created.
    const created = await mcp.callTool("mesh_task_create", { title: "should not exist" });
    expect(created.isError).toBe(true);
    expect(created.value.ok).toBe(false);
    expect(created.value.error).toMatchObject({
      code: "unauthorized",
      detail: "operator_authority_required",
    });
    const council = await mcp.callTool("mesh_council_create", { name: "nope", members: [] });
    expect(council.isError).toBe(true);
    expect(council.value.ok).toBe(false);
    expect(council.value.error).toMatchObject({ detail: "operator_authority_required" });
  });

  it("fails closed without a live daemon/session", async () => {
    const register = await mcp.callTool("mesh_register");
    expect(register.isError).toBe(true);
    expect(register.value.ok).toBe(false);
    expect(errorMessage(register.value)).toMatch(/offline/i);

    const send = await mcp.callTool("mesh_send", {
      to: generateIdentity().agent_id,
      text: "no daemon, no delivery",
    });
    expect(send.isError).toBe(true);
    expect(errorMessage(send.value)).toMatch(/offline/i);

    const inbox = await mcp.callTool("mesh_inbox", { limit: 5 });
    expect(inbox.isError).toBe(true);
    expect(errorMessage(inbox.value)).toMatch(/offline/i);

    // Status is allowed to answer, but only with the honest offline state.
    const status = await mcp.callTool("mesh_status");
    expect(status.isError).toBe(false);
    expect(status.value.online).toBe(false);
    expect(status.value.workspace_id).toBeNull();
  });
});

describe("MCP token containment", () => {
  it("never leaks the operator token or an agent session token in tool output", async () => {
    daemon = await startDaemon({
      stateDir: workspace.state_dir,
      heartbeatTtlMs: 5000,
      heartbeatSweepMs: 250,
      idleAfterMs: 60_000,
    });

    const registered = await mcp.callTool("mesh_register");
    expect(registered.isError).toBe(false);
    expect(String(registered.value.agent_id ?? "")).toMatch(/^usb-mesh:[A-Z2-7]{52}$/);
    expect(registered.value.workspace_id).toBe(workspace.workspace_id);
    expect(registered.value.token_issued).toBe(true);
    expect(registered.value.session_token).toBeUndefined();
    expect(Object.keys(registered.value)).not.toContain("session_token");
    expect(JSON.stringify(registered.value)).not.toContain("session_token");

    const status = await mcp.callTool("mesh_status");
    expect(status.value.online).toBe(true);
    expect(status.value.pending).toBe(0);

    const heartbeat = await mcp.callTool("mesh_heartbeat", { presence_state: "ONLINE" });
    expect(heartbeat.isError).toBe(false);
    expect(heartbeat.value.state).toBe("ONLINE");

    const inbox = await mcp.callTool("mesh_inbox", { limit: 5 });
    expect(inbox.isError).toBe(false);
    expect(inbox.value.degraded).toBe("polling");

    const raw = mcp.rawOutput();
    expect(raw.length).toBeGreaterThan(0);
    expect(raw).not.toContain(workspace.operator_token);
    expect(raw).not.toContain("operator_token");
    expect(raw).not.toContain("session_token");
    expect(raw).not.toContain("Bearer ");
    // A session token is 32 random bytes encoded as 43 base64url characters.
    // No tool output may contain a standalone value of that shape. (The
    // boundaries avoid matching a 43-character substring of a 64-hex id.)
    const tokenShape = /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/;
    expect(raw.match(tokenShape)).toBeNull();

    // Nor may the daemon's discovery file have been echoed back.
    const daemonInfo = JSON.parse(fs.readFileSync(path.join(workspace.state_dir, "daemon.json"), "utf8")) as Record<string, unknown>;
    expect(raw).not.toContain(String(daemonInfo.token_hash));
  });
});
