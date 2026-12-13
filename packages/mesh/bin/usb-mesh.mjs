#!/usr/bin/env node
/**
 * `usb mesh init|up|status|agents|send|inbox|mcp|bind` — phase 2 CLI.
 *
 * Delegated from `packages/cli/bin/usb.sh` (the sibling/env resolution pattern
 * used for `usb market`). `up` runs the daemon in the foreground; there is no
 * child_process, no self-daemonizing and no repository execution.
 *
 * `mcp` is the stdio MCP access surface (`mesh_*` tools only, phase 2).
 * `bind` writes the project-scope MCP config for a coding agent.
 * `send`/`inbox` are thin client commands for scripted tests.
 *
 * The package must be built (`npx tsc -p packages/mesh/tsconfig.json`), which is
 * how this repo ships every package; if `dist/` is missing the CLI says so and
 * exits 2 instead of pretending a daemon started.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const USAGE = `usage: usb mesh <command> [options]

  init    [--workspace ws_...] [--name NAME] [--root DIR]
                          create the workspace state dir, operator token and
                          local agent identity
  up      [--workspace ws_...] [--root DIR] [--port N]
                          run the local daemon in the foreground (127.0.0.1 only)
  status  [--workspace ws_...] [--root DIR] [--json]
                          read daemon status (operator token required)
  agents  [--workspace ws_...] [--root DIR] [--json]
                          list registered agents and presence
  send    --to <id|scope> [--text TEXT] [--type TYPE] [--ack]
          [--channel ch_...] [--task task_...] [--reply-to msg_...]
          [--workspace ws_...] [--root DIR] [--json]
                          send one signed envelope as the local CLI identity
  inbox   [--limit N] [--all] [--ack] [--workspace ws_...] [--root DIR] [--json]
                          read this agent's unacknowledged inbox (or history)
  mcp     --agent <agent-id> [--root DIR] [--workspace ws_...]
                          run the stdio MCP server (mesh_* tools only)
  bind    --agent <claude-code|codex|cursor|vscode|gemini|opencode>
          [--project DIR] [--server usb-mesh] [--dry-run] [--json]
                          write the project-scope MCP config for that agent

  --root DIR              state root (default $USB_MESH_HOME or ~/.usb-mesh)
  --workspace ws_...      workspace id (default: the current workspace)
  --json                  machine-readable output

Environment:
  USB_MESH_HOME           state root
  USB_MESH_OPERATOR_TOKEN operator token override (never logged)

Phase 2: communication engine. Simulated clients only; no vendor agent support.
`;

const EXIT_USAGE = 2;
const EXIT_OFFLINE = 2;

function parseArgs(argv) {
  const parsed = { command: argv[0] ?? "", flags: {}, rest: [] };
  const valueFlags = new Set([
    "--root",
    "--workspace",
    "--name",
    "--port",
    "--agent",
    "--project",
    "--server",
    "--to",
    "--text",
    "--type",
    "--channel",
    "--task",
    "--reply-to",
    "--limit",
    "--cursor",
  ]);
  const booleanFlags = new Set(["--json", "--ack", "--all", "--dry-run"]);
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (booleanFlags.has(arg)) {
      parsed.flags[arg.slice(2)] = true;
    } else if (valueFlags.has(arg)) {
      const value = argv[index + 1];
      if (value === undefined) {
        throw new Error(`${arg} needs a value`);
      }
      parsed.flags[arg.slice(2)] = value;
      index += 1;
    } else if (arg === "--help" || arg === "-h") {
      parsed.flags.help = true;
    } else if (arg.startsWith("--")) {
      throw new Error(`unknown option ${arg}`);
    } else {
      parsed.rest.push(arg);
    }
  }
  return parsed;
}

function fail(message, code = EXIT_USAGE) {
  process.stderr.write(`usb mesh: ${message}\n`);
  process.exit(code);
}

function print(value, json) {
  if (json) {
    process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
    return;
  }
  if (typeof value === "string") {
    process.stdout.write(`${value}\n`);
    return;
  }
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

async function loadRuntime() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const dist = path.join(here, "..", "dist", "index.js");
  const client = path.join(here, "..", "dist", "client.js");
  if (!fs.existsSync(dist) || !fs.existsSync(client)) {
    throw new Error("packages/mesh is not built: run `npx tsc -p packages/mesh/tsconfig.json`");
  }
  return {
    runtime: await import(pathToFileURL(dist).href),
    client: await import(pathToFileURL(client).href),
  };
}

async function commandInit(flags) {
  const { runtime } = await loadRuntime();
  const result = runtime.initWorkspace({
    stateRoot: flags.root,
    workspaceId: flags.workspace,
    name: flags.name,
    createIdentity: true,
  });
  const output = {
    schema: "usb-mesh-init/v1",
    workspace_id: result.workspace_id,
    state_dir: result.state_dir,
    created: result.created,
    identity: result.identity ?? null,
  };
  if (flags.json) {
    print(output, true);
  } else {
    process.stdout.write(`workspace: ${result.workspace_id}\n`);
    process.stdout.write(`state dir: ${result.state_dir}\n`);
    if (result.identity) process.stdout.write(`agent id:  ${result.identity.agent_id}\n`);
    process.stdout.write("run: usb mesh up\n");
  }
}

async function commandUp(flags) {
  const { runtime } = await loadRuntime();
  if (flags.port !== undefined && !/^\d+$/.test(flags.port)) fail("--port must be a number");
  const daemon = await runtime.startDaemon({
    stateRoot: flags.root,
    workspaceId: flags.workspace,
    port: flags.port === undefined ? 0 : Number(flags.port),
  });
  process.stdout.write(
    `usb mesh daemon listening on ${daemon.host}:${daemon.port} (workspace ${daemon.workspaceId})\n`,
  );
  process.stdout.write("press Ctrl+C to stop; state is append-only and replayable\n");
  let stopping = false;
  const shutdown = (signal) => {
    if (stopping) {
      process.stderr.write(`usb mesh: already stopping after ${signal}\n`);
      return;
    }
    stopping = true;
    daemon.stop().then(() => process.exit(0)).catch((error) => {
      process.stderr.write(`usb mesh: stop failed: ${error.message}\n`);
      process.exit(1);
    });
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  // The HTTP server keeps the event loop alive; no sleep loop is needed.
}

async function commandStatus(flags) {
  const { client } = await loadRuntime();
  try {
    const status = await client.operatorJson({
      stateRoot: flags.root,
      workspaceId: flags.workspace,
    }, "GET", "/mesh/v1/status");
    print(status, flags.json);
  } catch (error) {
    fail(error.message, EXIT_OFFLINE);
  }
}

async function commandAgents(flags) {
  const { client } = await loadRuntime();
  try {
    const agents = await client.operatorJson({
      stateRoot: flags.root,
      workspaceId: flags.workspace,
    }, "GET", "/mesh/v1/agents");
    if (flags.json) {
      print(agents, true);
      return;
    }
    if (!agents.agents || agents.agents.length === 0) {
      process.stdout.write("no agents registered\n");
      return;
    }
    for (const agent of agents.agents) {
      process.stdout.write(
        `${agent.agent_id}  ${agent.presence_state}  trust=${agent.trust_level}  heartbeat=${agent.last_heartbeat_at ?? "never"}\n`,
      );
    }
  } catch (error) {
    fail(error.message, EXIT_OFFLINE);
  }
}

async function commandSend(flags) {
  const { runtime, client } = await loadRuntime();
  if (!flags.to) fail("send needs --to <agent-id|team:...|task:...|workspace:...|supervisor>");
  const stateRoot = flags.root ?? runtime.defaultStateRoot();
  const stateDir = runtime.resolveStateDir({ stateRoot, workspaceId: flags.workspace });
  const identity = runtime.loadIdentity(stateRoot);
  if (!identity) fail(`no local agent identity under ${stateRoot}; run "usb mesh init" first`);
  let connection = null;
  try {
    connection = await client.MeshClient.connect({
      stateDir,
      identity,
      displayName: "usb mesh cli",
    });
    const receipt = await connection.sendMessage({
      recipient_agent_id: flags.to,
      message_type: flags.type ?? "MESSAGE",
      payload: { text: flags.text ?? "" },
      channel_id: flags.channel ?? null,
      task_id: flags.task ?? null,
      correlation_id: flags["reply-to"] ?? null,
      acknowledgement_required: flags.ack === true,
    });
    if (flags.json) {
      print(receipt, true);
    } else {
      process.stdout.write(`sent ${receipt.message_id} to ${flags.to} (${receipt.channel_kind}, ${receipt.delivery_status})\n`);
    }
  } finally {
    if (connection) await connection.close().catch(() => undefined);
  }
}

async function commandInbox(flags) {
  const { runtime, client } = await loadRuntime();
  const stateRoot = flags.root ?? runtime.defaultStateRoot();
  const stateDir = runtime.resolveStateDir({ stateRoot, workspaceId: flags.workspace });
  const identity = runtime.loadIdentity(stateRoot);
  if (!identity) fail(`no local agent identity under ${stateRoot}; run "usb mesh init" first`);
  const limit = flags.limit === undefined ? 20 : Number(flags.limit);
  if (!Number.isFinite(limit) || limit < 1) fail("--limit must be a positive number");
  let connection = null;
  try {
    connection = await client.MeshClient.connect({
      stateDir,
      identity,
      displayName: "usb mesh cli",
    });
    const page = flags.all
      ? await connection.history({ limit, cursor: flags.cursor })
      : await connection.inbox({ limit, cursor: flags.cursor });
    if (flags.ack === true) {
      for (const item of page.items) {
        if (item.sender_agent_id === identity.agent_id) continue;
        await connection.ack(item.message_id, "RECEIVED").catch(() => undefined);
      }
    }
    if (flags.json) {
      print(page, true);
      return;
    }
    if (page.items.length === 0) {
      process.stdout.write("inbox is empty\n");
      return;
    }
    for (const item of page.items) {
      const envelope = item.envelope ?? {};
      const text = typeof envelope.payload?.text === "string" ? envelope.payload.text : "";
      process.stdout.write(
        `${item.log_seq}  ${item.message_id}  ${item.sender_agent_id}  ${item.message_type}  ${item.delivery_status}  ${text}\n`,
      );
    }
    process.stdout.write(`${page.pending} awaiting acknowledgement; has_more=${page.has_more}\n`);
  } finally {
    if (connection) await connection.close().catch(() => undefined);
  }
}

async function commandBind(flags) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const { runMeshBind, BindRefusal } = await import(pathToFileURL(path.join(here, "mesh-bind.mjs")).href);
  const agent = flags.agent ?? "claude-code";
  let result;
  try {
    result = runMeshBind({
      agent,
      project: flags.project ?? process.cwd(),
      server: flags.server ?? "usb-mesh",
      dryRun: flags["dry-run"] === true,
    });
  } catch (error) {
    if (error instanceof BindRefusal) fail(error.message, error.exitCode);
    throw error;
  }
  if (flags.json) {
    print(result, true);
    return;
  }
  process.stdout.write(
    result.changed
      ? `${result.dry_run ? "would bind" : "bound"} '${result.server}' for ${result.agent} in ${result.project}\n`
      : `'${result.server}' is already bound for ${result.agent} (nothing written)\n`,
  );
  process.stdout.write(`  config  ${result.config}\n`);
  process.stdout.write(`  entry   usb mesh mcp --agent ${result.mesh_agent}\n`);
  process.stdout.write("  grants  no filesystem, network, execution or remediation authority\n");
}

async function commandMcp(flags) {
  const { runtime, client } = await loadRuntime();
  if (!flags.agent) fail("mcp needs --agent <agent-id>");
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(flags.agent)) {
    fail("--agent must match [a-z0-9][a-z0-9-]{0,63} (it names the identity file)");
  }
  const stateRoot = path.resolve(flags.root ?? runtime.defaultStateRoot());
  const here = path.dirname(fileURLToPath(import.meta.url));
  const { runMeshMcpServer } = await import(pathToFileURL(path.join(here, "mesh-mcp.mjs")).href);
  await runMeshMcpServer({
    runtime,
    clientModule: client,
    label: flags.agent,
    stateRoot,
    workspaceId: flags.workspace,
  });
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (error) {
    fail(error.message);
  }
  if (
    parsed.flags.help
    || parsed.command === ""
    || parsed.command === "help"
    || parsed.command === "--help"
    || parsed.command === "-h"
  ) {
    process.stdout.write(USAGE);
    process.exit(0);
  }
  try {
    switch (parsed.command) {
      case "init":
        await commandInit(parsed.flags);
        return;
      case "up":
        await commandUp(parsed.flags);
        return;
      case "status":
        await commandStatus(parsed.flags);
        return;
      case "agents":
        await commandAgents(parsed.flags);
        return;
      case "send":
        await commandSend(parsed.flags);
        return;
      case "inbox":
        await commandInbox(parsed.flags);
        return;
      case "bind":
        await commandBind(parsed.flags);
        return;
      case "mcp":
        await commandMcp(parsed.flags);
        return;
      default:
        fail(`unknown command ${parsed.command}`);
    }
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), EXIT_OFFLINE);
  }
}

void main();
