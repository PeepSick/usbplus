#!/usr/bin/env node
/**
 * `usb mesh init|up|status|agents` — phase 1 CLI.
 *
 * Delegated from `packages/cli/bin/usb.sh` (the sibling/env resolution pattern
 * used for `usb market`). `up` runs the daemon in the foreground; there is no
 * child_process, no self-daemonizing and no repository execution.
 *
 * The package must be built (`npm run build -w`-less: `tsc -p packages/mesh`),
 * which is how this repo ships every package; if `dist/` is missing the CLI says
 * so and exits 2 instead of pretending a daemon started.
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

  --root DIR              state root (default $USB_MESH_HOME or ~/.usb-mesh)
  --workspace ws_...      workspace id (default: the current workspace)
  --json                  machine-readable output

Environment:
  USB_MESH_HOME           state root
  USB_MESH_OPERATOR_TOKEN operator token override (never logged)

Phase 1: core runtime, identity, presence, event log. No agent support yet.
`;

const EXIT_USAGE = 2;
const EXIT_OFFLINE = 2;

function parseArgs(argv) {
  const parsed = { command: argv[0] ?? "", flags: {}, rest: [] };
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--json") {
      parsed.flags.json = true;
    } else if (arg === "--root" || arg === "--workspace" || arg === "--name" || arg === "--port") {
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
      default:
        fail(`unknown command ${parsed.command}`);
    }
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), EXIT_OFFLINE);
  }
}

void main();
