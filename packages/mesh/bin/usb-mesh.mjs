#!/usr/bin/env node
/**
 * `usb mesh init|up|status|agents|send|heartbeat|inbox|mcp|bind|adapters|task|decision|council`
 * — phase 6 CLI.
 *
 * Delegated from `packages/cli/bin/usb.sh` (the sibling/env resolution pattern
 * used for `usb market`). `up` runs the daemon in the foreground; there is no
 * child_process, no self-daemonizing and no repository execution.
 *
 * `mcp` is the stdio MCP access surface (`mesh_*` tools only, phase 4).
 * `bind` writes the project-scope MCP config for a coding agent.
 * `adapters` is the phase-6 offline surface: honest matrix, capability show,
 * evidence-bundle verify, project-scope bind and bundle record. It never opens
 * a browser and never touches the network.
 * `send`/`inbox`/`lock`/`transfer`/`task`/`decision`/`council` are thin client
 * commands for scripted tests; operator verbs require the local operator token.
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
          [--session-ttl-ms N] [--heartbeat-ttl-ms N] [--heartbeat-sweep-ms N]
                          run the local daemon in the foreground (127.0.0.1 only)
  ws-adapter --agent <id> [--root DIR] [--control] [--json]
                          run the long-lived WebSocket push adapter (family B):
                          register, hello, subscribe/resume, heartbeat, ACK,
                          bounded queue, reconnect after drop/expiry
  poll-adapter --agent <id> [--root DIR] [--control] [--json]
                          run the long-lived HTTP poll adapter (family C):
                          register, inbox polling with a persisted cursor,
                          pagination, ACK, heartbeat, reconnect/backoff
                          (no server push; events.subscribe stays unsupported)
  status  [--workspace ws_...] [--root DIR] [--json]
                          read daemon status (operator token required)
  agents  [--workspace ws_...] [--root DIR] [--json]
                          list registered agents and presence
  send    --to <id|scope> [--text TEXT] [--type TYPE] [--ack]
          [--channel ch_...] [--task task_...] [--reply-to msg_...]
          [--workspace ws_...] [--root DIR] [--json]
                          send one signed envelope as the local CLI identity
  heartbeat [--state ONLINE|IDLE|WORKING|...] [--workspace ws_...] [--root DIR] [--json]
                          refresh this agent's presence lease for one command
                          (family D: no background heartbeat exists)
  inbox   [--limit N] [--all] [--ack] [--workspace ws_...] [--root DIR] [--json]
                          read this agent's unacknowledged inbox (or history)
  mcp     --agent <agent-id> [--root DIR] [--workspace ws_...]
                          run the stdio MCP server (mesh_* tools only)
  bind    --agent <claude-code|codex|cursor|vscode|gemini|opencode>
          [--project DIR] [--server usb-mesh] [--dry-run] [--json]
                          write the project-scope MCP config for that agent
  adapters list [--json] [--evidence-root DIR] [--publisher-key ID=KEY]
                          honest capability matrix (no evidence -> no support)
  adapters show <adapter-id> [--json]
                          one row with every capability state, reason, evidence
  adapters verify <adapter-id> [--evidence DIR] [--allow-degraded] [--json]
                          verify an evidence bundle; exit 2 unless it is supported
  adapters bind --agent <claude-code|codex|opencode|cursor|vscode|gemini>
          [--mesh-agent <mesh-agent-id>] [--project DIR] [--server usb-mesh]
          [--dry-run] [--json]
                          write the project-scope MCP entry (idempotent)
  adapters record --agent <adapter-id> --evidence DIR [--key IDENTITY.json]
          [--not-before ISO] [--expires-at ISO] [--json]
                          write manifest.json + checksums.json for a bundle

  lock    <resource-id> [--mode SHARED|EXCLUSIVE|READ|WRITE] [--lease-ms N]
          [--reason TEXT] [--workspace ws_...] [--root DIR] [--json]
                          request a lease on a resource as this agent
  unlock  <resource-id> [--lock-id lck_...] [--reason TEXT] [--json]
                          release this agent's lease on a resource
  renew   <resource-id> [--lock-id lck_...] [--lease-ms N] [--json]
                          renew this agent's lease before it expires
  resources               list resources, live leases and holders (--json)
  conflicts               list conflict records (operator token required)
  workspace               show this agent's workspace path and entries
  transfer send --to <id[,id]> --path <relative-path> [--name FILE] [--json]
                          copy a file from this agent's workspace into a
                          recipient's incoming/<msg_id>/ with a signed-by-hash
                          usb-mesh-transfer/v1 manifest
  transfer list [--box inbox|sent] [--json]
                          list received or sent transfers

  task create --title TITLE [--description TEXT] [--priority P]
          [--depends-on task_a,task_b] [--assign AGENT] [--task TASK_ID]
          [--resources r1,r2] [--capabilities c1,c2] [--json]
                          operator: create a task (BLOCKED until dependencies complete)
  task list [--status S] [--json]
  task show <task_id>     read one task and its handoff offers
  task assign <task_id> --to <agent-id> [--reassign] [--json]
                          operator: assign or replace the owner
  task claim <task_id>    claim an unassigned, ready task as this agent
  task status <task_id> STATUS [--result TEXT] [--reason TEXT] [--json]
                          owner-only status move; COMPLETED needs --result
  task handoff <task_id> --to <agent-id> --context TEXT --completed TEXT
          --remaining TEXT --files a,b --decisions dec_... --issues a,b
          --resources r1,r2 --next TEXT [--reason TEXT] [--json]
                          offer the eight-part handoff packet (owner only)
  task accept <task_id> [--handoff ho_...] [--json]
  task decline <task_id> [--handoff ho_...] [--reason TEXT] [--json]
  task cancel <task_id> [--reason TEXT] [--json]
                          operator: cancel a non-terminal task
  task depends <task_id> --depends-on <task_id> [--json]
                          operator: add a dependency edge (a cycle is refused)

  decision propose --title TITLE --statement TEXT --alternative DESC
          [--alternative DESC ...] [--council council_...] [--owner AGENT] [--json]
  decision vote <decision_id> [--vote ACKNOWLEDGE|OBJECT] [--statement TEXT] [--json]
  decision object <decision_id> --statement TEXT [--json]
  decision list [--json]
  decision show <decision_id>
  decision supersede <decision_id> --statement TEXT [--title TITLE] [--note TEXT] [--json]

  council create --name NAME --members a,b[,c] [--threshold MAJORITY|UNANIMOUS]
          [--quorum N] [--json]
                          operator: fixed membership and threshold
  council list [--json]
  council show <council_id>
  council join <council_id> --to <agent-id> [--json]
  council leave <council_id> --to <agent-id> [--json]
                          operator only: no agent can change Council membership

  federation init [--relay wss://HOST:PORT] [--relay-key usb-mesh-relay:...]
          [--workspace ws_...] [--root DIR] [--json]
                          create the persistent node key, the separate operator
                          key and federation state (off by default: nothing
                          exists until this runs)
  federation operator-init [--workspace ws_...] [--root DIR] [--json]
                          create only the operator identity (distinct from the
                          node key; signs membership-affecting actions)
  federation rotate-node [--reason TEXT] [--root DIR] [--json]
                          operator-approved dual-signed signing-key rotation
                          under the stable node id; requires the daemon stopped;
                          emits a v2 node key chain usable for later pairing
  federation status [--root DIR] [--json]
                          node id, operator id, lifecycle state, peers, relay pin,
                          revocation generation/high-water and freshness
  federation pair --workspace ws_... --peer usb-mesh-node:... [--ttl-ms N]
          [--wait-ms N] [--relay URL] [--relay-key ID] [--root DIR] [--json]
                          operator: one-time pairing code (<=10 min, single use,
                          bound to workspace + both node ids); waits for the
                          peer's local approval
  federation approve --code CODE [--root DIR] [--json]
                          operator: approve a pending pairing request on this node
  federation distrust --node usb-mesh-node:... [--reason TEXT] [--root DIR] [--json]
                          LOCAL ONLY: stop authorizing/receiving from that peer
                          here; nothing is broadcast and the peer's federation
                          membership is untouched
  federation revoke --node usb-mesh-node:... [--reason TEXT] [--root DIR] [--json]
                          FEDERATION-WIDE: requires the operator key (scope:
                          workspace + target + action + generation + freshness +
                          nonce). A node key alone cannot revoke a peer; the relay
                          verifies the operator signature before applying it
  federation unpair --node usb-mesh-node:... [--reason TEXT] [--root DIR] [--json]
                          operator: remove membership without a revocation entry
  federation health [--root DIR] [--json]
                          authenticated relay health (liveness/readiness only)
  federation authority set --node usb-mesh-node:... [--epoch N] [--root DIR] [--json]
                          initial designation or authority replacement; operator
                          signed; copy authority.json to each node (peers verify
                          it against pinned operator keys)
  federation authority rotate [--reason TEXT] [--root DIR] [--json]
                          normal authority signing-key rotation: same stable node
                          id, dual-signed key chain, operator-signed higher epoch,
                          existing fences/leases preserved; stop the authority
                          daemon first, then distribute the new designation and
                          checkpoint
  federation authority status [--root DIR] [--json]
                          show the local designation/latch and whether it verifies
  federation authority checkpoint [--out FILE] [--seq N] [--root DIR] [--json]
                          sign an operator checkpoint of the authority fence/epoch
                          high-water; required to bootstrap a brand-new client
  federation authority clear --confirm [--root DIR] [--json]
                          explicit operator downgrade to local-only: removes the
                          designation, checkpoint and latch (deleting only
                          authority.json does NOT re-enable local WRITE locks)
  federation enforcement set --resource custom:... --adapter ID --contract ID
                          --identity ID [--out FILE] [--root DIR] [--json]
                          operator-sign an enforced resource/adapter binding; the
                          authority labels only registered resources enforced
  federation up [--root DIR] [--reconnect-base-ms N] [--reconnect-max-ms N]
          [--exit-after-ms N] [--json]
                          run the federation node daemon (relay link + 7.2 event
                          replication when a local workspace store exists; local
                          mesh daemons and agents are unaffected by its state)

  --relay URL             relay WSS endpoint (wss:// only)
  --relay-key ID          pinned relay id/fingerprint (required to connect)
  --tls-ca FILE           CA for the relay certificate (self-signed test relays)
  --tls-cert FILE         client certificate for mutual TLS relays
  --tls-key FILE          client private key for mutual TLS relays

  --root DIR              state root (default $USB_MESH_HOME or ~/.usb-mesh)
  --workspace ws_...      workspace id (default: the current workspace)
  --json                  machine-readable output

Environment:
  USB_MESH_HOME           state root
  USB_MESH_OPERATOR_TOKEN operator token override (never logged)
  USB_MESH_EVIDENCE_ROOT  adapter evidence root (default <repo>/evidence)

Phase 6: signed usb-mesh-adapter/v1 manifests, capability negotiation and an
honest matrix. No row is supported without a complete evidence bundle; the
vendors installed on this host were not authenticated, so those rows are
degraded with reason evidence_pending. The CLI never needs a browser or the
network.

Phase 7.1/7.2: federation is off by default and needs a self-hosted usb-mesh-relay
(WSS/TLS 1.3). Pairing and revocation are local operator actions; the relay is
only transport. Event replication, receipts, durable cursors and E2E DIRECT
content are implemented in 7.2 (automatically active in federation up when a
local workspace store exists). Cross-node locks/tasks (7.3) use the operator-designated authority in authority.json
and any lock is labelled advisory unless a real resource adapter enforces its fence.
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
    "--state",
    "--channel",
    "--task",
    "--reply-to",
    "--limit",
    "--cursor",
    "--mode",
    "--lease-ms",
    "--reason",
    "--path",
    "--name",
    "--lock-id",
    "--box",
    "--title",
    "--description",
    "--priority",
    "--status",
    "--result",
    "--depends-on",
    "--assign",
    "--context",
    "--completed",
    "--remaining",
    "--files",
    "--decisions",
    "--issues",
    "--resources",
    "--next",
    "--council",
    "--decision",
    "--statement",
    "--vote",
    "--threshold",
    "--quorum",
    "--members",
    "--handoff",
    "--note",
    "--evidence",
    "--evidence-root",
    "--mesh-agent",
    "--key",
    "--publisher-key",
    "--not-before",
    "--expires-at",
    "--session-ttl-ms",
    "--heartbeat-ttl-ms",
    "--heartbeat-sweep-ms",
    "--queue-max",
    "--overflow",
    "--heartbeat-ms",
    "--session-check-ms",
    "--backoff-base-ms",
    "--backoff-max-ms",
    "--handler-delay-ms",
    "--exit-after-ms",
    "--log-file",
    "--subscribe",
    "--identity",
    "--daemon-url",
    "--relay",
    "--relay-key",
    "--peer",
    "--code",
    "--node",
    "--ttl-ms",
    "--wait-ms",
    "--reconnect-base-ms",
    "--reconnect-max-ms",
    "--freshness-max-age-ms",
    "--epoch",
    "--out",
    "--seq",
    "--resource",
    "--adapter",
    "--contract",
    "--identity",
    "--tls-ca",
    "--tls-cert",
    "--tls-key",
  ]);
  const multiFlags = new Set(["--alternative"]);
  const booleanFlags = new Set([
    "--json",
    "--ack",
    "--all",
    "--dry-run",
    "--sent",
    "--reassign",
    "--allow-degraded",
    "--confirm",
  ]);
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
    } else if (multiFlags.has(arg)) {
      const value = argv[index + 1];
      if (value === undefined) {
        throw new Error(`${arg} needs a value`);
      }
      const key = arg.slice(2);
      const existing = parsed.flags[key];
      parsed.flags[key] = Array.isArray(existing) ? [...existing, value] : [value];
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
  for (const flag of ["session-ttl-ms", "heartbeat-ttl-ms", "heartbeat-sweep-ms"]) {
    if (flags[flag] !== undefined && !/^\d+$/.test(flags[flag])) fail(`--${flag} must be a number`);
  }
  const daemon = await runtime.startDaemon({
    stateRoot: flags.root,
    workspaceId: flags.workspace,
    port: flags.port === undefined ? 0 : Number(flags.port),
    ...(flags["session-ttl-ms"] !== undefined ? { sessionTtlMs: Number(flags["session-ttl-ms"]) } : {}),
    ...(flags["heartbeat-ttl-ms"] !== undefined ? { heartbeatTtlMs: Number(flags["heartbeat-ttl-ms"]) } : {}),
    ...(flags["heartbeat-sweep-ms"] !== undefined ? { heartbeatSweepMs: Number(flags["heartbeat-sweep-ms"]) } : {}),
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

async function withConnection(flags, fn) {
  const { runtime, client } = await loadRuntime();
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
    return await fn({ connection, runtime, client, stateRoot, stateDir });
  } finally {
    if (connection) await connection.close().catch(() => undefined);
  }
}

const PRESENCE_STATES = new Set([
  "ONLINE",
  "IDLE",
  "WORKING",
  "WAITING",
  "BLOCKED",
  "DISCONNECTED",
  "ERROR",
  "STOPPED",
]);

/**
 * One-shot presence refresh. Family D has no background process, so presence is
 * only as fresh as the last command: this verb exists so a shell/CI agent can
 * publish a lease explicitly instead of pretending the CLI is always online.
 */
async function commandHeartbeat(flags) {
  const state = flags.state ?? "ONLINE";
  if (!PRESENCE_STATES.has(state)) {
    fail(`--state must be one of ${[...PRESENCE_STATES].join("|")}`);
  }
  await withConnection(flags, async ({ connection }) => {
    const beat = await connection.heartbeat(state);
    if (flags.json) {
      print(beat, true);
      return;
    }
    process.stdout.write(`heartbeat ${beat.state} lease=${beat.lease_expires_at} ttl=${beat.ttl_s}s\n`);
  });
}

function leaseMsFromFlags(flags) {
  if (flags["lease-ms"] === undefined) return undefined;
  const value = Number(flags["lease-ms"]);
  if (!Number.isInteger(value) || value <= 0) fail("--lease-ms must be a positive integer");
  return value;
}

function conflictHolderNames(error) {
  const holders = error?.body?.holders;
  if (!Array.isArray(holders)) return "";
  const names = holders
    .map((holder) => (holder && typeof holder.agent_id === "string" ? holder.agent_id : ""))
    .filter((name) => name.length > 0);
  return names.join(", ");
}

async function commandLock(flags) {
  const resourceId = flags.rest[0];
  if (!resourceId) fail("lock needs a resource id, e.g. file:src/auth.ts or port:3000");
  // Close the socket before exiting: calling process.exit() from inside the
  // connection callback can abort Node while libuv still owns the WS handle
  // (observed on Windows). The conflict is reported after the release instead.
  const conflictHolder = await withConnection(flags, async ({ connection }) => {
    try {
      const grant = await connection.lock(resourceId, {
        mode: flags.mode ?? "SHARED",
        leaseMs: leaseMsFromFlags(flags),
        reason: flags.reason,
      });
      if (flags.json) {
        print(grant, true);
        return null;
      }
      process.stdout.write(
        `locked ${grant.lock.resource_id} (${grant.lock.lock_mode}) fence=${grant.lock.fence} expires=${grant.lock.expires_at}\n`,
      );
      return null;
    } catch (error) {
      const holder = conflictHolderNames(error);
      if (holder.length > 0) return holder;
      throw error;
    }
  });
  if (conflictHolder !== null) {
    process.stderr.write(`usb mesh: ${resourceId} is held by ${conflictHolder}\n`);
    process.exitCode = 1;
  }
}

async function commandUnlock(flags) {
  if (!flags.rest[0]) fail("unlock needs a resource id");
  await withConnection(flags, async ({ connection }) => {
    const lock = await connection.unlock(flags.rest[0], {
      lockId: flags["lock-id"],
      reason: flags.reason,
    });
    if (flags.json) {
      print(lock, true);
      return;
    }
    process.stdout.write(`released ${lock.resource_id} (${lock.lock_id})\n`);
  });
}

async function commandRenew(flags) {
  if (!flags.rest[0]) fail("renew needs a resource id");
  await withConnection(flags, async ({ connection }) => {
    const lock = await connection.renew(flags.rest[0], {
      lockId: flags["lock-id"],
      leaseMs: leaseMsFromFlags(flags),
    });
    if (flags.json) {
      print(lock, true);
      return;
    }
    process.stdout.write(
      `renewed ${lock.resource_id} fence=${lock.fence} expires=${lock.expires_at}\n`,
    );
  });
}

async function commandResources(flags) {
  await withConnection(flags, async ({ connection }) => {
    const list = await connection.resources();
    if (flags.json) {
      print(list, true);
      return;
    }
    if (list.resources.length === 0) {
      process.stdout.write("no resources registered\n");
      return;
    }
    for (const resource of list.resources) {
      const holders = resource.locks
        .map((lock) => `${lock.owner_agent_id}[${lock.lock_mode} fence=${lock.fence}]`)
        .join(" ");
      process.stdout.write(`${resource.resource_id}  ${holders || "unlocked"}\n`);
    }
  });
}

async function commandConflicts(flags) {
  const { client } = await loadRuntime();
  try {
    const body = await client.operatorJson({
      stateRoot: flags.root,
      workspaceId: flags.workspace,
    }, "GET", "/mesh/v1/conflicts");
    if (flags.json) {
      print(body, true);
      return;
    }
    const conflicts = Array.isArray(body.conflicts) ? body.conflicts : [];
    if (conflicts.length === 0) {
      process.stdout.write("no conflicts recorded\n");
      return;
    }
    for (const conflict of conflicts) {
      const holders = (conflict.holders ?? []).map((holder) => holder.agent_id).join(",");
      process.stdout.write(
        `${conflict.conflict_id}  ${conflict.resource_id}  ${conflict.status}  requester=${conflict.requester_agent_id} holders=${holders}\n`,
      );
    }
  } catch (error) {
    fail(error.message, EXIT_OFFLINE);
  }
}

async function commandWorkspace(flags) {
  await withConnection(flags, async ({ connection }) => {
    const view = await connection.workspace();
    if (flags.json) {
      print(view, true);
      return;
    }
    if (!view.workspace) {
      process.stdout.write("this agent has no registered workspace\n");
      return;
    }
    process.stdout.write(`workspace: ${view.workspace.path}\n`);
    process.stdout.write(`shared:    ${view.shared_path}\n`);
    process.stdout.write(`created:   ${view.workspace.created_at}\n`);
    for (const entry of view.entries) {
      process.stdout.write(`  ${entry.kind === "directory" ? "d" : "-"} ${entry.relative_path}\n`);
    }
  });
}

async function commandTransfer(flags) {
  const action = flags.rest[0];
  if (action !== "send" && action !== "list") {
    fail("transfer needs a subcommand: send | list");
  }
  if (action === "send") {
    if (!flags.to) fail("transfer send needs --to <agent-id[,agent-id]>");
    if (!flags.path) fail("transfer send needs --path <relative-path>");
    await withConnection(flags, async ({ connection }) => {
      const recipients = flags.to.split(",").map((value) => value.trim()).filter(Boolean);
      const transfers = await connection.transferSend({
        recipients,
        path: flags.path,
        name: flags.name,
      });
      if (flags.json) {
        print({ transfers }, true);
        return;
      }
      for (const transfer of transfers) {
        process.stdout.write(
          `sent ${transfer.original_name} (${transfer.size} bytes, sha256 ${transfer.sha256}) to ${transfer.recipient_agent_id}\n`,
        );
        process.stdout.write(`  manifest ${transfer.transfer_id}  path ${transfer.relative_path}\n`);
      }
    });
    return;
  }
  await withConnection(flags, async ({ connection }) => {
    const box = flags.sent === true ? "sent" : flags.box === "sent" ? "sent" : "inbox";
    const list = await connection.transferList({ box });
    if (flags.json) {
      print(list, true);
      return;
    }
    if (list.transfers.length === 0) {
      process.stdout.write(`no ${box} transfers\n`);
      return;
    }
    for (const transfer of list.transfers) {
      process.stdout.write(
        `${transfer.transfer_id}  ${transfer.status}  ${transfer.original_name}  ${transfer.size}B  ${transfer.sha256.slice(0, 16)}…  from=${transfer.sender_agent_id}\n`,
      );
    }
  });
}

function splitList(value) {
  if (typeof value !== "string") return [];
  return value.split(",").map((item) => item.trim()).filter((item) => item.length > 0);
}

async function operatorRequest(flags, method, pathname, body) {
  const { client } = await loadRuntime();
  return client.operatorJson(
    { stateRoot: flags.root, workspaceId: flags.workspace },
    method,
    pathname,
    body,
  );
}

function printTask(task, json, label = "task") {
  if (json) {
    print(task, true);
    return;
  }
  process.stdout.write(
    `${task.task_id}  ${task.status}  assignee=${task.assigned_agent ?? "-"}  priority=${task.priority}  deps=${task.dependencies.join(",") || "-"}\n`,
  );
  process.stdout.write(`  ${task.title}${task.blocking_reason ? `  (blocked: ${task.blocking_reason})` : ""}\n`);
  if (task.result) process.stdout.write(`  result: ${task.result.summary}\n`);
  void label;
}

async function commandTask(flags) {
  const action = flags.rest[0];
  const taskId = flags.rest[1] ?? flags.task;
  if (action === undefined) fail("task needs a subcommand: create|list|show|assign|claim|status|handoff|accept|decline|cancel|depends");

  if (action === "create") {
    if (!flags.title) fail("task create needs --title");
    const body = await operatorRequest(flags, "POST", "/mesh/v1/tasks", {
      title: flags.title,
      description: flags.description,
      priority: flags.priority,
      task_id: flags.task,
      dependencies: splitList(flags["depends-on"]),
      resources: splitList(flags.resources),
      required_capabilities: splitList(flags.capabilities),
      assign_to: flags.assign,
    });
    printTask(body.task, flags.json);
    return;
  }

  if (action === "list") {
    await withConnection(flags, async ({ connection }) => {
      const tasks = await connection.listTasks({ status: flags.status });
      if (flags.json) {
        print({ tasks }, true);
        return;
      }
      if (tasks.length === 0) {
        process.stdout.write("no tasks\n");
        return;
      }
      for (const task of tasks) printTask(task, false);
    });
    return;
  }

  if (action === "show") {
    if (!taskId) fail("task show needs a task id");
    await withConnection(flags, async ({ connection }) => {
      const view = await connection.getTask(taskId);
      if (flags.json) {
        print(view, true);
        return;
      }
      printTask(view.task, false);
      if (view.handoff) {
        process.stdout.write(`  open handoff ${view.handoff.handoff_id} -> ${view.handoff.to_agent_id} (expires ${view.handoff.expires_at})\n`);
      }
    });
    return;
  }

  if (action === "assign") {
    if (!taskId) fail("task assign needs a task id");
    if (!flags.to) fail("task assign needs --to <agent-id>");
    const body = await operatorRequest(
      flags,
      "POST",
      `/mesh/v1/tasks/${encodeURIComponent(taskId)}/assign`,
      { agent_id: flags.to, reassign: flags.reassign === true },
    );
    printTask(body.task, flags.json);
    return;
  }

  if (action === "claim") {
    if (!taskId) fail("task claim needs a task id");
    await withConnection(flags, async ({ connection }) => {
      printTask(await connection.claimTask(taskId), flags.json);
    });
    return;
  }

  if (action === "status") {
    if (!taskId) fail("task status needs a task id");
    const status = flags.rest[2];
    if (!status) fail("task status needs a status (IN_PROGRESS|BLOCKED|REVIEW|COMPLETED|FAILED)");
    await withConnection(flags, async ({ connection }) => {
      const task = await connection.setTaskStatus(taskId, status, {
        result: flags.result,
        reason: flags.reason,
      });
      printTask(task, flags.json);
    });
    return;
  }

  if (action === "handoff") {
    if (!taskId) fail("task handoff needs a task id");
    if (!flags.to) fail("task handoff needs --to <agent-id>");
    const packet = {
      task_context: flags.context,
      completed_work: flags.completed,
      remaining_work: flags.remaining,
      modified_files: splitList(flags.files),
      relevant_decisions: splitList(flags.decisions),
      known_issues: splitList(flags.issues),
      required_resources: splitList(flags.resources),
      next_recommended_action: flags.next,
    };
    const missing = [
      ["--context", packet.task_context],
      ["--completed", packet.completed_work],
      ["--remaining", packet.remaining_work],
      ["--next", packet.next_recommended_action],
    ].filter(([, value]) => typeof value !== "string" || value.trim().length === 0).map(([flag]) => flag);
    if (missing.length > 0) {
      fail(`task handoff needs the eight-part packet; missing ${missing.join(", ")}`);
    }
    await withConnection(flags, async ({ connection }) => {
      const handoff = await connection.offerHandoff(taskId, flags.to, packet, flags.reason);
      if (flags.json) {
        print(handoff, true);
        return;
      }
      process.stdout.write(
        `offered ${taskId} to ${handoff.to_agent_id} (${handoff.handoff_id}) expires ${handoff.expires_at}\n`,
      );
    });
    return;
  }

  if (action === "accept" || action === "decline") {
    if (!taskId) fail(`task ${action} needs a task id`);
    await withConnection(flags, async ({ connection }) => {
      const result = action === "accept"
        ? await connection.acceptHandoff(taskId, flags.handoff)
        : await connection.declineHandoff(taskId, { handoffId: flags.handoff, reason: flags.reason });
      if (flags.json) {
        print(result, true);
        return;
      }
      process.stdout.write(
        `${result.handoff.phase.toLowerCase()} ${taskId}; assignee=${result.task.assigned_agent ?? "-"}\n`,
      );
    });
    return;
  }

  if (action === "cancel") {
    if (!taskId) fail("task cancel needs a task id");
    const body = await operatorRequest(
      flags,
      "POST",
      `/mesh/v1/tasks/${encodeURIComponent(taskId)}/cancel`,
      { reason: flags.reason },
    );
    printTask(body.task, flags.json);
    return;
  }

  if (action === "depends") {
    if (!taskId) fail("task depends needs a task id");
    if (!flags["depends-on"]) fail("task depends needs --depends-on <task-id>");
    const body = await operatorRequest(
      flags,
      "POST",
      `/mesh/v1/tasks/${encodeURIComponent(taskId)}/dependencies`,
      { depends_on_task_id: flags["depends-on"] },
    );
    printTask(body.task, flags.json);
    return;
  }

  fail(`unknown task subcommand ${action}`);
}

function decisionSummary(decision) {
  const acks = decision.acks.join(",") || "-";
  const objections = decision.objections.map((item) => item.agent_id).join(",") || "-";
  return `${decision.decision_id}@v${decision.version}  ${decision.status}  passed=${decision.passed}  acks=${acks}  objections=${objections}`;
}

async function commandDecision(flags) {
  const action = flags.rest[0];
  const decisionId = flags.rest[1] ?? flags.decision;
  if (action === undefined) fail("decision needs a subcommand: propose|vote|object|list|show|supersede");

  if (action === "propose") {
    if (!flags.title) fail("decision propose needs --title");
    if (!flags.statement) fail("decision propose needs --statement");
    const alternatives = Array.isArray(flags.alternative)
      ? flags.alternative
      : flags.alternative
        ? [flags.alternative]
        : [];
    if (alternatives.length === 0) fail("decision propose needs at least one --alternative DESCRIPTION");
    await withConnection(flags, async ({ connection }) => {
      const decision = await connection.proposeDecision({
        title: flags.title,
        statement: flags.statement,
        alternatives: alternatives.map((description, index) => ({
          option_id: `option_${index + 1}`,
          description,
        })),
        councilId: flags.council,
        owner: flags.owner,
        taskId: flags.task,
      });
      if (flags.json) {
        print(decision, true);
        return;
      }
      process.stdout.write(`${decisionSummary(decision)}\n`);
    });
    return;
  }

  if (action === "list") {
    await withConnection(flags, async ({ connection }) => {
      const decisions = await connection.listDecisions();
      if (flags.json) {
        print({ decisions }, true);
        return;
      }
      if (decisions.length === 0) {
        process.stdout.write("no decisions\n");
        return;
      }
      for (const decision of decisions) process.stdout.write(`${decisionSummary(decision)}\n`);
    });
    return;
  }

  if (action === "show") {
    if (!decisionId) fail("decision show needs a decision id");
    await withConnection(flags, async ({ connection }) => {
      const view = await connection.getDecision(decisionId);
      if (flags.json) {
        print(view, true);
        return;
      }
      for (const version of view.history) {
        process.stdout.write(`${decisionSummary(version)}\n  ${version.title}: ${version.statement}\n`);
        for (const opinion of version.minority_opinions) {
          process.stdout.write(`  minority ${opinion.agent_id}: ${opinion.statement}\n`);
        }
      }
    });
    return;
  }

  if (action === "vote" || action === "object") {
    if (!decisionId) fail(`decision ${action} needs a decision id`);
    const vote = action === "object" ? "OBJECT" : (flags.vote ?? "ACKNOWLEDGE");
    await withConnection(flags, async ({ connection }) => {
      const decision = await connection.voteDecision(decisionId, vote, {
        statement: flags.statement,
      });
      if (flags.json) {
        print(decision, true);
        return;
      }
      process.stdout.write(`${decisionSummary(decision)}\n`);
    });
    return;
  }

  if (action === "supersede") {
    if (!decisionId) fail("decision supersede needs a decision id");
    if (!flags.statement) fail("decision supersede needs --statement");
    await withConnection(flags, async ({ connection }) => {
      const decision = await connection.supersedeDecision(decisionId, {
        statement: flags.statement,
        title: flags.title,
        note: flags.note,
      });
      if (flags.json) {
        print(decision, true);
        return;
      }
      process.stdout.write(`${decisionSummary(decision)}\n`);
    });
    return;
  }

  fail(`unknown decision subcommand ${action}`);
}

async function commandCouncil(flags) {
  const action = flags.rest[0];
  const councilId = flags.rest[1] ?? flags.council;
  if (action === undefined) fail("council needs a subcommand: create|list|show|join|leave");

  if (action === "create") {
    if (!flags.name) fail("council create needs --name");
    const members = splitList(flags.members);
    if (members.length === 0) fail("council create needs --members a,b[,c]");
    const body = await operatorRequest(flags, "POST", "/mesh/v1/councils", {
      name: flags.name,
      members,
      threshold: flags.threshold,
      quorum: flags.quorum === undefined ? undefined : Number(flags.quorum),
    });
    if (flags.json) {
      print(body.council, true);
      return;
    }
    process.stdout.write(
      `${body.council.council_id}  ${body.council.name}  members=${body.council.members.length}  threshold=${body.council.threshold}  quorum=${body.council.quorum}\n`,
    );
    return;
  }

  if (action === "list") {
    await withConnection(flags, async ({ connection }) => {
      const councils = await connection.listCouncils();
      if (flags.json) {
        print({ councils }, true);
        return;
      }
      if (councils.length === 0) {
        process.stdout.write("no councils\n");
        return;
      }
      for (const council of councils) {
        process.stdout.write(
          `${council.council_id}  ${council.name}  members=${council.members.length}  threshold=${council.threshold}\n`,
        );
      }
    });
    return;
  }

  if (action === "show") {
    if (!councilId) fail("council show needs a council id");
    await withConnection(flags, async ({ connection }) => {
      const council = await connection.getCouncil(councilId);
      if (flags.json) {
        print(council, true);
        return;
      }
      process.stdout.write(
        `${council.council_id}  ${council.name}  threshold=${council.threshold}  quorum=${council.quorum}\n`,
      );
      for (const member of council.members) process.stdout.write(`  ${member}\n`);
    });
    return;
  }

  if (action === "join" || action === "leave") {
    if (!councilId) fail(`council ${action} needs a council id`);
    if (!flags.to) fail(`council ${action} needs --to <agent-id>`);
    const body = await operatorRequest(
      flags,
      "POST",
      `/mesh/v1/councils/${encodeURIComponent(councilId)}/${action}`,
      { agent_id: flags.to },
    );
    if (flags.json) {
      print(body.council, true);
      return;
    }
    process.stdout.write(
      `${body.council.council_id}  members=${body.council.members.join(",")}\n`,
    );
    return;
  }

  fail(`unknown council subcommand ${action}`);
}

function repoRoot() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.join(here, "..", "..", "..");
}

function resolveEvidenceRoot(flags) {
  const fromEnv = process.env.USB_MESH_EVIDENCE_ROOT;
  return path.resolve(
    flags["evidence-root"] ?? (fromEnv && fromEnv.length > 0 ? fromEnv : path.join(repoRoot(), "evidence")),
  );
}

function parsePublisherKeys(value) {
  if (!value) return undefined;
  const index = value.indexOf("=");
  if (index <= 0) fail("--publisher-key must be <key-id>=<base64url-public-key>");
  return new Map([[value.slice(0, index), value.slice(index + 1)]]);
}

function adapterSummary(row) {
  const counts = { supported: 0, degraded: 0, unsupported: 0 };
  const capabilities = {};
  for (const capability of Object.values(row.capabilities)) {
    counts[capability.state] += 1;
    capabilities[capability.capability] = {
      state: capability.state,
      reason: capability.reason,
      evidence: capability.evidence,
      verification: capability.verification,
    };
  }
  return {
    adapter_id: row.adapter_id,
    display_name: row.display_name,
    family: row.family,
    supported_agents: row.supported_agents,
    integration_surface: row.integration_surface,
    trust_ceiling: row.trust_ceiling,
    verification_status: row.verification_status,
    evidence_pending: row.evidence_pending,
    counts,
    capabilities,
  };
}

function printAdapterRow(row) {
  const counts = { supported: 0, degraded: 0, unsupported: 0 };
  for (const capability of Object.values(row.capabilities)) counts[capability.state] += 1;
  process.stdout.write(
    `${row.adapter_id}  family=${row.family}  supported=${counts.supported} degraded=${counts.degraded} unsupported=${counts.unsupported}\n`,
  );
  process.stdout.write(`  ${row.display_name} — ${row.integration_surface}\n`);
  process.stdout.write(`  verification: ${row.verification_status}\n`);
  for (const capability of Object.values(row.capabilities)) {
    process.stdout.write(
      `  ${capability.state.padEnd(11)} ${capability.capability}${capability.reason ? ` — ${capability.reason}` : ""}${capability.evidence ? ` [evidence: ${capability.evidence}]` : ""}\n`,
    );
  }
  if (row.evidence_pending) process.stdout.write(`  evidence: ${row.evidence_pending}\n`);
}

function printVerification(verification) {
  process.stdout.write(`adapter: ${verification.adapter_id}\n`);
  process.stdout.write(`bundle:  ${verification.evidence_dir}\n`);
  process.stdout.write(`state:   ${verification.state}\n`);
  process.stdout.write(`reason:  ${verification.reason}\n`);
  if (verification.checks.length > 0) {
    process.stdout.write("checks:\n");
    for (const check of verification.checks) process.stdout.write(`  ok      ${check}\n`);
  }
  if (verification.missing.length > 0) {
    process.stdout.write("missing / invalid:\n");
    for (const item of verification.missing) process.stdout.write(`  failed  ${item}\n`);
  }
}

async function commandAdapters(flags) {
  const action = flags.rest[0];
  if (action === undefined) {
    fail("adapters needs a subcommand: list | show | verify | bind | record");
  }
  const { runtime } = await loadRuntime();
  const evidenceRoot = resolveEvidenceRoot(flags);

  if (action === "list") {
    // Optional publisher pin: without it a `supported` cell is downgraded to
    // `degraded: publisher_not_trusted`, which is the honest default.
    const resolution = runtime.resolveMatrix({
      evidenceRoot,
      trustedPublishers: parsePublisherKeys(flags["publisher-key"]),
    });
    if (flags.json) {
      print({
        schema: "usb-mesh-adapters/v1",
        evidence_root: evidenceRoot,
        adapter_count: resolution.rows.length,
        unbacked_supported_claims: resolution.violations,
        adapters: resolution.rows.map(adapterSummary),
      }, true);
      return;
    }
    for (const row of resolution.rows) {
      const counts = { supported: 0, degraded: 0, unsupported: 0 };
      for (const capability of Object.values(row.capabilities)) counts[capability.state] += 1;
      process.stdout.write(
        `${row.adapter_id.padEnd(16)} ${row.family}  sup=${counts.supported} deg=${counts.degraded} unsup=${counts.unsupported}  ${row.verification_status}\n`,
      );
    }
    process.stdout.write(`\nevidence root: ${evidenceRoot}\n`);
    if (resolution.violations.length > 0) {
      process.stdout.write(`WARNING: ${resolution.violations.length} unbacked supported claim(s)\n`);
    }
    return;
  }

  if (action === "show") {
    const adapterId = flags.rest[1] ?? flags.agent;
    if (!adapterId) fail("adapters show needs an adapter id (e.g. claude-code)");
    const row = runtime.adapterRow(adapterId);
    if (!row) fail(`unknown adapter '${adapterId}' (known: ${runtime.adapterIds().join(", ")})`);
    const dirs = runtime.evidenceDirsFor(adapterId, evidenceRoot);
    if (flags.json) {
      print({
        schema: "usb-mesh-adapters/v1",
        evidence_root: evidenceRoot,
        evidence_dirs: dirs,
        adapter: adapterSummary(row),
      }, true);
      return;
    }
    process.stdout.write(`evidence root: ${evidenceRoot}\n`);
    process.stdout.write(`evidence dirs: ${dirs.length === 0 ? "(none)" : dirs.join(", ")}\n`);
    printAdapterRow(row);
    return;
  }

  if (action === "verify") {
    const adapterId = flags.rest[1] ?? flags.agent;
    if (!adapterId) fail("adapters verify needs an adapter id");
    if (!runtime.adapterRow(adapterId)) {
      fail(`unknown adapter '${adapterId}' (known: ${runtime.adapterIds().join(", ")})`);
    }
    const dirs = runtime.evidenceDirsFor(adapterId, evidenceRoot);
    const evidenceDir = flags.evidence
      ? path.resolve(flags.evidence)
      : dirs[0] ?? path.join(evidenceRoot, adapterId, "(missing)");
    const verification = runtime.verifyEvidence(adapterId, evidenceDir, {
      trustedPublishers: parsePublisherKeys(flags["publisher-key"]),
    });
    if (flags.json) {
      print({ schema: "usb-mesh-adapter-verify/v1", ...verification }, true);
    } else {
      printVerification(verification);
    }
    if (verification.state === "supported") return;
    if (flags["allow-degraded"] === true) {
      if (!flags.json) process.stdout.write("not supported; accepted because --allow-degraded was given\n");
      return;
    }
    fail(
      `evidence is ${verification.state} (${verification.reason}); pass --allow-degraded to accept it`,
      EXIT_USAGE,
    );
  }

  if (action === "bind") {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const { runMeshBind, BindRefusal } = await import(
      pathToFileURL(path.join(here, "mesh-bind.mjs")).href
    );
    let result;
    try {
      result = runMeshBind({
        agent: flags.agent ?? "claude-code",
        project: flags.project ?? process.cwd(),
        server: flags.server ?? "usb-mesh",
        meshAgent: flags["mesh-agent"],
        dryRun: flags["dry-run"] === true,
      });
    } catch (error) {
      if (error instanceof BindRefusal) fail(error.message, error.exitCode);
      throw error;
    }
    if (flags.json) {
      print({ schema: "usb-mesh-adapter-binding/v1", ...result }, true);
      return;
    }
    process.stdout.write(
      result.changed
        ? `${result.dry_run ? "would bind" : "bound"} '${result.server}' for ${result.agent} in ${result.project}\n`
        : `'${result.server}' is already bound for ${result.agent} (nothing written)\n`,
    );
    process.stdout.write(`  config    ${result.config}\n`);
    process.stdout.write(`  entry     usb mesh mcp --agent ${result.mesh_agent}\n`);
    process.stdout.write(`  family    ${runtime.adapterRow(result.agent)?.family ?? "A"} (config-bound MCP)\n`);
    process.stdout.write("  grants    no filesystem, network, execution or remediation authority\n");
    return;
  }

  if (action === "record") {
    if (!flags.agent) fail("adapters record needs --agent <adapter-id>");
    if (!flags.evidence) fail("adapters record needs --evidence DIR");
    let signer;
    if (flags.key) {
      const keyFile = path.resolve(flags.key);
      let raw;
      try {
        raw = JSON.parse(fs.readFileSync(keyFile, "utf8"));
      } catch (error) {
        fail(`cannot read signing identity ${keyFile}: ${error.message}`);
      }
      if (raw.schema !== "usb-mesh-identity/v1") {
        fail(`signing identity ${keyFile} is not usb-mesh-identity/v1`);
      }
      const identity = runtime.identityFromFile(raw);
      signer = { key_id: identity.key_id, privateKey: identity.privateKey };
    }
    const result = runtime.recordEvidenceBundle({
      adapterId: flags.agent,
      evidenceDir: path.resolve(flags.evidence),
      signer,
      notBefore: flags["not-before"],
      expiresAt: flags["expires-at"],
    });
    if (!result.ok) fail(`record refused: ${result.reason}`, EXIT_USAGE);
    const value = result.value;
    const output = {
      schema: "usb-mesh-adapter-record/v1",
      adapter_id: value.adapter_id,
      manifest_path: value.manifest_path,
      checksums_path: value.checksums_path,
      manifest_hash: value.manifest_hash,
      integrity_hash: value.integrity_hash,
      verification: value.verification,
      files: value.files,
      note: value.verification === "UNVERIFIED"
        ? "unsigned local manifest: never treated as supported; sign with --key for a VERIFIED manifest"
        : "signed manifest written",
    };
    if (flags.json) {
      print(output, true);
      return;
    }
    process.stdout.write(`recorded ${value.adapter_id} evidence in ${path.dirname(value.manifest_path)}\n`);
    process.stdout.write(`  manifest  ${value.manifest_path}\n`);
    process.stdout.write(`  checksums ${value.checksums_path}\n`);
    process.stdout.write(`  hash      ${value.manifest_hash}\n`);
    process.stdout.write(`  state     ${value.verification}\n`);
    process.stdout.write(`  ${output.note}\n`);
    return;
  }

  fail(`unknown adapters subcommand ${action}`);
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

/* ------------------------------------------------------------------ */
/* Phase 7.1 — federation (off by default)                             */
/* ------------------------------------------------------------------ */

function federationStateRoot(runtime, flags) {
  return path.resolve(flags.root ?? runtime.defaultStateRoot());
}

function federationTls(flags) {
  const tls = {};
  if (flags["tls-ca"]) tls.ca = fs.readFileSync(path.resolve(flags["tls-ca"]));
  if (flags["tls-cert"]) tls.cert = fs.readFileSync(path.resolve(flags["tls-cert"]));
  if (flags["tls-key"]) tls.key = fs.readFileSync(path.resolve(flags["tls-key"]));
  return Object.keys(tls).length > 0 ? tls : undefined;
}

function federationNumber(value, name) {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) fail(`${name} must be a non-negative number`);
  return Math.floor(parsed);
}

function openFederationNode(runtime, flags) {
  return runtime.FederationNode.open({
    stateRoot: federationStateRoot(runtime, flags),
    relayUrl: flags.relay ?? undefined,
    expectedRelayId: flags["relay-key"] ?? undefined,
    workspaceId: flags.workspace ?? undefined,
    tls: federationTls(flags),
    freshnessMaxAgeMs: federationNumber(flags["freshness-max-age-ms"], "--freshness-max-age-ms"),
  });
}

function relayPinFromFlags(flags) {
  const pin = flags["relay-key"];
  if (pin !== undefined && !/^usb-mesh-relay:[A-Z2-7]{52}$/.test(pin)) {
    fail("--relay-key must be the relay id usb-mesh-relay:<base32> printed by usb-mesh-relay");
  }
  const relay = flags.relay;
  if (relay !== undefined && !/^wss:\/\/[^\s]+$/.test(relay)) {
    fail("--relay must be a wss:// URL; plaintext federation transports are refused");
  }
  return { relay, pin };
}

async function commandFederation(flags) {
  const action = (flags.rest[0] ?? "").toLowerCase();
  const { runtime } = await loadRuntime();
  const stateRoot = federationStateRoot(runtime, flags);

  if (action === "init") {
    const { relay, pin } = relayPinFromFlags(flags);
    if (flags.workspace !== undefined && !/^ws_[0-9A-HJKMNP-TV-Z]{26}$/.test(flags.workspace)) {
      fail("--workspace must be a ws_<ULID> id");
    }
    const key = runtime.loadOrCreateNodeIdentity(stateRoot);
    const operator = runtime.loadOrCreateOperatorIdentity(stateRoot);
    const store = new runtime.FederationStateStore(stateRoot, key.identity.node_id);
    let state = store.load();
    let created = false;
    let updated = false;
    const relayUrl = relay ?? state?.relay_url ?? null;
    const relayKey = pin ?? state?.relay_fingerprint ?? null;
    if (!state) {
      state = runtime.createInitialFederationState({
        nodeId: key.identity.node_id,
        workspaceId: flags.workspace ?? null,
        relayUrl,
        relayFingerprint: relayKey,
      });
      store.save(state);
      created = true;
    } else if (relayUrl !== state.relay_url || relayKey !== state.relay_fingerprint
      || (flags.workspace && flags.workspace !== state.workspace_id)) {
      const result = store.update((current) => {
        current.relay_url = relayUrl;
        current.relay_fingerprint = relayKey;
        if (flags.workspace) current.workspace_id = flags.workspace;
      });
      state = result.state;
      updated = true;
    }
    // Pin the operator public half for the workspace (public key only).
    if (state.workspace_id && operator.identity) {
      const pinned = store.update((current) => runtime.pinOperatorKey(current, {
        operator_id: operator.identity.operator_id,
        public_key: operator.identity.public_key,
        workspace_id: current.workspace_id,
        source_node_id: key.identity.node_id,
        pinned_at: new Date().toISOString(),
      }));
      state = pinned.state;
    }
    const body = {
      initialized: true,
      created,
      updated,
      node_id: key.identity.node_id,
      fingerprint: key.identity.fingerprint,
      key_file: key.file,
      operator_id: operator.identity.operator_id,
      operator_key_file: operator.file,
      operator_key_created: operator.created,
      state_dir: stateRoot,
      state_file: store.file,
      workspace_id: state.workspace_id,
      relay_url: state.relay_url,
      relay_fingerprint: state.relay_fingerprint,
      state: state.state,
      key_created: key.created,
    };
    if (flags.json) {
      print(body, true);
      return;
    }
    process.stdout.write(`federation node ${body.node_id}\n`);
    process.stdout.write(`  key      ${body.key_file} (owner-only, never uploaded)\n`);
    process.stdout.write(`  operator ${body.operator_id}\n`);
    process.stdout.write(`  op key   ${body.operator_key_file} (owner-only, signs revoke/distrust)\n`);
    process.stdout.write(`  state    ${body.state}\n`);
    process.stdout.write(`  relay    ${body.relay_url ?? "unconfigured"}\n`);
    process.stdout.write(`  pin      ${body.relay_fingerprint ?? "unconfigured (connections refused until pinned)"}\n`);
    if (body.relay_fingerprint) {
      process.stdout.write("  next     usb mesh federation pair --workspace ws_... --peer usb-mesh-node:...\n");
    }
    return;
  }

  if (action === "operator-init") {
    if (flags.workspace !== undefined && !/^ws_[0-9A-HJKMNP-TV-Z]{26}$/.test(flags.workspace)) {
      fail("--workspace must be a ws_<ULID> id");
    }
    const operator = runtime.loadOrCreateOperatorIdentity(stateRoot);
    const store = new runtime.FederationStateStore(stateRoot);
    const state = store.load();
    let pinned = false;
    if (state) {
      const workspaceId = flags.workspace ?? state.workspace_id;
      if (workspaceId) {
        const result = store.update((current) => {
          if (flags.workspace) current.workspace_id = flags.workspace;
          return runtime.pinOperatorKey(current, {
            operator_id: operator.identity.operator_id,
            public_key: operator.identity.public_key,
            workspace_id: workspaceId,
            source_node_id: current.node_id,
            pinned_at: new Date().toISOString(),
          });
        });
        pinned = result.value === true;
      }
    }
    const body = {
      operator_id: operator.identity.operator_id,
      fingerprint: operator.identity.fingerprint,
      key_file: operator.file,
      created: operator.created,
      pinned,
    };
    if (flags.json) {
      print(body, true);
      return;
    }
    process.stdout.write(`federation operator ${body.operator_id}\n`);
    process.stdout.write(`  key      ${body.key_file} (owner-only, never uploaded)\n`);
    process.stdout.write("  note     the operator key is distinct from the node key and signs revoke/distrust\n");
    return;
  }

  if (action === "rotate-node") {
    const identity = runtime.loadNodeIdentity(stateRoot);
    if (!identity) fail("federation is not initialized; run federation init");
    const operator = runtime.loadOperatorIdentity(stateRoot);
    if (!operator) fail("no operator key: run federation operator-init");
    const store = new runtime.FederationStateStore(stateRoot, identity.node_id);
    const state = store.require();
    if (!state.workspace_id) fail("rotation needs a workspace: run federation init with --workspace");
    if (!runtime.isOperatorPinned(state, operator.public_key, state.workspace_id)) {
      fail("the local operator key is not pinned for this workspace");
    }
    const rawAuthority = runtime.readCoordinationAuthorityConfig(stateRoot);
    if (rawAuthority && typeof rawAuthority === "object" && rawAuthority.authority_node_id === identity.node_id) {
      fail("this node is the designated coordination authority; use `federation authority rotate` for the operator-signed epoch transition");
    }
    if (identity.key_generation >= runtime.FEDERATION_NODE_KEY_ROTATION_MAX_CHAIN) {
      fail("rotation chain length limit reached");
    }
    const running = runtime.readFederationRuntime(stateRoot);
    if (running) {
      let alive = false;
      try {
        process.kill(running.pid, 0);
        alive = true;
      } catch {
        alive = false;
      }
      if (alive) fail("stop the federation daemon before rotating: federation up reloads node.key only at startup");
    }
    const now = Date.now();
    const newKey = runtime.generateNodeIdentity();
    const rotated = runtime.createRotatedNodeIdentity({
      current: identity,
      newKey,
      operator,
      workspaceId: state.workspace_id,
      now,
      notBefore: now,
      notAfter: now + runtime.FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS,
      reason: flags.reason ?? "operator-approved rotation",
    });
    const file = runtime.writeNodeIdentity(stateRoot, rotated.identity);
    const body = {
      rotated: true,
      node_id: rotated.identity.node_id,
      key_generation: rotated.identity.key_generation,
      previous_key_id: identity.key_id,
      new_key_id: rotated.identity.key_id,
      record_hash: runtime.keyRotationRecordHash(rotated.record),
      chain_head_hash: runtime.keyRotationRecordHash(rotated.record),
      not_before: rotated.record.not_before,
      not_after: rotated.record.not_after,
      reason: rotated.record.reason,
      operator_id: operator.operator_id,
      key_file: file,
      note: "start federation up to present the new rotation chain; old key is accepted only until not_after",
    };
    if (flags.json) {
      print(body, true);
      return;
    }
    process.stdout.write(`federation node ${body.node_id} rotated signing key\n`);
    process.stdout.write(`  generation ${body.key_generation}\n`);
    process.stdout.write(`  old key    ${body.previous_key_id}\n`);
    process.stdout.write(`  new key    ${body.new_key_id}\n`);
    process.stdout.write(`  grace      until ${body.not_after}\n`);
    process.stdout.write(`  key file   ${body.key_file}\n`);
    process.stdout.write("  next       start `usb mesh federation up` so the relay and peers receive the chain\n");
    return;
  }

  if (action === "status") {
    const store = new runtime.FederationStateStore(stateRoot);
    const state = store.load();
    if (!state) {
      const body = {
        initialized: false,
        node_id: null,
        fingerprint: null,
        state: "UNINITIALIZED",
        workspace_id: null,
        relay_url: null,
        relay_fingerprint: null,
        relay_public_key_known: false,
        peers: [],
        pending_pairings: 0,
        revocation_generation: 0,
        revocation_high_water: 0,
        revocations: [],
        distrusts: [],
        operator_id: null,
        operator_key_file: null,
        operator_keys: [],
        revocation_freshness: {
          verified: false,
          code: null,
          generation: null,
          issued_at: null,
          digest: null,
        },
        last_refusal: null,
        key_file: null,
        state_dir: null,
        federation_enabled: false,
        runtime: null,
      };
      if (flags.json) print(body, true);
      else process.stdout.write("federation: not initialized (off by default; run usb mesh federation init)\n");
      return;
    }
    const node = openFederationNode(runtime, flags);
    const status = node.status();
    if (flags.json) {
      print(status, true);
      return;
    }
    process.stdout.write(`federation node ${status.node_id}\n`);
    process.stdout.write(`  state    ${status.state}\n`);
    process.stdout.write(`  operator ${status.operator_id ?? "none (run usb mesh federation operator-init)"}\n`);
    process.stdout.write(`  workspace ${status.workspace_id ?? "unbound"}\n`);
    process.stdout.write(`  relay    ${status.relay_url ?? "unconfigured"} ${status.relay_fingerprint ?? ""}\n`);
    process.stdout.write(`  revocations ${status.revocations.length} (generation ${status.revocation_generation}, high-water ${status.revocation_high_water})\n`);
    process.stdout.write(`  distrusts ${status.distrusts.length} (local-only; never broadcast)\n`);
    process.stdout.write(`  freshness ${status.revocation_freshness.verified ? "verified" : `FAIL-CLOSED (${status.revocation_freshness.code})`}\n`);
    for (const peer of status.peers) {
      process.stdout.write(`  peer     ${peer.node_id} ${peer.state} workspace=${peer.workspace_id}\n`);
    }
    for (const entry of status.distrusts) {
      process.stdout.write(`  distrusted ${entry.node_id} (${entry.reason})\n`);
    }
    if (status.last_refusal) {
      process.stdout.write(`  refused  ${status.last_refusal.code} (${status.last_refusal.message_type})\n`);
    }
    if (status.runtime) {
      process.stdout.write(`  daemon   pid ${status.runtime.pid} ${status.runtime.connected ? "connected" : "disconnected"}\n`);
    }
    return;
  }

  if (action === "pair") {
    if (!flags.workspace) fail("federation pair needs --workspace ws_...");
    if (!flags.peer) fail("federation pair needs --peer usb-mesh-node:...");
    const node = openFederationNode(runtime, flags);
    const result = await node.pair({
      workspaceId: flags.workspace,
      peerNodeId: flags.peer,
      ttlMs: federationNumber(flags["ttl-ms"], "--ttl-ms"),
      waitMs: federationNumber(flags["wait-ms"], "--wait-ms"),
      onCode: (code) => {
        if (flags.json) {
          process.stdout.write(`${JSON.stringify({
            event: "pairing_code",
            code,
            workspace_id: flags.workspace,
            peer_node_id: flags.peer,
            expires_in_ms: runtime.FEDERATION_PAIRING_TTL_MS,
          })}\n`);
        } else {
          process.stdout.write(`pairing code ${code}\n`);
          process.stdout.write("  one-time, <=10 min, bound to this workspace and both node ids\n");
          process.stdout.write("  enter it on the peer: usb mesh federation approve --code <code>\n");
        }
      },
    });
    if (flags.json) {
      print(result, true);
      return;
    }
    process.stdout.write(`paired with ${result.peer_node_id}\n`);
    process.stdout.write(`  state   ${result.peer.state}\n`);
    process.stdout.write(`  workspace ${result.workspace_id}\n`);
    process.stdout.write("  membership only: no trust, resources or approvals were granted\n");
    return;
  }

  if (action === "approve") {
    if (!flags.code) fail("federation approve needs --code CODE");
    const node = openFederationNode(runtime, flags);
    const result = await node.approve({ code: flags.code });
    if (flags.json) {
      print(result, true);
      return;
    }
    process.stdout.write(`approved pairing with ${result.peer_node_id}\n`);
    process.stdout.write(`  state   ${result.peer.state}\n`);
    process.stdout.write(`  workspace ${result.workspace_id}\n`);
    return;
  }

  if (action === "distrust") {
    if (!flags.node) fail("federation distrust needs --node usb-mesh-node:...");
    const node = openFederationNode(runtime, flags);
    const result = node.distrust({ nodeId: flags.node, reason: flags.reason });
    if (flags.json) {
      print(result, true);
      return;
    }
    process.stdout.write(`distrusted ${result.distrusted_node_id} locally (operator ${result.operator_id})\n`);
    process.stdout.write("  local-only: nothing was broadcast; the peer's federation membership is unchanged\n");
    process.stdout.write("  this node now refuses to authorize or receive from that peer, across restarts\n");
    return;
  }

  if (action === "revoke") {
    if (!flags.node) fail("federation revoke needs --node usb-mesh-node:...");
    const node = openFederationNode(runtime, flags);
    const result = await node.revoke({ nodeId: flags.node, reason: flags.reason });
    if (flags.json) {
      print(result, true);
      return;
    }
    process.stdout.write(`revoked ${result.revoked_node_id} (generation ${result.generation}, operator ${result.operator_id})\n`);
    process.stdout.write(`  broadcast ${result.broadcast}${result.refusal_code ? ` (${result.refusal_code})` : ""}\n`);
    process.stdout.write("  federation-wide: the relay accepted it only after verifying the operator-signed scope\n");
    process.stdout.write("  a node key alone cannot revoke a peer; use `federation distrust` for a local-only refusal\n");
    return;
  }

  if (action === "unpair") {
    if (!flags.node) fail("federation unpair needs --node usb-mesh-node:...");
    const node = openFederationNode(runtime, flags);
    const result = await node.unpair({ nodeId: flags.node, reason: flags.reason });
    if (flags.json) {
      print(result, true);
      return;
    }
    process.stdout.write(`unpaired ${result.target_node_id}\n`);
    process.stdout.write(`  broadcast ${result.broadcast}\n`);
    return;
  }

  if (action === "health") {
    const node = openFederationNode(runtime, flags);
    const health = await node.health();
    if (flags.json) {
      print(health, true);
      return;
    }
    process.stdout.write(`relay ${health.status}${health.ok ? " (ok)" : ""} protocol=${health.protocol_version}\n`);
    process.stdout.write("  only liveness/readiness is exposed; no node ids, counts, keys or dependency versions\n");
    return;
  }

  if (action === "authority") {
    const sub = (flags.rest[1] ?? "status").toLowerCase();
    const node = openFederationNode(runtime, flags);
    const state = node.store.require();
    if (!state.workspace_id) fail("federation has no workspace yet; run federation init --workspace ws_...");
    if (sub === "set") {
      if (!flags.node) fail("federation authority set needs --node usb-mesh-node:...");
      if (!/^usb-mesh-node:[A-Z2-7]{52}$/.test(flags.node)) fail("--node must be usb-mesh-node:...");
      if (!node.operator) fail("authority designation needs an operator key; run federation operator-init");
      let authorityPublicKey;
      let authorityGenesisPublicKey;
      let authorityKeyGeneration;
      let authorityRotationChain;
      if (flags.node === node.identity.node_id) {
        authorityPublicKey = node.identity.public_key;
        if (node.identity.key_generation > 0 || node.identity.rotation_chain.length > 0) {
          authorityGenesisPublicKey = node.identity.genesis_public_key;
          authorityKeyGeneration = node.identity.key_generation;
          authorityRotationChain = node.identity.rotation_chain;
        }
      } else {
        const peer = node.store.require().peers.find((entry) => entry.node_id === flags.node);
        authorityPublicKey = node.peerPublicKey(flags.node);
        if (!authorityPublicKey) fail("--node must be this node or a currently paired peer");
        if ((peer?.key_generation ?? 0) > 0 || (peer?.rotation_chain?.length ?? 0) > 0) {
          if (!peer?.genesis_public_key || !peer.rotation_chain) {
            fail("paired authority rotation chain is incomplete");
          }
          authorityGenesisPublicKey = peer.genesis_public_key;
          authorityKeyGeneration = peer.key_generation ?? peer.rotation_chain.length;
          authorityRotationChain = peer.rotation_chain;
        }
      }
      const authorityE2e = flags.node === node.identity.node_id
        ? node.coordinationE2ePublicKey()
        : node.peerCoordinationE2ePublicKey(flags.node);
      if (!authorityE2e) {
        fail("the paired authority has no coordination E2E key; re-pair it before designating it");
      }
      const rawExisting = runtime.readCoordinationAuthorityConfig(stateRoot);
      const existing = rawExisting && typeof rawExisting === "object" ? rawExisting : null;
      const previousEpoch = existing && Number.isSafeInteger(existing.epoch) ? existing.epoch : 0;
      const previousGeneration = existing && Number.isSafeInteger(existing.generation) ? existing.generation : 0;
      const epoch = flags.epoch === undefined ? previousEpoch + 1 : Number(flags.epoch);
      if (!Number.isSafeInteger(epoch) || epoch < 1) fail("--epoch must be a positive integer");
      if (epoch <= previousEpoch) fail(`--epoch must be above the local designation epoch ${previousEpoch}`);
      const designation = runtime.createCoordinationAuthorityDesignation({
        operator: node.operator,
        workspaceId: state.workspace_id,
        authorityNodeId: flags.node,
        authorityPublicKey,
        authorityE2ePublicKey: authorityE2e.public_key,
        authorityE2eKeyId: authorityE2e.key_id,
        epoch,
        generation: previousGeneration + 1,
        now: Date.now(),
        ...(authorityRotationChain ? {
          authorityGenesisPublicKey,
          authorityKeyGeneration,
          authorityRotationChain,
        } : {}),
        ...(existing && typeof existing.authority_node_id === "string"
          && typeof existing.authority_public_key === "string" ? {
            previousEpoch,
            previousAuthorityNodeId: existing.authority_node_id,
            previousAuthorityPublicKey: existing.authority_public_key,
          } : {}),
      });
      const file = runtime.writeCoordinationAuthorityConfig(stateRoot, designation);
      const body = {
        configured: true,
        authority_node_id: flags.node,
        authority_public_key: authorityPublicKey,
        epoch,
        generation: previousGeneration + 1,
        operator_id: node.operator.operator_id,
        file,
        workspace_id: state.workspace_id,
        next: "copy authority.json to every node; each peer verifies the operator signature against pinned operator keys",
      };
      if (flags.json) {
        print(body, true);
        return;
      }
      process.stdout.write(`authority ${flags.node} (epoch ${epoch})\n`);
      process.stdout.write(`  file     ${file}\n`);
      process.stdout.write("  signed with the operator key; copy it to peers; the relay is never the authority\n");
      return;
    }
    if (sub === "rotate") {
      if (!node.operator) fail("authority rotation needs an operator key; run federation operator-init");
      const running = runtime.readFederationRuntime(stateRoot);
      if (running) {
        let alive = false;
        try {
          process.kill(running.pid, 0);
          alive = true;
        } catch {
          alive = false;
        }
        if (alive) fail("stop the authority federation daemon before rotating; authority restart is required");
      }
      const now = Date.now();
      let loaded;
      try {
        loaded = runtime.loadCoordinationDesignation(node, state.workspace_id, now);
      } catch (cause) {
        fail(cause instanceof Error ? cause.message : "authority designation does not verify");
      }
      if (!loaded || loaded.designation.authority_node_id !== node.identity.node_id) {
        fail("authority rotate must run on the designated authority node");
      }
      const current = loaded.designation;
      const ownE2e = node.coordinationE2ePublicKey(now);
      if (current.authority_e2e_public_key !== undefined
        && (current.authority_e2e_public_key !== ownE2e.public_key
          || current.authority_e2e_key_id !== ownE2e.key_id)) {
        fail("authority coordination E2E key does not match the active designation; re-pair/re-issue before rotating");
      }
      const paths = runtime.coordinationPaths(stateRoot);
      let ledger;
      try {
        ledger = JSON.parse(fs.readFileSync(paths.ledger, "utf8"));
      } catch {
        fail("authority ledger is missing or unreadable");
      }
      if (!ledger || ledger.schema !== runtime.FEDERATION_COORDINATION_LEDGER_SCHEMA
        || ledger.workspace_id !== state.workspace_id
        || ledger.authority_node_id !== node.identity.node_id) {
        fail("authority ledger does not belong to this workspace/authority");
      }
      if (ledger.authority_epoch > current.epoch) {
        fail("authority ledger epoch is ahead of the active designation");
      }
      if (ledger.authority_epoch !== current.epoch) {
        fail("authority ledger epoch does not match the active designation; start the authority on the active epoch first");
      }
      const operatorAuthorized = (publicKey) => node.operator.public_key === publicKey
        || runtime.isOperatorPinned(state, publicKey, state.workspace_id);
      const rawCheckpoint = runtime.readCoordinationCheckpointConfig(stateRoot);
      let previousCheckpoint = null;
      if (rawCheckpoint !== null) {
        const verified = runtime.verifyCoordinationCheckpoint(rawCheckpoint, {
          expectedWorkspaceId: state.workspace_id,
          expectedAuthorityNodeId: node.identity.node_id,
          expectedAuthorityPublicKey: current.authority_public_key,
          expectedAuthorityEpoch: current.epoch,
          expectedAuthorityGenesisPublicKey: current.authority_genesis_public_key,
          expectedAuthorityKeyGeneration: current.authority_key_generation,
          expectedAuthorityRotationChain: current.authority_rotation_chain,
          isOperatorAuthorized: operatorAuthorized,
        });
        if (!verified.ok || !verified.checkpoint) {
          fail(`existing authority checkpoint does not verify: ${verified.detail}`);
        }
        previousCheckpoint = verified.checkpoint;
      }
      const newKey = runtime.generateNodeIdentity();
      const rotated = runtime.createRotatedNodeIdentity({
        current: node.identity,
        newKey,
        operator: node.operator,
        workspaceId: state.workspace_id,
        now,
        notBefore: now,
        notAfter: now + runtime.FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS,
        reason: flags.reason ?? "operator-approved authority rotation",
      });
      const newEpoch = current.epoch + 1;
      const designation = runtime.createCoordinationAuthorityDesignation({
        operator: node.operator,
        workspaceId: state.workspace_id,
        authorityNodeId: node.identity.node_id,
        authorityPublicKey: rotated.identity.public_key,
        authorityE2ePublicKey: ownE2e.public_key,
        authorityE2eKeyId: ownE2e.key_id,
        epoch: newEpoch,
        generation: current.generation + 1,
        now,
        authorityGenesisPublicKey: rotated.identity.genesis_public_key,
        authorityKeyGeneration: rotated.identity.key_generation,
        authorityRotationChain: rotated.identity.rotation_chain,
        previousEpoch: current.epoch,
        previousAuthorityNodeId: node.identity.node_id,
        previousAuthorityPublicKey: current.authority_public_key,
      });
      const checkpointSeq = previousCheckpoint ? previousCheckpoint.checkpoint_seq + 1 : 1;
      const previousCheckpointHash = previousCheckpoint
        ? runtime.coordinationCheckpointHash(previousCheckpoint)
        : null;
      const checkpoint = runtime.createCoordinationCheckpointFromLedger({
        ledger,
        authorityPublicKey: rotated.identity.public_key,
        authorityEpoch: newEpoch,
        authorityGenesisPublicKey: rotated.identity.genesis_public_key,
        authorityKeyGeneration: rotated.identity.key_generation,
        authorityRotationChain: rotated.identity.rotation_chain,
        operator: node.operator,
        checkpointSeq,
        previousCheckpointHash,
        now,
      });
      const keyFile = runtime.writeNodeIdentity(stateRoot, rotated.identity);
      const designationFile = runtime.writeCoordinationAuthorityConfig(stateRoot, designation);
      const checkpointFile = runtime.writeCoordinationCheckpointConfig(stateRoot, checkpoint);
      const body = {
        rotated: true,
        authority_node_id: node.identity.node_id,
        authority_public_key: rotated.identity.public_key,
        authority_key_generation: rotated.identity.key_generation,
        previous_authority_public_key: current.authority_public_key,
        previous_epoch: current.epoch,
        epoch: newEpoch,
        generation: current.generation + 1,
        checkpoint_seq: checkpointSeq,
        checkpoint_hash: runtime.coordinationCheckpointHash(checkpoint),
        key_file: keyFile,
        designation_file: designationFile,
        checkpoint_file: checkpointFile,
        operator_id: node.operator.operator_id,
        next: "start the authority daemon, then copy authority.json and checkpoint.json to every client before use",
      };
      if (flags.json) {
        print(body, true);
        return;
      }
      process.stdout.write(`authority ${body.authority_node_id} rotated to epoch ${body.epoch}\n`);
      process.stdout.write(`  key       ${body.authority_public_key} (generation ${body.authority_key_generation})\n`);
      process.stdout.write(`  checkpoint ${body.checkpoint_seq} ${body.checkpoint_hash}\n`);
      process.stdout.write("  the old authority key is retired; distribute the new designation/checkpoint\n");
      process.stdout.write("  restart the authority daemon; clients must verify the new epoch/checkpoint\n");
      return;
    }
    if (sub === "status") {
      const raw = runtime.readCoordinationAuthorityConfig(stateRoot);
      let verified = null;
      let error = null;
      try {
        verified = raw === null ? null : runtime.loadCoordinationDesignation(node, state.workspace_id, Date.now());
      } catch (cause) {
        error = cause instanceof Error ? cause.message : "authority designation does not verify";
      }
      const body = {
        configured: raw !== null,
        verified: verified !== null,
        latched: runtime.readCoordinationAuthorityLatch(stateRoot) !== null,
        designation: verified?.designation ?? null,
        error,
        workspace_id: state.workspace_id,
      };
      if (flags.json) {
        print(body, true);
        return;
      }
      if (!body.configured) {
        process.stdout.write(`no coordination authority designation in this state root${body.latched ? " (latch present, local WRITE stays reserved)" : ""}\n`);
        return;
      }
      process.stdout.write(`authority ${body.designation?.authority_node_id ?? "(unverified)"} verified=${body.verified} latched=${body.latched}\n`);
      if (error) process.stdout.write(`  error ${error}\n`);
      return;
    }
    if (sub === "checkpoint") {
      if (!node.operator) fail("authority checkpoint needs an operator key; run federation operator-init");
      let loaded;
      try {
        loaded = runtime.loadCoordinationDesignation(node, state.workspace_id, Date.now());
      } catch (cause) {
        fail(cause instanceof Error ? cause.message : "authority designation does not verify");
      }
      if (!loaded || loaded.designation.authority_node_id !== node.identity.node_id) {
        fail("checkpoint must be exported on the designated authority node");
      }
      const paths = runtime.coordinationPaths(stateRoot);
      const ledger = fs.existsSync(paths.ledger)
        ? JSON.parse(fs.readFileSync(paths.ledger, "utf8"))
        : null;
      if (!ledger) fail("authority ledger does not exist yet; start the authority once before exporting a checkpoint");
      const operatorAuthorized = (publicKey) => node.operator.public_key === publicKey
        || state.operator_keys.some((entry) => entry.public_key === publicKey && entry.workspace_id === state.workspace_id);
      const rawCheckpoint = runtime.readCoordinationCheckpointConfig(stateRoot);
      let checkpointSeq = flags.seq === undefined ? 1 : Number(flags.seq);
      let previousCheckpointHash = null;
      if (rawCheckpoint !== null) {
        const verifiedCheckpoint = runtime.verifyCoordinationCheckpoint(rawCheckpoint, {
          expectedWorkspaceId: state.workspace_id,
          expectedAuthorityNodeId: node.identity.node_id,
          expectedAuthorityPublicKey: node.identity.public_key,
          expectedAuthorityEpoch: loaded.designation.epoch,
          expectedAuthorityGenesisPublicKey: loaded.designation.authority_genesis_public_key,
          expectedAuthorityKeyGeneration: loaded.designation.authority_key_generation,
          expectedAuthorityRotationChain: loaded.designation.authority_rotation_chain,
          isOperatorAuthorized: operatorAuthorized,
        });
        if (!verifiedCheckpoint.ok || !verifiedCheckpoint.checkpoint) {
          fail(`existing checkpoint does not verify: ${verifiedCheckpoint.detail}`);
        }
        const existingCheckpoint = verifiedCheckpoint.checkpoint;
        const nextSeq = existingCheckpoint.checkpoint_seq + 1;
        if (flags.seq !== undefined && checkpointSeq !== nextSeq) {
          fail(`--seq must be the next checkpoint sequence ${nextSeq} to preserve chain continuity`);
        }
        checkpointSeq = nextSeq;
        previousCheckpointHash = runtime.coordinationCheckpointHash(existingCheckpoint);
      }
      if (!Number.isSafeInteger(checkpointSeq) || checkpointSeq < 1) fail("--seq must be a positive integer");
      const checkpoint = runtime.createCoordinationCheckpointFromLedger({
        ledger,
        authorityPublicKey: node.identity.public_key,
        ...((node.identity.key_generation > 0 || node.identity.rotation_chain.length > 0) ? {
          authorityGenesisPublicKey: node.identity.genesis_public_key,
          authorityKeyGeneration: node.identity.key_generation,
          authorityRotationChain: node.identity.rotation_chain,
        } : {}),
        operator: node.operator,
        checkpointSeq,
        previousCheckpointHash,
        now: Date.now(),
      });
      // Always advance the local chain head; --out additionally copies the
      // signed checkpoint to the requested file. Otherwise repeated exports
      // using --out would reuse checkpoint_seq=1 with a different hash.
      const chainHeadFile = runtime.writeCoordinationCheckpointConfig(stateRoot, checkpoint);
      let file = chainHeadFile;
      if (flags.out !== undefined) {
        const outFile = path.resolve(flags.out);
        if (outFile !== path.resolve(chainHeadFile)) {
          fs.mkdirSync(path.dirname(outFile), { recursive: true });
          runtime.atomicWriteFile0600(outFile, `${JSON.stringify(checkpoint, null, 2)}\n`);
        }
        file = outFile;
      }
      const body = {
        checkpoint: true,
        file,
        checkpoint_seq: checkpointSeq,
        previous_checkpoint_hash: previousCheckpointHash,
        checkpoint_hash: runtime.coordinationCheckpointHash(checkpoint),
        authority_node_id: node.identity.node_id,
        authority_epoch: checkpoint.authority_epoch,
        resource_fences: Object.keys(checkpoint.fence_high_water).length,
        task_claim_fences: Object.keys(checkpoint.task_claim_fence_high_water).length,
        operator_id: node.operator.operator_id,
        next: "copy checkpoint.json to every client that has never observed this authority; clients pin the checkpoint chain",
      };
      if (flags.json) {
        print(body, true);
        return;
      }
      process.stdout.write(`checkpoint ${checkpointSeq} signed by operator ${node.operator.operator_id}\n`);
      process.stdout.write(`  file     ${file}\n`);
      process.stdout.write(`  hash     ${body.checkpoint_hash}\n`);
      process.stdout.write("  copy it to fresh clients; they verify the operator signature and pin the fence/epoch high-water\n");
      return;
    }
    if (sub === "clear") {
      if (flags.confirm !== true) fail("authority clear requires --confirm (explicit local-only downgrade)");
      if (!node.operator) fail("authority clear needs the operator key to be present; this is not an accidental/deletion path");
      const result = runtime.clearCoordinationAuthorityConfig(stateRoot);
      const body = { cleared: true, removed: result.removed, workspace_id: state.workspace_id, local_only: true };
      if (flags.json) {
        print(body, true);
        return;
      }
      process.stdout.write(`cleared coordination designation (${result.removed.length} file(s)); restart local daemons to allow local WRITE locks\n`);
      process.stdout.write("  this is an explicit operator downgrade; other federated nodes are not notified\n");
      return;
    }
    fail(`unknown authority command ${sub}; expected set|status|checkpoint|clear`);
  }

  if (action === "enforcement") {
    const sub = (flags.rest[1] ?? "set").toLowerCase();
    if (sub !== "set") fail(`unknown enforcement command ${sub}; expected set`);
    const node = openFederationNode(runtime, flags);
    const state = node.store.require();
    if (!state.workspace_id) fail("federation has no workspace yet; run federation init --workspace ws_...");
    if (!node.operator) fail("enforcement registry needs an operator key; run federation operator-init");
    for (const required of ["resource", "adapter", "contract", "identity"]) {
      if (!flags[required]) fail(`federation enforcement set needs --${required}`);
    }
    let loaded;
    try {
      loaded = runtime.loadCoordinationDesignation(node, state.workspace_id, Date.now());
    } catch (cause) {
      fail(cause instanceof Error ? cause.message : "authority designation does not verify");
    }
    if (!loaded) fail("federation enforcement set needs a verified authority designation");
    let resource;
    try {
      resource = runtime.canonicalCoordinationResource(flags.resource);
    } catch (cause) {
      fail(cause instanceof Error ? cause.message : "resource is invalid");
    }
    const authorityNodeId = loaded.designation.authority_node_id;
    const operatorAuthorized = (publicKey) => node.operator.public_key === publicKey
      || state.operator_keys.some((entry) => entry.public_key === publicKey && entry.workspace_id === state.workspace_id);
    const raw = runtime.readCoordinationEnforcementRegistryConfig(stateRoot);
    let entries = [];
    if (raw !== null) {
      const verified = runtime.verifyCoordinationEnforcementRegistry(raw, {
        expectedWorkspaceId: state.workspace_id,
        expectedAuthorityNodeId: authorityNodeId,
        isOperatorAuthorized: operatorAuthorized,
      });
      if (!verified.ok || !verified.registry) fail(`existing enforcement registry does not verify: ${verified.detail}`);
      entries = verified.registry.entries.filter((entry) => entry.canonical_resource_id !== resource);
    }
    entries.push({
      canonical_resource_id: resource,
      adapter_id: flags.adapter,
      contract_version: flags.contract,
      canonical_identity: flags.identity,
    });
    const registry = runtime.createCoordinationEnforcementRegistry({
      operator: node.operator,
      workspaceId: state.workspace_id,
      authorityNodeId,
      entries,
      now: Date.now(),
    });
    const defaultFile = runtime.writeCoordinationEnforcementRegistryConfig(stateRoot, registry);
    let file = defaultFile;
    if (flags.out !== undefined) {
      const outFile = path.resolve(flags.out);
      if (outFile !== path.resolve(defaultFile)) {
        fs.mkdirSync(path.dirname(outFile), { recursive: true });
        runtime.atomicWriteFile0600(outFile, `${JSON.stringify(registry, null, 2)}\n`);
      }
      file = outFile;
    }
    const body = {
      registered: true,
      file,
      workspace_id: state.workspace_id,
      authority_node_id: authorityNodeId,
      entries: registry.entries.map((entry) => entry.canonical_resource_id),
      operator_id: node.operator.operator_id,
      next: "write enforcement.json on the designated authority node and restart its federation daemon; resources stay advisory unless registered",
    };
    if (flags.json) {
      print(body, true);
      return;
    }
    process.stdout.write(`enforcement registry signed by operator ${node.operator.operator_id}\n`);
    process.stdout.write(`  file ${file}\n`);
    process.stdout.write(`  entries ${body.entries.join(", ")}\n`);
    process.stdout.write("  copy to the authority node; restart its federation daemon; unregistered resources stay advisory\n");
    return;
  }

  if (action === "up") {
    const controller = new AbortController();
    const stop = () => controller.abort();
    process.once("SIGTERM", stop);
    process.once("SIGINT", stop);
    let announced = false;
    const runtimeSnapshot = await runtime.runFederationDaemon({
      stateRoot,
      relayUrl: flags.relay ?? undefined,
      expectedRelayId: flags["relay-key"] ?? undefined,
      workspaceId: flags.workspace ?? undefined,
      tls: federationTls(flags),
      freshnessMaxAgeMs: federationNumber(flags["freshness-max-age-ms"], "--freshness-max-age-ms"),
      reconnectBaseMs: federationNumber(flags["reconnect-base-ms"], "--reconnect-base-ms"),
      reconnectMaxMs: federationNumber(flags["reconnect-max-ms"], "--reconnect-max-ms"),
      maxRuntimeMs: federationNumber(flags["exit-after-ms"], "--exit-after-ms"),
      signal: controller.signal,
      onRuntime: (snapshot) => {
        if (announced || flags.json) return;
        announced = true;
        process.stdout.write(`federation node up node_id=${snapshot.node_id} relay=${snapshot.relay_url ?? "unconfigured"}\n`);
      },
    });
    if (flags.json) {
      print(runtimeSnapshot, true);
      return;
    }
    process.stdout.write(`federation node stopped (${runtimeSnapshot.last_error ?? "clean"})\n`);
    return;
  }

  fail(`unknown federation command ${action || "(missing)"}; expected init|operator-init|status|pair|approve|distrust|revoke|unpair|health|authority|enforcement|up`);
}

async function main() {
  // `ws-adapter` and `poll-adapter` are their own long-lived entrypoints;
  // delegate raw argv so they keep their own flag vocabulary without
  // duplicating the parser here.
  if (process.argv[2] === "ws-adapter") {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const adapterModule = await import(pathToFileURL(path.join(here, "mesh-ws-adapter.mjs")).href);
    await adapterModule.runWsAdapter(process.argv.slice(3));
    return;
  }
  if (process.argv[2] === "poll-adapter") {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const adapterModule = await import(pathToFileURL(path.join(here, "mesh-poll-adapter.mjs")).href);
    await adapterModule.runPollAdapter(process.argv.slice(3));
    return;
  }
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
  // Positional arguments are read by lock/unlock/renew and `transfer <action>`.
  parsed.flags.rest = parsed.rest;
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
      case "heartbeat":
        await commandHeartbeat(parsed.flags);
        return;
      case "inbox":
        await commandInbox(parsed.flags);
        return;
      case "bind":
        await commandBind(parsed.flags);
        return;
      case "adapters":
        await commandAdapters(parsed.flags);
        return;
      case "lock":
        await commandLock(parsed.flags);
        return;
      case "unlock":
        await commandUnlock(parsed.flags);
        return;
      case "renew":
        await commandRenew(parsed.flags);
        return;
      case "resources":
        await commandResources(parsed.flags);
        return;
      case "conflicts":
        await commandConflicts(parsed.flags);
        return;
      case "workspace":
        await commandWorkspace(parsed.flags);
        return;
      case "transfer":
        await commandTransfer(parsed.flags);
        return;
      case "task":
        await commandTask(parsed.flags);
        return;
      case "decision":
        await commandDecision(parsed.flags);
        return;
      case "council":
        await commandCouncil(parsed.flags);
        return;
      case "federation":
        await commandFederation(parsed.flags);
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
