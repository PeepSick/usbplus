#!/usr/bin/env node
/**
 * `usb mesh mcp` — the MCP access surface for the Agent Mesh (phase 4).
 *
 * Newline-delimited JSON-RPC over stdio, the same transport style as
 * `packages/cli/bin/usb-mcp.py`. Only `mesh_*` tools are exposed; the existing
 * `usb_*` surface is untouched (D11). MCP is an access surface, never the bus:
 * delivery, ordering, acknowledgement, retry, replay, leases and task/decision
 * state belong to the daemon, and this server is a thin poll-based client of it.
 *
 * Polling degradation is real and is stated in the tool descriptions: there is
 * no server push here, latency is bounded by the poll interval, and an
 * unacknowledged message can be retried while the agent is still working.
 *
 * Identity: `~/.usb-mesh/agents/<agent-id>.json`, mode 0600. The private key
 * never enters the workspace store and the session token never leaves this
 * process (it is not echoed in any tool result). Operator-authority tools read
 * the operator token only from this process's environment; without it they fail
 * closed and create nothing.
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

const SERVER_NAME = "usb-mesh";
const SERVER_VERSION = "0.4.0";

function log(message) {
  process.stderr.write(`usb mesh mcp: ${message}\n`);
}

function chmodBestEffort(file, mode) {
  try {
    fs.chmodSync(file, mode);
  } catch {
    // Windows ACLs carry the intent.
  }
}

function ensureDir0700(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodBestEffort(dir, 0o700);
}

/** Load the per-agent Ed25519 identity, creating it on first use (0600). */
export function loadOrCreateAgentIdentity(runtime, stateRoot, label) {
  const dir = path.join(stateRoot, "agents");
  ensureDir0700(dir);
  const file = path.join(dir, `${label}.json`);
  if (fs.existsSync(file)) {
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      throw new Error(`agent identity at ${file} is not valid JSON`);
    }
    if (raw.schema !== "usb-mesh-identity/v1") {
      throw new Error(`agent identity at ${file} has schema ${String(raw.schema)}`);
    }
    return { identity: runtime.identityFromFile(raw), file, created: false };
  }
  const identity = runtime.generateIdentity();
  const payload = `${JSON.stringify(runtime.identityToFile(identity), null, 2)}\n`;
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, payload, { mode: 0o600 });
  fsyncFile(tmp);
  fs.renameSync(tmp, file);
  chmodBestEffort(file, 0o600);
  return { identity, file, created: true };
}

function fsyncFile(file) {
  let fd;
  try {
    fd = fs.openSync(file, "r+");
    fs.fsyncSync(fd);
  } catch {
    // Best effort: the rename is atomic even without an explicit fsync.
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore.
      }
    }
  }
}

const TOOLS = [
  {
    name: "mesh_register",
    description:
      "Register this agent identity with the local USB mesh daemon and obtain a session. "
      + "Signed Ed25519 proof; the session token stays inside the MCP server. MCP is a "
      + "degraded, poll-based access surface, not the real-time bus.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mesh_heartbeat",
    description:
      "Send a presence heartbeat over HTTP. Polling clients look stale between calls; this "
      + "tool is what keeps the presence lease alive.",
    inputSchema: {
      type: "object",
      properties: {
        presence_state: {
          type: "string",
          enum: ["ONLINE", "IDLE", "WORKING", "WAITING", "BLOCKED"],
          description: "Presence state to report (default ONLINE)",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mesh_send",
    description:
      "Send one signed protocol envelope. `to` is an agent id (DIRECT), team:<ch_...>, "
      + "task:<task_...>, workspace:<ws_...> (BROADCAST) or supervisor. MCP grants no "
      + "channel, lock or task authority beyond sending a message.",
    inputSchema: {
      type: "object",
      properties: {
        to: { type: "string", description: "recipient_agent_id (direct agent id or scope sentinel)" },
        text: { type: "string", description: "short message text (<= 2000 chars)" },
        type: { type: "string", description: "message_type (default MESSAGE)" },
        acknowledgement_required: { type: "boolean", description: "request a protocol ACKNOWLEDGEMENT" },
        channel_id: { type: "string", description: "TEAM channel id (required for team:)" },
        task_id: { type: "string", description: "TASK channel id (required for task:)" },
        correlation_id: { type: "string", description: "message id being answered" },
        payload: { type: "object", description: "type-specific payload (overrides text)" },
      },
      required: ["to"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_inbox",
    description:
      "Read this agent's unacknowledged inbox (<= 50). Poll-based: call it again to make "
      + "progress, and acknowledge with mesh_ack. Duplicates are possible (at-least-once).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", description: "1-50 (default 20)" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mesh_ack",
    description: "Acknowledge one message (status RECEIVED, ACCEPTED or REJECTED).",
    inputSchema: {
      type: "object",
      properties: {
        message_id: { type: "string", description: "msg_... id to acknowledge" },
        status: { type: "string", enum: ["RECEIVED", "ACCEPTED", "REJECTED"] },
        note: { type: "string", description: "optional short note" },
      },
      required: ["message_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_lock",
    description:
      "Request a lease on a resource (`<kind>:<value>`, e.g. file:src/auth.ts, port:3000). "
      + "Modes: READ/SHARED coexist; WRITE/EXCLUSIVE are single-holder. EXCLUSIVE requires "
      + "operator-granted VERIFIED+ trust. A refusal names the holder; locks are advisory and "
      + "leases expire unless renewed.",
    inputSchema: {
      type: "object",
      properties: {
        resource_id: { type: "string", description: "canonical resource id (<kind>:<value>)" },
        mode: { type: "string", enum: ["READ", "SHARED", "WRITE", "EXCLUSIVE"] },
        lease_ms: { type: "integer", description: "lease duration in milliseconds (default 120000)" },
        reason: { type: "string", description: "short reason recorded with the lease" },
      },
      required: ["resource_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_unlock",
    description: "Release this agent's lease on a resource. Idempotent per holder; a stale lease is refused.",
    inputSchema: {
      type: "object",
      properties: {
        resource_id: { type: "string", description: "canonical resource id" },
        lock_id: { type: "string", description: "optional lock id (lck_...) to release" },
        reason: { type: "string", description: "short release reason" },
      },
      required: ["resource_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_renew",
    description:
      "Renew this agent's lease before expiry. Renewal after expiry fails (lease_expired); the "
      + "next grant carries a larger fencing token, so a stale holder can never act on the new lease.",
    inputSchema: {
      type: "object",
      properties: {
        resource_id: { type: "string", description: "canonical resource id" },
        lock_id: { type: "string", description: "optional lock id (lck_...) to renew" },
        lease_ms: { type: "integer", description: "new lease duration in milliseconds" },
        fence: { type: "integer", description: "fencing token this holder believes it owns" },
      },
      required: ["resource_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_resources",
    description: "List resources with their live leases, holders, modes and fencing tokens.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mesh_transfer_send",
    description:
      "Copy a file from this agent's workspace into a recipient's incoming/<msg_id>/ and record "
      + "a usb-mesh-transfer/v1 manifest (size, SHA-256, sender, recipients). Files above 25 MB "
      + "are refused; cross-workspace recipients are refused.",
    inputSchema: {
      type: "object",
      properties: {
        to: { type: "string", description: "recipient agent id (or comma-separated ids)" },
        recipients: { type: "array", items: { type: "string" }, description: "recipient agent ids" },
        path: { type: "string", description: "source path relative to this agent's workspace" },
        name: { type: "string", description: "display name for the copy (defaults to the basename)" },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_transfer_list",
    description: "List transfers received by (inbox) or sent from (sent) this agent, with manifest status.",
    inputSchema: {
      type: "object",
      properties: {
        box: { type: "string", enum: ["inbox", "sent"] },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mesh_task_create",
    description:
      "Operator-authority task creation with optional dependencies and assignee. Requires the "
      + "operator authority in this process's environment; without it the call is refused and "
      + "nothing is created. Agents cannot create, assign or cancel tasks.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string", description: "task title (required)" },
        description: { type: "string", description: "longer task description" },
        task_id: { type: "string", description: "optional explicit task_ id" },
        priority: { type: "string", enum: ["LOW", "NORMAL", "HIGH", "CRITICAL"] },
        dependencies: { type: "array", items: { type: "string" }, description: "task ids this task waits for" },
        required_capabilities: { type: "array", items: { type: "string" } },
        resources: { type: "array", items: { type: "string" }, description: "resource ids (informational, grants nothing)" },
        assign_to: { type: "string", description: "agent id to assign after creation" },
      },
      required: ["title"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_task_assign",
    description:
      "Operator-authority assignment of a ready task to one agent. Requires operator authority; "
      + "a duplicate assignment is refused unless `reassign` is set explicitly.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "task id" },
        agent_id: { type: "string", description: "assignee agent id" },
        reassign: { type: "boolean", description: "replace an existing owner (operator only)" },
      },
      required: ["task_id", "agent_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_task_update",
    description:
      "Owner-only task status move. Completion requires IN_PROGRESS plus a result; only the "
      + "current assignee may move the task. A lost owner blocks; it is never reassigned here.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "task id" },
        status: {
          type: "string",
          enum: ["IN_PROGRESS", "BLOCKED", "REVIEW", "COMPLETED", "FAILED"],
        },
        result: { type: "string", description: "completion result summary (required for COMPLETED)" },
        reason: { type: "string", description: "block/failure reason" },
        artifacts: {
          type: "array",
          items: {
            type: "object",
            properties: { kind: { type: "string" }, locator: { type: "string" }, sha256: { type: "string" } },
            required: ["kind", "locator"],
          },
        },
      },
      required: ["task_id", "status"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_task_list",
    description:
      "List tasks with their status, assignee, dependencies and result. Poll-based; the runtime "
      + "is the source of truth and a dependency-blocked task is reported as BLOCKED.",
    inputSchema: {
      type: "object",
      properties: {
        status: { type: "string", description: "comma-separated status filter" },
        assigned_agent: { type: "string", description: "filter by assignee" },
        dependency: { type: "string", description: "filter by dependency task id" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mesh_task_handoff",
    description:
      "Offer this task to another agent with the eight-part handoff packet. Only the current "
      + "owner may offer; the offer transfers nothing until the named receiver accepts.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "task id" },
        to: { type: "string", description: "receiver agent id" },
        packet: {
          type: "object",
          description:
            "eight-part packet: task_context, completed_work, remaining_work, modified_files, "
            + "relevant_decisions, known_issues, required_resources, next_recommended_action",
        },
        task_context: { type: "string", description: "flat packet alternative" },
        completed_work: { type: "string" },
        remaining_work: { type: "string" },
        modified_files: { type: "array", items: { type: "string" } },
        relevant_decisions: { type: "array", items: { type: "string" } },
        known_issues: { type: "array", items: { type: "string" } },
        required_resources: { type: "array", items: { type: "string" } },
        next_recommended_action: { type: "string" },
        reason: { type: "string" },
      },
      required: ["task_id", "to"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_task_handoff_accept",
    description:
      "Accept a handoff offer addressed to this agent. Ownership moves at acceptance and the "
      + "transfer is audited; no trust level, permission or resource lease moves with it.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "task id" },
        handoff_id: { type: "string", description: "optional ho_ id of the offer" },
      },
      required: ["task_id"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_decision_propose",
    description:
      "Propose a versioned decision. Council members only when council_id is set. The record is "
      + "append-only and grants nothing: no trust change, no resource grant, no execution.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string", description: "short decision title" },
        statement: { type: "string", description: "the decision statement (<= 2000 chars)" },
        alternatives: {
          type: "array",
          items: {
            type: "object",
            properties: {
              option_id: { type: "string" },
              description: { type: "string" },
              tradeoffs: { type: "string" },
            },
            required: ["description"],
          },
        },
        council_id: { type: "string", description: "Council that deliberates (membership required)" },
        owner: { type: "string", description: "decision owner agent id (default: caller)" },
        task_id: { type: "string", description: "optional related task id" },
      },
      required: ["title", "statement", "alternatives"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_decision_vote",
    description:
      "Acknowledge or object to a decision version. One vote per member per version: a replay is "
      + "refused. Identity comes from this process's session, never from an argument.",
    inputSchema: {
      type: "object",
      properties: {
        decision_id: { type: "string", description: "dec_ id" },
        vote: { type: "string", enum: ["ACKNOWLEDGE", "OBJECT"] },
        statement: { type: "string", description: "required for OBJECT: the objection text" },
        version: { type: "integer", description: "optional version guard" },
      },
      required: ["decision_id", "vote"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_decision_list",
    description: "List the latest version of every decision, including votes, objections and minority opinions.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mesh_council_create",
    description:
      "Operator-authority Council creation with fixed members, threshold and quorum. Requires the "
      + "operator authority in this process's environment. Membership cannot be changed by a decision.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "council name" },
        members: { type: "array", items: { type: "string" }, description: "registered agent ids" },
        threshold: { type: "string", enum: ["MAJORITY", "UNANIMOUS"] },
        quorum: { type: "integer", description: "votes required to count (default: member count)" },
      },
      required: ["name", "members"],
      additionalProperties: false,
    },
  },
  {
    name: "mesh_council_list",
    description: "List operator-managed Councils, their members, threshold and quorum.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "mesh_status",
    description:
      "Registration, presence and unacknowledged-count summary for this agent. Offline is "
      + "reported as offline, never simulated.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function compactMessage(item) {
  const envelope = item.envelope ?? {};
  const payload = envelope.payload ?? {};
  return {
    message_id: item.message_id,
    message_type: item.message_type,
    sender_agent_id: item.sender_agent_id,
    recipient_agent_id: item.recipient_agent_id,
    channel_kind: item.channel_kind,
    channel_id: item.channel_id ?? null,
    task_id: item.task_id ?? null,
    correlation_id: envelope.correlation_id ?? null,
    payload,
    text: typeof payload.text === "string" ? payload.text : null,
    acknowledgement_required: item.acknowledgement_required === true,
    delivery_status: item.delivery_status,
    received_at: item.received_at,
    log_seq: item.log_seq,
    scope_seq: item.scope_seq,
  };
}

/**
 * One MCP stdio server instance bound to one agent identity.
 *
 * `runtime` and `clientModule` are the built `packages/mesh` modules, injected by
 * `bin/usb-mesh.mjs` so this file never guesses at a build path.
 */
export async function runMeshMcpServer(options) {
  const { runtime, clientModule, label, stateRoot, workspaceId } = options;
  const stateDir = runtime.resolveStateDir({ stateRoot, workspaceId });
  const loaded = loadOrCreateAgentIdentity(runtime, stateRoot, label);
  const identity = loaded.identity;
  const displayName = options.displayName ?? `mesh mcp ${label}`;
  if (loaded.created) log(`created Ed25519 identity for ${label} at ${loaded.file}`);

  let session = null; // { token, welcome, expiresAtMs }

  function daemonInfo() {
    return clientModule.readDaemonInfo(stateDir);
  }

  async function api(pathname, { method = "GET", token, body } = {}) {
    const info = daemonInfo();
    if (!info) throw new Error("the USB mesh daemon is offline (no live daemon.json)");
    const headers = { "content-type": "application/json" };
    if (token) headers.authorization = `Bearer ${token}`;
    const response = await fetch(`${clientModule.daemonBaseUrl(info)}${pathname}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let parsed = null;
    try {
      parsed = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    return { status: response.status, body: parsed, text };
  }

  async function ensureSession(force = false) {
    const now = Date.now();
    if (!force && session !== null && now < session.expiresAtMs - 5000) return session;
    const info = daemonInfo();
    if (!info) throw new Error("the USB mesh daemon is offline; start it with `usb mesh up`");
    const proof = runtime.createRegistrationProof(identity, displayName);
    const response = await api("/mesh/v1/agents/register", { method: "POST", body: proof });
    if (response.status !== 201 || !response.body || typeof response.body !== "object") {
      throw new Error(`registration failed (${response.status}): ${response.text.slice(0, 200)}`);
    }
    const welcome = response.body;
    if (typeof welcome.session_token !== "string") {
      throw new Error("registration returned no session token");
    }
    const ttlS = Number(welcome.limits?.session_ttl_s ?? 900);
    session = {
      token: welcome.session_token,
      welcome,
      expiresAtMs: now + Math.max(30, ttlS) * 1000,
    };
    return session;
  }

  /**
   * Operator authority is explicit, never inferred. The MCP server reads the
   * operator token only from its own environment (the operator launched it); it
   * never reads the token file on behalf of an agent and never echoes the value.
   * Without it the operator-only tools fail closed with `operator_authority_required`.
   */
  function operatorTokenValue() {
    const token = process.env.USB_MESH_OPERATOR_TOKEN;
    return typeof token === "string" && token.length > 0 ? token : null;
  }

  async function operatorApi(pathname, { method = "POST", body } = {}) {
    const token = operatorTokenValue();
    if (!token) {
      return {
        status: 0,
        body: {
          error: {
            code: "unauthorized",
            detail: "operator_authority_required",
            message: "operator authority required for this tool",
          },
        },
        text: "operator authority required",
      };
    }
    return api(pathname, { method, token, body });
  }

  async function callTool(name, args) {
    switch (name) {
      case "mesh_register": {
        const active = await ensureSession(true);
        return {
          ok: true,
          registered: true,
          agent_id: active.welcome.agent_id,
          workspace_id: active.welcome.workspace_id,
          session_id: active.welcome.session_id,
          protocol_version: active.welcome.protocol_version,
          limits: active.welcome.limits,
          token_issued: true,
        };
      }
      case "mesh_heartbeat": {
        const active = await ensureSession();
        const state = args.presence_state ?? "ONLINE";
        const response = await api(`/mesh/v1/agents/${encodeURIComponent(active.welcome.agent_id)}/heartbeat`, {
          method: "POST",
          token: active.token,
          body: { presence_state: state },
        });
        if (response.status !== 200) throw new Error(`heartbeat failed (${response.status})`);
        return { ok: true, ...response.body };
      }
      case "mesh_send": {
        const to = args.to;
        if (typeof to !== "string" || to.length === 0) throw new Error("`to` is required");
        const active = await ensureSession();
        const messageType = typeof args.type === "string" ? args.type : "MESSAGE";
        const payload = args.payload !== undefined && args.payload !== null && typeof args.payload === "object"
          ? args.payload
          : { text: typeof args.text === "string" ? args.text : "" };
        const envelope = runtime.signEnvelope(runtime.createEnvelope({
          sender_agent_id: identity.agent_id,
          recipient_agent_id: to,
          workspace_id: active.welcome.workspace_id,
          message_type: messageType,
          payload,
          channel_id: typeof args.channel_id === "string" ? args.channel_id : null,
          task_id: typeof args.task_id === "string" ? args.task_id : null,
          correlation_id: typeof args.correlation_id === "string" ? args.correlation_id : null,
          acknowledgement_required: args.acknowledgement_required === true,
        }), identity);
        const response = await api("/mesh/v1/messages", {
          method: "POST",
          token: active.token,
          body: envelope,
        });
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "request_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body, recipient_agent_id: to };
      }
      case "mesh_inbox": {
        const active = await ensureSession();
        const limit = Math.min(50, Math.max(1, Number(args.limit ?? 20) || 20));
        const response = await api(`/mesh/v1/messages?box=inbox&limit=${limit}`, { token: active.token });
        if (response.status !== 200) throw new Error(`inbox failed (${response.status})`);
        const items = Array.isArray(response.body?.items) ? response.body.items : [];
        return {
          ok: true,
          degraded: "polling",
          items: items.map(compactMessage),
          cursor: response.body?.cursor ?? null,
          has_more: response.body?.has_more === true,
          pending: response.body?.pending ?? items.length,
        };
      }
      case "mesh_ack": {
        if (typeof args.message_id !== "string" || args.message_id.length === 0) {
          throw new Error("`message_id` is required");
        }
        const active = await ensureSession();
        const status = ["RECEIVED", "ACCEPTED", "REJECTED"].includes(args.status)
          ? args.status
          : "RECEIVED";
        const response = await api(
          `/mesh/v1/messages/${encodeURIComponent(args.message_id)}/ack`,
          {
            method: "POST",
            token: active.token,
            body: { status, note: typeof args.note === "string" ? args.note : undefined },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "ack_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_lock": {
        if (typeof args.resource_id !== "string" || args.resource_id.length === 0) {
          throw new Error("`resource_id` is required");
        }
        const active = await ensureSession();
        const response = await api("/mesh/v1/resources/request", {
          method: "POST",
          token: active.token,
          body: {
            resource_id: args.resource_id,
            mode: typeof args.mode === "string" ? args.mode : "SHARED",
            lease_ms: typeof args.lease_ms === "number" ? args.lease_ms : undefined,
            reason: typeof args.reason === "string" ? args.reason : "",
          },
        });
        if (response.status !== 201) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "lock_failed" },
            conflict: response.body?.conflict ?? null,
            holders: response.body?.holders ?? [],
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_unlock": {
        if (typeof args.resource_id !== "string" || args.resource_id.length === 0) {
          throw new Error("`resource_id` is required");
        }
        const active = await ensureSession();
        const response = await api(
          `/mesh/v1/resources/${encodeURIComponent(args.resource_id)}/release`,
          {
            method: "POST",
            token: active.token,
            body: {
              lock_id: typeof args.lock_id === "string" ? args.lock_id : undefined,
              reason: typeof args.reason === "string" ? args.reason : undefined,
            },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "unlock_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_renew": {
        if (typeof args.resource_id !== "string" || args.resource_id.length === 0) {
          throw new Error("`resource_id` is required");
        }
        const active = await ensureSession();
        const response = await api(
          `/mesh/v1/resources/${encodeURIComponent(args.resource_id)}/renew`,
          {
            method: "POST",
            token: active.token,
            body: {
              lock_id: typeof args.lock_id === "string" ? args.lock_id : undefined,
              lease_ms: typeof args.lease_ms === "number" ? args.lease_ms : undefined,
              fence: typeof args.fence === "number" ? args.fence : undefined,
            },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "renew_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_resources": {
        const active = await ensureSession();
        const response = await api("/mesh/v1/resources", { token: active.token });
        if (response.status !== 200) throw new Error(`resources failed (${response.status})`);
        return { ok: true, ...response.body };
      }
      case "mesh_transfer_send": {
        if (typeof args.path !== "string" || args.path.length === 0) {
          throw new Error("`path` is required");
        }
        const recipients = Array.isArray(args.recipients)
          ? args.recipients.filter((value) => typeof value === "string")
          : typeof args.to === "string"
            ? args.to.split(",").map((value) => value.trim()).filter(Boolean)
            : [];
        if (recipients.length === 0) throw new Error("`to` or `recipients` is required");
        const active = await ensureSession();
        const response = await api("/mesh/v1/transfers", {
          method: "POST",
          token: active.token,
          body: {
            recipients,
            path: args.path,
            name: typeof args.name === "string" ? args.name : undefined,
          },
        });
        if (response.status !== 201) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "transfer_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_transfer_list": {
        const active = await ensureSession();
        const box = args.box === "sent" ? "sent" : "inbox";
        const response = await api(`/mesh/v1/transfers?box=${box}`, { token: active.token });
        if (response.status !== 200) throw new Error(`transfer list failed (${response.status})`);
        return { ok: true, ...response.body };
      }
      case "mesh_task_create": {
        const response = await operatorApi("/mesh/v1/tasks", {
          method: "POST",
          body: {
            title: args.title,
            description: typeof args.description === "string" ? args.description : undefined,
            task_id: typeof args.task_id === "string" ? args.task_id : undefined,
            priority: typeof args.priority === "string" ? args.priority : undefined,
            dependencies: Array.isArray(args.dependencies) ? args.dependencies : undefined,
            required_capabilities: Array.isArray(args.required_capabilities)
              ? args.required_capabilities
              : undefined,
            resources: Array.isArray(args.resources) ? args.resources : undefined,
            assign_to: typeof args.assign_to === "string" ? args.assign_to : undefined,
          },
        });
        if (response.status !== 201) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "task_create_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_task_assign": {
        if (typeof args.task_id !== "string" || typeof args.agent_id !== "string") {
          throw new Error("`task_id` and `agent_id` are required");
        }
        const response = await operatorApi(
          `/mesh/v1/tasks/${encodeURIComponent(args.task_id)}/assign`,
          {
            method: "POST",
            body: { agent_id: args.agent_id, reassign: args.reassign === true },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "task_assign_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_task_update": {
        if (typeof args.task_id !== "string" || typeof args.status !== "string") {
          throw new Error("`task_id` and `status` are required");
        }
        const active = await ensureSession();
        const response = await api(
          `/mesh/v1/tasks/${encodeURIComponent(args.task_id)}/status`,
          {
            method: "POST",
            token: active.token,
            body: {
              status: args.status,
              result: typeof args.result === "string" ? args.result : undefined,
              reason: typeof args.reason === "string" ? args.reason : undefined,
              artifacts: Array.isArray(args.artifacts) ? args.artifacts : undefined,
            },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "task_update_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_task_list": {
        const active = await ensureSession();
        const params = new URLSearchParams();
        if (typeof args.status === "string") params.set("status", args.status);
        if (typeof args.assigned_agent === "string") params.set("assigned_agent", args.assigned_agent);
        if (typeof args.dependency === "string") params.set("dependency", args.dependency);
        const suffix = params.toString().length > 0 ? `?${params.toString()}` : "";
        const response = await api(`/mesh/v1/tasks${suffix}`, { token: active.token });
        if (response.status !== 200) throw new Error(`task list failed (${response.status})`);
        return { ok: true, ...response.body, degraded: "polling" };
      }
      case "mesh_task_handoff": {
        if (typeof args.task_id !== "string" || typeof args.to !== "string") {
          throw new Error("`task_id` and `to` are required");
        }
        const active = await ensureSession();
        const packet = args.packet !== undefined && args.packet !== null && typeof args.packet === "object"
          ? args.packet
          : {
            task_context: args.task_context,
            completed_work: args.completed_work,
            remaining_work: args.remaining_work,
            modified_files: args.modified_files,
            relevant_decisions: args.relevant_decisions,
            known_issues: args.known_issues,
            required_resources: args.required_resources,
            next_recommended_action: args.next_recommended_action,
          };
        const response = await api(
          `/mesh/v1/tasks/${encodeURIComponent(args.task_id)}/handoff`,
          {
            method: "POST",
            token: active.token,
            body: {
              to: args.to,
              packet,
              reason: typeof args.reason === "string" ? args.reason : undefined,
            },
          },
        );
        if (response.status !== 201) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "handoff_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_task_handoff_accept": {
        if (typeof args.task_id !== "string") throw new Error("`task_id` is required");
        const active = await ensureSession();
        const response = await api(
          `/mesh/v1/tasks/${encodeURIComponent(args.task_id)}/accept-handoff`,
          {
            method: "POST",
            token: active.token,
            body: { handoff_id: typeof args.handoff_id === "string" ? args.handoff_id : undefined },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "handoff_accept_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_decision_propose": {
        const active = await ensureSession();
        const response = await api("/mesh/v1/decisions", {
          method: "POST",
          token: active.token,
          body: {
            title: args.title,
            statement: args.statement,
            alternatives: args.alternatives,
            council_id: typeof args.council_id === "string" ? args.council_id : undefined,
            owner: typeof args.owner === "string" ? args.owner : undefined,
            task_id: typeof args.task_id === "string" ? args.task_id : undefined,
          },
        });
        if (response.status !== 201) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "decision_propose_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_decision_vote": {
        if (typeof args.decision_id !== "string" || typeof args.vote !== "string") {
          throw new Error("`decision_id` and `vote` are required");
        }
        const active = await ensureSession();
        const action = args.vote === "OBJECT" ? "object" : "vote";
        const response = await api(
          `/mesh/v1/decisions/${encodeURIComponent(args.decision_id)}/${action}`,
          {
            method: "POST",
            token: active.token,
            body: {
              vote: args.vote,
              statement: typeof args.statement === "string" ? args.statement : undefined,
              version: typeof args.version === "number" ? args.version : undefined,
            },
          },
        );
        if (response.status !== 200) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "decision_vote_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_decision_list": {
        const active = await ensureSession();
        const response = await api("/mesh/v1/decisions", { token: active.token });
        if (response.status !== 200) throw new Error(`decision list failed (${response.status})`);
        return { ok: true, ...response.body, degraded: "polling" };
      }
      case "mesh_council_create": {
        const response = await operatorApi("/mesh/v1/councils", {
          method: "POST",
          body: {
            name: args.name,
            members: args.members,
            threshold: typeof args.threshold === "string" ? args.threshold : undefined,
            quorum: typeof args.quorum === "number" ? args.quorum : undefined,
          },
        });
        if (response.status !== 201) {
          return {
            ok: false,
            error: response.body?.error ?? { code: "council_create_failed" },
            status: response.status,
          };
        }
        return { ok: true, ...response.body };
      }
      case "mesh_council_list": {
        const active = await ensureSession();
        const response = await api("/mesh/v1/councils", { token: active.token });
        if (response.status !== 200) throw new Error(`council list failed (${response.status})`);
        return { ok: true, ...response.body, degraded: "polling" };
      }
      case "mesh_status": {
        const info = daemonInfo();
        if (!info) {
          return {
            ok: true,
            online: false,
            agent_id: identity.agent_id,
            identity_file: loaded.file,
            workspace_id: null,
            pending: 0,
          };
        }
        let active = null;
        try {
          active = await ensureSession();
        } catch (error) {
          return {
            ok: true,
            online: false,
            agent_id: identity.agent_id,
            identity_file: loaded.file,
            workspace_id: null,
            pending: 0,
            error: error.message,
          };
        }
        let pending = 0;
        let cursor = null;
        try {
          const response = await api("/mesh/v1/messages?box=inbox&limit=1", { token: active.token });
          if (response.status === 200) {
            pending = Number(response.body?.pending ?? 0);
            cursor = response.body?.cursor ?? null;
          }
        } catch {
          // Status is informational; a failed read leaves the counts at zero.
        }
        return {
          ok: true,
          online: true,
          agent_id: active.welcome.agent_id,
          workspace_id: active.welcome.workspace_id,
          session_id: active.welcome.session_id,
          protocol_version: active.welcome.protocol_version,
          daemon_version: info.daemon_version,
          pending,
          cursor,
          identity_file: loaded.file,
          degraded: "polling",
        };
      }
      default:
        throw new Error(`unknown tool: ${name}`);
    }
  }

  function send(message) {
    process.stdout.write(`${JSON.stringify(message)}\n`);
  }

  function reply(id, result) {
    send({ jsonrpc: "2.0", id, result });
  }

  function replyError(id, code, message) {
    send({ jsonrpc: "2.0", id, error: { code, message } });
  }

  async function handle(message) {
    if (message === null || typeof message !== "object" || Array.isArray(message)) {
      replyError(null, -32600, "invalid request");
      return;
    }
    const hasId = message.id !== undefined && message.id !== null;
    const id = message.id ?? null;
    const method = message.method;
    if (typeof method !== "string") {
      if (hasId) replyError(id, -32600, "invalid request");
      return;
    }
    try {
      if (method === "initialize") {
        const requested = message.params?.protocolVersion;
        reply(id, {
          protocolVersion: typeof requested === "string" ? requested : "2024-11-05",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          instructions:
            "USB Agent Mesh access surface. Poll mesh_inbox, acknowledge with mesh_ack, and "
            + "remember that delivery is at-least-once: duplicate message_id values are expected.",
        });
        return;
      }
      if (method === "notifications/initialized" || method === "notifications/cancelled") {
        return;
      }
      if (method === "ping") {
        if (hasId) reply(id, {});
        return;
      }
      if (method === "tools/list") {
        reply(id, { tools: TOOLS });
        return;
      }
      if (method === "tools/call") {
        const name = message.params?.name;
        const args = message.params?.arguments ?? {};
        if (typeof name !== "string") {
          replyError(id, -32602, "tool name is required");
          return;
        }
        try {
          const result = await callTool(name, args);
          const isError = result && result.ok === false;
          reply(id, {
            content: [{ type: "text", text: JSON.stringify(result) }],
            isError,
          });
        } catch (error) {
          reply(id, {
            content: [{
              type: "text",
              text: JSON.stringify({ ok: false, error: { message: error.message } }),
            }],
            isError: true,
          });
        }
        return;
      }
      if (hasId) replyError(id, -32601, `method not found: ${method}`);
    } catch (error) {
      if (hasId) replyError(id, -32603, error.message);
    }
  }

  const queue = [];
  let running = false;
  async function pump() {
    if (running) return;
    running = true;
    try {
      while (queue.length > 0) {
        const message = queue.shift();
        await handle(message);
      }
    } finally {
      running = false;
    }
  }

  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (trimmed.length === 0) return;
    let message;
    try {
      message = JSON.parse(trimmed);
    } catch {
      replyError(null, -32700, "parse error");
      return;
    }
    queue.push(message);
    void pump();
  });
  rl.on("close", () => {
    process.exitCode = 0;
  });

  log(`serving ${TOOLS.length} mesh_* tools for ${label} (${identity.agent_id})`);
}
