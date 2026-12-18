/**
 * Pure(-ish) server-side logic shared by `/api/mesh/*` and the `/mesh` server
 * components (docs/agent-mesh/ui.md §2, §7).
 *
 * It contains no Next.js types so both the route handlers and the server page
 * loader can use it without dragging the framework into a client bundle. The
 * operator token stays inside `mesh-daemon.ts`: this module only decides *what*
 * to call and shapes the response; it never reads or returns the token.
 */
import {
  callMeshDaemon,
  callMeshDaemonJson,
  isMeshStateBody,
  newRequestId,
  summarizeStatus,
  type MeshCallResult,
  type MeshDaemonSummary,
  type MeshAuditSummary,
} from "@/lib/mesh-daemon";

export type MeshProblemState = "offline" | "empty" | "authority_missing" | "error";

export interface MeshProblem {
  state: MeshProblemState;
  error: string;
  message: string;
  request_id: string;
}

export type MeshStateResult =
  | { ok: true; body: Record<string, unknown> }
  | { ok: false; status: number; problem: MeshProblem };

export type MeshAuditResult =
  | { ok: true; daemon: MeshDaemonSummary | null; audit: MeshAuditSummary | null; request_id: string }
  | { ok: false; status: number; problem: MeshProblem };

/**
 * The Command Center's 2s SSE bridge reads the state every tick. The daemon's
 * operator read limiter is 60/min, and reading state plus status on every tick
 * would consume all 60 with no headroom. Cache only the stable status summary
 * (daemon version/audit head) for a few seconds; the live state snapshot is
 * never cached and an offline/failed state read is still returned as failure.
 */
const STATUS_CACHE_MS = 5_000;
let statusCache:
  | { at: number; daemon: MeshDaemonSummary | null; audit: MeshAuditSummary | null }
  | null = null;

async function readStatusSummary(): Promise<{
  daemon: MeshDaemonSummary | null;
  audit: MeshAuditSummary | null;
}> {
  const now = Date.now();
  if (statusCache && now - statusCache.at < STATUS_CACHE_MS) {
    return { daemon: statusCache.daemon, audit: statusCache.audit };
  }
  const status = await callMeshDaemon("/mesh/v1/status", 3000);
  if (!status.ok) return { daemon: null, audit: null };
  const summary = summarizeStatus(status.body);
  statusCache = { at: now, ...summary };
  return summary;
}

function failureOf(result: Extract<MeshCallResult, { ok: false }>): {
  status: number;
  problem: MeshProblem;
} {
  const authority =
    result.kind === "operator_token_unavailable" || result.kind === "daemon_unauthorized";
  const state: MeshProblemState =
    result.kind === "daemon_offline"
      ? "offline"
      : result.kind === "workspace_uninitialized"
        ? "empty"
        : authority
          ? "authority_missing"
          : "error";
  return {
    status: state === "error" ? 502 : 503,
    problem: {
      state,
      error: result.kind,
      message: result.message,
      request_id: result.requestId,
    },
  };
}

/**
 * Read `usb-mesh-state/v1` plus the daemon/audit summaries from
 * `GET /mesh/v1/status`. Two loopback calls at most; no retry. When the status
 * read fails the state body is still returned, with `daemon`/`audit` null so no
 * caller can mistake a missing answer for a known value.
 */
export async function readMeshState(search = ""): Promise<MeshStateResult> {
  const [state, summary] = await Promise.all([
    callMeshDaemon(`/mesh/v1/state${search}`, 3000),
    readStatusSummary(),
  ]);
  if (!state.ok) return { ok: false, ...failureOf(state) };
  if (!isMeshStateBody(state.body)) {
    return {
      ok: false,
      status: 502,
      problem: {
        state: "error",
        error: "daemon_contract_mismatch",
        message: "The daemon answered with a schema the Command Center does not read.",
        request_id: newRequestId(),
      },
    };
  }
  return {
    ok: true,
    body: {
      ...state.body,
      daemon: summary.daemon,
      audit: summary.audit,
    },
  };
}

/** `GET /api/mesh/audit` and the settings "Verify chain" action. */
export async function readMeshAudit(): Promise<MeshAuditResult> {
  const status = await callMeshDaemon("/mesh/v1/status", 2000);
  if (!status.ok) return { ok: false, ...failureOf(status) };
  const summary = summarizeStatus(status.body);
  return { ok: true, daemon: summary.daemon, audit: summary.audit, request_id: newRequestId() };
}

export const COMMAND_HEADER = "x-usb-mesh-command";

/** The only mutations the daemon exposes with operator authority (ui.md §8). */
export const COMMAND_NAMES = [
  "force_unlock",
  "resolve_conflict",
  "assign_task",
  "cancel_task",
  "set_trust",
  "create_council",
] as const;

export type CommandName = (typeof COMMAND_NAMES)[number];

const TRUST_TARGETS = new Set(["TRUSTED", "VERIFIED", "RESTRICTED"]);
const CONFLICT_RESOLUTIONS = new Set(["deny", "revoke_holder", "queue"]);
const COUNCIL_THRESHOLDS = new Set(["MAJORITY", "UNANIMOUS"]);

export interface CommandEnvelope {
  command: CommandName;
  params: Record<string, unknown>;
}

export type CommandParseResult =
  | { ok: true; envelope: CommandEnvelope }
  | { ok: false; status: number; error: string; message: string };

export type CommandValidation =
  | { ok: true; envelope: CommandEnvelope }
  | { ok: false; status: number; error: string; message: string };

function refusal(status: number, error: string, message: string): CommandValidation {
  return { ok: false, status, error, message };
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

/**
 * CSRF/cross-origin gate for `POST /api/mesh/command` (ui.md §7).
 *
 * - the custom header cannot be set by a cross-site form or a simple request;
 * - `application/json` forces a CORS preflight, so a cross-site POST is refused
 *   before it reaches this handler in a browser;
 * - an `Origin`, when present, must equal the app origin; a foreign one is
 *   refused even though the loopback daemon also validates its own.
 */
export function validateCommandRequest(input: {
  method: string;
  origin: string | null;
  requestOrigin: string;
  contentType: string | null;
  commandHeader: string | null;
  rawBody: string;
}): CommandValidation {
  if (input.method !== "POST") {
    return refusal(405, "method_not_allowed", "Operator commands are POST-only.");
  }
  if (input.commandHeader === null || input.commandHeader.trim().length === 0) {
    return refusal(
      400,
      "command_header_missing",
      `The ${COMMAND_HEADER} header is required for operator commands.`,
    );
  }
  if (input.origin !== null && input.origin !== input.requestOrigin) {
    return refusal(403, "origin_not_allowed", "A cross-origin operator command was refused.");
  }
  if (
    input.contentType === null ||
    !/^application\/json(\s*;|$)/i.test(input.contentType.trim())
  ) {
    return refusal(415, "content_type_must_be_json", "Operator commands must be JSON.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(input.rawBody);
  } catch {
    return refusal(400, "body_not_json", "The operator command body is not valid JSON.");
  }
  const body = asRecord(parsed);
  if (body === null) {
    return refusal(400, "body_not_object", "The operator command body must be a JSON object.");
  }
  const command = body.command;
  if (typeof command !== "string" || !(COMMAND_NAMES as readonly string[]).includes(command)) {
    return refusal(400, "unknown_command", "The command is not in the operator command set.");
  }
  const params = asRecord(body.params) ?? {};
  const envelope: CommandEnvelope = { command: command as CommandName, params };
  const shape = commandRequestFor(envelope);
  if ("error" in shape) return refusal(400, shape.error, shape.message);
  return { ok: true, envelope };
}

export type CommandRequest =
  | { path: string; body: Record<string, unknown> }
  | { error: string; message: string };

/**
 * Translate a validated command into the daemon route that owns it. The
 * mapping is deliberately closed: no passthrough of an arbitrary path or body,
 * and no command the daemon does not expose.
 */
export function commandRequestFor(envelope: CommandEnvelope): CommandRequest {
  const p = envelope.params;
  switch (envelope.command) {
    case "force_unlock": {
      const resourceId = nonEmptyString(p.resource_id);
      if (resourceId === null) return { error: "resource_id_required", message: "A resource id is required." };
      return {
        path: `/mesh/v1/resources/${encodeURIComponent(resourceId)}/force-unlock`,
        body: { reason: nonEmptyString(p.reason) ?? "operator_force_unlock" },
      };
    }
    case "resolve_conflict": {
      const conflictId = nonEmptyString(p.conflict_id);
      const resolution = nonEmptyString(p.resolution);
      if (conflictId === null) return { error: "conflict_id_required", message: "A conflict id is required." };
      if (resolution === null || !CONFLICT_RESOLUTIONS.has(resolution)) {
        return { error: "resolution_invalid", message: "Resolution must be deny, revoke_holder or queue." };
      }
      return {
        path: `/mesh/v1/conflicts/${encodeURIComponent(conflictId)}/resolve`,
        body: { resolution, note: nonEmptyString(p.note) ?? null },
      };
    }
    case "assign_task": {
      const taskId = nonEmptyString(p.task_id);
      const agentId = nonEmptyString(p.agent_id);
      if (taskId === null) return { error: "task_id_required", message: "A task id is required." };
      if (agentId === null) return { error: "agent_id_required", message: "An agent id is required." };
      return {
        path: `/mesh/v1/tasks/${encodeURIComponent(taskId)}/assign`,
        body: { agent_id: agentId, reassign: p.reassign === true },
      };
    }
    case "cancel_task": {
      const taskId = nonEmptyString(p.task_id);
      const reason = nonEmptyString(p.reason);
      if (taskId === null) return { error: "task_id_required", message: "A task id is required." };
      if (reason === null) return { error: "reason_required", message: "A cancellation reason is required." };
      return {
        path: `/mesh/v1/tasks/${encodeURIComponent(taskId)}/cancel`,
        body: { reason },
      };
    }
    case "set_trust": {
      const agentId = nonEmptyString(p.agent_id);
      const trustLevel = nonEmptyString(p.trust_level);
      if (agentId === null) return { error: "agent_id_required", message: "An agent id is required." };
      if (trustLevel === null || !TRUST_TARGETS.has(trustLevel)) {
        return {
          error: "trust_level_invalid",
          message: "Only TRUSTED, VERIFIED or RESTRICTED can be granted from the Command Center.",
        };
      }
      return {
        path: `/mesh/v1/agents/${encodeURIComponent(agentId)}/trust`,
        body: { trust_level: trustLevel },
      };
    }
    case "create_council": {
      const name = nonEmptyString(p.name);
      if (name === null) return { error: "council_name_required", message: "A Council name is required." };
      const members = Array.isArray(p.members)
        ? p.members.filter((value): value is string => typeof value === "string" && value.trim().length > 0)
        : [];
      if (members.length === 0) {
        return { error: "council_members_required", message: "At least one member is required." };
      }
      const threshold = nonEmptyString(p.threshold) ?? "MAJORITY";
      if (!COUNCIL_THRESHOLDS.has(threshold)) {
        return { error: "threshold_invalid", message: "Threshold must be MAJORITY or UNANIMOUS." };
      }
      const quorum = typeof p.quorum === "number" && Number.isInteger(p.quorum) ? p.quorum : members.length;
      if (quorum < 1 || quorum > members.length) {
        return { error: "quorum_invalid", message: "Quorum must be between 1 and the member count." };
      }
      return {
        path: "/mesh/v1/councils",
        body: { name, members: [...new Set(members)], threshold, quorum },
      };
    }
    default:
      return { error: "unknown_command", message: "The command is not in the operator command set." };
  }
}

export type CommandResult =
  | {
      ok: true;
      command: CommandName;
      request_id: string;
      result: unknown;
      audit: MeshAuditSummary | null;
    }
  | { ok: false; status: number; problem: MeshProblem };

/**
 * Forward one already-validated command to the daemon with the operator token
 * added server-side. The daemon's own audit entry is the record of the action;
 * the chain head returned here is read back from the daemon, never invented.
 */
export async function executeMeshCommand(envelope: CommandEnvelope): Promise<CommandResult> {
  const request = commandRequestFor(envelope);
  if ("error" in request) {
    return {
      ok: false,
      status: 400,
      problem: {
        state: "error",
        error: request.error,
        message: request.message,
        request_id: newRequestId(),
      },
    };
  }
  const result = await callMeshDaemonJson(request.path, request.body, 2000);
  if (!result.ok) return { ok: false, ...failureOf(result) };
  const status = await callMeshDaemon("/mesh/v1/status", 2000);
  const summary = status.ok ? summarizeStatus(status.body) : { daemon: null, audit: null };
  return {
    ok: true,
    command: envelope.command,
    request_id: newRequestId(),
    result: result.body,
    audit: summary.audit,
  };
}
