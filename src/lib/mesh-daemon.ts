/**
 * Server-only bridge to the local USB Agent Mesh daemon (design-brief D5/D11).
 *
 * This module is imported only from `src/app/api/mesh/*` route handlers. It
 * discovers the daemon the same way the runtime does — `daemon.json` under
 * `~/.usb-mesh/<ws>/` (or `$USB_MESH_HOME`) — and reads the operator token from
 * `operator.token` (0600) or `$USB_MESH_OPERATOR_TOKEN`. The token is added to
 * the loopback call here and never leaves the server: no route response, log
 * line, URL or client bundle ever contains it.
 *
 * It deliberately does not import `@peepsick/usb-mesh`: `/api/mesh/*` must stay
 * removable without touching the package (D11), and the runtime is not a Next
 * dependency. The daemon wire shapes used below are the phase-1 contracts from
 * `docs/agent-mesh/protocol.md` §10.2 and `packages/mesh/src/runtime/daemon.ts`.
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const STATE_SCHEMA = "usb-mesh-state/v1";
export const PROTOCOL_VERSION = "usb-mesh-protocol/v1";

const WORKSPACE_ID_PATTERN = /^ws_[0-9A-HJKMNP-TV-Z]{26}$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export interface MeshDaemonInfo {
  pid: number;
  host: string;
  port: number;
  workspace_id: string;
  protocol_version: string;
  daemon_version: string;
  started_at: string;
}

export interface MeshDaemonContext {
  baseUrl: string;
  stateDir: string;
  daemon: MeshDaemonInfo;
  operatorToken: string;
}

export type MeshDaemonLookup =
  | { ok: true; context: MeshDaemonContext }
  | {
      ok: false;
      reason: "workspace_uninitialized" | "daemon_offline" | "operator_token_unavailable";
      message: string;
    };

export type MeshCallFailureKind =
  | "workspace_uninitialized"
  | "daemon_offline"
  | "operator_token_unavailable"
  | "daemon_unauthorized"
  | "daemon_error";

export type MeshCallResult =
  | {
      ok: true;
      status: number;
      body: unknown;
      context: MeshDaemonContext;
    }
  | {
      ok: false;
      kind: MeshCallFailureKind;
      status?: number;
      message: string;
      requestId: string;
    };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readTextFile(file: string): string | null {
  try {
    const value = fs.readFileSync(file, "utf8").trim();
    return value.length > 0 ? value : null;
  } catch {
    return null;
  }
}

function readJsonFile(file: string): unknown {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as unknown;
  } catch {
    return null;
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means the process exists but belongs to another user.
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function defaultStateRoot(): string {
  const explicit = process.env.USB_MESH_HOME;
  if (explicit && explicit.length > 0) return path.resolve(explicit);
  const home = process.env.HOME ?? process.env.USERPROFILE ?? os.homedir();
  return path.join(home, ".usb-mesh");
}

/**
 * Resolve the workspace state directory: explicit override, `$USB_MESH_WORKSPACE`,
 * the `current` pointer the CLI writes, or the single workspace present.
 */
function resolveStateDir(): string | null {
  const explicitDir = process.env.USB_MESH_STATE_DIR;
  if (explicitDir && explicitDir.length > 0) return path.resolve(explicitDir);

  const root = defaultStateRoot();
  const selected = process.env.USB_MESH_WORKSPACE;
  if (selected !== undefined && selected.length > 0) {
    if (!WORKSPACE_ID_PATTERN.test(selected)) return null;
    return path.join(root, selected);
  }

  const current = readTextFile(path.join(root, "current"));
  if (current !== null) {
    if (!WORKSPACE_ID_PATTERN.test(current)) return null;
    // Runtime-only discovery path under the operator's home directory; it must
    // never be traced into the Next server bundle.
    return path.join(/* turbopackIgnore: true */ root, current);
  }

  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(/* turbopackIgnore: true */ root, { withFileTypes: true });
  } catch {
    return null;
  }
  const workspaces = entries
    .filter((entry) => entry.isDirectory() && WORKSPACE_ID_PATTERN.test(entry.name))
    .map((entry) => path.join(root, entry.name))
    .filter((dir) => fs.existsSync(path.join(dir, "store.json")));
  return workspaces.length === 1 ? workspaces[0] : null;
}

function readDaemonInfo(stateDir: string): MeshDaemonInfo | null {
  const raw = readJsonFile(path.join(stateDir, "daemon.json"));
  if (!isRecord(raw)) return null;
  if (raw.schema !== "usb-mesh-daemon/v1") return null;
  const { pid, host, port, workspace_id, protocol_version, daemon_version, started_at } = raw;
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) return null;
  if (typeof host !== "string" || !LOOPBACK_HOSTS.has(host)) return null;
  if (typeof port !== "number" || !Number.isInteger(port) || port <= 0 || port > 65535) return null;
  if (typeof workspace_id !== "string" || !WORKSPACE_ID_PATTERN.test(workspace_id)) return null;
  if (typeof protocol_version !== "string") return null;
  if (typeof daemon_version !== "string") return null;
  if (typeof started_at !== "string") return null;
  if (!isProcessAlive(pid)) return null;
  return {
    pid,
    host,
    port,
    workspace_id,
    protocol_version,
    daemon_version,
    started_at,
  };
}

/**
 * POSIX-only owner check, matching the runtime's own refusal to read a secret
 * other local users can read. Windows relies on the per-user ACL.
 */
function tokenFileIsOwnerOnly(file: string): boolean {
  if (process.platform === "win32") return true;
  try {
    const stat = fs.statSync(file);
    return (stat.mode & 0o077) === 0;
  } catch {
    return false;
  }
}

function readOperatorToken(stateDir: string): string | null {
  const override = process.env.USB_MESH_OPERATOR_TOKEN;
  if (override && override.trim().length > 0) return override.trim();
  const file = path.join(stateDir, "operator.token");
  if (!tokenFileIsOwnerOnly(file)) return null;
  return readTextFile(file);
}

export function lookupMeshDaemon(): MeshDaemonLookup {
  const stateDir = resolveStateDir();
  if (stateDir === null) {
    return {
      ok: false,
      reason: "workspace_uninitialized",
      message: "No USB mesh workspace has been initialized for the current user.",
    };
  }
  const daemon = readDaemonInfo(stateDir);
  if (daemon === null) {
    return {
      ok: false,
      reason: "daemon_offline",
      message: "No live USB mesh daemon is advertised for this workspace.",
    };
  }
  const operatorToken = readOperatorToken(stateDir);
  if (operatorToken === null) {
    return {
      ok: false,
      reason: "operator_token_unavailable",
      message: "The operator token could not be read from the daemon file.",
    };
  }
  return {
    ok: true,
    context: {
      baseUrl: `http://${daemon.host}:${daemon.port}`,
      stateDir,
      daemon,
      operatorToken,
    },
  };
}

export function newRequestId(): string {
  try {
    return randomUUID();
  } catch {
    return `req_${Date.now().toString(36)}`;
  }
}

function failure(
  kind: MeshCallFailureKind,
  message: string,
  extra: { status?: number; requestId?: string } = {},
): MeshCallResult {
  return {
    ok: false,
    kind,
    message,
    status: extra.status,
    requestId: extra.requestId ?? newRequestId(),
  };
}

/**
 * One loopback call to the daemon with operator authority. No retry: the browser
 * owns retry, and a retrying handler would hide an outage (ui.md §2.3).
 */
async function callDaemon(
  pathname: string,
  method: "GET" | "POST",
  body: unknown,
  timeoutMs: number,
): Promise<MeshCallResult> {
  const lookup = lookupMeshDaemon();
  if (!lookup.ok) return failure(lookup.reason, lookup.message);

  const { context } = lookup;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(250, timeoutMs));
  try {
    const response = await fetch(`${context.baseUrl}${pathname}`, {
      method,
      headers: {
        accept: "application/json",
        authorization: `Bearer ${context.operatorToken}`,
        ...(method === "POST" ? { "content-type": "application/json" } : {}),
      },
      ...(method === "POST" ? { body: JSON.stringify(body ?? {}) } : {}),
      cache: "no-store",
      signal: controller.signal,
    });
    const text = await response.text();
    let parsed: unknown = null;
    try {
      parsed = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (response.status === 401 || response.status === 403) {
      return failure(
        "daemon_unauthorized",
        "The daemon rejected the operator authority for this workspace.",
        { status: response.status },
      );
    }
    if (!response.ok) {
      const detail =
        parsed !== null && isRecord(parsed) && isRecord(parsed.error) && typeof parsed.error.detail === "string"
          ? parsed.error.detail
          : null;
      return failure(
        "daemon_error",
        detail !== null
          ? `The daemon refused the request: ${detail}.`
          : `The daemon answered ${response.status} for ${pathname}.`,
        { status: response.status },
      );
    }
    return { ok: true, status: response.status, body: parsed, context };
  } catch {
    // Timeout, refused connection or a daemon.json pointing at a dead port:
    // all are "offline" to the operator, never a cached earlier read.
    return failure("daemon_offline", "The local mesh daemon did not answer on its loopback port.");
  } finally {
    clearTimeout(timer);
  }
}

export async function callMeshDaemon(
  pathname: string,
  timeoutMs = 3000,
): Promise<MeshCallResult> {
  return callDaemon(pathname, "GET", undefined, timeoutMs);
}

/**
 * Operator-authorized POST. The body is JSON and the operator token is added
 * here, server-side; the caller never sees either the token or the request that
 * carried it.
 */
export async function callMeshDaemonJson(
  pathname: string,
  body: unknown,
  timeoutMs = 2000,
): Promise<MeshCallResult> {
  return callDaemon(pathname, "POST", body, timeoutMs);
}

/** Encode a `log_seq` the same way the runtime does (`base64url("v1:<n>")`). */
export function encodeCursor(logSeq: number): string {
  return Buffer.from(`v1:${logSeq}`, "utf8").toString("base64url");
}

/** Decode a runtime cursor; returns null for a malformed/opaque-looking value. */
export function decodeCursor(cursor: string): number | null {
  try {
    const decoded = Buffer.from(cursor, "base64url").toString("utf8");
    const match = /^v1:(\d+)$/.exec(decoded);
    if (!match) return null;
    const seq = Number(match[1]);
    return Number.isSafeInteger(seq) && seq >= 0 ? seq : null;
  } catch {
    return null;
  }
}

export function isMeshStateBody(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && value.schema === STATE_SCHEMA;
}

/** Subset of `GET /mesh/v1/status` the Command Center renders (ui.md §1/§4). */
export interface MeshDaemonSummary {
  status: "online";
  version: string;
  bind: string;
  pid: number;
  started_at: string;
  uptime_ms: number;
  workspace_id: string;
}

/** `GET /mesh/v1/status` recomputes `audit.verify()`, so this is a live result. */
export interface MeshAuditSummary {
  ok: boolean;
  entries: number;
  last_hash: string;
}

export interface MeshStatusSummary {
  daemon: MeshDaemonSummary | null;
  audit: MeshAuditSummary | null;
}

export function summarizeStatus(value: unknown): MeshStatusSummary {
  if (!isRecord(value)) return { daemon: null, audit: null };
  const daemon: MeshDaemonSummary | null =
    typeof value.daemon_version === "string" &&
    typeof value.host === "string" &&
    typeof value.pid === "number" &&
    Number.isInteger(value.pid) &&
    typeof value.started_at === "string" &&
    typeof value.workspace_id === "string"
      ? {
          status: "online",
          version: value.daemon_version,
          bind: value.host,
          pid: value.pid,
          started_at: value.started_at,
          uptime_ms:
            typeof value.uptime_s === "number" && Number.isFinite(value.uptime_s)
              ? Math.max(0, Math.trunc(value.uptime_s * 1000))
              : 0,
          workspace_id: value.workspace_id,
        }
      : null;
  const auditRecord = isRecord(value.audit) ? value.audit : null;
  const audit: MeshAuditSummary | null =
    auditRecord !== null &&
    typeof auditRecord.ok === "boolean" &&
    typeof auditRecord.entries === "number" &&
    typeof auditRecord.last_hash === "string"
      ? {
          ok: auditRecord.ok,
          entries: auditRecord.entries,
          last_hash: auditRecord.last_hash,
        }
      : null;
  return { daemon, audit };
}
