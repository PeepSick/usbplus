/**
 * `GET /api/mesh/messages?cursor=&limit=` — paging proxy for the messenger.
 *
 * It first calls the daemon's documented read route with operator authority
 * (ui.md §2). Phase 1's `GET /mesh/v1/messages` authenticates an *agent session*
 * token, not the operator token, so that call answers 401/403. This handler then
 * projects the same page from the operator-readable state snapshot and says so
 * in the `source` field and the `x-usb-mesh-source` header — the data is still
 * the daemon's recorded log, never invented. Cursors are opaque; they are echoed
 * back exactly as the runtime encodes them (`base64url("v1:<log_seq>")`).
 */
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import {
  callMeshDaemon,
  decodeCursor,
  encodeCursor,
  isMeshStateBody,
  newRequestId,
  type MeshCallResult,
} from "@/lib/mesh-daemon";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = "no-store, no-cache, must-revalidate";
const LIMIT_DEFAULT = 50;
const LIMIT_MAX = 500;

interface MessagePage {
  protocol_version?: string;
  items: unknown[];
  cursor: string;
  has_more: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function failureResponse(result: Extract<MeshCallResult, { ok: false }>): NextResponse {
  const authority =
    result.kind === "operator_token_unavailable" || result.kind === "daemon_unauthorized";
  const body = {
    error: result.kind,
    state:
      result.kind === "daemon_offline"
        ? "offline"
        : result.kind === "workspace_uninitialized"
          ? "empty"
          : authority
            ? "authority_missing"
            : "error",
    message: result.message,
    request_id: result.requestId,
  };
  const status =
    result.kind === "daemon_offline" || result.kind === "workspace_uninitialized" || authority
      ? 503
      : 502;
  return NextResponse.json(body, { status, headers: { "Cache-Control": NO_STORE } });
}

function parseLimit(raw: string | null): number {
  const value = Number(raw ?? LIMIT_DEFAULT);
  if (!Number.isFinite(value)) return LIMIT_DEFAULT;
  return Math.min(LIMIT_MAX, Math.max(1, Math.trunc(value)));
}

function asPage(body: unknown): MessagePage | null {
  if (!isRecord(body) || !Array.isArray(body.items) || typeof body.cursor !== "string") {
    return null;
  }
  return {
    protocol_version: typeof body.protocol_version === "string" ? body.protocol_version : undefined,
    items: body.items,
    cursor: body.cursor,
    has_more: body.has_more === true,
  };
}

/**
 * Project a message page from `usb-mesh-state/v1` exactly as the daemon's read
 * route does: `log_seq > after`, ascending, capped at `limit`.
 */
function projectPage(state: unknown, after: number, limit: number): MessagePage | null {
  if (!isMeshStateBody(state)) return null;
  const messages = state.messages;
  if (!isRecord(messages)) return null;
  const rows = Object.values(messages).filter((row): row is Record<string, unknown> => {
    return isRecord(row) && typeof row.log_seq === "number" && Number.isFinite(row.log_seq);
  });
  const items = rows
    .filter((row) => (row.log_seq as number) > after)
    .sort((a, b) => (a.log_seq as number) - (b.log_seq as number))
    .slice(0, limit);
  const lastSeq =
    items.length > 0 ? (items[items.length - 1].log_seq as number) : after;
  const head = typeof state.seq === "number" ? state.seq : lastSeq;
  return {
    protocol_version: typeof state.protocol_version === "string" ? state.protocol_version : undefined,
    items,
    cursor: encodeCursor(lastSeq),
    has_more: head > lastSeq,
  };
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const url = new URL(request.url);
  const cursorParam = url.searchParams.get("cursor");
  const limit = parseLimit(url.searchParams.get("limit"));

  if (cursorParam !== null && decodeCursor(cursorParam) === null) {
    return NextResponse.json(
      {
        error: "cursor_invalid",
        state: "error",
        message: "The message cursor is not one the daemon issued.",
        request_id: newRequestId(),
      },
      { status: 400, headers: { "Cache-Control": NO_STORE } },
    );
  }

  const query = new URLSearchParams();
  if (cursorParam !== null) query.set("cursor", cursorParam);
  query.set("limit", String(limit));

  const direct = await callMeshDaemon(`/mesh/v1/messages?${query.toString()}`, 3000);
  if (direct.ok) {
    const page = asPage(direct.body);
    if (page !== null) {
      return NextResponse.json(
        { ...page, source: "daemon" },
        {
          status: 200,
          headers: {
            "Cache-Control": NO_STORE,
            "X-USB-Mesh-Source": "daemon",
          },
        },
      );
    }
  } else if (direct.kind === "daemon_offline" || direct.kind === "operator_token_unavailable") {
    return failureResponse(direct);
  }

  // Contract mismatch path: the daemon's read route wants an agent session token.
  const snapshot = await callMeshDaemon("/mesh/v1/state", 3000);
  if (!snapshot.ok) return failureResponse(snapshot);

  const page = projectPage(snapshot.body, cursorParam === null ? 0 : decodeCursor(cursorParam) ?? 0, limit);
  if (page === null) {
    return NextResponse.json(
      {
        error: "daemon_contract_mismatch",
        state: "error",
        message: "The daemon state does not carry a message map this screen can page.",
        request_id: newRequestId(),
      },
      { status: 502, headers: { "Cache-Control": NO_STORE } },
    );
  }

  return NextResponse.json(
    { ...page, source: "state" },
    {
      status: 200,
      headers: {
        "Cache-Control": NO_STORE,
        "X-USB-Mesh-Source": "state",
      },
    },
  );
}
