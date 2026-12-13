/**
 * `POST /api/mesh/command` — the only mutating Command Center route
 * (docs/agent-mesh/ui.md §2, §7).
 *
 * Request contract:
 *   - `POST` only;
 *   - `content-type: application/json`;
 *   - header `x-usb-mesh-command: 1`;
 *   - same origin: a present `Origin` must equal this app's origin; a foreign
 *     `Origin` is refused. An absent `Origin` (CLI/native client) is accepted
 *     because the custom header cannot be attached cross-site without preflight.
 *
 * A request that fails any check is refused **before** any daemon call, so it is
 * never forwarded and never audited as an operator action. Accepted commands are
 * forwarded with the operator token added server-side; the response carries no
 * token. The daemon's own operator routes append the audit entry, and the chain
 * head returned here is read back from the daemon.
 */
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import {
  COMMAND_HEADER,
  executeMeshCommand,
  validateCommandRequest,
} from "@/lib/mesh-proxy";
import { newRequestId } from "@/lib/mesh-daemon";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = "no-store, no-cache, must-revalidate";
const BODY_LIMIT_BYTES = 64 * 1024;
const RATE_LIMIT = 30;
const RATE_WINDOW_MS = 60_000;

/**
 * Courtesy limit (ui.md §7). The daemon's own operator limiter is the control;
 * this only stops a stuck UI from hammering the loopback socket. Module state is
 * per server process, which is exactly the scope this courtesy has.
 */
const recentCommands: number[] = [];

function rateLimited(now: number): boolean {
  while (recentCommands.length > 0 && now - recentCommands[0] > RATE_WINDOW_MS) {
    recentCommands.shift();
  }
  if (recentCommands.length >= RATE_LIMIT) return true;
  recentCommands.push(now);
  return false;
}

function refusal(
  status: number,
  error: string,
  message: string,
  extra: Record<string, unknown> = {},
): NextResponse {
  return NextResponse.json(
    { state: "error", error, message, request_id: extra.request_id ?? null, ...extra },
    { status, headers: { "Cache-Control": NO_STORE } },
  );
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const requestId = newRequestId();
  if (rateLimited(Date.now())) {
    return NextResponse.json(
      {
        state: "error",
        error: "rate_limited",
        message: "Too many operator commands; wait before trying again.",
        request_id: requestId,
      },
      {
        status: 429,
        headers: { "Cache-Control": NO_STORE, "Retry-After": "10" },
      },
    );
  }

  if (request.headers.get("content-length") !== null) {
    const declared = Number(request.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > BODY_LIMIT_BYTES) {
      return refusal(413, "body_too_large", "The operator command body is too large.");
    }
  }

  let rawBody: string;
  try {
    rawBody = await request.text();
  } catch {
    return refusal(400, "body_unreadable", "The operator command body could not be read.");
  }
  if (rawBody.length > BODY_LIMIT_BYTES) {
    return refusal(413, "body_too_large", "The operator command body is too large.");
  }

  const validation = validateCommandRequest({
    method: request.method,
    origin: request.headers.get("origin"),
    // `request.url` can carry the dev server's internal host; the browser's
    // Origin matches the Host header the request actually arrived on.
    requestOrigin: (() => {
      const host = request.headers.get("host");
      if (host !== null && host.length > 0) {
        const proto =
          request.headers.get("x-forwarded-proto") ??
          new URL(request.url).protocol.replace(":", "");
        return `${proto}://${host}`;
      }
      return new URL(request.url).origin;
    })(),
    contentType: request.headers.get("content-type"),
    commandHeader: request.headers.get(COMMAND_HEADER),
    rawBody,
  });
  if (!validation.ok) {
    return refusal(validation.status, validation.error, validation.message, {
      request_id: requestId,
    });
  }

  const result = await executeMeshCommand(validation.envelope);
  if (!result.ok) {
    // Offline, authority or a daemon refusal: report it, never retry silently.
    return NextResponse.json(
      { ...result.problem, request_id: requestId, command: validation.envelope.command },
      { status: result.status, headers: { "Cache-Control": NO_STORE } },
    );
  }

  return NextResponse.json(
    {
      schema: "usb-mesh-command-result/v1",
      ok: true,
      command: result.command,
      request_id: requestId,
      result: result.result,
      audit: result.audit,
      accepted_at: new Date().toISOString(),
    },
    { status: 200, headers: { "Cache-Control": NO_STORE } },
  );
}
