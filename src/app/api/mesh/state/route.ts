/**
 * `GET /api/mesh/state` — thin server-side proxy of the local daemon's
 * `GET /mesh/v1/state` (docs/agent-mesh/ui.md §2).
 *
 * The operator token is read from `operator.token` / `$USB_MESH_OPERATOR_TOKEN`
 * on the server and added to the loopback call. It is never returned, logged or
 * embedded in a URL. When no live daemon is advertised the handler answers
 * `503 {"error":"daemon_offline"}`; the screen renders the offline state, not an
 * error boundary, and never falls back to an earlier read.
 */
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import {
  callMeshDaemon,
  isMeshStateBody,
  newRequestId,
  type MeshCallResult,
} from "@/lib/mesh-daemon";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = "no-store, no-cache, must-revalidate";

function failureResponse(result: Extract<MeshCallResult, { ok: false }>): NextResponse {
  const authority =
    result.kind === "operator_token_unavailable" || result.kind === "daemon_unauthorized";
  const body = {
    error: result.kind,
    state: result.kind === "daemon_offline" ? "offline" : authority ? "authority_missing" : "error",
    message: result.message,
    request_id: result.requestId,
  };
  const status = result.kind === "daemon_offline" || authority ? 503 : 502;
  return NextResponse.json(body, {
    status,
    headers: { "Cache-Control": NO_STORE },
  });
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const search = new URL(request.url).search;
  const result = await callMeshDaemon(`/mesh/v1/state${search}`, 3000);
  if (!result.ok) return failureResponse(result);

  if (!isMeshStateBody(result.body)) {
    return NextResponse.json(
      {
        error: "daemon_contract_mismatch",
        state: "error",
        message: "The daemon answered with a schema the Command Center does not read.",
        request_id: newRequestId(),
      },
      { status: 502, headers: { "Cache-Control": NO_STORE } },
    );
  }

  const body = result.body as {
    agents?: unknown;
    messages?: unknown;
    counts?: unknown;
    cursor?: unknown;
  };
  if (
    typeof body.agents !== "object" ||
    body.agents === null ||
    typeof body.messages !== "object" ||
    body.messages === null ||
    typeof body.counts !== "object" ||
    body.counts === null ||
    typeof body.cursor !== "string"
  ) {
    return NextResponse.json(
      {
        error: "daemon_contract_mismatch",
        state: "error",
        message: "The daemon state is missing agents, messages, counts or a cursor.",
        request_id: newRequestId(),
      },
      { status: 502, headers: { "Cache-Control": NO_STORE } },
    );
  }

  return NextResponse.json(result.body, {
    status: 200,
    headers: {
      "Cache-Control": NO_STORE,
      "X-USB-Mesh-Daemon-Version": result.context.daemon.daemon_version,
    },
  });
}
