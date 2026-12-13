/**
 * `GET /api/mesh/state` — thin server-side proxy of the local daemon's
 * `GET /mesh/v1/state` (docs/agent-mesh/ui.md §2).
 *
 * The response is the daemon snapshot plus a `daemon` summary and the live
 * `audit` chain head read from `GET /mesh/v1/status`. The operator token is
 * read from `operator.token` / `$USB_MESH_OPERATOR_TOKEN` on the server and
 * added to the loopback call; it is never returned, logged or embedded in a URL.
 * When no live daemon is advertised the handler answers `503` with `state:
 * "offline"` (or `"empty"` / `"authority_missing"`); the screen renders the exact
 * state, not an error boundary, and never falls back to an earlier read.
 */
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { newRequestId } from "@/lib/mesh-daemon";
import { readMeshState } from "@/lib/mesh-proxy";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = "no-store, no-cache, must-revalidate";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const result = await readMeshState(new URL(request.url).search);
  if (!result.ok) {
    return NextResponse.json(result.problem, {
      status: result.status,
      headers: { "Cache-Control": NO_STORE },
    });
  }

  const body = result.body;
  if (
    !isRecord(body.agents) ||
    !isRecord(body.messages) ||
    !isRecord(body.counts) ||
    typeof body.cursor !== "string"
  ) {
    return NextResponse.json(
      {
        state: "error",
        error: "daemon_contract_mismatch",
        message: "The daemon state is missing agents, messages, counts or a cursor.",
        request_id: newRequestId(),
      },
      { status: 502, headers: { "Cache-Control": NO_STORE } },
    );
  }

  return NextResponse.json(body, {
    status: 200,
    headers: {
      "Cache-Control": NO_STORE,
      ...(isRecord(body.daemon) && typeof body.daemon.version === "string"
        ? { "X-USB-Mesh-Daemon-Version": body.daemon.version }
        : {}),
    },
  });
}
