/**
 * `GET /api/mesh/audit` — audit-chain summary and live verification
 * (docs/agent-mesh/ui.md §3.8, §7).
 *
 * The daemon recomputes `audit.verify()` on every `GET /mesh/v1/status`, so this
 * read is a real verification of the on-disk SHA-256 chain, not a cached claim.
 * A broken chain is reported, never repaired. No token, path or file name is
 * returned.
 */
import { NextResponse } from "next/server";
import { readMeshAudit } from "@/lib/mesh-proxy";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = "no-store, no-cache, must-revalidate";

export async function GET(): Promise<NextResponse> {
  const result = await readMeshAudit();
  if (!result.ok) {
    return NextResponse.json(result.problem, {
      status: result.status,
      headers: { "Cache-Control": NO_STORE },
    });
  }
  return NextResponse.json(
    {
      schema: "usb-mesh-audit-summary/v1",
      daemon: result.daemon,
      audit: result.audit,
      request_id: result.request_id,
      verified_at: new Date().toISOString(),
    },
    { status: 200, headers: { "Cache-Control": NO_STORE } },
  );
}
