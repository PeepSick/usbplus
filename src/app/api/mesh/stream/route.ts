/**
 * `GET /api/mesh/stream` — live feed for the Command Center.
 *
 * **Contract note:** phase 1 of `@peepsick/usb-mesh` has no daemon SSE endpoint
 * (ui.md §2 plans `GET /mesh/v1/events`; `packages/mesh/src/runtime/daemon.ts`
 * exposes HTTP JSON + WebSocket only). This handler is therefore a server-side
 * **polling bridge**, not a pass-through proxy: every 2s one shared server-side
 * reader fetches the enriched state payload `/api/mesh/state` serves and fans out
 * one `event: state` frame to each attached browser whose cursor moved. The
 * shared reader keeps multiple Command Center tabs from multiplying the
 * daemon's operator-read rate (the daemon allows 60/min; one per-tab loop would
 * consume that budget on its own). No event is synthesized and no cached
 * snapshot is replayed after a failed read.
 *
 * `Last-Event-ID` is honoured per client: a reconnect at the cursor the client
 * already has does not replay that frame. Comment heartbeats keep proxies from
 * buffering the connection. When the daemon goes away the bridge sends one
 * `event: daemon` frame and closes; each browser switches to its 5s polling
 * fallback and retries SSE later.
 */
import type { NextRequest } from "next/server";
import { readMeshState } from "@/lib/mesh-proxy";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const POLL_MS = 2000;
const HEARTBEAT_MS = 15000;

const STREAM_HEADERS: Record<string, string> = {
  "Content-Type": "text/event-stream; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate, no-transform",
  Connection: "keep-alive",
  "X-Accel-Buffering": "no",
};

interface BridgeClient {
  controller: ReadableStreamDefaultController<Uint8Array>;
  encoder: TextEncoder;
  closed: boolean;
  lastCursor: string | null;
  lastHeartbeatAt: number;
}

const clients = new Set<BridgeClient>();
let bridgePromise: Promise<void> | null = null;

function send(client: BridgeClient, chunk: string): void {
  if (client.closed) return;
  try {
    client.controller.enqueue(client.encoder.encode(chunk));
  } catch {
    removeClient(client);
  }
}

function removeClient(client: BridgeClient): void {
  clients.delete(client);
  if (client.closed) return;
  client.closed = true;
  try {
    client.controller.close();
  } catch {
    // The consumer already went away.
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runBridge(): Promise<void> {
  while (clients.size > 0) {
    const result = await readMeshState();
    if (clients.size === 0) break;

    if (!result.ok) {
      const event = JSON.stringify({
        state: result.problem.state,
        error: result.problem.error,
        message: result.problem.message,
        request_id: result.problem.request_id,
        at: new Date().toISOString(),
      });
      for (const client of [...clients]) {
        send(client, `event: daemon\ndata: ${event}\n\n`);
        removeClient(client);
      }
      break;
    }

    const cursor = typeof result.body.cursor === "string" ? result.body.cursor : null;
    const now = Date.now();
    const frame =
      cursor !== null
        ? `id: ${cursor}\nevent: state\ndata: ${JSON.stringify(result.body)}\n\n`
        : null;

    for (const client of [...clients]) {
      if (cursor !== null && client.lastCursor !== cursor) {
        if (frame !== null) send(client, frame);
        client.lastCursor = cursor;
        client.lastHeartbeatAt = now;
      } else if (now - client.lastHeartbeatAt >= HEARTBEAT_MS) {
        send(client, `: heartbeat ${new Date().toISOString()}\n\n`);
        client.lastHeartbeatAt = now;
      }
    }

    await sleep(POLL_MS);
  }
}

function ensureBridge(): void {
  if (bridgePromise !== null || clients.size === 0) return;
  bridgePromise = runBridge().finally(() => {
    bridgePromise = null;
    // A client may have attached during the final sleep; keep the shared reader
    // alive for it rather than leaving it waiting for a frame that never comes.
    ensureBridge();
  });
}

export async function GET(request: NextRequest): Promise<Response> {
  let bridgeClient: BridgeClient | null = null;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const encoder = new TextEncoder();
      const client: BridgeClient = {
        controller,
        encoder,
        closed: false,
        lastCursor: request.headers.get("last-event-id"),
        lastHeartbeatAt: Date.now(),
      };
      bridgeClient = client;
      clients.add(client);

      request.signal.addEventListener(
        "abort",
        () => {
          if (client === bridgeClient) removeClient(client);
        },
        { once: true },
      );

      send(client, "retry: 3000\n\n");
      send(client, ": usb-mesh polling bridge attached\n\n");
      ensureBridge();
    },
    cancel() {
      if (bridgeClient !== null) {
        removeClient(bridgeClient);
        bridgeClient = null;
      }
    },
  });

  return new Response(stream, { status: 200, headers: STREAM_HEADERS });
}
