/**
 * `GET /api/mesh/stream` — live feed for the Command Center.
 *
 * **Contract note:** phase 1 of `@peepsick/usb-mesh` has no daemon SSE endpoint
 * (ui.md §2 plans `GET /mesh/v1/events`; `packages/mesh/src/runtime/daemon.ts`
 * exposes HTTP JSON + WebSocket only). This handler is therefore a server-side
 * **polling bridge**, not a pass-through proxy: every 2s it reads the same
 * enriched state payload `/api/mesh/state` serves and, when the daemon cursor
 * moved, emits one `event: state` frame whose `id:` is the daemon cursor.
 * `Last-Event-ID` is honoured: a reconnect at the cursor the client already has
 * does not replay that frame. Comment heartbeats keep proxies from buffering the
 * connection. When the daemon goes away the bridge sends one `event: daemon`
 * frame and closes; the browser switches to its 5s polling fallback and retries
 * SSE later. No event is synthesized and no cached snapshot is replayed after a
 * failed read.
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

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export async function GET(request: NextRequest): Promise<Response> {
  const encoder = new TextEncoder();
  const abort = new AbortController();
  let closed = false;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const send = (chunk: string): void => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          closed = true;
        }
      };
      const close = (): void => {
        if (closed) return;
        closed = true;
        try {
          controller.close();
        } catch {
          // The consumer already went away.
        }
      };

      // `Last-Event-ID` carries the cursor the browser already has. It is echoed
      // as the first `id:` only when the daemon's cursor has moved, so a
      // reconnect does not replay a snapshot the client already painted.
      request.signal.addEventListener(
        "abort",
        () => {
          abort.abort();
          close();
        },
        { once: true },
      );

      void (async () => {
        send("retry: 3000\n\n");
        send(": usb-mesh polling bridge attached\n\n");

        let lastCursor: string | null = request.headers.get("last-event-id");
        let lastHeartbeatAt = 0;

        while (!abort.signal.aborted) {
          const result = await readMeshState();
          if (abort.signal.aborted) break;

          if (!result.ok) {
            send(
              `event: daemon\ndata: ${JSON.stringify({
                state: result.problem.state,
                error: result.problem.error,
                message: result.problem.message,
                request_id: result.problem.request_id,
                at: new Date().toISOString(),
              })}\n\n`,
            );
            break;
          }

          const cursor = typeof result.body.cursor === "string" ? result.body.cursor : null;

          if (cursor !== lastCursor) {
            send(`id: ${cursor ?? ""}\nevent: state\ndata: ${JSON.stringify(result.body)}\n\n`);
            lastCursor = cursor;
            lastHeartbeatAt = Date.now();
          } else if (Date.now() - lastHeartbeatAt >= HEARTBEAT_MS) {
            send(`: heartbeat ${new Date().toISOString()}\n\n`);
            lastHeartbeatAt = Date.now();
          }

          await sleep(POLL_MS, abort.signal);
        }

        close();
      })();
    },
    cancel() {
      closed = true;
      abort.abort();
    },
  });

  return new Response(stream, { status: 200, headers: STREAM_HEADERS });
}
