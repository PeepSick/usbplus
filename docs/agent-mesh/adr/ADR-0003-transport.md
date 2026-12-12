# ADR-0003 — Transport: WebSocket + HTTP + SSE locally, with MCP as an access surface

**Status:** Proposed
**Date:** 2026-12-13
**Decision record:** D3 of [`../design-brief.md`](../design-brief.md)

## Context

Four consumers need to reach coordination state: agent adapters (long-lived, latency
sensitive), CLI one-shots (`status`, `send`), the Next UI server (live stream) and MCP-only
agents (tools, no socket). Constraints from the repo:

- The 12 local MCP tools are read-only by construction and `scripts/check-mcp.py:215` fails
  the build if a mutating name appears; mesh tools are additive under `mesh_*` (D11).
- The mesh must run on Node 18+, where no server-side WebSocket exists in the standard
  library; `ws` is the minimal dependency that closes that gap.
- CI is network-free on three OS: no UDS on Windows, no DNS, no external egress. Loopback TCP
  with an ephemeral port is the only portable listener.
- D8: one daemon per workspace, no network access required for local coordination.

MCP cannot be the bus: it is request/response, with no delivery acknowledgement, ordering
guarantee, replay cursor or backpressure signal — and mutating tools must stay off the
read-only surface.

## Decision

- **WebSocket (`ws`)** is the real-time transport for adapters and long-lived UI clients:
  registration handshake, session token, heartbeats, message delivery, ack.
- **A small HTTP JSON API** covers registration, one-shot reads and operator commands
  (`/v1/status`, `/v1/agents`, `/v1/messages`, `/v1/resources`, `/v1/tasks`, `/v1/decisions`).
- **SSE** (`/v1/events`) bridges the runtime to the Next server, which relays to the browser
  over its own same-origin routes.
- **MCP is an access surface, never the bus**: `mesh_register`, `mesh_heartbeat`, `mesh_send`,
  `mesh_inbox`, `mesh_ack`, `mesh_lock` and `mesh_release` are thin handlers over the same
  runtime operations; socket-less agents may poll — a documented **degraded mode**.
- The daemon binds `127.0.0.1` on port `0` and publishes `daemon.json` (`0600`). Delivery,
  ordering, acknowledgement, retry and replay are owned by the runtime and identical across
  transports (D7).

## Consequences

- One runtime dependency (`ws`) in `packages/mesh` only; no root-manifest change.
- SSE is one-way, so operator actions travel over HTTP POST; the UI composes both.
- MCP-only agents get polling semantics: higher latency, no push, labelled degraded in the
  compatibility matrix (D6).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| MCP as the bus | No ack, ordering, replay or backpressure; puts mutating tools on a read-only surface (D11) |
| HTTP long-polling only | Simpler, but wake-up latency and per-request overhead for every message |
| Unix domain sockets + named pipes | Not portable to Windows CI; two code paths for one job |
| In-process import by the Next app | Couples the UI's lifetime to the daemon's, and the daemon must outlive deploys (D5, D8) |

## Links

- [`../design-brief.md`](../design-brief.md) — D3, D7, D8, D9
- [`../architecture.md`](../architecture.md) — §5 topology, §6 failure modes, §7 boundaries
- [`../protocol.md`](../protocol.md) — envelopes, ordering scopes, replay cursors
