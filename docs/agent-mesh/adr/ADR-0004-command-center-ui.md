# ADR-0004 — Command Center UI: new routes in the existing Next app, operator-only, local daemon

**Status:** Proposed
**Date:** 2026-12-13
**Decision record:** D5 of [`../design-brief.md`](../design-brief.md)

## Context

The operator surface needs a dashboard plus message, resource, task, decision and settings
views. The repository already ships a Next 16 App Router app with one page
(`src/app/page.tsx`), eight route handlers under `src/app/api/*`, `output: "standalone"`, and
a deployment where nginx serves a static landing at `/` and forwards `/api`, `/usb` and
`/_next` to Next on `:3004` (brief §2).

Two facts shape the decision. The runtime is a local daemon bound to `127.0.0.1`; the
deployed Next server cannot host it, and a page request must never start a process — nothing
in `src/` calls `child_process` today and this change does not add the first one. D5 also
forbids simulated activity: when the daemon is down the UI must say so.

## Decision

- Six new routes in the **existing** Next app: `/mesh`, `/mesh/messages`, `/mesh/resources`,
  `/mesh/tasks`, `/mesh/decisions`, `/mesh/settings`.
- New server route handlers under `/api/mesh/*`: `state` (snapshot), `events` (SSE stream),
  `command` (operator mutation). All are `runtime = "nodejs"` and run server-side.
- The app is an **HTTP/SSE client of the loopback daemon**, not an embedder. The browser calls
  same-origin `/api/mesh/*`; those handlers attach the operator token, read server-side from
  `daemon.json` (`0600`) or an env var, never shipped to the client.
- The UI is **operator-only**: agent keys are never accepted on operator routes (D5), and no
  mutating route exists for an agent identity.
- **Offline is a state, not an error**: with no daemon, `state` answers `503`
  `{"state":"offline","reason":…}` and every view renders that. No cached agents shown as
  live, no seeded data, no demo mode.
- v1 does not add `@peepsick/usb-mesh` to the app's dependencies (no workspaces; package
  unpublished); `scripts/check-mesh-ui.mjs` pins the wire contract by validating the app's
  typed client module against `protocol.md` / `schema.md` fixtures.
- Every visual is driven by runtime events; the UI holds no coordination state of its own.

## Consequences

- The UI cannot function without the daemon — intended, and the reason the offline state is
  a first-class view.
- Deploying the app does not deploy the runtime: the daemon is operator-started with
  `usb mesh up`, so the UI is inert on a host that never ran it.
- Token provisioning (how the operator's token reaches the app) is an open question, not a
  hidden assumption: D5 mandates the token, not its distribution.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| A separate dashboard app | Second deploy, second auth surface, and duplicates the app shell the repo already ships |
| Embed the runtime in the Next server | Couples coordination to catalog deploys, requires `child_process` from a request handler, and breaks the local-only bind |
| Static mock UI first | Contradicts D5: a visual-only simulation is explicitly out of scope |

## Links

- [`../design-brief.md`](../design-brief.md) — D5, D9, §6 out of scope
- [`../architecture.md`](../architecture.md) — §3.5 app consumption, §7 boundaries, §8 preservation
- [`../ui.md`](../ui.md) — route-by-route design and the offline contract
