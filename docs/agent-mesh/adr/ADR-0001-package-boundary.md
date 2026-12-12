# ADR-0001 — Package boundary: a new `packages/mesh`, additive and removable

**Status:** Proposed
**Date:** 2026-12-13
**Decision record:** D1 and D11 of [`../design-brief.md`](../design-brief.md)

## Context

Six independent packages live under `packages/` (`scanner`, `sdk`, `plugin`, `market`, `cli`,
`community`), each built by its own `tsc`, with no npm workspaces and no shared build graph.
None owns a long-lived process, a durable store or a network listener; the mesh needs all
three (D8, D2, D3). Two placements are tempting and wrong:

- **`packages/cli`**, where agent binding went ("no new package in v1",
  [`../../coding-agent-binding.md`](../../coding-agent-binding.md)): its MCP surface is
  exactly 12 read-only tools asserted by `scripts/check-mcp.py:215`, and a daemon with
  mutating `mesh_*` tools cannot sit behind that assertion.
- **The Next app**, a single standalone container (`Dockerfile`, `next.config.ts`) deployed
  behind nginx with no `child_process` call: coordination there would inherit the catalog's
  deploy cadence and a public listener.

## Decision

Create `packages/mesh` → `@peepsick/usb-mesh`: ESM TypeScript, `tsc`-built like
`packages/market`, `engines.node >= 18`, no native dependencies, and exactly one runtime
dependency (`ws`) in its own `package.json` — never in the root manifest, which has no
workspaces to hoist it from.

It imports the Node standard library and `ws`; it must not import the Next app,
`@peepsick/usb-scanner`, `@peepsick/usb-plugin`, `@peepsick/usb-market`, `packages/cli` or
`usb.sh`. The product reaches it only as: (1) a `mesh` dispatch arm in `usb.sh` delegating to
`packages/mesh/bin/usb-mesh.mjs` with resolution `$USB_MESH_BIN` → `$USB_SELF_DIR/usb-mesh.mjs`
→ `../mesh/bin/usb-mesh.mjs`, following `usb-market.mjs` (`packages/cli/bin/usb.sh:2340–2363`)
and failing closed with exit `2`; (2) loopback HTTP/SSE from the Next app, which does not
import the package in v1.

**Additive boundary (D11).** The 12 `usb_*` MCP tools, the catalog MCP route, the Trust
Layer's keys and verdicts, the plugin contract and the Postgres schema are unchanged. Mesh
tools are `mesh_*` on a separate surface; the mesh reuses Ed25519 + SHA-256 + fail-closed
conventions and adds its own audit chain. Removing `packages/mesh` leaves USB+ functional.

## Consequences

- One new publishable artifact: own version, README, CI suites, release cadence.
- The repo gains its first long-lived process, local socket, port file and lock.
- `usb.sh` and `public/usb` change together or CI fails (`scripts/sync-cli.mjs --check`).
- The removability test becomes a phase gate: delete the package, every other suite passes.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Fold into `packages/cli` | A daemon and mutating tools cannot live behind a read-only MCP assertion; `usb.sh` is a bash CLI, not a supervisor |
| Fold into the Next app | Container-scoped lifetime, public listener, no durable local store, catalog deploy coupling |

## Links

- [`../design-brief.md`](../design-brief.md) — D1, D8, D11, §4 layout, §5 naming
- [`../architecture.md`](../architecture.md) — §2 collisions, §3 structure, §8 preservation
- [`../../coding-agent-binding.md`](../../coding-agent-binding.md) — the "no new package" precedent this reverses
