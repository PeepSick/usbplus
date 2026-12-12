# USB Agent Mesh — design brief (shared decisions)

This file is the single source of truth for the design PR. Every contributor writes
against it; if a decision here is wrong, change it here first, then in the docs that
depend on it.

Status: **design only.** No runtime code exists yet. The phased plan maps each later PR
to a phase and an acceptance gate.

## 1. What is being built

A vendor-independent **multi-agent coordination runtime** inside USB Plus: agents from
different vendors discover each other, register presence, exchange short messages, claim
shared resources with leases, coordinate tasks and record decisions — locally first, with
a Command Center UI. It is not a dashboard-only product and not a wrapper around MCP.

The full product requirements live in the PRD attached to the request. This brief records
how USB Plus will implement it, given what the repository already is.

## 2. Current repository facts (verified, do not re-derive)

- One repo, `PeepSick/usbplus`. Root is a **Next.js 16 / React 19 / Tailwind v4** app
  (catalog site + API), **PostgreSQL + Drizzle** (`skill_packs`, `skills`,
  `skill_installations` only), deployed on a VPS behind nginx (`/` is a separate static
  landing; `/api`, `/usb`, `/_next` hit the Next app on :3004).
- Independent npm packages under `packages/`, each built with `tsc`, **no npm workspaces**:
  - `packages/scanner` → `@peepsick/usb-scanner@0.1.0` (read-only engine)
  - `packages/sdk` → `@peepsick/usb-sdk@1.0.5` (`Agent`, `SkillRegistry`, `./scanner` export)
  - `packages/plugin` → `@peepsick/usb-plugin@0.1.0` (strict read-only contract: no engine,
    no execution, no remediation)
  - `packages/market` → `@peepsick/usb-market@0.1.0` (signed roots/publishers, offline)
  - `packages/cli` → `@peepsick/usb-cli@1.3.0` (bash `usb.sh` + Python engines + node
    scripts; `usb.sh` delegates to sibling `usb-market.mjs`, `usb-findings.mjs`, …)
  - `packages/community` → connectors/recipes only
- MCP: two surfaces. HTTP catalog MCP at `src/app/api/mcp/route.ts` (4 tools) and a stdio
  server `packages/cli/bin/usb-mcp.py` with **12 read-only tools** (`usb_scan`,
  `usb_mcprobe`, 4 × `usb_repo_scan*`, `usb_verify`, `usb_diff`, `usb_sbom`,
  `usb_findings_export`, `usb_market_show`, `usb_market_verify`). No mutating tool is
  exposed and `scripts/check-mcp.py` asserts that.
- Trust Layer: `secscan` (contract verdicts), `mcprobe` (consented runtime observation),
  `verify`/`lock`/`diff`/`sbom`, Ed25519-signed catalog installers (`X-USB-Signature`),
  signed trust bundle with key ids/rotation (`scripts/build-trust-bundle.mjs`), signed
  Python engines (`scripts/sign-engines.mjs`, `public/engines`). Fail-closed everywhere.
- Agent binding today (Gate A): `usb agent bind|verify|remove|list` writes a minimal MCP
  entry into six agent configs (Claude Code, Cursor, VS Code, Codex, Gemini CLI,
  OpenCode). It is **bind only** — it grants no execution, authorization or remediation.
- Testing culture: offline, fixture-driven suites in `scripts/check-*.{mjs,py,sh}`, wired
  into `.github/workflows/ci.yml` (build job: typecheck + lint + build; `cli` job: the
  suites on Ubuntu/macOS/Windows; `secscan` job). Tests never touch the network and must
  never report a simulated capability as real.
- CI runs Node **22**; `packages/cli` declares `node >= 18`; the production server runs
  Node 20. Any new package must work on Node 18+ unless it is server-only.

## 3. Frozen decisions (D1–D10)

**D1 — Package boundary.**
The runtime is a new independent package `packages/mesh` → `@peepsick/usb-mesh`, ESM
TypeScript, no native dependencies, Node >= 18. It must not import the Next app, the
scanner, the plugin writer or `usb.sh`. The CLI surface is `usb mesh …` delegated from
`usb.sh` to `packages/mesh/bin/usb-mesh.mjs` (the same sibling-delegation pattern already
used for `usb-market.mjs`/`usb-findings.mjs`), plus a daemon entry `usb mesh up`.

**D2 — Persistence.**
`MeshStore` is an interface. The default `FileStore` is an **append-only JSONL event log**
plus periodic materialized snapshot and per-entity index files under
`~/.usb-mesh/<workspace-id>/`, fsync'd on append. No SQLite/native module: Node 18 support,
zero install friction, portable, and replay is a first-class operation. A `PostgresStore`
(reusing Drizzle, like the catalog app) is the documented second backend for the
distributed phase; nothing in the runtime may assume file paths. The relational model is
defined in `schema.md` and mapped to the JSONL collections.

**D3 — Transport.**
Local **WebSocket** (`ws`) is the real-time transport for adapters and the UI; a small
**HTTP JSON API** covers registration and one-shot reads; **SSE** bridges the runtime to
the Next UI server. **MCP is an access surface, never the bus**: mesh tools (`mesh_*`) let
MCP-only agents register, heartbeat, send and read messages, but delivery, ordering,
acknowledgement and replay are owned by the mesh runtime. Agents that cannot hold a socket
may use MCP polling; that is an explicitly documented degraded mode.

**D4 — Identity and trust.**
Agent identity is an **Ed25519 keypair**; `agent_id = usb-mesh:<base32 fingerprint>`. An
adapter ships a **signed adapter manifest** (Ed25519, publisher identity, capability list,
required permissions, integrity hash) in the same spirit as the plugin contract. Sessions
are short-lived, scoped tokens bound to workspace + project + agent. Messages carry a
sender signature; the runtime verifies provenance before storing. Trust levels
`TRUSTED | VERIFIED | RESTRICTED | UNTRUSTED` gate which operations an agent may perform
(e.g. only VERIFIED+ may take EXCLUSIVE locks). Audit is a SHA-256 hash chain. **No
execution and no remediation authority ever flows through the mesh**; an agent cannot
inherit another agent's permissions by messaging it.

**D5 — Command Center UI.**
New routes in the existing Next app: `/mesh` (dashboard), `/mesh/messages`, `/mesh/resources`,
`/mesh/tasks`, `/mesh/decisions`, `/mesh/settings`. Server route handlers under
`/api/mesh/*` (state snapshot, SSE stream, operator commands). The UI is operator-only:
the runtime binds to `127.0.0.1` and mutating routes require the local operator token
(the same deployment secret pattern used elsewhere), never an agent key. Every visual is
driven by runtime events; when the daemon is down the UI shows an explicit offline state,
never simulated agents or fake activity.

**D6 — Adapters and honesty.**
An adapter is a client that implements `AgentAdapter` and negotiates capabilities. A
capability is either `supported`, `degraded` (with the reason) or `unsupported` — silent
failure and claimed-but-unimplemented support are defects. Per-agent reality (e.g. Claude
Code cannot intercept its own file writes) is recorded in the compatibility matrix, not
papered over. Adapters never run repository code and never remediate.

**D7 — Event and message semantics.**
At-least-once delivery with idempotent processing (`message_id` dedupe), ordering only
within an explicit scope (`workspace + channel` or `task`), acknowledgement with retry and
backoff, dead-letter after `N` attempts, cursor-based replay, and expiry. No exactly-once
claim. The event log is the source of truth; snapshots are derived.

**D8 — Shape of the system.**
A single local daemon process per workspace (no microservices in v1). No network access is
required for local coordination. Distributed mode is a later phase and must add
authentication, workspace boundaries and encrypted transport — it may not weaken local
defaults.

**D9 — Security is phase 1, not a follow-up.**
Identity, signed manifests, message provenance, scopes, audit chain, local bind and rate
limiting ship with the core runtime. Secrets are filtered from messages/audit like the
Trust Layer already does. Replay protection is part of the protocol, not a later patch.

**D10 — Delivery and gates.**
Each phase is one mergeable PR with: implementation, an offline fixture suite
`scripts/check-mesh-<phase>.mjs` (added to the `cli` CI job), docs updates, and the
acceptance gate from the PRD. A phase is not "done" because a mock passes; adapters are
verified against the real agent/runtime or explicitly marked unsupported.

**D11 — A permanent capability, not a patch (non-negotiable).**
Agent Mesh ships as a first-class USB+ module beside scanner / plugin / market / trust, with
its own package, version, tests and documentation. It must not be bolted onto an existing
package or route. Concretely:

- The existing MCP surface is untouched: the 12 stdio read-only `usb_*` tools and the 4
  catalog tools stay exactly as they are, `scripts/check-mcp.py` keeps passing, and mesh
  tools are additive under `mesh_*` only. Mesh never replaces or proxies the
  catalog/scanner tools.
- Trust Security is extended, never bypassed: agent identities, adapter manifests and
  message provenance use the same Ed25519 + SHA-256, fail-closed conventions as the trust
  bundle and signed installers; mesh adds its own audit chain and does not weaken or
  re-implement the existing Trust Layer.
- The plugin contract is unchanged: mesh adapters do not become plugins, and neither gains
  execution or remediation authority.
- Integration is additive and removable: `usb.sh` gains a `mesh` delegation, the Next app
  gains `/mesh` + `/api/mesh` routes, and no existing route, tool, package contract or
  catalog behaviour changes. Removing `@peepsick/usb-mesh` must leave USB+ fully working;
  nothing existing may depend on the mesh package to function.

If a proposed implementation would require changing an existing MCP tool signature, a
plugin rule, or a trust decision to make the mesh work, the design is wrong — fix the
design, not the existing contract.

## 4. Proposed package layout (files the design must keep consistent)

```
packages/mesh/
  package.json                 @peepsick/usb-mesh, ESM, node >=18
  tsconfig.json
  bin/usb-mesh.mjs             CLI: init | up | status | agents | send | resources | tasks | decisions
  src/
    index.ts                   public SDK surface
    protocol/                  envelopes, message types, validation, versioning
    identity/                  keys, agent ids, session tokens, trust levels
    store/                     MeshStore, FileStore, event log, snapshot, migrations
    runtime/                   daemon, presence, heartbeat, event bus, delivery, replay
    resources/                 locks, leases, ports, conflict detection
    tasks/                     registry, assignment, dependencies, handoff
    decisions/                 proposal, vote/ack, versioned record
    adapters/                  AgentAdapter interface, capability negotiation, registry
    adapters/mcp/              MCP access surface implementation
    audit/                     hash-chained audit
  README.md                    package usage + adapter development guide
```

## 5. Naming rules

- Product name in prose: **USB Agent Mesh**. Package: `@peepsick/usb-mesh`.
- **`adapter` in mesh docs means agent connector** (Claude Code, Codex, …). The 16 install
  targets are called **install targets** / **runtime targets**, never "adapters", to avoid
  colliding with the existing catalog terminology (`DEFAULT_ADAPTERS`).
- MCP tools for the mesh are prefixed `mesh_` (e.g. `mesh_register`, `mesh_send`,
  `mesh_inbox`, `mesh_lock`) to stay distinguishable from `usb_*` catalog/scanner tools.
- Workspace id, project id, task id, decision id, resource id, message id all have explicit
  prefixes: `ws_`, `prj_`, `task_`, `dec_`, `res_`, `msg_`.

## 6. Out of scope for v1 (do not design them into the core)

Any model training/provider APIs; reading agents' internal reasoning; forcing agent
behaviour; full feature parity across agents; removing human approval; a visual-only
simulation; distributed/multi-machine coordination in the first phase (designed for, not
shipped).

## 7. File ownership for this design PR

| File | Owner |
|---|---|
| `docs/agent-mesh/design-brief.md` | lead |
| `docs/agent-mesh/README.md` | lead |
| `docs/agent-mesh/architecture.md` | architect |
| `docs/agent-mesh/adr/ADR-0001..0004` | architect |
| `docs/agent-mesh/protocol.md` | protocol |
| `docs/agent-mesh/schema.md` | protocol |
| `docs/agent-mesh/adapters.md` | adapters |
| `docs/agent-mesh/adr/ADR-0005..0006` | adapters |
| `docs/agent-mesh/ui.md` | plan-ui |
| `docs/agent-mesh/plan.md` | plan-ui |
| `docs/agent-mesh/adr/ADR-0007` | plan-ui |

## 8. Writing rules

English, in the repo's existing documentation voice: direct, decision-first, tables over
prose, explicit non-goals, no marketing adjectives, every claim either verified from the
repository or marked as a proposal. Link to existing docs with relative paths where
relevant (`../marketplace-design.md`, `../trust-operations.md`, `../adapter-boundaries.md`).
Do not edit any file outside your ownership list. Do not touch source code.
