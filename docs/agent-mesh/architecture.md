# USB Agent Mesh — architecture

Status: **design only.** No runtime code ships in this change. Every decision traces to
[`design-brief.md`](./design-brief.md) D1–D11; added detail is marked *proposed*. Repository
claims are cited by path and were read on 2026-12-13. This document maps phases 1–7 in
[`plan.md`](./plan.md); protocol lives in [`protocol.md`](./protocol.md), the data model in
[`schema.md`](./schema.md), connectors in [`adapters.md`](./adapters.md), the operator
surface in [`ui.md`](./ui.md).

## 1. Current state

### 1.1 What exists

| Capability | Evidence | What the mesh can reuse |
|---|---|---|
| Catalog app | Next 16 App Router; 8 route handlers under `src/app/api/*`; `output: "standalone"` (`next.config.ts`) | Route handlers, streaming responses, server-only env handling |
| Postgres catalog | `src/db/schema.ts`: `skill_packs`, `skills`, `skill_installations` — three tables, nothing coordination-shaped | Drizzle/pg precedent for the future `PostgresStore` (D2) |
| MCP — catalog | `src/app/api/mcp/route.ts`: 4 tools (`usb_search`, `usb_get_skill`, `usb_audit_skill`, `usb_render_install`) over HTTP JSON-RPC | JSON-RPC envelope and batch/error conventions |
| MCP — local | `packages/cli/bin/usb-mcp.py`: 12 read-only tools (`usb_scan` … `usb_market_verify`); `scripts/check-mcp.py:215` asserts no mutating tool exists | The conformance pattern: a tool list plus a negative assertion |
| Trust Layer | `secscan`, `mcprobe`, `verify`/`lock`/`diff`/`sbom`; Ed25519-signed installers (`X-USB-Signature`); signed trust bundle; signed engines in `public/engines` | Ed25519 handling, detached-signature verification, fail-closed refusals, redaction discipline |
| Agent binding (Gate A) | `usb agent bind\|verify\|remove\|list` for six agents; `scripts/check-agent-bind.mjs`; [`coding-agent-binding.md`](../coding-agent-binding.md) | Binding without authorization, and a 12-case adversarial suite shape |
| Offline suites | 28 `scripts/check-*` suites wired into `.github/workflows/ci.yml` (`build`, `cli` on Ubuntu/macOS/Windows, `secscan`) | Fixture-driven, network-free, sandboxed-`HOME` test form (D10) |
| Deployment | nginx `/` static landing; `/api`, `/usb`, `/_next` → Next on `:3004` (brief §2, host-side). In-repo container: `node:22-alpine`, app port 3000 (`Dockerfile`, `docker-compose.yml`) | Server-only runtime is a real constraint |

### 1.2 What does not exist

| Missing | Consequence for this design |
|---|---|
| Coordination runtime | Everything under `packages/mesh` is new; D1 fixes its boundary before code exists |
| Daemon and process model | No long-lived process exists in the repo today; `next start` is the only server |
| Any messaging path between agents | No inter-process bus, no queue, no pub/sub |
| Presence / heartbeat | Agent liveness is not representable in any current artifact |
| Locks and leases | Nothing anywhere holds a resource claim |
| Task registry and decision records | The only "task" vocabulary is skill text, not runtime state |
| Durable event log | Postgres holds catalog rows only; no event, audit or append-only store |
| Mesh UI | `src/app/page.tsx` is the only page; no `/mesh` route exists |
| `mesh_*` MCP tools | The 12 local tools are read-only and stay so (D11) |

## 2. Collision analysis

Each collision is a place where the mesh could silently break an existing invariant; each is
enforced by a file in this repo.

| # | Collision | Present in the repo | Failure if ignored | Resolution (frozen in this design) |
|---|---|---|---|---|
| C1 | "adapter" already means three things | `DEFAULT_ADAPTERS` = 16 install targets (`src/lib/default-skillpack.ts:58`); the secscan scan-format seam (`docs/adapter-boundaries.md`); the agent binding contract (`docs/coding-agent-binding.md`) | A reader cannot tell an install target from an agent connector; a later rename becomes ambiguous | Brief §5: in mesh docs **adapter = agent connector**. Install targets are "install targets" / "runtime targets". The secscan seam is always "scan-format adapter". Directory is `src/adapters/`; it never contains install-target code |
| C2 | The plugin contract forbids execution and remediation | `packages/plugin/plugin.json`: `execute: false`, `remediation: false`; "installed is not runnable" (README, Plugins) | A mesh described as "a plugin that coordinates agents" would imply the authority the plugin validator refuses | The mesh is **not** a plugin kind. The marketplace `kind` enum is `skill-pack \| plugin \| agent-adapter \| engine-set` (`docs/marketplace-design.md`); no mesh artifact is installable through it, and no mesh path grants execution or remediation (D4, D11) |
| C3 | MCP stdio is 12 read-only tools today | `scripts/check-mcp.py:215` fails the build if `usb_install`/`usb_update`/… appear | Adding `mesh_send`/`mesh_lock` to `usb-mcp.py` would flip a read-only surface into a mutating one and void the negative assertion | Separate surface, separate process, `mesh_` prefix (brief §5, D11). `check-mcp.py`'s forbidden set is not edited; mesh tools are asserted by `scripts/check-mesh-*.mjs` |
| C4 | CI is offline-only and runs on 3 OS | `.github/workflows/ci.yml` `cli` job: Ubuntu, macOS, Windows; every suite network-free, several with a sandboxed `HOME` | A daemon suite that binds a public port, dials DNS, or needs Unix domain sockets breaks Windows CI | Loopback TCP only, ephemeral port, no DNS, no external egress, temp `HOME`. **No Unix domain socket in v1** — portability across three OS forbids it |
| C5 | Node version divergence | Brief §2: production Node 20, CI Node 22, `packages/cli` declares `node >= 18`; `Dockerfile` builds and runs `node:22-alpine` | A Node 22-only API (server-side `WebSocket`, `node:sqlite`) makes the package unusable on the host that matters | `engines.node >= 18`; no native modules (D1, D2); `ws`, because Node 18/20 have no server-side WebSocket. Node 20 and Node 22 are both in range; the divergence is open question Q4 |
| C6 | The served CLI is a byte mirror | `public/usb` must equal `packages/cli/bin/usb.sh` (`scripts/sync-cli.mjs --check`, CI step "Served CLI copies match") | A new `mesh` arm makes CI fail on the mirror, or ships a `curl \| bash` CLI that cannot run `usb mesh` | Every phase PR touching `usb.sh` also runs `node scripts/sync-cli.mjs`; the mirror is a build artifact, never hand-edited |
| C7 | There are no npm workspaces | Root `package.json` has no `workspaces`; each package is built by its own `tsc`; root `npm ci` installs root deps only | A mesh dependency in the root manifest would pull `ws` and the runtime graph into the Next app | `ws` lives in `packages/mesh/package.json` only. The Next app does **not** depend on `@peepsick/usb-mesh` in v1 (§3.5) |

D11 turns every resolution above into a rule: if making the mesh work would require changing
an existing MCP signature, plugin rule or trust decision, the design is wrong.

## 3. Package structure

### 3.1 Tree (brief §4, unchanged)

```
packages/mesh/
  package.json                 @peepsick/usb-mesh, ESM, node >=18, dependency: ws
  tsconfig.json                ES2022, outDir dist, rootDir src (same shape as packages/market)
  bin/usb-mesh.mjs             CLI: init | up | down | status | agents | send | resources | tasks | decisions | mcp | audit
  src/
    index.ts                   public SDK surface
    protocol/                  envelopes, message types, validation, versioning, client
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

### 3.2 Responsibilities

| Directory | Owns | Must not |
|---|---|---|
| `protocol/` | Envelope and message types, `message_id`/`seq`/scope rules, validation, version negotiation, loopback client | Know about locks or tasks; read files; decide policy |
| `identity/` | Ed25519 keypairs, `usb-mesh:<base32 fingerprint>` ids, session issue/verify, trust levels, adapter-manifest verification | Store plaintext secrets; grant execution authority |
| `store/` | `MeshStore` interface, `FileStore` (append-only JSONL + snapshot + index), fsync policy, migrations, replay | Assume paths outside the `MeshStore` contract (D2) |
| `runtime/` | Daemon lifecycle, presence and heartbeat, event bus, delivery/ack/retry, replay cursors, rate limits | Serve UI concerns; spawn agents; import the Next app |
| `resources/` | Locks, leases, lease epochs (fencing), conflict detection, port claims | Own durable state — it goes through `MeshStore` |
| `tasks/` | Registry, assignment, dependencies, handoff | Auto-complete a task; infer success from silence |
| `decisions/` | Proposal, vote/ack, versioned record | Bind a decision to an agent's permissions |
| `adapters/` | `AgentAdapter`, capability negotiation (`supported`/`degraded`/`unsupported`), registry | Execute repository code; remediate (D6) |
| `adapters/mcp/` | `mesh_*` tool definitions and thin handlers over the runtime | Become the bus (D3); hold delivery state |
| `audit/` | SHA-256 hash-chained audit records, verification | Rewrite history; store unfiltered secrets |
| `bin/usb-mesh.mjs` | Argument parsing, exit codes, `up`/`down` supervision | Contain domain logic |

### 3.3 Public exports

| Subpath | Exports | Consumer |
|---|---|---|
| `@peepsick/usb-mesh` | `startDaemon`, `DaemonHandle`, `openStore`, `MeshStore`, `FileStore`, domain types (`AgentId`, `TrustLevel`, `SessionToken`, `Envelope`, `TaskRecord`, `DecisionRecord`, `ResourceLease`), `MESH_PROTOCOL_VERSION` | CLI `up`, tests, embedders |
| `@peepsick/usb-mesh/client` | `MeshClient` (HTTP + SSE + WS), wire types, `MeshOfflineError` | CLI one-shot commands, the Next app's server-side client module, adapter authors |

Everything the UI needs is on `./client`; the root export pulls the runtime graph. The client
lives in `protocol/client.ts` so the brief's tree stays exact and the daemon and client share
one set of envelope validators.

### 3.4 CLI delegation

`usb mesh …` is delegated from `usb.sh` like `usb-market.mjs` / `usb-findings.mjs`
(`packages/cli/bin/usb.sh:2340–2363`), with one addition because the brief puts the entry in
the package rather than in `packages/cli/bin`: (1) `$USB_MESH_BIN` when set and a file;
(2) `$USB_SELF_DIR/usb-mesh.mjs`, the published copy inside `packages/cli/bin`; (3)
`../mesh/bin/usb-mesh.mjs`, the repo checkout. Failure exits `2` with the existing "not
installed next to this CLI" message shape.

| Command | Talks to | Notes |
|---|---|---|
| `usb mesh init` | store only | Creates `~/.usb-mesh/<workspace-id>/`, prints the workspace id |
| `usb mesh up` / `down` | runtime | The only commands that load the daemon |
| `usb mesh status`, `agents`, `send`, `resources`, `tasks`, `decisions` | `./client` | One-shot reads/writes; `--json` is versioned (`usb-mesh-status/v1`) |
| `usb mesh mcp` | `./client` | MCP access surface over stdio, a client of the daemon |

### 3.5 How the Next app consumes the runtime

The app is a **client of the daemon over loopback HTTP/SSE**, never an embedder:

- New route handlers under `src/app/api/mesh/*`: `state` (snapshot), `stream` (SSE,
  proxying the daemon's `/v1/events`), `command` (operator mutation). All
  `runtime = "nodejs"`, all server-side.
- No request handler spawns a process. Nothing in `src/` calls `child_process` today; the
  mesh does not introduce the first one. The daemon starts from `usb mesh up`.
- The operator token is read server-side from `daemon.json` (`0600`) or an env var and
  **never reaches the browser**; same-origin `/api/mesh/*` handlers add it.
- The app does not depend on `@peepsick/usb-mesh` in v1: no workspaces (C7) and the package
  is unpublished. `scripts/check-mesh-ui.mjs` pins the wire contract by validating the app's
  typed client module against `protocol.md`/`schema.md` fixtures; a published package would
  later replace that module with no route changes.
- Daemon down → `state` returns `503` `{"state":"offline",…}`; the UI renders the offline
  state and nothing else (D5). No cached agents are presented as live.

## 4. Dependency map

```
usb.sh ──spawn──▶ packages/mesh/bin/usb-mesh.mjs ──import──▶ @peepsick/usb-mesh (runtime)
                                    │
                                    └──import──▶ @peepsick/usb-mesh/client ──HTTP/SSE/WS──▶ daemon
Next app ──fetch/SSE (server-side only)──▶ daemon            (no import of runtime)
```

| From | May depend on | Must never depend on |
|---|---|---|
| `packages/mesh` | Node stdlib (`node:crypto`, `node:fs`, `node:http`, `node:net`) + `ws` | Next app, `@peepsick/usb-scanner`, `@peepsick/usb-plugin`, `@peepsick/usb-market`, `usb.sh`, `packages/cli` |
| `packages/cli/bin/usb.sh` | `packages/mesh/bin/usb-mesh.mjs` (process boundary) | Any mesh internal module |
| Next app | `src/app/api/mesh/*` → loopback HTTP/SSE; app-local typed client | Runtime internals, `ws`, `node:fs` writes to `~/.usb-mesh`, `child_process` |
| Later `PostgresStore` | `drizzle-orm`, `pg`, as the catalog app already does | File paths; `FileStore` internals |

Invariants: (1) the mesh imports nothing from the product; (2) the product touches the mesh
only over the wire; (3) `MeshStore` is the only persistence seam, so `PostgresStore` is a
constructor argument, not a refactor (D2); (4) no module outside `store/` knows a path.

## 5. Runtime topology and process model

```
usb mesh up ──▶ daemon (127.0.0.1:<ephemeral>) ──▶ FileStore ~/.usb-mesh/<ws>/

   WS   /v1/ws        ◀──▶  adapters, long-lived clients
   HTTP /v1/*         ◀──▶  registration, one-shot reads, operator commands
   SSE  /v1/events    ◀──   Next app (server-side), relayed to the browser
   MCP  stdio         ◀──   `usb mesh mcp` → HTTP /v1/* (socket-less agents)
```

| Property | Decision |
|---|---|
| Instances | One daemon per workspace (D8). A second `up` refuses while a live lock exists |
| Bind | `127.0.0.1` only, port `0` (ephemeral). No `0.0.0.0`, no TLS in v1, no DNS |
| Discovery | `~/.usb-mesh/<ws>/daemon.json` (`pid`, `port`, `protocol`, `started_at`, token hash), mode `0600`; a stale file is detected by pid liveness and ignored |
| State dir | `~/.usb-mesh/<ws>/`: `events.jsonl`, `snapshot-<seq>.json`, `indexes/`, `audit.jsonl`, `daemon.lock`, `daemon.json`; `~/.usb-mesh/identity/` holds agent keys (`0600`). Lock state lives in `indexes/locks.json`. |
| Transports | WS for adapters and long-lived clients; HTTP JSON for registration and one-shot reads; SSE for the Next server; MCP as an access surface, never the bus (D3) |
| Concurrency | Single-threaded event loop; one serialized writer per store; no worker threads; no egress (D8) |

**Lifecycle.** Start: acquire `daemon.lock` (fail-closed on a live holder) → open store →
replay the log tail past the snapshot → reconcile leases (expire, never renew) → bind the
listener → write `daemon.json` → emit `daemon.started`. Stop (SIGINT/SIGTERM): stop accepting
→ drain in-flight acks (10 s grace) → flush + fsync → snapshot when the log crossed its
threshold → emit `daemon.stopping` → remove `daemon.json` → release the lock. A second signal
exits immediately; the log is already durable.

**Crash recovery.** Recovery is replay (D7): apply `events.jsonl` past the snapshot's `seq`,
per effect rather than per attempt — a replayed `message.stored` dedupes by `message_id`, a
replayed `lock.acquired` by `(resource_id, lease_id)`. A partial final line (torn write) is
discarded and logged as `store.tail_truncated`; it is never interpreted. Leases expire by TTL;
a holder returning after expiry is rejected with a stale `lease_epoch` (fencing), so recovery
never resurrects authority.

**Backpressure.** Per-connection outbound queues with a high-water mark; on overflow the
runtime **sheds the subscription**, not the event — the client gets `slow_consumer` plus the
last delivered cursor and must replay. Inbound: per-agent token bucket, message size cap, and a
queue cap after which new messages are refused (`mesh_busy`). Events are never dropped from the
log; consumers are.

## 6. Failure modes

| Failure | Detection | Behaviour | Fail-closed? |
|---|---|---|---|
| Daemon down | `daemon.json` missing/stale; connection refused | UI `offline`; CLI exit `2`; adapters retry with jittered backoff and surface `degraded`. No queue-on-disk, no "pending" state invented | Yes — no local substitute authority |
| Agent crash | Heartbeat TTL expiry; socket close | Presence `DISCONNECTED`; session expires; its leases expire and are reclaimable only after expiry + grace; tasks stay `assigned` but marked `stale` | Yes — no silent reassignment |
| Duplicate delivery | Consumer dedupe on `message_id`; runtime dedupe on `(message_id, consumer)` | Second delivery is a no-op ack; replay yields identical ids and cursor positions (D7) | n/a (idempotence) |
| Stale lock | Lease expiry + epoch mismatch on write | Mutating call rejected `409 stale_epoch`; the resource is granted once, to the next epoch only | Yes |
| Partial task | Task record lacks a terminal transition; a dependency is `failed` | Task stays `blocked`/`in_progress`; it never auto-completes. Handoff requires an explicit record | Yes |
| Disk full | `append`/`fsync` error | Daemon enters `degraded: read-only`, refuses mutating operations (`507 store_full`), emits `store.write_failed`, keeps serving reads from snapshot + log | Yes — refuses work instead of acknowledging unwritten state |
| Corrupted snapshot | Snapshot hash ≠ recorded hash | Snapshot is derived and discarded; replay from the last good snapshot. A corrupt **mid-log** line → refuse to start; `usb mesh store repair --drop-after <seq>` is the explicit operator action | Yes — never truncates silently |
| Clock skew | Monotonic vs wall-clock drift at write; deadlines evaluated on monotonic time | Ordering comes from log `seq`, never wall clock; audit stores both `ts` and `seq`; excessive drift is an event and appears in `status` | Yes for lease decisions |

## 7. Security boundaries and threat model

**Boundaries.**

| Boundary | Crosses | Control |
|---|---|---|
| B1 agent → daemon | Loopback WS/HTTP; session token; signed envelopes | Session scoped to workspace + project + agent, short TTL; Ed25519 sender signature verified before storage (D4) |
| B2 operator → daemon | CLI / UI mutating routes | Operator token from `daemon.json` (`0600`) or env; agent keys are never accepted on operator routes (D5) |
| B3 Next server → daemon | Loopback, server-side only | Token stays server-side; browser sees same-origin routes; no process execution from handlers |
| B4 adapter manifest | Signed manifest presented at registration | Ed25519, publisher identity, capability list, required permissions, integrity hash; unknown publisher or hash mismatch → refuse registration (D4) |
| B5 store at rest | `~/.usb-mesh` on the operator's disk | Dir `0700`, files `0600`; hash-chained audit and snapshot hash detect tampering; they do not prevent it |
| B6 MCP surface | `mesh_*` tools over stdio/HTTP | Object-scoped to the calling agent's session; no operator command, no cross-agent read, no privilege grant |

**Threats mapped to controls.**

| Threat | Control | Residual risk |
|---|---|---|
| Forged identity | Ed25519 keypair per agent; `agent_id` = fingerprint; session bound to key (D4) | A local attacker who can read `identity/` can act as that agent — disk permissions are the boundary |
| Replay of a captured message | Monotonic `seq` per scope, `message_id` dedupe, session TTL, signed nonce window (D9: replay protection in the protocol, not a patch) | Replay inside the nonce window with a live session is indistinguishable from the agent |
| Cross-workspace access | Workspace id in every session and every store path; the daemon serves exactly one workspace; no cross-workspace route exists | Two daemons on one host are isolated by directory, not by an OS sandbox |
| Privilege escalation via messaging | Messages carry no authority: no message type transfers a capability, session or lease (D4). Lease grant requires trust ≥ `VERIFIED`; a message cannot raise trust | A human operator can still grant anything — that is a human decision, recorded in audit |
| Malicious adapter manifest | Signed manifest, publisher identity, capability ceiling, integrity hash; `supported`/`degraded`/`unsupported` must be truthful (D6); no execution or remediation in the interface | An adapter is a local client: it can lie about its own capabilities but cannot exceed the session's scope |
| Compromised local agent | Trust level `RESTRICTED`/`UNTRUSTED` caps operations (no EXCLUSIVE locks); rate limits; audit attribution; revocable session | A `VERIFIED` agent with a stolen key keeps that reach until revocation |
| Disk tampering | Hash-chained audit, snapshot hash, `usb mesh audit verify` exit `1` on a break | Detection only; v1 does not encrypt the store (Q3) |

No mesh path carries execution or remediation authority (D4, D6); remediation remains
GUARDIAN's, as it does for binding and the marketplace.

## 8. Preservation guarantees and removability (D11)

Agent Mesh is a first-class module beside scanner / plugin / market / trust — its own package,
version, tests and docs — not a patch on one: no existing contract changes, and deleting
`packages/mesh` leaves USB+ whole.

| Artifact | v1 status | Proof |
|---|---|---|
| 12 `usb_*` MCP tools (`packages/cli/bin/usb-mcp.py`) | byte-identical | `scripts/check-mcp.py` keeps its 12-tool list and mutating-tool assertion; no mesh edit touches the file (C3) |
| Catalog MCP (`src/app/api/mcp/route.ts`, 4 tools) | byte-identical | No mesh tool is registered there; `/api/mcp` is not a mesh route |
| Trust Layer (`secscan`/`mcprobe`/`verify`/`lock`/`diff`/`sbom`, installer, trust bundle, engine signatures) | unchanged, extended by convention | The mesh reuses Ed25519 + SHA-256 + fail-closed and adds a **separate** audit chain; no key, format or verdict path is modified (D11) |
| Plugin contract (`packages/plugin/plugin.json`) | byte-identical | Mesh adapters are not plugins and gain no execution or remediation; the four permissions stand (C2) |
| `usb.sh` | one added `mesh` dispatch arm + case entry | Existing arms untouched; `public/usb` re-synced (C6) |
| Next app | new `/mesh` pages + `src/app/api/mesh/*` handlers | The 8 existing route handlers are untouched; no dependency on the mesh package (C7) |
| Catalog schema | unchanged, no mesh table | `src/db/schema.ts` untouched; `PostgresStore` is a later, separate backend (D2) |

Added: `packages/mesh/` (package, tests, README), one `usb.sh` arm, the `/mesh` pages,
`/api/mesh/*` handlers, `scripts/check-mesh-*.mjs`.

**Removal test (phase-3 gate).** Delete `packages/mesh`: `usb` loses only the `mesh` verb (exit
`2`), `/mesh` renders its offline state, and every other command, route, MCP tool, installer,
trust check and suite still passes. Nothing existing may depend on the mesh package.

## 9. Rollout and migration

No data migration: the mesh writes a new directory and reads nothing existing; `usb.sh` gains
one arm and `public/usb` is re-synced (C6); the UI ships inert.

| Phase (PRD) | Scope | Gate | Suite |
|---|---|---|---|
| 1 — Core runtime & presence | `packages/mesh` skeleton, protocol types + validators, identity + signed manifests, `FileStore` + replay, daemon, sessions, presence/heartbeat, delivery/ack/expiry, `mesh_*` MCP surface, audit chain, `usb mesh init\|up\|status` | Byte-identical replay from a fixture log; a killed daemon recovers to the same state; duplicate delivery is a no-op; two **simulated** transport clients connect (no agent-support claim) | `scripts/check-mesh-store.mjs`, `scripts/check-mesh-runtime.mjs` |
| 2 — Communication engine | direct/team/broadcast/task/supervisor channels, acks, retry/backoff, dead-letter, history, cursor paging | Two independent clients exchange real messages, answer, and recover message state after a disconnect | `scripts/check-mesh-messaging.mjs` |
| 3 — Resources & conflicts | resources, READ/WRITE/SHARED/EXCLUSIVE locks, leases + fencing, port/process claims, conflict detection | A second write-lock request is refused and the first owner is visible; stale-epoch writes refused; a stale lock is never double-granted | `scripts/check-mesh-resources.mjs` |
| 4 — Tasks & decisions | task registry, assignment, dependency DAG, handoff, decision registry | Three agents coordinate over dependent tasks; a decision is append-only versioned | `scripts/check-mesh-tasks.mjs` |
| 5 — Command Center UI | `/mesh` routes + `/api/mesh/*`, operator token, SSE, supervisor panel | Offline state with no daemon; no simulated agents in any fixture; token never in the browser bundle; removability test passes | `scripts/check-mesh-ui.mjs` |
| 6 — Adapter ecosystem | adapters for the four families, real evidence records, capability matrix updated | Four agent families connected and communicating in real runtimes, or explicitly `unsupported` with a reason; no mock cited as support | `scripts/check-mesh-6.mjs`, `scripts/check-mesh-6b.mjs`, `scripts/check-mesh-6d.mjs` |
| 7 — Distributed & hardening | remote agents, multi-workspace, recovery/performance/security audit | **Deferred in v1** — designed for, not shipped | — |

Suites join the `cli` job (3 OS) or `build` (UI) and never touch the network (C4, D10); adapter
verification against a real runtime is a recorded manual step — a mock passing is not a gate.

## 10. Observability

- **Event log is the source of truth.** Every state change is an event; `status`, the UI and
  the audit chain are projections; snapshots are derived and discardable.
- **Audit chain.** `audit.jsonl` records `prev_hash` + `hash` (SHA-256 over canonical JSON) for
  identity, session, lease grant/expiry, trust change and operator commands; `usb mesh audit
  verify` exits `0` intact, `1` broken chain, `2` cannot verify. Secrets are filtered before
  the record is written, in the trust-layer style (D9).
- **Metrics without a metrics server.** `GET /v1/status` and `usb mesh status --json`
  (`usb-mesh-status/v1`) expose: `agents_online`, `sessions_active`, `messages_stored`,
  `deliveries_pending`, `dead_letters`, `leases_active`, `tasks_open`, `decisions_open`,
  `replay_lag_seq`, `store_bytes`, `slow_consumers`.
- **Logs.** Structured JSON on stderr; no message bodies, tokens or key material. **No
  telemetry**: no outbound connection, no phone-home path.

## 11. v1 non-goals

- Distributed or multi-machine coordination, any network transport (D8), and microservices in
  v1 — one daemon, one process, one store per workspace.
- Execution, authorization or remediation authority, or a mesh tool granting one (D4, D6).
- Exactly-once delivery, global ordering, or cross-scope ordering (D7).
- Agent feature parity; forcing agent behaviour; reading agent reasoning.
- A visual simulation: no demo mode, no fabricated agents, no seeded activity (D5).
- A mesh plugin kind, a mesh marketplace entry, or a second scanner engine (C2).
- Changing an existing MCP tool signature, plugin rule or trust decision to fit the mesh (D11).
- Encryption at rest, multi-user ACLs, an OS sandbox between agents, or a v1 `PostgresStore`
  (D2 designs it for a later phase).

## Open questions

1. **Client home.** The client lives in `protocol/client.ts` to keep the brief's tree intact. If
   it grows a cache/retry layer, does it earn `src/client/` (a brief §4 amendment)?
2. **Operator auth provisioning.** Is a loopback token in `daemon.json` enough when app and
   daemon share a host, or does the operator need `usb mesh token`? D5 mandates the token, not
   its provisioning.
3. **Store confidentiality.** v1 detects tampering, not disclosure. Are filesystem permissions
   alone acceptable for a store holding task text and decisions?
4. **Node baseline.** The brief records production Node 20; the repo image is `node:22-alpine`
   and CI runs 22. Which is authoritative, and does CI gain a Node 18 job before phase 1? (C5)
5. **`usb.sh` mirror timing.** Re-sync `public/usb` in the same PR as the dispatch arm, or ship
   behind an unpublished entry until the next CLI release?
6. **MCP transport.** Does the mesh also expose MCP over HTTP (`/v1/mcp`) in phase 1, or wait
   for a consumer that needs it?
