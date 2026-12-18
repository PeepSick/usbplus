# USB Agent Mesh — phased delivery plan

Status: **phases 1-7 implemented; Phase 7 closed; federation remains experimental and off by default; Phase 8 not started.** One phase = one mergeable PR (D10). This document records the phase boundaries, acceptance gates, offline suites and evidence rules.

Requirements come from the PRD (§7 UI, §13 phases, §14 testing, §16 definition of done) and
the frozen decisions D1–D11 in [design-brief.md](design-brief.md). Acceptance gates are quoted
verbatim from PRD §13 with an English gloss; where this plan adds repo-level evidence, that is
marked as plan evidence, not PRD text.

## Standing constraints (every phase)

1. **D11 — additive and removable.** Mesh never changes an existing route, MCP tool signature,
   package contract, plugin rule or trust decision. `usb.sh` gains a `mesh` delegation, the app
   gains `/mesh` + `/api/mesh`, and nothing existing imports `@peepsick/usb-mesh`. Deleting the
   package and the two route trees must leave USB+ fully working.
2. **Regression check.** Every mesh PR runs the existing suites unchanged, especially
   `scripts/check-mcp.py` (12 read-only `usb_*` tools), `scripts/check-agent-bind.mjs` and
   `scripts/check-plugin.mjs`, plus `npm run typecheck && npm run lint && npm run build`.
   A mesh PR that needs one of those edited to pass is a design failure, not a test update.
3. **Security ships with the code that creates the risk** (D9, [ADR-0007](adr/ADR-0007-security-in-core.md)).
   Identity, signed manifests, provenance, scopes, audit chain, local bind, rate limits and
   replay protection are phase-1 acceptance criteria, not a later hardening phase.
4. **No mock reported as real.** Any suite output that involves simulated clients says
   `simulated` in the assertion name and the summary line. Capability claims follow the
   evidence bar in [adapters.md](adapters.md); "unsupported" is a valid, documented result.
5. **Offline.** No suite in phases 1-6 touches the network or another machine. Phase 7 has
   separate opt-in federation suites; federation remains experimental and off by default.

## Phase → PR

| Phase | PR | Delivers | Real agent support claim |
|---|---|---|---|
| 1 | `feat(mesh): core runtime, identity, presence, event log` | package, protocol, identity, FileStore, daemon, heartbeat, replay, audit chain, CLI | **none** — two simulated transport clients, labelled |
| 2 | `feat(mesh): messaging, acknowledgement, retry, history` | channels, delivery, acks, backoff, dead-letter, cursor history | none — two simulated clients exchange real messages; vendor↔vendor proof is phase 6 |
| 3 | `feat(mesh): resource locks, leases, conflict detection` | resources, shared/exclusive locks, leases, fencing, conflicts | none |
| 4 | `feat(mesh): tasks, dependencies, handoff, decisions` | task registry, assignment, dependency graph, decisions | none |
| 5 | `feat(mesh): Command Center UI` | `/mesh` screens, `/api/mesh/*`, supervisor panel | none — renders whatever the daemon reports |
| 6 | `feat(mesh): adapter ecosystem` | adapters for four families + evidence matrix | **first phase that may claim real support** |
| 7 | closed (experimental, off by default) | distributed mesh, multi-machine trust | qualified opt-in federation; not a final release |

## Phase 1 — Core runtime, identity, presence, event log

**PRD §13 gate (verbatim):** "En az iki farklı ajan gerçek çalışma oturumlarıyla Mesh'e
bağlanabilmelidir." — *At least two different agents must be able to connect to the Mesh with
real working sessions.*

**Phase-1 evidence, stated honestly:** the two clients are **simulated transport clients, not
agent support**. They speak the real protocol over the real local WebSocket transport with real
Ed25519 identities and real heartbeats; they are not Claude Code, Codex or any vendor agent.
The suite prints `phase 1: two simulated transport clients, not agent support` on success.

**Scope:** `packages/mesh/{package.json,tsconfig.json,README.md}`, `src/protocol/*`,
`src/identity/*`, `src/store/*` (`MeshStore`, `FileStore`, event log, snapshot),
`src/runtime/*` (`daemon`, `presence`, `heartbeat`, `bus`, `replay`), `src/audit/chain.ts`,
`bin/usb-mesh.mjs`, `usb.sh` `mesh` delegation, `docs/agent-mesh/{protocol,schema}.md`.

**Non-scope:** messaging delivery semantics, locks, tasks, decisions, UI, any vendor adapter,
Postgres, network transport.

**Suite:** `scripts/check-mesh-1.mjs` — two simulated clients; distinct fingerprints;
`agent_id = usb-mesh:<b32>`; presence online → idle → offline on missed heartbeat; heartbeat
lease expiry; event log append + `fsync`; replay from cursor equals the ordered slice; restart
replays to an identical snapshot; unsigned/tampered message refused and audited; a deleted log
line breaks the audit chain and is reported; daemon bound to `127.0.0.1` only; operator token
required for command routes; a burst of 1k events survives a kill mid-append (last line
truncated, snapshot still consistent).

**CI:** `cli` job, three OSes, `node scripts/check-mesh-1.mjs`; `build` job typechecks
`packages/mesh`. **Depends on:** nothing. **Risk:** high (new runtime, new persistence).
**Rollback:** revert the PR; nothing existing imports it.

## Phase 2 — Communication engine

**PRD §13 gate (verbatim):** "İki farklı üreticiye ait ajan birbirine gerçek mesaj
gönderebilmeli, yanıt alabilmeli ve bağlantı kopmasından sonra mesaj durumunu
kurtarabilmelidir." — *Agents from two different vendors must message each other, receive
replies, and recover message state after a disconnect.*

**Plan evidence for phase 2:** simulated clients stand in for the two vendors; the PR says so.
What is proven is the protocol: send, reply, ack, disconnect, reconnect with `Last-Event-ID`,
and state recovery without loss or duplication.

**Scope:** `src/runtime/{delivery,ack,retry,deadletter}.ts`, `src/protocol/messages.ts`,
history/paging in the store, `mesh_send`/`mesh_inbox` access surface (MCP polling degraded
mode); `docs/agent-mesh/protocol.md` delivery section.

**Non-scope:** presence work (phase 1), locks, tasks, UI, real adapters.

**Suite:** `scripts/check-mesh-2.mjs` — direct/team/task channels; at-least-once with
`message_id` dedupe; ordering inside `workspace+channel` only (global order never asserted);
ack retry with backoff; dead-letter after N attempts; expiry; disconnect mid-flight recovers;
replay produces no duplicates and no omissions; unverified sender refused; oversized message
refused; secrets filtered from body and audit.

**CI:** `cli` job. **Depends on:** phase 1. **Risk:** medium (delivery semantics are subtle).
**Rollback:** revert; the log format is additive with a schema version.

## Phase 3 — Resources, locks, leases, conflicts

**PRD §13 gate (verbatim):** "İki ajan aynı dosyada yazma kilidi almaya çalıştığında ikinci
talep engellenmeli ve ilk ajanın sahipliği görünür olmalıdır." — *When two agents try to take
a write lock on the same file, the second request must be blocked and the first agent's
ownership visible.*

**Scope:** `src/resources/*` (lock table, lease expiry, fencing token, conflict records),
`mesh_lock`/`mesh_unlock`, store indexes, `docs/agent-mesh/schema.md` lock fields.

**Non-scope:** tasks, decisions, UI, process supervision, any kill/remediation action.

**Suite:** `scripts/check-mesh-3.mjs` — two simulated clients contend for one exclusive lock,
second refused **naming the holder**; shared locks coexist; exclusive excludes; lease expiry
releases without a reaper race; stale holder cannot renew after expiry (fencing token
increases); only VERIFIED+ may take EXCLUSIVE; simultaneous requests produce exactly one
winner; conflict record opened and resolvable by the operator command; the ten resource kinds from
[protocol.md](protocol.md) §4.3 bound correctly; path traversal in a resource id refused.

**CI:** `cli` job. **Depends on:** phase 1 (identity/trust), phase 2 (events) — can run in
parallel with phase 4's schema work, not with its own implementation. **Risk:** high (a lock
model can give false safety; see risk register). **Rollback:** revert; locks are runtime state,
not persisted obligations.

**Status (2026-12-13): implemented.** `packages/mesh/src/workspace/*` (confined per-agent
workspace, `shared/`, `usb-mesh-transfer/v1` manifests) and `packages/mesh/src/resources/*`
(canonical `<kind>:<value>` ids, compatibility matrix, leases, fencing, conflict records,
trust rule, force-unlock) are wired into the daemon, client, CLI and MCP surface. Evidence:
`node scripts/check-mesh-3.mjs` (gate + every suite bullet listed above) and the two new
adversarial suites (`resource-locks`, `workspace-isolation`) in the 8-suite runner. The gate
text above is unchanged. Deliberately deferred: tasks/decisions (phase 4), Command Center UI
(phase 5), adapters (phase 6), process supervision and any kill/remediation action.

## Phase 4 — Task orchestration and decisions

**PRD §13 gate (verbatim):** "En az üç ajan birden fazla bağımlı görev üzerinde koordineli
çalışabilmelidir." — *At least three agents must work in a coordinated way on several
dependent tasks.*

**Scope:** `src/tasks/*` (registry, assignment, dependency graph, handoff, blocked state),
`src/decisions/*` (proposal, ack/vote, versioned record), `mesh_task*`/`mesh_decision*` tools,
task/decision CLI verbs, `docs/agent-mesh/schema.md` task fields.

**Non-scope:** UI board interactions (phase 5), adapter claims (phase 6), auto-assignment
heuristics (not in v1).

**Suite:** `scripts/check-mesh-4.mjs` — three simulated agents on `A → B → C`; B blocked until
A completes; handoff moves ownership with an audit entry; dependency cycle refused at creation;
duplicate claim refused; partial completion (agent disappears mid-task) requeues or blocks
according to the recorded policy; decision record versioned, acks counted, a later version
supersedes without deleting history.

**CI:** `cli` job. **Depends on:** phases 1–3 for trust, events and lock-backed resources.
**Risk:** medium. **Rollback:** revert; task state stays readable by the prior schema version.

**Status (2026-12-14): implemented.** `packages/mesh/src/tasks/*` (task registry, dependency
DAG with event-driven unblocking, owner-only transitions, false-completion refusal, the
eight-part handoff, recorded `on_agent_lost: BLOCKED` policy) and
`packages/mesh/src/decisions/*` (append-only versioned decisions, operator-managed Councils,
one vote per member per version, quorum/threshold, retained minority opinions, hard non-bypass
rules) are wired into the daemon, client, CLI, MCP surface and WebSocket event feed. Evidence:
`node scripts/check-mesh-4.mjs` (gate plus every suite bullet above, three simulated transport
clients, 34 checks) and the two new adversarial suites (`task-execution`, `council`) in the
now 10-suite runner, which refuses `FAIL`/`INCOMPLETE`. The gate text above is unchanged.
Deliberately deferred: Command Center UI and task/decision screens (phase 5), adapter claims
(phase 6), auto-assignment heuristics, project registry, cancel cascades and any execution or
remediation authority. A Council decision is a record and never executes an action.

## Phase 5 — Command Center UI

**PRD §13 gate (verbatim):** "Kullanıcı bütün ajanları tek arayüzden izleyebilmeli, mesajlarını
görebilmeli, görevlerini yönetebilmeli ve çakışmalara müdahale edebilmelidir." — *The user must
be able to monitor all agents from one interface, see their messages, manage their tasks, and
intervene in conflicts.*

**Scope:** `src/app/mesh/**` (six screens, shell, components), `src/app/api/mesh/{state,stream,command}/route.ts`,
`src/lib/mesh-proxy.ts` (pure handler logic), one `Footer` link, `docs/agent-mesh/ui.md`
implementation notes. IA and contracts are fixed by [ui.md](ui.md).

**Non-scope:** a design-system refactor, changing any existing page or API route, browser E2E
infrastructure (no Playwright dependency is added), agent-facing views, mobile app.

**Suite:** `scripts/check-mesh-5.mjs` — starts a real daemon on an ephemeral port and a Next
server; asserts snapshot shape and counts; SSE `id`/`Last-Event-ID` replay has no duplicates;
offline daemon renders the offline copy and **no** agent cards; the graph builder emits no edge
without a link in the window; a command without the `x-usb-mesh-command` header, with a foreign
`Origin` or a non-JSON body is refused by the proxy and never forwarded; a direct call to the
daemon without the operator token is refused; an accepted action is audited; a static render of
each screen in offline/empty/no-agents/error states contains none of the forbidden strings from
[ui.md](ui.md).

**CI:** `cli` job for the suite (three OSes). The `build` job reruns it with `src/app/mesh` and
`src/app/api/mesh` moved aside and then `npm run build` (the D11 removal assertion).

**Depends on:** phases 1–4 (it renders their contracts). **Risk:** medium-high (UI surface is
where scope creep enters). **Rollback:** delete the route trees; the daemon and CLI stay.

**Status (2026-12-14): implemented.** `/mesh` (overview), `/mesh/messages` (kept), `/mesh/resources`,
`/mesh/tasks`, `/mesh/decisions` and `/mesh/settings` render the daemon's recorded
`usb-mesh-state/v1` bodies plus a live `daemon`/`audit` summary; `/api/mesh/{state,stream,command,audit}`
proxy the loopback daemon with the operator token held server-side, and every mutation is one of the
six operator routes the daemon actually exposes (force-unlock, resolve conflict, assign/reassign,
cancel, set trust, create Council). No control for pause/resume/disconnect/emergency stop or
approve-and-execute is drawn because phases 1–4 ship no such operator route; a decision remains a
record and never executes. Evidence: `node scripts/check-mesh-5.mjs` (16 checks against a real
daemon and a real `next dev` server: snapshot shape/counts, SSE `id`/reconnect without replay,
empty/no-agents/authority/error/offline copy with no forbidden strings or agent cards, graph edges
only for recorded links, proxy refusals never forwarded, direct daemon call without the operator
token refused, accepted action audited) and the D11 removal assertion in the `build` job (both route
trees moved aside, `npm run build` still passes, trees restored). Deviations from
[ui.md](ui.md) §4/§7 (map-shaped snapshot bodies, an enriched state response, a polling SSE bridge
with `event: state`, and the narrower command set) are recorded in ui.md §9. Deliberately deferred:
adapter claims (phase 6), the approvals/policy screens the daemon does not back, and any execution
or remediation authority.

## Phase 6 — Universal adapter ecosystem

**PRD §13 gate (verbatim):** "En az dört farklı ajan ailesi gerçek çalışma ortamlarından Mesh'e
bağlanıp iletişim kurabilmelidir." and "Her entegrasyonun gerçek yetenekleri ayrı ayrı
doğrulanmalıdır." — *At least four different agent families must connect to the Mesh from real
working environments and communicate; each integration's real capabilities must be verified
individually.*

**This is the first phase allowed to claim real agent support.** The four families are the ones in
[adapters.md](adapters.md) §7: **A** config-bound MCP (Claude Code, Codex, OpenCode, Gemini CLI,
Cursor), **B** WebSocket push adapters, **C** MCP-polling-only, **D** one-shot CLI. Claiming support
for a family requires, per member: (a) a real installation of the vendor agent on a real machine,
(b) the adapter connected through its supported surface, (c) an evidence bundle at
`evidence/<adapter>/<date>/` — session id, event-log excerpt, audit-chain segment, manifest hash,
agent and adapter version, OS — showing registration, heartbeat, a message round trip and a task or
lock operation, (d) the capability row in `adapters.md` updated to `supported` / `degraded` (with
reason) / `unsupported` from observation, (e) an explicit note on what the agent cannot do (for
example, intercepting its own file writes). Missing (c) means the row stays `degraded` or
`unsupported`. Mock, fixture or simulated runs may support protocol tests but **must never** be
reported as adapter support; the suite enforces the label.

**Scope:** `src/adapters/*`, `adapters/mcp/*`, per-family adapter packages/connectors,
`docs/agent-mesh/adapters.md` compatibility matrix, `scripts/check-mesh-6.mjs` fixtures plus a
manual evidence record per family.

**Non-scope:** forcing agents to behave, reading their reasoning, vendor API dependencies,
feature parity, execution or remediation authority.

**Suite:** `scripts/check-mesh-6.mjs` — capability negotiation per family (supported / degraded /
unsupported, never silent), manifest signature verification, unknown capability refused, manifest
tampering refused, reconnect per family, and an assertion that no suite or doc claims `supported`
for a family whose `evidence/` directory is missing or incomplete. `scripts/check-mesh-6d.mjs` —
family-D behaviour only: separate one-shot processes and their exit codes, identity continuity
across processes, daemon restart, lock reclaim after the holder process dies (no double grant),
and evidence-bundle verify with a test key; sandboxed HOME, offline, three OSes.
`scripts/check-mesh-6b.mjs` — family-B behaviour: the real `mesh-ws-adapter.mjs` process against a
real daemon (register, subscribe, pushed DIRECT message + ACK, scope ordering, duplicate
suppression, cursor reconnect with no loss, bounded-queue overflow with an explicit drop policy and
counters, session expiry → re-register → resume), plus adversarial unauthorized subscription,
identity spoofing, foreign-message ACK and cross-agent DIRECT isolation (live and on resume); the
SDK-core in-memory section is labelled contract-only and is never cited as evidence.
`scripts/check-mesh-6c.mjs` — family-C behaviour: the real `mesh-poll-adapter.mjs` process against a
real daemon (HTTP registration, `box=inbox` polling with an opaque cursor, multi-page catch-up on
`has_more`, duplicate suppression across overlapping/duplicate pages, downtime resume, cursor
persistence across a process restart, reconnect/backoff against a restarted daemon, session expiry →
re-register → resume, ACK ownership with a foreign-message refusal, cross-agent DIRECT isolation,
an unauthenticated inbox read, a foreign-workspace adapter and send-side identity spoofing).

**Depends on:** phases 1–5. **Risk:** high (false capability claims are the easiest failure to
ship). **Rollback:** remove a family's adapter; the capability row becomes `unsupported`.

**Status (2026-12-14): implemented, gate met — 4 of 4 families (A, B, C, D) have a real-runtime bundle. 4/4 is *not* capability parity.**
`packages/mesh/src/adapters/{types,manifest,registry,negotiate}.ts` implements the three-state
capability contract with reason + evidence, the `usb-mesh-adapter/v1` signed manifest (canonical
serialization, Ed25519 over the pinned publisher key, artifact integrity, not-before/expiry,
closed capability and permission vocabularies), handshake negotiation against the daemon/MCP
surface (unknown capability refused, unsupported never granted), the honest matrix and the
evidence-bundle verifier (`manifest.json`, `checksums.json`, `evidence.json`, event-log excerpt,
audit-chain segment, registration + heartbeat + message round trip + task/lock operation).
`packages/mesh/src/adapters/sdk/` adds the transport-independent `TransportAdapter` contract and
`AdapterCore` (identity/session lifecycle, subscribe/resume with a cursor, ACK with a recipient
guard, per-scope `scope_seq` ordering, `message_id` duplicate suppression, bounded queue with an
explicit overflow policy and counters, exponential-backoff reconnect, session-expiry detection and
capability negotiation); `packages/mesh/src/adapters/sdk/poll-transport.ts` is the family-C
`PollTransport` (HTTP polling of `GET /mesh/v1/messages?box=inbox&cursor=`, pagination on
`has_more`, POST ACK, HTTP heartbeat, cursor persistence) and `packages/mesh/bin/mesh-ws-adapter.mjs`
/ `packages/mesh/bin/mesh-poll-adapter.mjs` are the real family-B and family-C processes;
`usb mesh ws-adapter` and `usb mesh poll-adapter` delegate to them. The `usb mesh
adapters list|show|verify|bind|record` CLI is additive and offline (list/verify accept
`--publisher-key`; without a pin a `supported` cell is honestly downgraded to
`publisher_not_trusted`). The binding writer now accepts `--mesh-agent` and stays idempotent and
foreign-entry-refusing. Evidence: `node scripts/check-mesh-6.mjs`
(contract/negotiation/verifier checks with fixture-labelled bundles, plus the one backed
`custom-ws` `events.subscribe` cell and the family-C bundle assertion),
`node scripts/check-mesh-6d.mjs` (family-D behaviour), `node scripts/check-mesh-6b.mjs`
(family-B behaviour and adversarial cases) and `node scripts/check-mesh-6c.mjs` (family-C
behaviour: multi-page catch-up, duplicate suppression across overlapping/duplicate pages, downtime
resume, reconnect/backoff, session expiry, ACK ownership, cross-agent isolation, foreign-workspace
refusal) in the `cli` CI job on three OSes.
**The PRD gate is met: 4 of the 4 families have a real bundle, and that says nothing about parity.**
Claude Code 2.1.330, Codex CLI 0.171.0 and OpenCode 2.1.4 ran authenticated sessions, the shipped
one-shot CLI ran against a real isolated daemon, `mesh-ws-adapter.mjs` ran as a real long-lived
WebSocket adapter process, and `mesh-poll-adapter.mjs` ran as a real long-lived **HTTP poll-only**
adapter process; all six produced signed `runtime_observed` bundles under
`evidence/<adapter>/2026-12-14/` (register, heartbeat, DIRECT round trip + ACK, WRITE lock). The
family-A and family-D capability rows stay `degraded` (pull or one-shot, never parity). The
family-B row promotes exactly one cell — `events.subscribe` — because real server push was observed;
direct messaging stays `degraded` (at-least-once, bounded queue) and every other cell names its
reason. The family-C row promotes **no** cell: polling delivered and ACKed real messages (median
146 ms at a 300 ms interval in the bundle) and resumed from a persisted cursor across a process
restart, but latency is bounded below by the poll interval, delivery is at-least-once, `presence`
dies with the process, and `events.subscribe` stays `unsupported` because there is no push to
subscribe to. Family D stays one-shot: no push, no subscription and one registration per command
against the daemon's 10-per-minute per-agent budget; those limits are recorded, not hidden.
Gemini CLI and Cursor are `unsupported` (`agent_not_installed`), Copilot has no writer for the agent,
Aider has no MCP client, Continue has no writer/fixture.
Deliberately deferred: publishing the `/adapter` + `/testing` subpath exports (the SDK ships from
the package index for now) and any long-poll / server-sent-events transport (a poll adapter that
wants push should use family B).

## Phase 7 — Distributed mesh (closed, experimental, off by default)

Phase 7 is closed. The opt-in federation implementation (relay, pairing/revocation,
replicated events/E2E, single coordination authority, node/authority rotation,
checkpoints, resource fencing, durability/soak, coordination E2E and independent-host
qualification) is documented in [federation/README.md](federation/README.md). It is
experimental and off by default: no federation state or socket exists until an operator
initializes and starts it, and local-only behavior is unchanged. There is no automatic
failover, quorum/consensus or global exactly-once claim. No final federation release or tag
has been approved; Phase 8 has not started. Current capacity limits and the open
FileStore-retention follow-up are in
[federation/capacity-limits.md](federation/capacity-limits.md) and issue #116.

## PR sequencing and parallelism

| Work | Can start after | Can run in parallel with |
|---|---|---|
| Protocol package (`src/protocol`, envelopes, validation) | phase 1 kickoff | UI shell skeleton, docs |
| UI shell (layout, route skeleton, offline state, design tokens) | phase 1 snapshot contract frozen | phases 2–4 |
| Store/event log + replay | phase 1 kickoff | protocol package |
| Identity/trust + audit chain | phase 1 kickoff | store, protocol |
| Messaging (phase 2) | phase 1 merged | nothing else in the runtime |
| Locks (phase 3) and tasks (phase 4) | phase 2 merged | each other once the event schema is frozen |
| UI screens on live data (phase 5) | phases 1–4 merged | adapter manifest work for phase 6 |
| Adapters (phase 6) | phase 5 merged | evidence capture per family |

One writer per shared file (`packages/mesh/src/store/*`, `src/app/mesh/layout.tsx`,
`docs/agent-mesh/schema.md`); parallel work that needs the same file is sequenced, not merged
blindly. Phases 1–4 each land before the next begins; only the UI shell is allowed to track a
phase in advance, because it renders a contract that phase 1 freezes.

## Risk register

| Risk | Where it bites | Mitigation | Owner phase |
|---|---|---|---|
| Scope creep into a "platform" | every phase, worst in 5–6 | non-scope lists above are contractual; a new capability needs a new phase, not a bigger PR | all |
| Token cost of a chatty protocol | phase 2 onward, real agents pay per message | short envelopes, no per-message handshake, batch acks, `mesh_inbox` polling for MCP-only agents; measure bytes/turn in phase 6 | 2, 6 |
| False capability claims | phase 6, and any "works with X" README line | per-family evidence bar, `degraded`/`unsupported` as first-class results, suite refuses unrecorded `supported` | 6 |
| Lock model giving false safety | phase 3, and operator trust in the UI | advisory locks stated as advisory; fencing tokens; conflicts are records, not guesses; the UI never claims exclusivity the daemon did not grant | 3, 5 |
| Node version split (`>=18` package, CI 22, prod 20) | phase 1 onward | no native deps, no top-level await in the package entry, CI matrix entry for 18 on the package suite | 1 |
| CI runtime growth (3 OSes × suites) | phase 2 onward | each suite under ~60s; no browser; ephemeral ports; no sleep-based waits | all |
| File store corruption / partial append | phase 1 | fsync + last-line truncation recovery; snapshot derived, never authoritative; restart test in the suite | 1 |
| UI coupling to internal shapes | phase 5 | UI reads only `usb-mesh-state/v1` and the SSE envelope; no import from `packages/mesh/src/*` | 5 |
| Operator token leakage | phase 5 | token stays server-side (`daemon.json` `0600`), origin + custom header, rate limit, audit; never in URL, browser storage or logs | 5 |
| Windows-specific path/permissions failures | every suite | suites run on the three-OS matrix from phase 1, not "later" | all |

## Testing matrix (PRD §14)

| Category | Target | Proven in | Measured or asserted |
|---|---|---|---|
| Unit | identity, presence, message routing, resource locking, lease expiration, task lifecycle, capability matching | `check-mesh-1..6.mjs` (pure functions exported from `packages/mesh`) | asserted |
| Integration | Claude↔Codex, Codex↔OpenCode, OpenCode↔Generic MCP, multi-agent messaging, resource conflict, task handoff | simulated in phases 2–4; **real pairs only in phase 6** | asserted in 2–4, measured/recorded in 6 |
| Failure | agent crash, adapter crash, network disconnect, duplicate message, stale lock, simultaneous lock request, runtime restart, partial task completion | `check-mesh-1/2/3/4` adversarial sections | asserted |
| Security | unauthorized resource access, forged identity, adapter tampering, message replay, cross-workspace access, permission escalation | `check-mesh-1` (identity/replay), `check-mesh-3` (access), `check-mesh-6` (tampering) | asserted |
| Performance | message routing p95 < 100ms, presence update p95 < 250ms, lock acquisition p95 < 100ms, UI event propagation p95 < 250ms, 20 concurrent agents, 100 msg/s sustained | `bench/mesh/*` harnesses per phase; numbers pasted into the PR and recorded in the phase doc | **measured** — a p95 assertion without a recorded run is not evidence |

Performance rules: percentile over ≥ 1,000 samples on the CI runner, the run id and machine
class recorded; a target missed blocks the phase unless the PR states the measured value and
the reason; no target is asserted from a single sample or from a mocked clock. Concurrency and
throughput are measured with 20 in-process clients and a 100 msg/s sustained load, and the
numbers live in `docs/agent-mesh/performance.md` (created in phase 2, updated each phase).

## Definition of done (PRD §16)

| PRD §16 item | Evidence in this repo |
|---|---|
| Four agent families connected | phase 6 evidence record per family, capability rows in `adapters.md` |
| Agents message each other | `check-mesh-2.mjs` (protocol) + phase 6 real pair transcripts |
| Agents see each other's status | presence feed in `check-mesh-1.mjs`; `/mesh` overview cards in phase 5 |
| Shared task and decision records | `check-mesh-4.mjs` |
| File/port conflicts detected | `check-mesh-3.mjs` |
| Resource locking | `check-mesh-3.mjs` (exclusive/shared, lease, fencing) |
| Task handoff | `check-mesh-4.mjs` (ownership + audit) |
| All features verified with real adapters | phase 6 evidence bar; nothing else may claim it |
| Command Center shows real runtime data | `check-mesh-5.mjs` + no-fake-data assertions in ui.md |
| Secure adapter management via USB Trust Security | signed manifests verified in `check-mesh-6.mjs`; trust conventions in ADR-0007 |
| Local-first verified | loopback-only bind + offline suites in every phase; no network suite |
| Tests, docs and CI complete | one suite per phase wired into `cli`, docs updated in the same PR, D11 regression suites green |

A phase is done when its gate passes on the three-OS CI matrix, its suite is in `ci.yml`, the
docs it changes are in the same PR, and no claim exceeds the evidence. "The mock passed" is not
done (D10); a capability row without a real run stays `degraded` or `unsupported`.

## Non-goals (v1, all phases)

New AI model; access to agents' internal reasoning; forcing agent behaviour; vendor API
dependency; full feature parity per agent; removing human approval; a visual simulation;
Phase 7 multi-machine federation is implemented separately and remains experimental/off by
default; local-only v1 behavior is unchanged. Mesh never
gains execution or remediation authority, and never replaces the existing MCP surface, plugin
contract or trust chain (D11).

## Phase 7.1 status (appended 2026-12-14)

Phase 7.1 — self-hosted relay, persistent node identity, operator pairing and revocation — is
implemented earlier. **7.3 (cross-node locks/tasks) and 7.4 (hardening/qualification) are implemented; Phase 7 is closed** (see phase-7.3-authority.md and federation/README.md); 7.2 (event replication/receipts/cursors + E2E DIRECT) is appended below.

- Node side: `packages/mesh/src/federation/{identity,state,pairing,client,node,revocation,protocol,paths}.ts`.
- Relay: new standalone ESM package `packages/mesh-relay/` (`usb-mesh-relay` bin, `ws` only),
  TLS 1.3 WSS, connection limits, revocation fanout + immediate termination, signed revocation
  freshness snapshot, `relay.health` + HTTP `/health`, structured logs without secrets.
- CLI: `usb mesh federation init|status|pair|approve|revoke|unpair|health|up`. Federation is
  off by default; nothing is created or dialed before `init`.
- Security gates: unpaired node refused, expired/reused pairing token refused, replayed relay
  challenge and replayed `node.hello` refused, identity spoofing refused, revoked node refused
  with its live connection terminated, unknown/stale revocation freshness fails closed, a
  malicious relay cannot authorize a node or tamper with challenge/ready/snapshot signatures,
  and network partition/reconnect leaves the local mesh daemon untouched.
- Tests: `scripts/check-federation-7.1.mjs` (offline, loopback, 3 OS, real relay + real node
  daemon processes) wired into the `cli` CI job; all phases 1–6 suites stay green in local-only
  mode. Test-only TLS fixture: `packages/mesh/tests/fixtures/tls/`.
- Evidence: `evidence/federation/2026-12-14/` (`evidence.json`, `checksums.json`, README).
  Labelled **same host / loopback**, explicitly not physical multi-machine validation; no keys,
  tokens or plaintext in the bundle.
- Compatibility: additive only. Local daemon behavior is unchanged (D11); no event replication,
  no distributed locks/tasks and no new dependency beyond `ws`.

## Phase 7.2 status (appended 2026-12-14)

Phase 7.2 - replicated events, receipts, durable origin cursors and E2E DIRECT/TEAM/BROADCAST -
is implemented. **Phase 7.3 and 7.4 are implemented and Phase 7 is closed; federation remains experimental and off by default.**

- Batch/receipts: `packages/mesh/src/federation/batch.ts` (canonical Ed25519 signed batch,
  origin seq + prev-batch-hash chain, destination and relay receipts).
- Replication: `packages/mesh/src/federation/replication.ts` (per-origin cursor/chain/gap/
  replay/rate/storage engine, bounded outbound queue, local FileStore pull, atomic cursor+
  pending commit with idempotent crash recovery) and `replication-runtime.ts` (daemon wiring,
  replica FileStore sink, receipt verification, local-first ticking).
- E2E: `packages/mesh/src/federation/e2e.ts` (X25519 + HKDF-SHA256 + AES-256-GCM, signed key
  records, trust pins, nonce registry, rotation retention).
- Relay: durable bounded store-and-forward queue, pairing-derived routing, relay receipts,
  destination receipt forwarding (packages/mesh-relay).
- CLI/daemon: `federation up` starts replication automatically when a local workspace store
  exists for the paired workspace; no new command is required. Local-only mode still creates
  no federation state.
- Tests: `scripts/check-federation-7.2.mjs` (offline, 3 OS, real relay + >=2 real node
  daemons); adversarial runner now requires 12 suites (adds `federation-batch` and
  `federation-e2e`), strict PASS/FAIL/INCOMPLETE with no skips; wired into CI.
- Evidence: `evidence/federation/2026-12-14-7.2/` (chain, receipts, cursor restart, E2E
  relay-capture proof; same-host loopback retained; no keys/tokens/plaintext).
- Guarantees: per-origin ordering only, at-least-once delivery with idempotent event apply.
  No global order, no exactly-once claim.
- 7.3 implemented: distributed locks/tasks, fencing and conflict handling use the single 7.3 authority. Phase 7.4 and the independent-host/final soak qualification are complete; Phase 7 is closed and federation remains experimental/off by default.