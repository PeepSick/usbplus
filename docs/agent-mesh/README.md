# USB Agent Mesh — design

**USB Agent Mesh is the universal coordination layer for autonomous AI agents.**
Different vendors' coding agents — Claude Code, Codex, OpenCode, Gemini CLI, Cursor — run
on the same machine, in the same repository, without knowing about each other. They edit
the same files, take the same ports, run the same tests and never see each other's work.
Agent Mesh gives them one coordination runtime: identity, presence, messaging, shared
resource leases, tasks, decisions and an operator Command Center.

Status: **design frozen, implementation not started.** This directory is the design PR.
No runtime code exists yet; the plan maps every later PR to a phase and an acceptance
gate from the product requirements.

## Read in this order

| Document | What it decides |
|---|---|
| [design-brief.md](design-brief.md) | The frozen decisions D1–D10, repository facts, naming rules |
| [architecture.md](architecture.md) | Repository assessment, package boundary, runtime topology, failure modes, threat model |
| [protocol.md](protocol.md) | Message envelope, 21 message types, delivery/ordering/replay semantics, transport bindings |
| [schema.md](schema.md) | Entities, invariants, file-store layout, future Postgres mapping |
| [adapters.md](adapters.md) | `AgentAdapter` contract, capability negotiation, per-agent compatibility matrix, verification bar |
| [ui.md](ui.md) | Command Center information architecture, data contracts, offline/empty states |
| [plan.md](plan.md) | Phase → PR plan with acceptance gates, tests, risks, definition of done |
| [security-validation-plan.md](security-validation-plan.md) | Adversarial-security inventory, OpenBot reference/gap analysis, Command Center IA, PR A–F plan |
| [baseline-freeze.md](baseline-freeze.md) | Frozen AEL adversarial baseline: hashes, verification, ownership boundary (PR A) |
| [phase-6-audit.md](phase-6-audit.md) | Phase 6 closing audit: 4/4 families with evidence, capability honesty, fixes, residual risks |
| [phase-7-plan.md](phase-7-plan.md) | Phase 7 distributed/multi-machine architecture proposal — **plan only, not approved** |
| [federation/](federation/README.md) | **Phase 7.0 specification + 7.1/7.2/7.3 implementation notes; 7.4 hardening in progress** (7.4.1 authority recovery, 7.4.2 resource enforcement, 7.4.3 security audit, 7.4.4 multi-machine preparation, 7.4.5 standardization, 7.4.6 release gate, durability/soak work, coordination metadata work): protocol, threat model, state machines, failure semantics, key lifecycle, compatibility, adversarial plan, authority model |

Design records (ADR): [0001 package boundary](adr/ADR-0001-package-boundary.md) ·
[0002 storage](adr/ADR-0002-storage.md) · [0003 transport](adr/ADR-0003-transport.md) ·
[0004 Command Center UI](adr/ADR-0004-command-center-ui.md) ·
[0005 identity & trust](adr/ADR-0005-identity-and-trust.md) ·
[0006 capability negotiation](adr/ADR-0006-capability-negotiation.md) ·
[0007 security in the core](adr/ADR-0007-security-in-core.md).

## Shape of the system

```
agents (Claude Code, Codex, OpenCode, …)
   │  adapter clients: WebSocket (real-time) · MCP tools (access surface) · CLI (one-shot)
   ▼
usb-mesh daemon (one per workspace, 127.0.0.1)
   identity · presence · event bus · delivery/replay · resources & leases
   tasks · decisions · audit chain · adapter manifest verification
   │
   ├── append-only JSONL event log + snapshot   (~/.usb-mesh/<workspace>/)
   └── HTTP + SSE ──► Next.js Command Center    (/mesh, /api/mesh/*)
```

- **Not MCP-only.** MCP is how an agent reaches the mesh when it can only call tools;
  delivery, ordering, acknowledgements, locks and replay belong to the mesh runtime.
- **Not a dashboard.** The UI renders runtime events; when the daemon is down it says so.
- **Local-first.** No network is required for local coordination. Distributed mode is a
  later phase and may not weaken local defaults.
- **No execution, no remediation.** The mesh coordinates; it never runs repository code,
  applies fixes or inherits permissions between agents. The existing plugin contract and
  the GUARDIAN boundary stay intact.

## Three boundaries that must not move

1. **Mesh adapters are agent connectors.** The 16 install targets in the catalog are
   "runtime targets", never "adapters" — the word already means something else in USB+.
2. **The mesh never becomes a remediation layer.** GUARDIAN owns approval and recovery;
   the mesh only coordinates who is doing what, where.
3. **A permanent capability, not a patch.** Agent Mesh is a first-class module beside
   scanner / plugin / market / trust. The existing MCP surfaces — 12 read-only `usb_*`
   tools over stdio plus the 4 catalog tools over HTTP — and the Trust Security chain are
   preserved unchanged; mesh tools are additive (`mesh_*`), and removing the package must
   leave USB+ fully working.

## Phases at a glance

| Phase | Delivers | Real support claim |
|---|---|---|
| 1 | runtime, identity, presence, heartbeat, event log, replay | two simulated transport clients only |
| 2 | direct/team/broadcast/task messaging, acks, retry, history | two independent clients exchanging real messages |
| 3 | file/port/process resources, locks, leases, conflict detection | conflict refused and owner visible |
| 4 | task registry, assignment, dependencies, handoff, decisions | three agents on dependent tasks |
| 5 | Command Center UI | operator sees and controls the real runtime |
| 6 | universal adapter ecosystem | four agent families verified in real runtimes |
| 7 | distributed mesh & hardening | designed, not shipped in v1 |

Every phase ships as its own PR with an offline suite (`scripts/check-mesh-<phase>.mjs`)
wired into the existing `cli` CI job. See [plan.md](plan.md) for gates and evidence rules.

## Explicitly out of scope for v1

Model training or provider APIs; reading agents' internal reasoning; forcing agent
behaviour; full feature parity across vendors; removing human approval; a visual-only
simulation; multi-machine coordination (designed for, deferred).

## Current federation implementation status (appended 2026-12-14)

Phases 7.1, 7.2 and 7.3 are implemented. Phase 7.3 adds an explicit single
workspace lock/task authority with signed requests/responses, durable monotonic fencing,
lease/task-claim state machines, operator-scoped destructive actions, revocation and
fail-closed partition behavior. The relay remains transport only; there is no automatic
authority failover, quorum, global ordering or exactly-once claim. Distributed locks are
labelled advisory unless a real resource adapter enforces the fence. See
[federation/phase-7.3-authority.md](federation/phase-7.3-authority.md). Phase 7.4 is not
started; earlier phase-accurate "not started" lines remain as history.
## Phase 7.4 progress (appended 2026-12-14)

Phase 7.4 hardening is in progress, not a final release. 7.4.1 adds operator-signed
authority checkpoints, safe fresh-client bootstrap, checkpoint-chain/epoch continuity,
a deletion/corruption-resistant local latch and an explicit local-only downgrade.
See [federation/phase-7.4-authority-recovery.md](federation/phase-7.4-authority-recovery.md).
Phase 8 is not started; final federation release requires separate approval.
## Phase 7.4.2 — resource enforcement (appended 2026-12-14)

The 7.4.2 PR adds operator-registered enforced fencing with a signed grant token
and a reference fenced KV adapter for `custom:` resources. Default and all
filesystem/process resources remain advisory. See
[federation/phase-7.4-resource-enforcement.md](federation/phase-7.4-resource-enforcement.md).
Phase 8 and final federation release are not approved.
## Phase 7.4.3 — security audit and durability (appended 2026-12-14)

Security audit of 7.0-7.4.2 is recorded in
[federation/phase-7.4-security-audit.md](federation/phase-7.4-security-audit.md),
with flaky-test register in
[federation/phase-7.4-flaky-tests.md](federation/phase-7.4-flaky-tests.md).
Open blockers include node-key rotation (unimplemented), relay-readable
coordination metadata, no ENOSPC/soak run and no physical multi-machine
evidence. Final release is not approved; Phase 8 is not started.
## Phase 7.4.4 — multi-machine qualification preparation (appended 2026-12-14)

The multi-machine runbook and validator are prepared, but the physical/independent
host gate is **NOT RUN** pending Windows/macOS/Linux host access. See
[federation/phase-7.4-multimachine-qualification.md](federation/phase-7.4-multimachine-qualification.md).
No loopback/container/fixture bundle can produce gate PASS. Final release is not
approved; Phase 8 is not started.
## Phase 7.4.5 — standardization readiness (appended 2026-12-14)

The public specification package lives in
[federation/spec/](federation/spec/README.md): versioned protocol spec, JSON
Schemas, language-independent vectors, conformance requirements, compatibility/
RFC process and security disclosure. No new SDKs or feature expansion. Final
federation release is not approved; physical multi-machine gate remains NOT_RUN.
## Phase 7.4.6 — release gate (appended 2026-12-14)

The local release-gate runner and checklist report **BLOCKED** and explicitly
keep final release approval separate. Physical multi-machine evidence is still
NOT_RUN; node-key rotation, coordination metadata confidentiality and
ENOSPC/soak remain open. See
[federation/phase-7.4-release-gate.md](federation/phase-7.4-release-gate.md).
## Phase 7.4 durability/soak work (appended 2026-12-15)

ENOSPC/torn-write injection and authority no-false-grant recovery tests are
added (18th adversarial suite); a loopback soak harness samples latency, RSS,
disk/queue growth and controlled relay/authority/node/partition events. The 1h
and 24h soak results are still outstanding; final release remains unapproved.
See [federation/phase-7.4-durability.md](federation/phase-7.4-durability.md).

## Phase 7.4 coordination metadata work (appended 2026-12-15)

Metadata inventory and relay log/state minimization are implemented (7.3 check
now includes a payload-secret sentinel check). Sensitive coordination frames
remain relay-readable in memory; no coordination E2E envelope exists yet. See
[federation/phase-7.4-coordination-metadata.md](federation/phase-7.4-coordination-metadata.md).
Release gate remains BLOCKED.

## Phase 7.4 A — node-key and authority rotation (appended 2026-12-15)

Stable-node-id rotation now spans key files, relay high-water/`key.rotate`,
rotated pairing, chain-aware batches/receipts/coordination/revocation, E2E
compatibility, the rotate-node CLI, and chain-aware authority designation/
checkpoint/response verification with operator-signed epoch rotation and
fence/token preservation. Multi-host authority restart/partition and
mixed-version qualification remain open; the release gate stays BLOCKED. See
[federation/phase-7.4-node-key-rotation.md](federation/phase-7.4-node-key-rotation.md).
