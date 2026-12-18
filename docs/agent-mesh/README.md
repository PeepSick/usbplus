# USB Agent Mesh — design

**USB Agent Mesh is the universal coordination layer for autonomous AI agents.**
Different vendors' coding agents — Claude Code, Codex, OpenCode, Gemini CLI, Cursor — run
on the same machine, in the same repository, without knowing about each other. They edit
the same files, take the same ports, run the same tests and never see each other's work.
Agent Mesh gives them one coordination runtime: identity, presence, messaging, shared
resource leases, tasks, decisions and an operator Command Center.

Status: **phases 1-7 implemented; Phase 7 closed; federation is experimental and off by default; Phase 8 not started.** This directory began as the design record and now indexes the implemented runtime and its phase evidence.

## Quick start: Command Center and Claude Code

```bash
usb mesh init
usb mesh up

# in the project Claude Code should coordinate
usb mesh bind --agent claude-code --project .

# in this repo, another terminal
npm run dev
# open http://localhost:3000/mesh
```

Binding writes `.mcp.json` with an entry that starts `usb mesh mcp --agent claude-code`. **Reload or restart Claude Code after binding**; an already-running session does not reload MCP configuration automatically. Claude Code also asks you to **approve** the project-scoped `usb-mesh` server the first time; `claude mcp list` shows it as *Pending approval* until then. The agent appears in the Command Center after Claude calls a `mesh_*` tool (for example `mesh_register` / `mesh_heartbeat`); simply having Claude Code open does not register it. The MCP server exposes 23 `mesh_*` tools and the daemon stays local on `127.0.0.1`.

The `mesh` verb ships in this repository's CLI. If an installed `@peepsick/usb-cli` predates it, update the package or use the repo CLI; see packaging issue [#120](https://github.com/PeepSick/usbplus/issues/120).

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
| [phase-7-plan.md](phase-7-plan.md) | Phase 7 closure record: implementation, qualification and final-gate status (Phase 7 closed 2026-12-18) |
| [federation/](federation/README.md) | **Phase 7 closed** (7.0-7.4 implemented; federation experimental, off by default): protocol, threat model, state machines, failure semantics, key lifecycle, compatibility, adversarial plan, authority model and qualification evidence |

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
| 7 | distributed mesh & hardening | experimental, off by default; qualified, not final released |

Every phase ships as its own PR with an offline suite (`scripts/check-mesh-<phase>.mjs`)
wired into the existing `cli` CI job. See [plan.md](plan.md) for gates and evidence rules.

## Explicitly out of scope for v1

Model training or provider APIs; reading agents' internal reasoning; forcing agent
behaviour; full feature parity across vendors; removing human approval; a visual-only
simulation. Multi-machine federation was subsequently built as the opt-in Phase 7
layer; it remains experimental, off by default, and does not change local v1 behavior.

## Current federation status (updated 2026-12-18)

Phase 7 is closed. Federation is experimental and off by default; local-only mesh remains unchanged and fully usable. It is not a final released product; no final federation release or tag has been approved, and Phase 8 has not started.

- 7.0 specification, 7.1 relay/pairing/revocation, 7.2 replicated events/E2E, 7.3 authority/locks/tasks, and 7.4 hardening (node/authority rotation, checkpoints, resource enforcement, security audit, multi-machine qualification, durability/soak, coordination E2E, release gate) are implemented and qualified on the C candidate `be81aff`.
- Independent-host D PASS on Windows + Mac Mini + Linux VPS (2026-12-15 and C rerun 2026-12-18): all eight required scenarios plus the C relay confidentiality scenario. Evidence is in `evidence/federation/2026-12-15-7.4-multimachine/` and `evidence/federation/2026-12-18-7.4-multimachine/`.
- B and C final 1h+24h soak evidence is preserved in `evidence/federation/2026-12-17-7.4-soak/` and `evidence/federation/2026-12-18-7.4-soak-c/`.
- Owner accepted the final qualification results on 2026-12-18 and approved merging PR #115. Final federation release/tag remains separate and is not granted; federation stays experimental and off by default.
- Known capacity/retention gaps and current limits are documented in [federation/capacity-limits.md](federation/capacity-limits.md); follow-up work is issue #116 (FileStore retention, incremental event reading, completed-task archiving).
- Historical phase-specific status appendices were removed from this design index; detailed records remain in [federation/README.md](federation/README.md) and the phase documents linked there.
