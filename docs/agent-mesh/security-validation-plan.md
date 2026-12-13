# Security validation plan — USB Agent Mesh

Status: **plan (PR A)**. This document is the first deliverable of the adversarial-security
addendum. It records the verified inventory, the OpenBot reference analysis, the Command
Center information architecture, and the PR plan. No test in this PR asserts anything about
the runtime; the suites land in PRs B–F.

## 1. Verified inventory (2026-12-13)

| Item | Reality |
|---|---|
| Frozen baseline location | `C:\Users\bohem\Desktop\projeler\AEL — Agent Execution Layer\tests\` |
| `adversarial.test.ts` | SHA-256 `9a577ca55175fe2de7a30effdda10c581acd3ea1b78759ee906e3d6007deb129` |
| `adversarial.vitest.ts` | SHA-256 `c05643f6baf9e4e33c021f044883fc355b3c7673ce45a7bfac241182bd1b01a6` |
| AEL CI | **none** (`.github/` absent) |
| AEL remote | **none** (`git remote -v` empty; branch `master`) |
| USB+ adversarial baseline | **none** (`tests/` has only `release/`) |
| USB+ test runner | none; suites are `scripts/check-*.mjs` / `.py` / `.sh` |
| Mesh modules today | `protocol`, `identity`, `store`, `runtime`, `audit` (phase 1–2) |
| Mesh modules missing | `resources` (locks), `tasks`, `decisions` / Council, `adapters/*` |

**Consequence:** the frozen baseline cannot be "preserved inside USB+" because it does not
live there, and it cannot be reviewed as a GitHub PR because AEL has no remote. PR A therefore
means: leave AEL's two files byte-for-byte untouched, record their hashes (above), and add
AEL CI locally when AEL gets a remote. USB+ gets its **own** mesh adversarial suite; it must
never be presented as the AEL baseline.

## 2. OpenBot reference (nightly-labs/openbot, openbot.run)

Studied as a feature/architecture reference, not as a dependency or a license-compatible
target. OpenBot is source-available (PolyForm Noncommercial) and local-first.

### 2.1 What it has

- Persistent per-agent workspace (`~/OpenBot/Agents/<id>`), shared folder, managed transfers
  with `.openbot-transfer.json` manifests (ownership, recipients, size, SHA-256).
- FIFO message queues with pause/resume/cancel and crash-safe persistence.
- Agent-to-agent messages, replies, reactions, images, file transfers.
- Shared channels with **one task owner**, explicit delegation, Stop/Resume/Reassign/Archive.
- Persistent embedded browser and optional Computer Use driver.
- Per-agent model/reasoning/profile/notification state; provider adapters over ACP/App
  Server for 12+ CLIs; managed, pinned provider runtimes.
- Local skills library with versions; marketplace for agents/skills/apps; routines; memory.
- **Attention/consent registry**: tool consent at *Ask first* / *Full access* / *Always
  allow*, MCP elicitation cards (forms, sign-in), privileged-action refusals.
- SQLite command log + read projections; Team API over WebRTC for remote/mobile clients.

### 2.2 Security posture (important difference)

OpenBot's README states plainly that agents run with `danger-full-access` and
`approvalPolicy: never` after first-launch consent, and that **full local access is a product
decision, not a security boundary**. USB+ must not copy that posture: the mesh coordinates
*independent, possibly untrusted* vendors, so identity, provenance, scoping and audit stay
enforced by the runtime.

### 2.3 Gap matrix (OpenBot → USB+ Mesh)

| Capability | OpenBot | USB+ Mesh today | Decision |
|---|---|---|---|
| Per-agent workspace + shared dir | yes, with transfer manifests | no | phase 3 resource model; adopt manifest idea |
| FIFO queue with pause/resume/cancel | yes | no (at-least-once inbox only) | add queue semantics in phase 3/4 |
| Agent-to-agent messages/files/reactions | yes | messages yes; files/reactions no | messages first; files out of v1 |
| Channels with one task owner + delegation | yes | channels yes; ownership/delegation no | phase 4 task registry |
| Embedded browser / Computer Use | yes | no | **out of scope** (execution surface) |
| Provider adapters (12+, ACP) | yes | 6 MCP bindings, no mesh adapters yet | phase 6, honest capability matrix |
| Local skills + marketplace | yes | catalog/marketplace in Trust Layer | integrate via existing market, not mesh |
| Routines / scheduling | yes | no | out of v1 |
| Memory | yes | no | out of v1 |
| Consent/attention UI | yes | operator token + audit only | Command Center approvals panel |
| Remote/multi-user | yes (Team API) | no (local-first only) | phase 7 |
| Durable event log | SQLite command log | JSONL + snapshot + audit chain | equal purpose; keep ours |

### 2.4 What we deliberately do differently

1. **Fail-closed identity and signed envelopes** — every message is verified before storage;
   OpenBot trusts the local CLI session.
2. **No implicit privilege by messaging** — an agent cannot acquire another agent's
   permissions (explicit in the PRD; OpenBot has no equivalent boundary).
3. **Operator authority is separate** — the operator token never reaches a browser or an
   agent; the UI is a server-side proxy.
4. **Audit chain, not just logs** — SHA-256 `prev_hash` chain with verification.
5. **Advisory locks only** — file locks cannot bind non-mesh-aware tools; we say so instead
   of implying enforcement.
6. **D11 removability** — the mesh package can be deleted without breaking USB+.

## 3. Command Center information architecture (all USB+ operations)

The Command Center is one shell with modules; each module reads a real source and has an
explicit offline/authority state.

| Route | Module | Data source | Authority |
|---|---|---|---|
| `/mesh` | Overview: agents, presence, counts, live feed | daemon `/mesh/v1/state` + SSE | operator |
| `/mesh/messages` | Conversations, ACK state, filters | daemon messages + SSE | operator |
| `/mesh/resources` | Locks/leases, conflicts (phase 3) | daemon resources | operator |
| `/mesh/tasks` | Task board, dependencies, handoff (phase 4) | daemon tasks | operator |
| `/mesh/decisions` | Decision registry, votes, minority opinions (phase 4) | daemon decisions | operator |
| `/mesh/approvals` | Pending approvals, consent cards, emergency stop | approvals store + audit | operator |
| `/mesh/audit` | Audit chain browser + verify | `audit.jsonl` verify | operator (read-only) |
| `/mesh/settings` | Workspace, trust levels, policy, token rotation | daemon config | operator |
| `/catalog` | Skills/catalog (existing) | Postgres | public |
| `/trust` | secscan/mcprobe results, findings, GUARDIAN export | existing APIs | public/operator |
| `/market` | Marketplace roots/manifests (existing) | market package | public |
| `/agents` | Gate-A bindings, adapter manifests (phase 6) | agent configs + mesh | operator |

Rules: no module may synthesize data; a missing backend renders the documented empty/offline
state; every mutating action is operator-only, audited, and returns the audit id.

## 4. Adversarial test architecture

- **Location:** `packages/mesh/tests/adversarial/` (USB+ only; AEL stays untouched).
- **Runner:** vitest (new dev dependency) with TypeScript, importing the built package; a
  small reporter writes `artifacts/security/agent-mesh-adversarial-report.json`.
- **Categories:** unit boundary tests, integration (daemon + real store), multi-agent
  concurrent simulations, recovery/chaos (kill mid-append, corrupt snapshot, torn tail).
- **Determinism:** no network beyond loopback, no model calls, sandboxed `HOME`, fixed
  seeds/ids; every test states which invariant it attacks.
- **Honesty:** simulated agents are labelled simulated; vendor runs are a separate opt-in
  profile that records agent version, adapter version, protocol version, capabilities,
  tested/unsupported operations and environment.
- **No suppression:** a failing critical gate blocks merge; no `.skip` without a documented
  exception and review.

### Report schema (artifact)

`test_suite`, `test_version`, `protocol_version`, `total_tests`, `passed`, `failed`,
`skipped`, `critical_failures[]`, `attack_categories[]`, `environment`, `timestamp`,
`verdict` (`PASS | FAIL | INCOMPLETE`). `INCOMPLETE` is never rendered as `PASS`.

## 5. PR plan

| PR | Repo | Scope | Gate | Depends on |
|---|---|---|---|---|
| **A** | AEL (local commit) + USB+ docs | Freeze baseline by hash; AEL CI workflow when a remote exists; this plan | Baseline hashes unchanged; plan merged | — |
| **B** | USB+ | vitest wiring + report schema + suites: identity, authorization, audit-integrity, event-replay, recovery, mcp-tools | All suites green on phases 1–2; report artifacts uploaded; CI blocks | A, #79 merged |
| **C** | USB+ | messaging adversarial suite (spoofing, replay, cross-workspace, ack forgery, dead-letter manipulation) | Same | B |
| **D** | USB+ | workspace isolation + path traversal; resource-lock and task suites **after** phases 3–4 modules exist | Tests fail until modules land; no fake passes | phases 3–4 |
| **E** | USB+ | Council/decision security **after** the decisions module exists; approval-binding tests against Trust Layer | Council cannot bypass approvals; minority opinions retained | phase 4 + Council decision |
| **F** | USB+ | concurrent multi-agent simulations, real-adapter opt-in profile, CI hardening, threat-model + docs, final report | Four-category coverage; release gates (§19) | B–E |

### Hard blockers (need a decision)

1. **Council does not exist** in USB+ or AEL. PR E needs either a decisions/Council module
   (phase 4) or an explicit deferral.
2. **Locks/tasks/adapters do not exist** yet; PR D's resource/task suites must be written
   test-first with those phases, not against absent code.
3. **AEL has no remote**, so PR A there is a local commit, not a reviewable PR.
4. **PR #79 (phase 2)** is green but unmerged; PR B targets it.

## 6. Definition of done mapping

The addendum's DoD requires runtime enforcement, not documentation. This plan enforces it by
gating each PR on executable tests against the real daemon/store, and by refusing to report
simulated agents as vendor support.
