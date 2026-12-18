# USB Plus roadmap: from trust chain to Repository Security Platform

Status: scope record, not a commitment of dates. The D1–D4 trust chain and its
install-path wiring are merged and green, so Repository Scanner development is
under way: rows 1–4 of the table below are on `main`. Agent integrations and
marketplace distribution are next.

## What USB Plus is

Not only a CLI. The target is a **Repository Security Platform**: a scanner that
AI coding agents can call, distributed through every channel those agents and
their users already have.

## Repository Scanner: one core, many surfaces

The scanner is **one engine**. Every integration below is an adapter over the
same core — there is no second scanning implementation, and a rule added once is
available everywhere.

Delivery order:

| # | Surface | What it adds | Depends on |
|---|---|---|---|
| 1 | **USB Plus CLI** | first working version: scan a repository, report findings, exit codes for CI | scanner core |
| 2 | **TypeScript SDK** | programmatic use: construct a scan, read typed findings, embed in another tool | core API surface |
| 3 | **MCP Server** | standard MCP tools so any MCP-capable agent can scan without shelling out | SDK types |
| 4 | **USB Plus Plugin** | installable, manageable capability (install/update/remove like a skill) | CLI + manifest |
| 5 | **AI coding agent integrations** | Codex, Claude Code, OpenCode, Gemini CLI and others through the shared adapter contract | MCP + SDK |
| 6 | **Marketplace distribution** | OpenAI/ChatGPT and other platform app/plugin/integration catalogs | plugin + adapters |

## Delivery status

| Row | Surface | Landed |
|---|---|---|
| 1 | scanner core, CLI | #36, #37 |
| 2 | TypeScript SDK | #38 |
| 3 | MCP Server | #40 |
| 4 | Plugin | #41, #42 |
| 5 | agent integrations | Claude Code, Cursor, VS Code, Codex, Gemini CLI and OpenCode shipped (Codex trust-gated); other surfaces next |
| 6 | marketplace distribution | stages 0–2 shipped (contract, verification, install/provenance/drift/remove); network distribution still out of scope |

**Plugin lifecycle is complete.** `usb plugin install|verify|remove|list` shipped
in **#42**, on top of the artifact validator from **#41**, with an adversarial
conformance suite (`scripts/check-plugin-lifecycle.mjs`) covering invalid
manifests, duplicate installs, tampering, symlink and traversal escapes, scoped
removal and partial-install recovery.

Installed is not runnable: #42 installs a validated manifest and stops there. It
never runs a plugin, copies an engine or starts a remediation. Enabling execution
and authorization for plugins is a separate change with its own approval gate,
and belongs to row 5 rather than to the artifact.

## Adapter boundary: GUARDIAN

GUARDIAN integration is a **separate adapter**, never folded into the scanner:

- Scanner findings are exported to GUARDIAN through a defined hand-off
  (finding id, rule, location, severity, evidence, remediation hint).
- The scanner **does not remediate**. Any controlled remediation happens only
  through GUARDIAN's approval, policy and recovery mechanisms.
- A scanner finding is evidence, not an action: the adapter must be able to run
  with remediation disabled and still be useful.
- The same rule applies to every future adapter: read-only by default, actions
  only through an explicit authority (GUARDIAN or the platform's own consent
  flow).

Contract (v1): [`docs/guardian-adapter-design.md`](guardian-adapter-design.md) — USB
exports `usb-findings/v1`, a human imports it through GUARDIAN's UI, GUARDIAN decides.
Proposals are `{type, target}` only, `command.run` is out of scope, and `evidence_ref`
joins GUARDIAN's payload hash so an approval binds the operation and the finding.

## Component boundary: USB Context Bridge (ContextAnything)

**USB Context Bridge — powered by ContextAnything** is the USB+ ecosystem component for the independent [ContextAnything](https://contextanything.com) product. ContextAnything remains a standalone repository and package (`@peepsick/context-anything`); USB+ does not copy, fork or re-package its context engine.

| Surface | Owns | Does not own |
|---|---|---|
| **USB+ CLI / SDK / Trust Layer** | Discovery, verification, installation, marketplace, agent binding and evidence export. | Project memory or cross-session context handoff. |
| **Agent Mesh** | Local agent identity, presence, messages/ACKs, leases, tasks, decisions and audit. | ContextAnything's project-memory store or resume engine. |
| **GUARDIAN adapter** | Evidence handoff (`usb-findings/v1`); approval, policy and remediation stay in GUARDIAN. | Context persistence or coordination. |
| **USB Context Bridge (ContextAnything)** | Recorded project memory, checkpoints, handoff/resume, local context store, project-scoped MCP (`usb_context_*`), CLI/export surfaces. | Distributed leases, federation, agent orchestration, remote execution, remediation or a second trust authority. |

```mermaid
flowchart LR
    USB["USB+ CLI / SDK / Trust Layer"] --> AGENTS["Agent sessions / IDE / MCP clients"]
    MESH["Agent Mesh"] <--> AGENTS
    GUARD["GUARDIAN adapter"] -.-> GUARDIAN["GUARDIAN<br/>approval · policy · recovery"]
    BRIDGE["USB Context Bridge"] -. "optional contract only" .-> CA["ContextAnything (standalone)<br/>local project memory · checkpoints · handoff/resume"]
    CA <--> AGENTS
```

**Current integration status:** the optional host contract is documented by ContextAnything in [`CONTRACT.md`](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/CONTRACT.md). It covers discovery, approved context retrieval, checkpoint requests and verifying `integrity.digest` (`sha256-canonical-v1`) before forwarding context into Agent Mesh handoffs. **No USB+ runtime adapter, CLI command, MCP tool or automatic Agent Mesh handoff is wired to ContextAnything yet.** The dashed edge is a boundary/contract, not a shipped integration.

ContextAnything provides local-first structured project memory, explicit checkpoints, model-independent handoff/resume, project-scoped stdio MCP, CLI/prompt/JSON export and a loopback HTTP/dashboard surface in its own package. Its compatibility matrix is evidence-backed; protocol/MCP configuration tests do not prove a real-client end-to-end handoff. Context budgets are characters/bytes, not measured token budgets, and no unverified token-savings claim is made here. ContextAnything remains usable without USB+, and USB+ remains usable without ContextAnything. Pro/private research scope is not part of this public boundary. See [USB Context Bridge](usb-context-bridge.md) for the full public description.

## Guard rails carried over from the security work

- Trust chain first: installs verify a signed bundle before anything runs.
- Fail closed: an unverifiable bundle, installer or scanner rule set is a
  refusal, not a warning.
- No silent policy weakening: protections and required checks change only with
  explicit approval.
- Every new surface reuses the core; a second engine is a design error.

## Not in scope here

- New detection rules, plugin packaging, marketplace submissions, and agent
  adapters are separate pieces of work, each with its own tests and rollback.
- This document records the order and the boundary; it does not start that work.

## Merge history note

During the trust-chain rollout, **#29** (D2, revocation ordering) was closed by GitHub
automatically when its base branch was deleted after #28 merged, and GitHub refused
to reopen it. The same commit was rebased onto the new main and merged as **#35**
in the same position. Content, tests and review are identical; #35 is the record of
record for D2, and #29 stays closed as a duplicate-by-accident rather than a
rejected change.

