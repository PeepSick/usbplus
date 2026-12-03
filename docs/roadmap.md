# USB Plus roadmap: from trust chain to Repository Security Platform

Status: scope record, not a commitment of dates. The security work (D1–D4 trust
chain, install-path wiring) ships first; Repository Scanner development starts
only after that chain is merged and green.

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

