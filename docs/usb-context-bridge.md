# USB Context Bridge — powered by ContextAnything

**Positioning:** ContextAnything is an independent product. **USB Context Bridge** is the
USB+ ecosystem component that explains how ContextAnything supplies local-first project
memory and model-independent context handoff without becoming a USB+ package, fork, or
second source tree.

## Product identity

| Field | Value |
|---|---|
| Product | **ContextAnything** |
| USB+ ecosystem component | **USB Context Bridge — powered by ContextAnything** |
| Tagline | **Switch Anything. Continue Everything.** |
| Website | [contextanything.com](https://contextanything.com) |
| Repository | [PeepSick/context-anything](https://github.com/PeepSick/context-anything) |
| npm | [`@peepsick/context-anything`](https://www.npmjs.com/package/@peepsick/context-anything) |
| Install | `npm install -g @peepsick/context-anything` |
| Compatibility | Node.js 20+, local files, optional project-scoped stdio MCP, CLI, prompt/JSON export |

The **product name is ContextAnything**. The legacy `usb-context-bridge/` package
directory and `usb-ctx` CLI alias remain for compatibility; they are not a separate
implementation or fork.

## What ContextAnything provides

ContextAnything is a local-first context layer for AI coding agents:

- **Structured project memory** — recorded objective, tasks, next steps, decisions,
  rules, blockers, checkpoints, and bounded Git/worktree state.
- **Checkpoints and handoff** — explicitly recorded progress that another agent, IDE,
  terminal, or chat can continue from.
- **Resume and preflight** — integrity, workspace, and Git-state checks before a
  continuation prompt is used.
- **Model- and client-independent transfer** — CLI, prompt/Markdown/JSON export,
  project-scoped stdio MCP (`usb_context_*` tools), and a local HTTP/dashboard surface
  where the target supports them.
- **Local-first operation** — the standalone context engine needs no cloud service,
  database, Docker, or external API key and has no runtime npm dependencies.
- **Recoverable records** — local backup/restore, bounded context output, secret
  filtering, import conflict handling, and canonical integrity checks.

Continuity depends on what was **recorded**. It does not extract hidden model memory,
ingest proprietary chats or raw conversation files, guarantee that another model
reproduces an earlier model's reasoning, or bypass account quotas. Character-based
budgets are not model token limits; ContextAnything's own docs explicitly avoid
presenting estimated size reductions as measured token or cost savings. Platform
compatibility is evidence-backed: MCP configuration/protocol tests are not the same as
a verified end-to-end real-client handoff.

## Responsibility boundaries

| Component | Owns | Does not own |
|---|---|---|
| **USB+ CLI / Trust Layer / SDK** | Discovery, contract verification, runtime observation (explicit consent), installation, integrity, marketplace, agent binding, and evidence export. | Project memory, cross-session context handoff, or a second context store. |
| **Agent Mesh** | Local-first agent coordination: identity, presence, messages/ACKs, resource leases, tasks, decisions, audit, and the experimental opt-in federation layer. | The project-memory engine or a replacement for ContextAnything's checkpoints/records. |
| **GUARDIAN adapter** | USB+ exports `usb-findings/v1` evidence; GUARDIAN imports it and binds its own approvals to a finding (`evidence_ref`). Approval, policy and remediation stay in GUARDIAN. | Context persistence or agent coordination. |
| **USB Context Bridge (ContextAnything)** | Recorded project memory, checkpoints, handoff/resume, local context store, project-scoped MCP tools, CLI/export surfaces, integrity of its own records. | Distributed leases, federation, agent orchestration, remote execution, remediation, or a second trust authority. |

ContextAnything remains usable without USB+. USB+ remains usable without ContextAnything.
The component relationship is optional and does not transfer trust, permissions, or
approval authority between them.

## Current technical integration status

This repository defines the ecosystem placement and product boundary. It does not
claim that USB+ runtime integration has already shipped.

| Surface | Current status |
|---|---|
| ContextAnything CLI, stdio MCP, local HTTP/dashboard, store, checkpoint/resume | **Implemented in the standalone ContextAnything product**; see its [repository](https://github.com/PeepSick/context-anything) and [README](https://github.com/PeepSick/context-anything/blob/master/README.md). Compatibility is tracked in its [platform matrix](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/PLATFORMS.md). |
| Optional USB+ host integration contract | **Contract only in ContextAnything** ([CONTRACT.md](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/CONTRACT.md)): discover installed version/project data, request approved context retrieval, request checkpoints, and verify `integrity.digest` (`sha256-canonical-v1`) before forwarding context into Agent Mesh handoffs. |
| USB+ runtime adapter that invokes ContextAnything automatically | **Not implemented in this repository.** No USB+ CLI command, MCP tool, Agent Mesh path, or background process is wired to call ContextAnything in this change. |
| Agent Mesh automatic context handoff via ContextAnything | **Not implemented.** The contract describes the boundary and required digest check; wiring it into Agent Mesh would be a separate change with its own tests. |

The `usb_context_*` MCP tools belong to **ContextAnything's** MCP server. They are
separate from the USB+ local read-only `usb_*` tools, the repository-scan MCP family,
and Agent Mesh's `mesh_*` tools.

## Ecosystem map

```mermaid
flowchart LR
    subgraph USBPlus["USB+ ecosystem"]
        CLI["USB+ CLI / SDK / Trust Layer<br/>discover, verify, install, evidence"]
        MESH["Agent Mesh<br/>identity · messaging · leases · tasks · audit<br/>federation experimental / off by default"]
        GUARD["GUARDIAN adapter<br/>evidence out; approval + remediation in GUARDIAN"]
        BRIDGE["USB Context Bridge<br/>ecosystem component"]
    end

    CA["ContextAnything<br/>standalone product + package<br/>local project memory · checkpoints · handoff/resume<br/>CLI · stdio MCP · local HTTP/dashboard"]
    AGENTS["Agent sessions / IDE / CLI / MCP clients"]
    GUARDIAN["GUARDIAN<br/>approval · policy · recovery"]

    CLI -->|"skills, MCPs, plugins, marketplace"| AGENTS
    MESH <-->|"coordinate local agents"| AGENTS
    BRIDGE -. "optional contract only (not runtime-wired)" .-> CA
    CA <-->|"recorded context, where configured"| AGENTS
    CLI -. "usb-findings/v1 evidence" .-> GUARDIAN
    GUARD -. "adapter boundary" .-> GUARDIAN
```

The dashed edges are boundaries or optional contracts, not claims that an integration is
shipped. Solid Agent Mesh and Trust Layer behavior is documented in their own sections.
Neither ContextAnything nor USB+ copies the other's runtime or exposes its internals as
a shared package.

## Safety and public-scope limits

- **Local-first and explicit:** ContextAnything's standalone engine is offline-capable;
  its local HTTP/dashboard is loopback-oriented with pairing/authentication safeguards
  and must not be exposed publicly.
- **Integrity is not authorship:** canonical SHA-256 detects changes against an expected
  digest; it does not prove who authored a context package. The receiving agent must
  verify its workspace and permissions independently.
- **No hidden-memory claims:** only explicitly recorded project context is portable.
- **No unverified token-savings claims:** context budgets are in characters/bytes;
  displayed estimates are not measured provider token usage or API-cost savings.
- **Public scope only:** private research and Pro-only scope are not described here.
- **Security boundaries preserved:** ContextAnything is not inserted into USB+ runtime
  authorization, federation, the plugin boundary, or GUARDIAN's approval chain.

## Quick start

```bash
npm install -g @peepsick/context-anything
context-anything doctor
# in a project directory:
context-anything init --id my-app --name "My App" --repo .
context-anything checkpoint my-app --agent claude-code --next "Continue the next task"
context-anything resume my-app --format prompt --max-chars 12000

# optional MCP setup for a supported client; review dry-run first
context-anything setup claude-code --dry-run
context-anything setup claude-code --apply
context-anything dashboard
```

Product and platform documentation live with the independent product:
[ContextAnything README](https://github.com/PeepSick/context-anything/blob/master/README.md) ·
[Usage](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/USAGE.md) ·
[Platform matrix](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/PLATFORMS.md) ·
[Security](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/SECURITY.md) ·
[USB+ integration contract](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/CONTRACT.md).
