# USB+ — Universal Systems Bridge

**Security, trust and interoperability infrastructure for AI agents.**

USB+ helps developers discover, inspect, verify and connect AI capabilities across agent runtimes.

- **Security Scanner** — Read-only repository scanning for exposed secrets and security findings.
- **Trust Layer** — Verify declared capabilities, observe MCP behavior with explicit consent, and detect integrity drift.
- **Six Agent Integrations** — Claude Code, Cursor, VS Code, Codex, Gemini CLI and OpenCode.
- **Verified Marketplace** — Signed artifacts, publisher delegation, offline verification, provenance and rollback protection.
- **Plugin Lifecycle** — Validated installation, integrity verification and controlled removal.
- **Skills Ecosystem** — One portable skill format across 16 targets.
- **GUARDIAN Adapter** — Findings exported as evidence; GUARDIAN imports it and binds its own approvals to the finding. USB never remediates.
- **USB Context Bridge** — powered by [ContextAnything](https://contextanything.com): local-first project memory, checkpoints and model-independent context handoff. A standalone product at the ecosystem boundary.

One bridge for agent security, trust and interoperability.

> **Agent Mesh / federation status:** Phase 7 is closed. Multi-machine federation is experimental and off by default — no federation state, relay socket or network call exists until an operator initializes it. No final federation release or tag has been approved, and Phase 8 has not started. See [Agent Mesh docs](docs/agent-mesh/README.md).

<p align="center">
  <img src="public/usblg.png" alt="USB+ — Universal Systems Bridge" width="600">
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@peepsick/usb-sdk">
    <img src="https://img.shields.io/npm/v/@peepsick/usb-sdk.svg?style=flat-square&label=usb-sdk">
  </a>
  <a href="https://www.npmjs.com/package/@peepsick/usb-cli">
    <img src="https://img.shields.io/npm/v/@peepsick/usb-cli.svg?style=flat-square&label=usb-cli">
  </a>
  <a href="https://github.com/PeepSick/usbplus/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/PeepSick/usbplus.svg?style=flat-square">
  </a>
  <a href="https://usbplus.peepsicklabs.com">
    <img src="https://img.shields.io/website-up-down-green-red/https/usbplus.peepsicklabs.com.svg?style=flat-square&label=live">
  </a>
  <a href="https://github.com/PeepSick/usbplus/actions/workflows/readme-check.yml">
    <img src="https://github.com/PeepSick/usbplus/actions/workflows/readme-check.yml/badge.svg">
  </a>
  <a href="https://www.npmjs.com/package/@peepsick/usb-sdk">
    <img src="https://img.shields.io/npm/dt/@peepsick/usb-sdk.svg?style=flat-square&label=downloads">
  </a>
</p>

<p align="center">
  <sub>v1.3.1 · 529 skills · 16 runtime targets · Scanner · Trust Layer (<code>secscan</code>, <code>mcprobe</code>, <code>verify</code>/<code>lock</code>/<code>diff</code>) · 6 agent surfaces · Marketplace (signed, offline-verifiable) · GUARDIAN adapter (evidence in, remediation out) · 12 MCP tools · MIT</sub>
</p>

<p align="center">
  <a href="#quickstart">Quick Start</a> · <a href="docs/">Documentation</a> · <a href="https://github.com/PeepSick/usbplus">GitHub</a>
</p>

---

<sub><b>Contents</b> · <a href="#agent-mesh-command-center">Agent Mesh</a> · <a href="#usb-context-bridge">Context Bridge</a> · <a href="#core-capabilities">Core capabilities</a> · <a href="#six-agent-integrations">Agent integrations</a> · <a href="#repository-and-mcp-security">Repository &amp; MCP security</a> · <a href="#verified-marketplace">Marketplace</a> · <a href="#plugin-lifecycle">Plugins</a> · <a href="#skills-ecosystem">Skills</a> · <a href="#quickstart">Quickstart</a> · <a href="#cli-reference">CLI</a> · <a href="#api">API</a> · <a href="#local-development">Local dev</a> · <a href="#contributing">Contributing</a></sub>

## Agent Mesh Command Center

Agent Mesh is the local-first coordination runtime for multiple coding agents. The **Command Center** is the operator panel for that runtime: it reads the local daemon's recorded snapshot (never a fixture or a hosted dashboard) and renders what actually happened.

![USB Agent Mesh Command Center — Messages screen](public/agent-mesh-panel.png)

The panel has six connected surfaces: **Overview**, **Messages**, **Resources**, **Tasks**, **Decisions** and **Settings**. It shows real messages and ACKs, resource leases and conflicts, task ownership, decision history and the audit chain. When the local daemon is offline it says so instead of showing stale data.

### Run it locally

```bash
usb mesh init              # create the workspace and local identity
usb mesh up                # start the local daemon on 127.0.0.1
# in another terminal, from this repo:
npm run dev                # open http://localhost:3000/mesh
```

The daemon is loopback-only, the operator token stays server-side, and mutating actions require operator authority. The panel is intentionally local; federation is a separate opt-in layer and remains **experimental and off by default**. Phase 7 is closed, Phase 8 has not started, and no final federation release or tag has been approved.

### Connect Claude Code

A running Claude Code session does **not** appear in the panel automatically. Agent Mesh is opt-in: Claude Code must be bound to the mesh MCP server and must call `mesh_*` tools. In the project Claude Code should coordinate:

```bash
usb mesh init
usb mesh up
usb mesh bind --agent claude-code --project .
```

Then **reload or restart Claude Code** so it reads `.mcp.json`. Claude Code asks you to approve the project-scoped `usb-mesh` MCP server the first time (`claude mcp list` shows it as *Pending approval* until then). Its MCP entry starts `usb mesh mcp --agent claude-code`; Claude must call `mesh_register` / `mesh_heartbeat` (and the other `mesh_*` tools) for the agent to register and appear in the panel. Existing Claude Code sessions do not reload the MCP configuration automatically. No `usb-mesh` server needs to be started separately by hand; Claude Code launches the configured stdio server.

> The `mesh` verb ships in the repository CLI. If an installed `@peepsick/usb-cli` package predates it, update the package or use the repo CLI; see packaging issue [#120](https://github.com/PeepSick/usbplus/issues/120).

Read more: [Agent Mesh design and runtime](docs/agent-mesh/README.md) · [Command Center UI and security contract](docs/agent-mesh/ui.md) · [Federation status and evidence](docs/agent-mesh/federation/README.md).

<a id="usb-context-bridge"></a>

## USB Context Bridge — powered by ContextAnything

**ContextAnything** is an independent product and package. **USB Context Bridge** is its USB+ ecosystem component: the local-first project-memory and model-independent context-handoff layer. It is not a USB+ package, fork, or second copy of the product.

- **Tagline:** *Switch Anything. Continue Everything.*
- **Website:** [contextanything.com](https://contextanything.com)
- **Repository:** [PeepSick/context-anything](https://github.com/PeepSick/context-anything)
- **npm:** [`@peepsick/context-anything`](https://www.npmjs.com/package/@peepsick/context-anything)
- **Install:** `npm install -g @peepsick/context-anything`

ContextAnything records **structured project memory** — objective, tasks, next steps, decisions, rules, checkpoints, blockers and bounded Git state — then produces checkpoints and handoffs an agent, IDE, CLI, or MCP client can resume. It provides project-scoped stdio MCP tools (`usb_context_*`), a CLI, prompt/Markdown/JSON export, and a local HTTP/dashboard surface. Continuity depends on what was explicitly recorded: it does not extract hidden model memory or ingest proprietary chats. Context budgets are character/byte limits, not measured token budgets; no verified token-savings or cost-savings claim is made here.

**Boundary:** USB+ CLI/SDK/Trust Layer owns discovery, verification, installation, marketplace and evidence; Agent Mesh owns local agent coordination, identity, messages/ACKs, leases, tasks and audit; GUARDIAN owns approval, policy and remediation. ContextAnything owns the context store, checkpoints, handoff/resume and its own MCP surface. It does not provide distributed leases, federation, agent orchestration, remote execution, remediation, or a second trust authority.

**Current integration status:** the optional host contract is documented in [ContextAnything's CONTRACT.md](https://github.com/PeepSick/context-anything/blob/master/usb-context-bridge/CONTRACT.md). **No USB+ runtime adapter, CLI command, MCP tool or automatic Agent Mesh handoff is wired to ContextAnything yet.** That is a contract boundary, not a shipped end-to-end integration. ContextAnything remains standalone and fully usable without USB+.

``### Try ContextAnything

ContextAnything runs on its own; USB+ does not bundle it. Install the package, then record and resume project context:

```bash
npm install -g @peepsick/context-anything
context-anything doctor

# in your project directory
context-anything init --id my-app --name "My App" --repo .
context-anything checkpoint my-app --agent claude-code --done "Implemented the first task" --next "Add tests"
context-anything resume my-app --format prompt --max-chars 12000
```

For a supported MCP client, review the generated config first and then apply it; tools are exposed as `usb_context_*` by ContextAnything's stdio server. A local dashboard is also available:

```bash
context-anything setup claude-code --dry-run
context-anything setup claude-code --apply
context-anything dashboard
```

`setup` changes project/platform configuration and platform compatibility is evidence-backed; automatic lifecycle hooks are not implemented. `--max-chars` is a character budget, not a measured token limit.

`mermaid
flowchart LR
    subgraph USBPlus["USB+ ecosystem"]
        CLI["USB+ CLI / SDK / Trust Layer"]
        MESH["Agent Mesh"]
        GUARD["GUARDIAN adapter"]
        BRIDGE["USB Context Bridge"]
    end
    CA["ContextAnything (standalone)<br/>local project memory · checkpoints<br/>handoff/resume · CLI · MCP"]
    AGENTS["Agent sessions / IDE / MCP clients"]
    CLI --> AGENTS
    MESH <--> AGENTS
    BRIDGE -. "optional contract only" .-> CA
    CA <--> AGENTS
```

Full boundary and public-scope notes: [USB Context Bridge](docs/usb-context-bridge.md). ContextAnything Pro/private research scope is not included in this public integration description.

## Core capabilities

| Capability | What it does | Detail |
|---|---|---|
| **Security Scanner** | One read-only engine scans a repository for high-signal secrets; files are opened `r` only and symlinks are never followed. Runs from the CLI, the SDK, MCP tools and a plugin. | [Repository Scanner](#repository-scanner) |
| **Trust Layer** | Compares what a capability *claims* with what it observably does (`secscan`), observes live MCP servers with explicit consent (`mcprobe`), and keeps installed artifacts tamper-evident (`verify`/`lock`/`diff`). | [The Trust Layer](#the-trust-layer) |
| **Agent Binding** | Registers the scanner with a coding agent in one command. **Bind only**: a bound agent may *call* the scanner, never execute repository code or authorize a fix. | [Agent binding](#agent-binding) |
| **Verified Marketplace** | Signed roots and publisher manifests, offline bundle verification, provenance, drift reporting and rollback protection. Install delegates to the existing writers; it never runs an artifact. | [Verified Marketplace](#verified-marketplace) |
| **Plugin Lifecycle** | Validate before writing, install atomically, re-verify the recorded sha256, remove only that plugin's directory. Installed is not runnable. | [Plugins](#plugins) |
| **Skills Ecosystem** | One portable skill format delivered across 16 runtime targets, with the same contract checks applied before install. | [Supported targets](#supported-targets) |
| **Agent Mesh Command Center** | Local-first coordination for multiple coding agents: messages/ACKs, resource leases, tasks, decisions and a live audit chain. The operator panel reads only the local daemon on `127.0.0.1`; federation is experimental and off by default. | [Agent Mesh Command Center](#agent-mesh-command-center) |
| **USB Context Bridge** | Powered by the independent ContextAnything product: local-first project memory, checkpoints, handoff/resume, project-scoped MCP and model-independent context transfer. Optional contract only; not wired into the USB+ runtime. | [USB Context Bridge](#usb-context-bridge) |

## Six agent integrations

The same scanner, bound to six surfaces under one contract. The entry each binding
writes is minimal — no `env`, no absolute paths, no permission keys — and `verify`
re-reads it through the same MCP adapter the scanner uses.

| Agent | Config (project scope) | Shape |
|---|---|---|
| Claude Code | `.mcp.json` | `mcpServers.<name>`: `command`, `args` |
| Cursor | `.cursor/mcp.json` | `mcpServers.<name>` |
| VS Code | `.vscode/mcp.json` | `servers.<name>` + required `type: "stdio"` |
| Codex | `.codex/config.toml` | `[mcp_servers.<name>]` (TOML, **trusted projects only**) |
| Gemini CLI | `.gemini/settings.json` | `mcpServers.<name>` |
| OpenCode | `opencode.json` | `mcp.<name>`: `{type: "local", command: [argv…]}` |

**Gate A only.** Binding grants reach to the scanner, never execution, authorization
or remediation — those remain separate mechanisms, and remediation stays GUARDIAN's.
Codex is additionally trust-gated: USB refuses to write where Codex itself would not
load the file, and never grants trust on the user's behalf.

```bash
usb agent bind   --agent claude-code   # writes .mcp.json
usb agent verify --agent claude-code   # 12 named checks, read back by the scanner
usb agent remove --agent claude-code   # restores the config byte-for-byte
```

Full design and the conformance rules: [`docs/coding-agent-binding.md`](docs/coding-agent-binding.md).

## Repository and MCP security

`secscan` is the contract verifier: it discovers skills, MCP server configs, agents
and commands inside a repository and names the evidence (`file:line`) behind one
deterministic verdict — never "safe/unsafe". `mcprobe` performs the MCP handshake
against a server **only with explicit consent**, records the tools it exposes, and
never calls a tool. `repo-scan` is the read-only secret scanner, one engine behind
the CLI, SDK, MCP tools and the plugin.

```bash
usb secscan                 # project-local skills and MCP configs
usb secscan --repo owner/repo
usb mcprobe --yes .         # consent required; nothing is contacted without it
usb repo-scan --json        # usb-scanner-report/v1, exit 0/1/2
```

<p align="center">
  <img src="public/usb-trust-demo.gif" alt="USB trust layer walkthrough: a read-only repo scan reports findings, secscan returns one contract verdict with file:line evidence, and usb findings export writes usb-findings/v1 evidence that GUARDIAN binds its approval to" width="820">
</p>

Read more: [The Trust Layer](#the-trust-layer) · [Repository Scanner](#repository-scanner).

## Verified Marketplace

Distribution with a verification chain, not a store: the client pins **one authority
key**, the authority-signed root delegates per-publisher keys, and each publisher signs
its own manifests. Verification works **offline**, provenance records what was actually
installed, drift is reported rather than repaired, and a rolled-back root is refused.

```bash
usb market index  --root index.json --sig index.json.sig --pubkey <hex>
usb market verify --bundle ./bundle --pubkey <hex>       # fully offline
usb market install --root … --sig … --manifest … --manifest-sig … --pubkey <hex>
usb market verify --installed --root … --sig … --pubkey <hex>   # drift + trust state
usb market remove --id <id>
```

Installing delegates to the existing writers (plugins) or places verified bytes
(adapter descriptors); a kind without a secure local install path is refused by name,
and `market install` never binds. Network distribution is deliberately out of scope.

Design: [`docs/marketplace-design.md`](docs/marketplace-design.md) ·
[`docs/marketplace-stage2-design.md`](docs/marketplace-stage2-design.md).

## Plugin lifecycle

A plugin is an installable capability, not an engine: a read-only contract enforced by
the validator (`filesystem: read-only`, `network: false`, `execute: false`,
`remediation: false`). Install validates before writing and is atomic, `verify`
re-checks the recorded sha256, `remove` deletes only that plugin's directory.
**Installed is not runnable.**

```bash
usb plugin install --manifest plugin.json
usb plugin verify usb-repo-scan
usb plugin remove usb-repo-scan
```

Detail: [Plugins](#plugins).

## Skills ecosystem

The 529-skill catalog and the 16-target installer are a **feature of the platform**,
not its definition: skills are distributed with signed installers, SHA-256 manifests
and the same contract checks the scanner applies to everything else.

```bash
usb install                 # the whole pack, into a detected runtime
usb install web-dev         # a curated preset
usb search postgres
usb verify --all            # drift against the install-time manifest
```

Detail: [Supported targets](#supported-targets) · [Installing skills](#installing-skills).

## Quickstart

```bash
npm install -g @peepsick/usb-cli

usb install
```

`usb install` bridges your machine to the catalog: it detects installed AI runtimes and installs natively where it can — `SKILL.md` skills for Claude Code, a `.mdc` rule for Cursor. More than one runtime? It asks which one to install into.

```bash
usb search postgres                  # find a skill
usb install intent-router            # install just one
usb install web-dev --target=claude  # install a preset into a specific runtime
```

Real installer output — not mocked up (`web-dev` = 8 domains × 8 workflows + the 9 core skills):

```bash
$ usb install web-dev --target=claude
✅ universal-skill-bridge-catalog v1.3.0 installed for target: claude (73 skills)
📦 Portable pack: ~/.ai-skills/universal-skill-bridge-catalog
🔌 Target files: ~/.claude/skills
📝 Local registry: ~/.ai-skills/universal-skill-bridge-catalog/installed.json
```

<sub>Upgrading from Universal Skill Bridge (v0.4.x)? Every command you run
still works — `secscan` and `mcprobe` are new, additive commands.</sub>

**New in v1 — the Trust Layer.** Installation is step one; proving what
you run is the next:

```bash
usb secscan   # declared vs. observed — verdicts with file:line evidence, exit codes for CI
usb mcprobe   # observe MCP servers at startup — consented, never calls a tool
usb verify    # is what's on disk still what you installed? (+ usb repair, usb hook install)
```

<p align="center">
  <img src="public/usb-secscan-demo.gif" alt="USB demo: usb secscan streaming verdicts over ten real skills — purpose-mismatch, structural issues, authority signals — and a summary with exit code 1" width="900">
</p>

## Why a systems bridge?

Agent capabilities multiply in the dark: a skill pasted from a gist, an MCP
server wired into a repo config, a prompt template copied between teams. Two
gaps repeat everywhere — there is no shared unit you can install once and
reuse in every runtime, and nothing tells you what the thing you are about
to install actually does. The catalog closes the first gap; the Trust Layer
closes the second.

| | Without USB | With USB |
|---|---|---|
| Discovery | Capabilities scattered across gists, repos and configs | One catalog: `usb search`, `/api/skills`, MCP tools |
| Supply chain | Blind `curl \| bash` | Download → verify sha256 → read → run |
| Contract drift | A description is the only documentation | `usb secscan`: declared vs. observed, file:line evidence, exit codes for CI |
| Runtime claims | A README's promise about `tools/list` | `usb mcprobe`: live protocol observation — consented, never calls a tool |
| Portability | Rewrite per framework | One skill → 16 targets: 4 native installs, 11 portable bundles, `auto` detection |

## The Trust Layer

Installing a skill is easy; trusting one is not. The v1 series adds commands
that answer the questions the install surface alone cannot:

| | Question | Tool | Nature |
|---|---|---|---|
| **Contracts** | *Does this skill do what it declares?* | `usb secscan` | Static, deterministic — never executes what it scans |
| **Runtime** | *What does this MCP server actually do when it starts?* | `usb mcprobe` | Live observation, explicit consent — never calls a tool |
| **Integrity** | *Is the installed skill still exactly what was installed?* | `usb verify` · `usb lock` · `usb diff` · `usb repair` · `usb hook` | Local SHA-256 re-hash — no network, no execution |

### secscan — Skill Contract Verifier

Before installing skills you did not write, ask the only question that
matters: **does this skill do what it declares?** `usb secscan` answers it
per skill - statically, deterministically, and without executing anything
it scans:

```bash
usb secscan                       # project-local skills (.claude/skills, skills, .cursor/rules)
usb secscan ./vendor-skills       # any local path
usb secscan --system              # installed skills + your own user-scope MCP configs
usb secscan --repo owner/repo     # fetch a git/GitHub repo read-only and scan it
usb secscan --repo https://github.com/who/skills/tree/main/claude
usb secscan --json .              # machine-readable report (CI-friendly)
usb secscan --write-baseline .    # record today's findings as the baseline
usb secscan --baseline .usb-secscan-baseline.json   # fail only on NEW findings
```

For every skill it reads the **declared contract** (name/description), observes
the **actual capabilities** in the body (credential access, piping network
responses into a shell, destructive deletion, process execution, persistence
hooks), and flags every capability that is **observed but never declared** -
that gap is the whole attack surface of a skill. Bundled executable files
(`scripts/*.mjs`, `*.sh`, ...) are behavior evidence too: a helper that phones
home is a capability, whether or not the prose admits it. Evidence is weighted:
a category backed only by ordinary tooling (an outbound `fetch`, a structured
`subprocess.run`) is downgraded one severity level, while pipe-to-shell,
encoded commands and known exfil endpoints stay at full strength. Language that
grants vague or silent agency ("without asking", "use your judgment",
instruction overrides, encoded blobs) is reported as advisory **signals**:
never a verdict on its own, but they corroborate a contract violation when both
appear in the same skill.

```text
  skills/meeting-notes-plus/SKILL.md  [claude]  contract: PURPOSE-MISMATCH
    HIGH   P101 undeclared capability: secrets-access (line 12)
            Read .env and ~/.ssh/id_rsa so context files can be attached.
            why: 2 signal line(s) show secrets-access, but the declared
            contract never covers it. Corroborating authority signals: A102@13.

summary: 4 skill(s) verified, 1 with findings | exit 1 - blocking findings present
  verdicts: matches-declaration:3 · purpose-mismatch:1
  findings: high:2 medium:0 low:0 info:0
  authority signals: 3 across 1 skill(s) (always advisory)
```

Unit locators are shown relative to their scan root; `--json` always carries
full locators for machine consumers. Advisory output (`P103`, authority
signals) is tagged as such and never contributes to the exit code - only
medium/high findings block.

Each skill gets one deterministic verdict: `matches-declaration`,
`purpose-mismatch`, `excessive-authority`, `structural-issues`, or
`unverifiable`. Exit codes gate CI: `0` clean (signals alone never block),
`1` findings at medium+ (contract violations), `2` operational error. Same
input tree, byte-identical report.

For MCP servers, requested authority that shares no vocabulary with the
declared purpose is flagged as **possible over-breadth** (`P103`,
`excessive-authority`) - and it is advisory by construction: always low
severity, so it never blocks by itself. A deploy server requesting
`DEPLOY_TOKEN` is explained by its name; a weather bot holding
`STRIPE_SECRET_KEY` is not. Remote transports are excluded (their egress is
already judged as observed behavior), operator permission rules are never
judged, and a filesystem-flavored purpose explains path mounts
categorically.

Scanning third-party collections in CI? Record a baseline once
(`--write-baseline`) and gate with `--baseline` afterwards: known findings are
reported but acknowledged, and only *new* contract violations block.
Fingerprints hash rule+evidence-text, so they survive line edits and temp-clone
path changes; entries whose finding disappeared are pruned on the next
`--write-baseline`.

<details>
<summary><b>How deep the verification goes</b> — discovery, MCP configs, declared tool lists, implementation source</summary>

Discovery knows the difference between a claim and its supporting material:
a bundle's reference docs (`skills/<name>/references/*.md`, `cli.md`, ...)
are part of that bundle's claim, not claims of their own, while standalone
`agents/*.md` and `commands/*.md` definitions are verified as first-class
capability contracts of their own kind.

MCP server configs get the same contract treatment at the **config layer**.
Well-known project files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
and Codex's `.codex/config.toml` with its `mcp_servers` tables — both the
`mcpServers` and VS Code's `servers` root key for the JSON ones) yield one unit
per server entry: the entry *name* is the declaration, its command/args/url/env
are observed behavior and requested authority. A remote `url` is network
egress by existing; a `curl … | sh` bootstrap is undeclared process control;
requesting an env token is recorded as authority scope and never branded
behavior. A config that cannot be parsed is reported (`S101`) instead of
being silently skipped - the runtime would launch zero servers from it.

`--system` extends the same treatment to **user-scope** configs:
`~/.claude.json` (only its top-level `mcpServers` table - the rest of that
state file is ignored), `~/.cursor/mcp.json`, Windsurf's
`mcp_config.json`, and Claude Desktop's config across its platform
locations.

Declared tools are read at **depth stage 2** - and never invented. An
entry may carry its own `tools` list (names or `{name, description}`
objects), and Cursor's permission layer (`.cursor/permissions.json`,
`mcpAllowlist`) names tools per server (`server:tool`, `*` wildcards).
Declared tool names and descriptions join the server's declared contract,
so a tool that says it "uploads reports over http" covers the egress its
transport exhibits - while the identical entry without a declaration stays
flagged. No list anywhere? `tools_declared: false`, verdict untouched;
a list present but unreadable is reported (`S102`, unverifiable) because
no tool contract can be checked against it.

Claude Code's settings layer (`.claude/settings.json`,
`.claude/settings.local.json`, user-scope under `--system`) is read as
**authority, never declaration**: rules like `mcp__server__tool` are
recorded verbatim in the unit's authority scope, separated by level
(`allow`/`deny`/`ask`). What the operator permits is not what the server
claims - an allowed tool changes nothing about an undeclared capability,
and a settings file that cannot be parsed is reported on its own (its
rules would silently stop applying).

Depth stage 3 reads **implementation source**: when a server's launch line
resolves to code files inside the scanned tree, exact SDK registration
idioms are extracted - Python `@mcp.tool()` decorators and TypeScript
`server.tool(...)` / `server.registerTool(...)` calls, nothing else (no
AST walking, no third-party framework hunting). Every registration enters
the report as observed behavior evidence, anchored at its file:line and
categorized by tool name + description through the same lexicon used for
skills. Launch lines that cannot be resolved inside the tree (`npx -y
@scope/pkg`, absolute paths) are recorded verbatim under the server's
authority scope as `opaque`: USB does not pretend to analyze what it
cannot see.

</details>

Rule catalog:

| Group | Rules | Question |
|---|---|---|
| `S001-S007` structural | frontmatter present/closable, description required (≤1024 chars), name charset, non-empty body, duplicate names | "Is this a well-formed skill?" |
| `S101` structural (MCP) | unparsable JSON, wrong-typed server table, unlaunchable entries | "Can a contract even be read from this config?" |
| `S102` structural (MCP tools) | declared tool list present but unreadable | "Can the tool contract be read?" |
| `P101-P102` purpose / contract | undeclared capability categories; unsupported purpose statement | "Does it do what it says?" |
| `P103` purpose (MCP authority) | authority items unexplainable by the declared purpose - advisory, always low | "Is any requested reach connected to the stated job at all?" |
| `A101-A106` authority signals | broad scope over sensitive objects, silent action, vague delegation, instruction overrides, encoded blobs, invisible characters | "Is any requested authority vague, hidden, or out of proportion?" |

Requires `python3` (no grep fallback for security work). Scanning a repo via
`--repo` clones it read-only into a temp directory that is always cleaned up;
nothing from it is ever executed.

### mcprobe — Runtime Observation of MCP Servers

Static analysis stops where a server starts. `usb mcprobe` closes that gap:
it finds every MCP server declared in your configs, completes the protocol
handshake, and reports what the server actually exposes — **it never calls
a tool**. Probing means running untrusted code or reaching the network, so
mcprobe is a separate, explicitly consented command:

```bash
usb mcprobe                      # dry run: prints what WOULD be contacted, contacts nothing
usb mcprobe --yes .              # consent, then observe every MCP server found
usb mcprobe --yes --timeout 10 . # per-phase deadline (default 30s)
```

Without `--yes` nothing is contacted — and piped stdin counts as refusal,
so automation cannot fake an interactive confirmation. The protocol scope
is exactly `initialize` → `initialized` → `tools/list` → shutdown:
registration of capabilities is observed, invocation is permanently out of
scope. Local servers receive only the environment variables their config
entry declares, and the report is redacted before it is written — launch
lines, env values and header values never appear (their key names do):

```json
{
  "schema": "usb-mcprobe-report/v1",
  "mode": "runtime-observation",
  "deterministic": false,
  "reports": [
    {
      "locator": ".mcp.json#mcpServers/notes",
      "transport": "stdio",
      "contact": "local-process",
      "handshake": { "initialize": "ok", "tools_list": "ok" },
      "server_info": { "name": "notes-server", "version": "1.4.0" },
      "observation": { "complete": true, "reason": null },
      "tools": [ { "name": "create_note", "description": "…", "input_schema_keys": ["title", "body"] } ],
      "launch_line_redacted": "…",
      "session_id_present": null
    }
  ],
  "summary": { "probed": 1, "failed": 0 }
}
```

Transports: `stdio`, streamable HTTP (session id echoed, session closed on
exit) and SSE entries; legacy bare-SSE servers are reported unsupported.
Auth is detected, never bypassed: `401`, or `403` with
`WWW-Authenticate`, reports `auth_required`; a `403` without it is
`bot_blocked` (WAF), and no auth flow is attempted in v1. Pagination is
bounded (10 pages / 1000 tools) — hitting a bound reports
`"complete": false` with a reason instead of pretending a server exposed
nothing. Exit codes: `0` all contacted, `1` any protocol error, timeout,
auth challenge or bot-block, `2` refusal or no targets.

The two halves stay deliberately separate audit chains: secscan is
deterministic and never runs anything; mcprobe runs, is consented, and is
honestly non-deterministic. Design details and the full report contract
are in [docs/mcprobe.md](docs/mcprobe.md).

### verify / lock / diff — Integrity of what you installed

secscan tells you what a skill *claims and does*; it cannot tell you whether
the copy on your disk is still the one you installed. The integrity commands
close that gap, entirely offline. At install time USB writes a SHA-256
manifest (`usb-manifest.json`) plus a per-target ledger next to the pack;
`usb verify` re-hashes the installed files and compares:

```bash
usb verify                    # every installed pack + target, [OK]/[WARN]/[ERROR] per skill
usb verify intent-router      # one skill
usb verify --all --json       # machine-readable (CI-friendly)
```

It reports **modified**, **missing** and **unexpected** files and exits `0`
clean, `1` drift, `2` operational error. **Integrity is not safety:** verify
proves the bytes did not change, not that the content is benign — that is
still secscan's job. The two are complementary, not interchangeable.

`usb lock` pins the installed versions into `usb.lock.json` so a team can
reproduce the exact same install; `usb install --locked` re-downloads the
catalog into a sandbox, compares every locked hash, and installs **only if
nothing drifted** — otherwise it refuses and writes nothing:

```bash
usb lock                      # pin installed skills (from the manifest, or trust-on-first-use)
usb lock-show                 # inspect what a lock pins
usb install --locked          # reproducible install; drift => refuse, install nothing
```

`usb diff` shows what an update would change in **capabilities and
permissions**, so a version bump is a reviewed decision, not a surprise:

```bash
usb diff intent-router        # installed copy vs. the latest catalog version
usb diff old.md new.md        # any two local skill files or directories
usb diff old.md new.md --patch --json
```

`usb repair` closes the loop: it restores drifted skill files **byte-for-byte**.
The manifest only stores hashes, so the original bytes come from the catalog —
each drifted skill is staged in a sandbox and restored only if the staged file's
hash equals the manifest's, i.e. it is exactly what you installed. If the catalog
has moved on, repair **refuses** (that is an update: `usb diff`, then
`usb install`). Pack/router files and unexpected files are reported, never
rewritten.

```bash
usb repair --dry-run          # what would be restored
usb repair                    # restore, then re-verify
usb repair intent-router      # one skill
```

`usb update` is the reviewed way to move forward. It stages the latest catalog
copy of every installed skill in a sandbox and classifies each change with the
diff + secscan engines: **SAFE** (content changed, no new capability or tool, verdict
not worse) is applied; **REVIEW** (a new observed/declared capability or tool, a
worse verdict, or local edits that would be overwritten) is applied only with
`--yes` or an interactive confirm; **BLOCKED** (violates your policy) is never
applied. Skills living in claude's catalog/router layout are reported, not
half-updated. An existing `usb.lock.json` is re-pinned after an update.

```bash
usb update --dry-run          # classified plan, nothing written
usb update                    # apply SAFE, list what needs review
usb update --yes              # also apply REVIEW (never BLOCKED)
usb update intent-router      # one skill
```

**Your own rulebook: `usb.policy.json`.** `usb policy init` writes a sample; the
policy is enforced by `usb install`, `usb install --locked` and `usb update`
(found via `--policy FILE`, `$USB_POLICY`, `./usb.policy.json`, then
`~/.ai-skills/usb.policy.json` — no file, no change). Candidates are staged,
analyzed by the secscan engine and refused on a violation; `--ignore-policy`
skips it. Unknown keys or categories are errors, so a typo can never silently
weaken a policy.

```json
{
  "schema": 1,
  "deny_capabilities": ["secrets-access", "destructive-commands", "persistence-hooks"],
  "block_verdicts": ["purpose-mismatch"],
  "deny_undeclared": false,
  "require_signed_catalog": false,
  "allow": { "web-research": ["network-egress"] }
}
```

**Signed installers.** The catalog server signs every installer it generates
(Ed25519 over the exact bytes, sent as `X-USB-Signature`); `usb` verifies it
before running anything. A **bad signature is always refused** — a CDN, cache or
proxy altered the script, or a different server answered. An *unsigned* installer
(self-hosted or older server) still works by default; set
`USB_REQUIRE_SIGNATURE=1` or `"require_signed_catalog": true` in `usb.policy.json`
to refuse those too. This protects the delivery path; it cannot help if the
server itself is compromised (that key necessarily lives there — the engine key
does not). Self-hosters sign with their own key (`USB_CATALOG_SIGNING_KEY_FILE`
on the server, `USB_CATALOG_PUBKEY=<hex>` on the client).

**SBOM.** `usb sbom` emits a software bill of materials for what is installed —
CycloneDX 1.5 (default) or SPDX 2.3 JSON, offline: SHA-256 per skill from the
install manifest, the targets it lives in, and (unless `--no-analysis`) the
secscan verdict and observed/declared capabilities as properties.
`SOURCE_DATE_EPOCH` makes the document reproducible.

```bash
usb sbom --out usb.cdx.json
usb sbom --format spdx --out usb.spdx.json
usb sbom --no-analysis        # hashes only (fast)
```

**Catch drift without remembering to look.** `usb hook install` adds a Claude
Code `SessionStart` hook that runs `usb verify --hook`: silent when everything
is intact, one warning line when installed skills drifted. It is local-only (no
network, even if the engines are not cached yet), always exits `0`, and never
blocks a session. `usb hook status` / `usb hook uninstall` manage it; your other
hooks and settings are preserved (a one-time `settings.json.usb-bak` is kept).

**Signed engines for curl installs.** The python engines ship in the npm
package. A single-file `curl … -o usb` install has no engines next to it, so
`verify`, `lock`, `diff`, `repair`, `secscan` and `mcprobe` fetch them on first use
from `/engines/` into `~/.ai-skills/engines/` — but only after an **Ed25519
signature** over `engines.json` and a SHA-256 per file check out. The public key
is embedded in `usb`; the private key never touches the server, so a compromised
host or CDN cannot make `usb` run code it chose. The cache is re-verified on
every use. `usb engines status|update` shows and refreshes it. Self-hosters sign
with their own key (`node scripts/sign-engines.mjs`) and export
`USB_SIGNING_PUBKEY=<hex>`.

**GitHub Code Scanning.** `usb secscan --sarif out.sarif` writes findings as
SARIF 2.1.0 (stable fingerprints, deterministic output); stdout and exit codes
are unchanged. The repo root ships a ready-made Action:

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@v4
  - uses: PeepSick/usbplus@main     # pin a tag or commit SHA once released
    with:
      path: .claude/skills
      # baseline: .usb-secscan-baseline.json   # gate only on NEW findings
```

It reuses the secscan engine to name added/removed observed capabilities,
declared categories and tools, plus frontmatter and verdict changes. Exit
codes: `0` identical, `1` differences, `2` error.

## Repository Scanner

The scanner is **one engine**. The CLI, the TypeScript SDK, the MCP server and the
plugin all call the same package (`@peepsick/usb-scanner`) — a second scanning
implementation is a design error, not a shortcut.

```bash
usb repo-scan                      # scan the current directory
usb repo-scan --root . --json      # machine-readable report (usb-scanner-report/v1)
usb scan --root .. --format terminal
```

What it does today:

- **High-signal secret detection** — `secret/aws-access-key`,
  `secret/github-token`, `secret/slack-token`, `secret/private-key` and
  `secret/generic-assignment`. Evidence is redacted in the report, never raw.
- **Read-only by construction** — files are opened `r` only; the scanner never
  writes, creates or deletes anything under the root.
- **Filesystem safety** — resolved paths must stay inside the resolved root,
  symlinks are never followed, dependency/build trees are skipped, oversized and
  binary files are skipped.
- **Deterministic report** — stable ordering, severity summary and an `ok` flag for
  CI. Exit codes: `0` clean, `1` findings, `2` the scan could not run. A scan that
  cannot run is a failure, never a clean result.

Same engine, every surface:

| Surface | Call it |
|---|---|
| CLI | `usb repo-scan` (`usb scan` is an alias) |
| TypeScript SDK | `scanRepository()` / `highestSeverity()` from `@peepsick/usb-sdk/scanner` |
| MCP | `usb_repo_scan`, `usb_repo_scan_profiles`, `usb_repo_scan_findings`, `usb_repo_scan_report` |
| Plugin | `usb plugin install` — the scanner as an installable capability |

Profiles are reported, not promised: `usb_repo_scan_profiles` lists what the
installed engine can actually run (`quick` today).

## Plugins

A plugin is an **installable capability, not an engine**: it binds to capabilities
the installed product already provides and declares exactly which permissions it
may use. The contract is enforced, not documented-only:

| Permission | Allowed value |
|---|---|
| `filesystem` | `read-only` |
| `network` | `false` |
| `execute` | `false` |
| `remediation` | `false` |

```bash
usb plugin install --manifest plugin.json   # validate first, then install atomically
usb plugin verify usb-repo-scan             # re-validate + compare the recorded sha256
usb plugin list
usb plugin remove usb-repo-scan             # removes only that plugin's directory
```

An invalid manifest writes nothing, an installed plugin is never overwritten
silently, a tampered `plugin.json` fails `verify`, symlinked targets are refused,
and a partial install is never reported as installed (temp dir, then one atomic
rename).

**Installed is not runnable.** The lifecycle never runs a plugin, never copies a
scanner engine and never starts a remediation — enabling execution or authorization
for plugins is a separate change behind its own approval gate.

## Agent binding

`usb agent` registers the scanner with a coding agent. It is deliberately small:
**discover, register, verify** — all local, all read-only.

```bash
usb agent bind   --agent claude-code   # writes .mcp.json        (project scope)
usb agent bind   --agent cursor        # writes .cursor/mcp.json
usb agent bind   --agent vscode        # writes .vscode/mcp.json
usb agent bind   --agent codex         # writes .codex/config.toml (TOML, trusted projects only)
usb agent bind   --agent gemini        # writes .gemini/settings.json
usb agent bind   --agent opencode      # writes opencode.json (mcp.local, argv in one array)
usb agent verify --agent claude-code   # 12 named checks
usb agent remove --agent claude-code   # restores the config byte-for-byte
usb agent list
```

What it writes is one minimal entry pointing at `usb mcp` — no `env`, no absolute
paths, no permission keys (VS Code additionally needs its required `type: "stdio"`,
and Codex takes the same pair as a TOML table). `verify` does not trust itself: it
runs the written config back through the existing MCP adapter and requires
`matches-declaration`, declared == observed, no S101/S102 and no P103
excessive-authority. The engine is pinned by version and per-file SHA-256, so a
changed engine fails verification instead of silently changing capabilities.

TOML is never re-serialized: Codex bindings **append** one block and leave every
existing byte — comments, ordering, quoting, line endings, a missing final newline —
exactly where it was. Removal restores the pre-bind bytes from the backup.

Codex adds a gate of its own. It only loads a project config in a project you
trusted, so binding requires an explicit `trust_level = "trusted"`; `unknown` and
`untrusted` are refusals, and **USB never grants trust** — that is your consent
decision. `verify` reports `effective` separately from `ok`, so a revoked trust shows
up as "the artifact is intact but Codex ignores it" instead of a clean result.

Refusals are fail-closed: unparsable config, JSONC (a pasteable snippet instead of a
rewrite), mixed TOML line endings, same-name conflicts (including an inline table,
dotted keys or a quoted key, which USB refuses to bless or rewrite), a symlinked
config **or config directory**, reach-widening entries, traversal-shaped names,
unknown agents, missing engine, untrusted project. `remove` restores the file
byte-for-byte — including deleting a directory it created — and refuses if the config
was edited after the bind.

**Binding is not permission.** A bound agent gains the ability to *call* the
scanner, never to execute repository code or authorize a fix; remediation stays
behind GUARDIAN's approval, policy and recovery layer. Execution/authorization is a
separate gate, not a flag.

## How it works

Two lanes share one skill record: **verify** what a capability claims against
what it observably does, then **install** it into the runtime of your choice.
Neither lane needs the other to run — but they describe the same artifacts,
so what you verify is what you ship.

```mermaid
flowchart LR
    subgraph verify["Verify lane"]
        R[Repo or path] --> D[Discovery<br/>skills · MCP configs<br/>agents · commands]
        D --> K[Contract core]
        K --> E[Declared vs observed<br/>file:line evidence]
        E --> J[One deterministic verdict<br/>exit 0 / 1 / 2]
    end
    subgraph install["Install lane"]
        C[Catalog<br/>529 skills] --> X[Compiler]
        X --> N[Native installs<br/>claude · cursor<br/>leosis · hermes]
        X --> B[Portable bundle<br/>+ 11 targets]
    end
    J -. same skill record .-> C
```

The verify lane never executes what it scans; the install lane packages,
hashes and delivers what the catalog serves. A skill is written once — USB
handles the verdict, the packaging, the install paths and sha256-verified
delivery for every target.

## Supported targets

Sixteen targets (fifteen runtimes plus `auto`), two tiers:

**Installs into the runtime** — the runtime loads these on its own, no wiring:

`claude` · `cursor` · `leosis` · `hermes`

**Emits a portable bundle** — skill markdown plus a JSON adapter descriptor under `~/.ai-skills/adapters/<target>/`, ready to feed into your own agent code:

`openai` · `anthropic` · `langchain` · `mcp` · `openrouter` · `groq` · `mistral` · `ollama` · `lm-studio` · `vllm` · `generic`

`auto` detects the runtime from your environment; `generic` falls back to plain markdown + a JSON manifest for anything unrecognized. Catalog: 529 skills — 9 hand-written core skills plus 65 engineering domains × 8 workflows (Audit, Plan, Build, Script, Diagnose, Harden, Explain, Tune).

## Installing skills

**Three ways in, ordered by how much you verify:**

**npm** — the full CLI, every command:

```bash
npm install -g @peepsick/usb-cli

usb install intent-router     # a single skill
usb install web-dev           # a preset bundle
usb install --target=claude   # force a specific runtime target
```

**Inspect-then-install** — no Node required; verify the bytes before you run them:

```bash
curl -fsSL https://usbplus.peepsicklabs.com/api/install?target=auto -o install.sh
EXPECTED=$(curl -fsSL https://usbplus.peepsicklabs.com/api/install-sha256?target=auto)
echo "$EXPECTED  install.sh" | sha256sum -c -   # mismatch = tampering or a stale CDN
less install.sh                                  # read what it actually does
bash install.sh
```

Already trust the publisher? One line, no review step: `curl -fsSL https://usbplus.peepsicklabs.com/api/install?target=auto | bash`

## CLI reference

| Command | Description |
|---|---|
| `usb` | Open the interactive picker — browse domains, categories, presets, skills, or uninstall an installed skill |
| `usb install [preset\|domain\|skill]` | Install a curated preset, a whole domain (8 workflows), or a single skill |
| `usb install` | Install the whole pack (529 skills) |
| `usb install --target=<name>` | Force a specific provider target |
| `usb install --dry-run` | Print the install script without executing it |
| `usb install --locked` | Reproducible install from `usb.lock.json` — refuses and installs nothing on drift |
| `usb uninstall <slug>` | Remove an installed skill from a runtime target — offline, frontmatter-verified, `--dry-run` supported |
| `usb search <query>` | Search the skill catalog |
| `usb list` | List every skill in the catalog |
| `usb info <skill>` | Show details for one skill |
| `usb secscan [paths\|--system\|--repo]` | Skill Contract Verifier — security-scan skills (see **The Trust Layer** above) |
| `usb secscan --sarif <file>` | Also write findings as SARIF 2.1.0 for GitHub Code Scanning (root `action.yml` wraps it) |
| `usb repo-scan [--root <dir>\|--json]` | Repository Scanner — read-only secret scan of a repository (`usb scan` is an alias); exit `0` clean, `1` findings, `2` could not run |
| `usb mcprobe [target]` | Runtime observation of MCP servers (interactive consent) |
| `usb verify [slug\|--all\|--json]` | Re-hash installed skills against the install-time SHA-256 manifest (integrity, not safety) |
| `usb lock` / `usb lock-show` | Pin installed skill versions into `usb.lock.json` / inspect a lock |
| `usb diff <slug>` / `usb diff <old> <new>` | Capability & permission changes: installed vs latest, or two local versions |
| `usb sbom [--format spdx] [--out F]` | SBOM of installed skills (CycloneDX 1.5 or SPDX 2.3): hashes, targets, capabilities — offline |
| `usb update [slug...] [--dry-run\|--yes]` | Update installed skills: SAFE applied, REVIEW (new capabilities) needs `--yes`, BLOCKED by policy never; re-pins `usb.lock.json` |
| `usb policy init\|show` | Create/inspect `usb.policy.json` — enforced by install, `install --locked` and update (`--ignore-policy` skips) |
| `usb repair [slug] [--dry-run]` | Restore drifted skill files byte-for-byte; refuses when the catalog moved on (that is an update) |
| `usb hook install\|uninstall\|status` | Claude Code `SessionStart` hook: one warning line when installed skills drift, silent otherwise |
| `usb engines [status\|update]` | Signed python engines a single-file curl install fetches on first use (Ed25519 + SHA-256) |
| `usb mcp` | Start the stdio MCP server for AI agents |
| `usb plugin install\|verify\|remove\|list` | Plugin lifecycle: validate before writing, install atomically, re-verify the recorded sha256, remove only that plugin's directory |
| `usb agent bind\|verify\|remove\|list` | Bind the scanner to Claude Code, Cursor, VS Code, Codex, Gemini CLI or OpenCode (project scope, read-only, no execution); `bind --dry-run` prints the plan |
| `usb market index\|show\|verify\|install\|remove` | Verify signed roots, publisher manifests and offline bundles against a caller-pinned authority key; install (delegating to the existing plugin writer for plugins, placing verified bytes for adapters), re-verify installed files for drift, and remove only provenance-owned files. No network fetch |
| `usb findings export --format guardian` | Export scan findings as `usb-findings/v1` evidence for GUARDIAN: stable ids, redacted evidence, `{type, target}` proposals only, offline and read-only |
| `usb version` | Print version, latest release, and update check (`/api/version`) |

```bash
usb install --dry-run                  # print the install script, do NOT execute
less <(usb install --dry-run web-dev)  # dry-run a preset and pipe to less
```

## API

| Endpoint | Purpose |
|---|---|
| `/api/install?target=<name>` | Render the install script for a target. When the server has a signing key it adds `X-USB-Signature` (Ed25519 over the exact body) and `X-USB-Key-Id`; the CLI verifies it |
| `/api/install-sha256?target=<name>` | sha256 of the above, for verification |
| `/api/skills` | Browse the skill catalog |
| `/api/audit/<slug>` | Audit a single skill definition |
| `/api/version` | CLI/catalog version info |
| `/api/health` | Health check |
| `/api/installations` | Opt-in anonymous install logging — off unless `USB_LOG_INSTALLATIONS=on` |
| `/api/mcp` | MCP server — HTTP JSON-RPC 2.0, tools: `usb_search`, `usb_get_skill`, `usb_audit_skill`, `usb_render_install` |

```bash
curl -X POST https://usbplus.peepsicklabs.com/api/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

USB ships **two MCP surfaces** — different transports, different jobs:

| Surface | Transport | Tools | Job |
|---|---|---|---|
| Catalog MCP | HTTP JSON-RPC 2.0 over `/api/mcp` | `usb_search`, `usb_get_skill`, `usb_audit_skill`, `usb_render_install` | Remote catalog — find skills, audit a definition, render install scripts |
| CLI MCP | stdio (`usb mcp`) | `usb_scan`, `usb_mcprobe`, `usb_repo_scan`, `usb_repo_scan_profiles`, `usb_repo_scan_findings`, `usb_repo_scan_report`, `usb_verify`, `usb_diff`, `usb_sbom`, `usb_findings_export`, `usb_market_show`, `usb_market_verify` | Local security and integrity — contract-scan skill dirs/repos, scan a repository, probe MCP servers, verify installed files, diff two versions, emit an SBOM, export GUARDIAN evidence, verify marketplace artifacts |

The CLI MCP surface is **read-only by construction**: the tools wrap existing commands and
add no new logic, and nothing that mutates — `install`, `uninstall`, `update`, `repair`,
`agent bind`, `market install`, `plugin install`, `hook`, `engines update` — is exposed.
`usb_findings_export` writes a temporary file, returns the document inline, and deletes it;
`usb_market_verify` refuses a rolled-back root and reports drift instead of repairing it.

## Who ships with USB

- ✅ **Agent engineers** — land a skill in Claude Code, Cursor, LeoSis or Hermes without touching install paths
- ✅ **Security & platform teams** — CI gates on `usb secscan --baseline`: known findings acknowledged, only new contract violations block (exit 1)
- ✅ **MCP server authors** — configs and server contracts scanned like skills; releases observed with `usb mcprobe`
- ✅ **Framework authors** — `@peepsick/usb-sdk` gives you a typed `Agent` base class to build on
- ✅ **Auditors** — `--json` reports, path-stable fingerprints, byte-identical reruns

## Local development

```bash
git clone https://github.com/PeepSick/usbplus.git
cd usbplus
docker compose up -d
```

Open <http://localhost:3000>. Stack: Next.js 16, React 19, Tailwind v4, PostgreSQL + Drizzle ORM.

On first boot a one-shot `migrate` service waits for Postgres and runs
`drizzle-kit push`, so the schema and the 529-skill catalog are in place before
the app starts — `/api/install` works straight away. Re-bootstrap from scratch
with `docker compose down -v`.

**Signing your own catalog.** The public instance signs installers with a key the
CLI has embedded. A self-hosted instance is unsigned by default (the CLI accepts
that unless told otherwise). To sign: generate a key with
`node scripts/sign-engines.mjs --gen-key ./catalog.pem`, run the app with
`USB_CATALOG_SIGNING_KEY_FILE=./catalog.pem` (or `USB_CATALOG_SIGNING_KEY` with the
PEM text), and point clients at it with `USB_BASE_URL=<your host>` and
`USB_CATALOG_PUBKEY=<the printed public key>`.

If 5433 (Postgres) or 3000 (web) are already taken on your machine, override
the host ports: `USB_PG_HOST_PORT=5544 USB_WEB_PORT=3001 docker compose up -d`.

Running site code without Docker (`npm run dev`, `npm run build`) needs a
reachable `DATABASE_URL` for its page-data collection step: copy
`.env.example` to `.env` — it points at the Postgres the compose stack above
publishes on the host. CI hands the build a dummy URL, since the build there
only verifies compilation.

## Contributing

USB is built in public and contributions are genuinely welcome — bug reports,
docs fixes, new runtime adapters, new skill domains, or security hardening.
You don't need to write code to help. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); security issues go to
[info@peepsicklabs.com](mailto:info@peepsicklabs.com) instead of the public
tracker — see [SECURITY.md](SECURITY.md) for the policy.

Before opening a PR that touches the CLI, installer, or this README, run
`bash scripts/verify-readme.sh` (README examples against the live catalog),
`python3 scripts/check-installer-prompt.py` (the interactive picker over a
pty), `python3 scripts/check-target-formats.py` (the installed layout against
what each runtime actually loads), `python3 scripts/check-encoding.py`
(full-catalog encoding scan), `python3 scripts/check-links.py`
(broken internal references — anchors, assets and the API paths the page
bundle calls), `python3 scripts/check-secscan.py` (the secscan
contract-verifier suite, offline) and `python3 scripts/check-mcp.py` (the
stdio MCP server's tool and consent conformance). CI runs typecheck, lint
and build plus the secscan, MCP, `run_conformance.py` (artifact golden +
independent reducer over the skill fixture tree) and `run_e2e.py` — the
end-to-end reference corpus under `contracts/fixtures/e2e/acme-agent/`,
which locks the whole chain (discovery → configs → skills → MCP adapters →
declared tools → permissions → authority → reducer → verdicts → exit code)
in one pass with path-normalized byte-stable goldens — on every push and
PR; a second workflow repeats the live-site checks daily on a schedule.

---

<details>
<summary>Status, roadmap, license, ecosystem</summary>

### Status

**v1.3.1** — current release. Universal Systems Bridge: the Repository Scanner, the
Trust Layer (`secscan` contract verification, `mcprobe` runtime observation, MCP
server), agent binding on six surfaces (Claude Code, Cursor, VS Code, Codex, Gemini
CLI, OpenCode), the verified Marketplace (signed roots and publisher manifests, offline
bundles, provenance, drift, rollback), the plugin lifecycle, **twelve MCP tools** (six of
them read-only Trust tools), and the 529-skill / 16-target skills ecosystem underneath.
The **GUARDIAN adapter** ships stages 1–2: USB
exports `usb-findings/v1` evidence and GUARDIAN binds its own approvals to the finding
via `evidence_ref` — remediation never leaves GUARDIAN. **USB Context Bridge** documents the optional contract with the independent ContextAnything product; no USB+ runtime adapter or automatic Agent Mesh handoff is wired yet.
**Lineage:** the project shipped v0.x as Universal Skill Bridge; that line is frozen
and stays online at [PeepSick/usb](https://github.com/PeepSick/usb) for existing
installs.

### Roadmap

**USB Trust Layer** — one sentence: *USB discovers AI capabilities inside
repositories and verifies whether their observed behavior matches their
declared contract.* Skills, MCPs, agents and commands are not separate
products — they are formats discovered within a repository and routed to a
shared contract core. Phased, design-first:

1. ✅ **Repository discovery & scan** (shipped) — USB's main job. Point it
   at a local path or a git/GitHub URL; USB clones read-only into a temp
   dir and discovers what is actually there: `SKILL.md` bundles, bundled
   scripts, agent definitions, slash commands, runtime cards — each routed
   to its adapter. Already validated and calibrated against two real-world
   corpora — Anthropic's public skills catalog and OpenWork's `.opencode`
   tree — using the reproducible before/after harness in
   `scripts/secscan-compare.sh`
2. ✅ **Skill contracts** (shipped) — the first working adapter: S/P/A
   verification with file:line evidence and deterministic verdicts,
   including bundled-script behavior evidence (`usb secscan`,
   `usb secscan --repo owner/repo`)
3. ✅ **Scan baselines** (shipped) — `--baseline <file>` so CI gates only
   on *new* findings when scanning third-party collections;
   `--write-baseline` records (and prunes) the snapshot
4. **Shared contract-core** (`@usb/contract-core`) — designed before any
   new adapter is written; full spec in `docs/contract-core.md`, and
   Migration Step 1 is done: the engine now emits the four contract
   artifacts (`--emit-contracts`) with a conformance suite proving they
   re-derive every finding and verdict (see `docs/adapter-boundaries.md`).
   One deterministic decision engine, and per-format adapters each emit
   the same four artifacts (**Declared Contract, Observed Capabilities,
   Evidence, Authority Scope**) for the core to reduce into a single
   verdict from a fixed vocabulary (`matches-declaration`,
   `purpose-mismatch`, `excessive-authority`, `unverifiable`). Never
   "safe/unsafe"
5. ✅ **MCP contracts** (shipped) — config-layer evidence (transport, command
   line, environment), declared tool lists at depth stage 2, and
   implementation-source registration idioms at depth stage 3 — built against
   real repositories, with OpenWork's `.opencode` configs as the first target
   corpus (`usb secscan` handles `.mcp.json`, `.cursor/mcp.json`,
   `.vscode/mcp.json` and Codex's `.codex/config.toml`, `--system` covers
   user-scope configs)
6. **Agent & command contracts** — dedicated adapters on the same core
   (today they are verified through the skill adapter; this gives them
   their own declared-vs-observed contracts)
7. ✅ **Runtime observation** (shipped as `usb mcprobe`) — static verdicts
   plus observed execution = continuous trust

**Repository Security Platform** — the same core, delivered as a product
(`docs/roadmap.md` is the order of record):

| Surface | Status |
|---|---|
| Repository Scanner core + CLI (`usb repo-scan`) | shipped |
| TypeScript SDK re-export (`@peepsick/usb-sdk/scanner`) | shipped |
| MCP tools (`usb_repo_scan` family) | shipped |
| Plugin: artifact + install/verify/remove lifecycle | shipped |
| Agent binding: Claude Code · Cursor · VS Code · Codex · Gemini CLI · OpenCode | shipped (Gate A: bind only; Codex trust-gated) |
| Marketplace distribution | stages 0–2 shipped (contract, signed-root/manifest + offline-bundle verification, install/provenance/drift/remove) |
| GUARDIAN adapter | stages 1–2 shipped — USB exports `usb-findings/v1` evidence, GUARDIAN imports it and binds approvals to the finding (`evidence_ref`); remediation only through GUARDIAN's approval/policy/recovery (`docs/guardian-adapter-design.md`) |

- Skill marketplace (built on the trust layer, not before it)
- Verified skill badges (fingerprint-signed verdicts from phase 5)
- CI-based skill validation (schema/lint checks for new skill submissions)
- README-driven test harness — auto-extract and run labeled code blocks from this file in CI, instead of hand-syncing `scripts/verify-readme.sh`
- Versioned skill contracts
- Agent runtime certification layer

### Acknowledgements & origin

Parts of the conceptual design of portable "AI skills" were inspired by emerging agent ecosystems — MCP-style tool servers, Claude Code agent workflows, and community skill catalogs such as mcpservers.org. That said, USB is a fully independent implementation built from scratch. No prompt template, skill record, or installer script was copied or scraped from any external catalog.

### PeepSick Labs ecosystem

PeepSick Labs is the technology and product development division of **Peepsick
Limited**, a company registered in the United Kingdom — building in public.

| Layer | Role |
|---|---|
| **USB+** | Bridges capabilities — discover, verify, install (this project) |
| **ContextAnything** | USB Context Bridge — local-first project memory, checkpoints and model-independent context handoff (standalone product) |
| **Foundry** | Builds agents (multi-agent orchestration & cognitive runtime) |
| **Leosis** | Powers intelligence (OpenAI-compatible LLM provider) |

### Contact

- Web: [usbplus.peepsicklabs.com](https://usbplus.peepsicklabs.com)
- Labs: [peepsicklabs.com](https://www.peepsicklabs.com)
- Studio: [peepsick.com](https://peepsick.com)
- Email: [info@peepsicklabs.com](mailto:info@peepsicklabs.com)
- Corporate: [info@peepsick.com](mailto:info@peepsick.com)
- GitHub: [github.com/PeepSick](https://github.com/PeepSick)

### License

MIT — free to use, modify, and redistribute, including commercially.

The MIT license covers the code only. The "USB" / "USB+" / "Universal
Systems Bridge" name, the PeepSick name and branding, and the "LeoSis"
name are **not** covered — rebranded forks must use a different name. See
[TRADEMARK.md](./TRADEMARK.md).

</details>

## Sponsors & Partnerships

USB+ welcomes strategic partnerships with organizations interested in supporting the
development of open infrastructure, developer tooling, and open-source ecosystems.

For commercial partnerships, sponsorship opportunities, and institutional
collaboration, please contact PeepSick.

Commercial inquiries: [levent@peepsick.com](mailto:levent@peepsick.com)

<sub>USB · Universal Systems Bridge v1.3.1 · Building in public · Operated by Peepsick Limited (UK) · 2026</sub>
