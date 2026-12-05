# Coding-agent binding — design

Status: design record for roadmap row 5. **No code in this change.** The
implementation is a separate PR behind its own approval gate, and nothing here
authorizes execution.

## The problem

Row 5 of the roadmap is "AI coding agent integrations": Codex, Claude Code,
OpenCode, Gemini CLI and others should reach the Repository Scanner. Those agents
do not all accept a tool the same way — an MCP stdio entry, a CLI invocation, or
in-process SDK use.

The integration itself is not the hard part. The risk is that "bind the scanner
to an agent" quietly becomes "let the agent act". This document draws that line
before any adapter exists.

## What binding is

Binding is three verbs. All three are local and read-only:

1. **discover** — which surfaces this agent actually supports, and at which paths;
2. **register** — write the minimal entry that points at the shared engine;
3. **verify** — prove the entry still means what it meant when written.

Binding never runs a scan, never executes repository code, never installs a
plugin and never grants a remediation right. A bound agent and an unbound agent
differ only in whether the scanner is reachable, not in what the scanner may do.

## Two gates, deliberately separate

| | Gate A — bind | Gate B — execute / authorize |
|---|---|---|
| what it does | writes a config entry pointing at the scanner | lets the agent run a scan, or anything beyond it |
| this design | in scope | **out of scope** |
| needs | a valid engine and a parseable config | its own threat model, its own PR, explicit approval |
| may write | agent config files, under the rules below | nothing config-shaped; it is a runtime decision |
| may remediate | never | only through GUARDIAN's approval/policy/recovery |

Removal lives in Gate A: unregistering is not execution. Gate B is not implied by
Gate A and cannot be reached by adding a flag — a separate PR has to argue for it,
and the answer to "can the agent call the scanner" must not silently answer "can
the scanner change the repository".

## One engine, three surfaces

Every adapter binds one of these; none of them introduces a second engine.

| Surface | Entry point | Constraint |
|---|---|---|
| MCP stdio | `packages/cli/bin/usb-mcp.py` | `mcp>=1.26.0,<2.0.0`; the server is built on the low-level `Server` API that the 2.x line removed |
| CLI | `usb repo-scan` | one engine, exit codes 0/1/2 |
| SDK | `@peepsick/usb-sdk/scanner` | re-export of `@peepsick/usb-scanner`, the same package the CLI builds on |

The MCP surface exposes `usb_scan`, `usb_mcprobe` (requires `consent=true`, because it
contacts a target), the four Repository Scanner tools `usb_repo_scan`,
`usb_repo_scan_profiles`, `usb_repo_scan_findings`, `usb_repo_scan_report`, and six
read-only Trust Layer tools: `usb_verify`, `usb_diff` (two local versions only),
`usb_sbom`, `usb_findings_export` (writes a temporary file, returns the document),
`usb_market_show` and `usb_market_verify`. Mutating commands are deliberately absent:
nothing in MCP installs, updates, repairs, binds or writes to a workspace.

## Adapter contract

One adapter per agent, one shape:

```ts
interface AgentAdapter {
  id: string;                                   // "claude-code", "cursor", "vscode"
  detect(): Promise<AgentPresence>;             // existing config roots + agent version
  plan(binding: Binding): Promise<BindingPlan>; // pure: no writes, printable
  apply(plan: BindingPlan): Promise<BindingResult>;
  verify(binding: Binding): Promise<VerificationReport>;
}
```

Rules that make this safe rather than merely tidy:

- **`plan` and `apply` are separate.** `plan` is pure and `--json`-serializable, so
  a user can read exactly what would be written before anything is. `apply`
  executes only the plan it was handed, and refuses if the files changed since
  (hash before/after). No adapter may perform a write that `plan` did not name.
- **`detect` reports, it does not guess.** An agent whose config root does not
  exist is "absent", not "defaulted".
- **No adapter may invent a fourth surface.** If an agent only supports
  pasting instructions into a prompt, that is not a binding — it is documentation.

## Capability negotiation

The adapter asks the engine, at bind time, via `usb_repo_scan_profiles`. That tool
exists precisely so a client learns capabilities rather than intentions: a profile
appears only when the engine can run it. Today the engine ships exactly one
profile, `quick` (`packages/scanner/src/index.ts`) — an adapter that advertises a
"deep" profile would be lying, and must not.

If the handshake fails, **bind nothing**. Recording an optimistic capability list
is worse than no binding: it makes a later failure look like a bug instead of a
refusal.

## Agent surface matrix

This is the pre-implementation reading, not a promise. Every adapter's
implementation PR must re-confirm the format against that agent's current docs
**and add a fixture**; an agent without a fixture is not bound.

| Agent | Config | Entry shape | Reader status |
|---|---|---|---|
| Claude Code | `.mcp.json` (project), `~/.claude.json` (user) | `mcpServers.<name>`: `command`, `args`, `env` | already parsed by the scanner (`MCP_CONFIG_RELPATHS`); **bound in v1** |
| Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json` | `mcpServers.<name>` (+ `mcpAllowlist` permissions) | already parsed; **bound in v1** |
| VS Code | `.vscode/mcp.json` | `servers.<name>` (+ required `type`, + `inputs`) | already parsed; **bound in v1** — key is `servers`, not `mcpServers` |
| Codex | `~/.codex/config.toml` (user), `.codex/config.toml` (project, **trusted projects only**) | `[mcp_servers.<name>]` in TOML | parsed by the engine (stage 0); **bound in v1** — trust-gated, see [`coding-agent-binding-codex.md`](coding-agent-binding-codex.md) |
| Gemini CLI | `.gemini/settings.json` (project scope is its default) | `mcpServers.<name>`: `command`, `args` | parsed; **bound in v1** |
| OpenCode | `opencode.json` | `mcp.<name>`: `{type: "local", command: [argv…]}` | parsed (array command normalized); **bound in v1** |

The three already parsed by the scanner are the natural first wave: the reader is
the safety net for the writer (see below).

## Fail-closed rules

Each of these is a refusal, never a warning:

1. **Unparsable config → refuse.** Rewriting a file we could not read is data loss
   and a silent policy change in one step.
2. **JSONC / comments → refuse if a comment-preserving edit is not possible.**
   Print the exact snippet to paste instead. VS Code settings are JSONC; this rule
   matters for the second-wave adapters.
3. **Same-name entry already present → refuse**, show the diff, require an
   explicit replace.
4. **Symlinked config, or a config that resolves outside the project root →
   refuse.** Same lexical-vs-real containment reasoning as the plugin lifecycle:
   containment is decided on resolved paths, symlink refusal stays separate.
5. **Any `env` block that widens reach → refuse.** A scan entry needs no
   credentials, no tokens, no mounts. An adapter that adds them has changed the
   threat model without saying so.
6. **Missing or unverifiable engine → refuse to bind.** A binding that points at
   nothing is worse than no binding.
7. **No silent capability claim.** The server version the entry was written
   against is recorded, so `verify` can tell "unchanged" from "drifted".
8. **Backups and recovery.** Every write keeps a backup and prints the exact
   command that restores it.

## The acceptance test that reuses the scanner

After `apply`, run the **existing** MCP adapter (the S1xx layer) over the config
we just wrote, and require:

- the entry classifies as a **readable contract** (no S101, no S102);
- `declared == observed` — no undeclared tools;
- **no P103** (excessive authority): the entry grants nothing the declared purpose
  cannot explain;
- the finding set equals the expected set, exactly.

This is the round-trip invariant, and it is the strongest test available: the
writer's output must satisfy the reader's own security rules. It needs no second
engine, and it fails if either side drifts away from the other.

## Conformance suite (implementation PR)

`scripts/check-agent-bind.mjs`, offline, and run for **every supported agent** —
the point of a second adapter is to prove the model holds on another surface, not
that a path string works. Adversarial cases per agent:

| Case | Expected |
|---|---|
| clean bind, then `verify` | entry present, verification passes |
| re-bind when already bound | idempotent, byte-identical file |
| same-name entry with different command | refused, diff shown, file untouched |
| unparsable JSON | refused, file untouched |
| JSONC file | refused with a pasteable snippet |
| symlinked config path | refused |
| traversal-shaped plugin/server name | refused |
| entry with `env: { OPENAI_API_KEY }` | refused |
| engine missing at bind time | refused |
| engine tampered after bind | `verify` fails |
| unknown agent version | refused, not best-efforted |
| remove | config restored byte-identical to the pre-bind file |

The last row is the one that tends to rot: removal must restore the original
bytes, not a re-serialization that quietly reorders keys.

As built, the "unknown agent version" row is expressed as *unknown agent id or
unrecognized config shape* — v1 does not execute the agent to probe a version
(see "What v1 implements").

## Rollout order

1. **Claude Code** — project-scope `.mcp.json` only; the shape is already parsed,
   and it is the most-used surface. **Shipped in v1.**
2. **Cursor** — `.cursor/mcp.json`, same shape, new surface. **Shipped in v1**,
   and it is what added the directory-symlink rule and the empty-directory
   cleanup to `remove`.
3. **VS Code** — `servers`, not `mcpServers`, plus a required `type: "stdio"`;
   the one real shape difference, so it is its own adapter and fixture rather
   than a branch inside another. **Shipped in v1.**
4. **Codex** — TOML under `[mcp_servers.<name>]`, and additionally trust-gated by
   Codex itself. **Shipped in v1**, with its own design record
   ([`coding-agent-binding-codex.md`](coding-agent-binding-codex.md)) and a frozen
   adversarial corpus.
5. **Gemini CLI and OpenCode** — both **shipped in v1**: Gemini via
   `.gemini/settings.json` (`mcpServers`), OpenCode via `opencode.json` (`mcp` with a
   local argv array, normalized into the shared command/args shape).

## Non-goals

- executing a scan as part of binding;
- auto-approving agent tool calls, or editing an agent's permission/allowlist
  settings (`mcpAllowlist`, `mcp__` rules) — those are operator grants, and a
  binding that writes them is claiming reach on the user's behalf;
- marketplace publication (row 6);
- a GUARDIAN adapter — GUARDIAN stays a separate layer and remains the only path
  to remediation;
- vendoring or copying the scanner: one engine, always.

## Decisions (accepted)

Recorded before implementation, so the code follows the decision rather than the
other way round:

| Decision | Accepted | Why |
|---|---|---|
| Placement | **inside the CLI** (`usb agent`) | no new package and no new distribution surface in v1 |
| Scope | **project-scope only** | touching global user config widens both blast radius and risk |
| Engine pin | **recorded in the binding** | which engine produced the binding must be auditable, not inferred |
| Codex/TOML | **deferred** | one format finished safely first; TOML editing is its own test surface |
| `--json` | **a versioned contract** (`usb-agent-binding/v1`) | CLI, SDK and MCP can rely on one machine-readable shape |

The implementation also carries the boundaries fixed with those decisions: only
discover/register/verify; project scope only; the existing MCP adapter and scanner
engine (no second engine); plan before any write and no change when validation
fails; declared compared to observed capability one-for-one; binding never grants
execution or remediation; and the `--json` output is versioned and pinned by
tests. **Gate B is not in that PR.**

## What v1 implements

`usb agent bind|verify|remove|list` (`packages/cli/bin/usb-agent-bind.mjs`),
conformance in `scripts/check-agent-bind.mjs`:

- **Six adapters: Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`), VS Code
  (`.vscode/mcp.json`), Codex (`.codex/config.toml`), Gemini CLI
  (`.gemini/settings.json`) and OpenCode (`opencode.json`)**, all project scope.
  Claude Code, Cursor and Gemini share the `mcpServers` shape and differ only in path;
  VS Code writes `servers` and needs `type: "stdio"`; OpenCode writes `mcp` with a
  local argv array; Codex is TOML and is trust-gated by Codex itself. That is why the
  entry is per-agent rather than one constant.
- **The entry stays minimal** — `{"command": "usb", "args": ["mcp"]}`, plus
  `type: "stdio"` where the agent's schema demands it: no `env`, no absolute path,
  no permission keys. The CLI then applies its own dependency guards, so a binding
  cannot smuggle reach in through the entry.
- **A nested config means a directory on the write path** (Cursor and VS Code), so
  a symlinked `.cursor` / `.vscode` is refused (the write would land outside the
  project), the directory is created when missing, and `remove` deletes it again
  **only if it is empty** — anything inside it belongs to the user or another tool.
- **Unit selection is by config path, not by key name.** The engine normalizes
  every MCP locator to `#mcpServers/<name>` even when the file says `servers`, and
  a project may bind several agents with the same server name — so `verify` picks
  the unit by the config file it came from.
- **A sidecar records what happened**: `usb.agents.json` (project-scope), with the
  entry fingerprint, the config fingerprint and the engine pin (version plus a
  SHA-256 per engine file). Verification is a comparison against that record.
- **Removal restores bytes**: `bind` keeps `.mcp.json.usb-bak`, and `remove`
  restores it only when the config still matches what we wrote. If someone edited
  the file since, removal refuses instead of reverting their work.
- **Exit codes**: `0` success/unchanged, `1` verification drift, `2` refusal or
  usage error. A refusal is not a drift: "cannot verify" never reports as "clean".

Two deliberate departures from the sketch above:

1. **Support is recognized by config shape, not by probed agent version.** v1 does
   not execute the agent to ask its version — that would cross the no-execution
   line this design is built on. An unknown agent id or an unrecognized config
   shape is refused instead, which is the same fail-closed outcome.
2. **The engine pin lives in the sidecar, not in the agent's entry.** Putting a
   version string into `env` would have added an unexplained environment entry to
   the config the scanner then has to judge as excessive authority. The entry
   stays minimal; the audit trail lives beside it.
