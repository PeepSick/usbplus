# @peepsick/usb-cli

> The Universal Systems Bridge command line.

Install 529 original agent skills (65 hand-researched domains × 8 workflows,
plus 9 core skills) into Claude Code, Hermes, LeoSIS, Cursor, OpenAI, Anthropic,
LangChain, MCP, OpenRouter, Groq, Mistral, Ollama, LM Studio, vLLM, or any
custom path — with one command.

## Install

```bash
npm install -g @peepsick/usb-cli
```

Or skip the package and grab the standalone bash script:

```bash
curl -fsSL https://usbplus.peepsicklabs.com/usb -o /usr/local/bin/usb && chmod +x /usr/local/bin/usb
```

## Usage

### Agent Mesh (local coordination + Command Center)

USB includes an opt-in, local-first Agent Mesh for coordinating multiple coding agents. It is loopback-only and creates no federation state by default.

```bash
usb mesh init                         # workspace, operator token, local identity
usb mesh up                           # run the local daemon on 127.0.0.1
usb mesh bind --agent claude-code --project .   # write .mcp.json
# in the USB+ web app: npm run dev, then open http://localhost:3000/mesh
```

The bind entry starts `usb mesh mcp --agent claude-code`. Reload/restart Claude Code and approve the project-scoped `usb-mesh` MCP server; the agent appears in the Command Center after Claude calls a `mesh_*` tool (for example `mesh_register` / `mesh_heartbeat`). The MCP server exposes 23 `mesh_*` tools. Federation is an experimental Phase 7 layer and remains off by default; no final federation release is approved. See the [Agent Mesh documentation](https://github.com/PeepSick/usbplus/blob/main/docs/agent-mesh/README.md).

### Skill Management

```bash
# Interactive picker — browse domains, categories, presets or skills
usb

# Install the whole pack (auto-detects your runtime)
usb install

# Install one skill by exact slug
usb install intent-router

# Install a curated preset — the positional argument is a preset name
# (web-dev, backend, infra, security, data, core-only) or an exact skill slug
usb install web-dev
usb install security
usb install core-only          # just the 9 core orchestration skills

# Force a runtime, or preview the script without executing it
usb install --target=claude web-dev
usb install --dry-run web-dev

# Reproducible install from a lock file (refuses on drift, installs nothing)
usb install --locked

# Search the catalog
usb search oauth

# Show details about one skill
usb info intent-router

# Show pack version
usb version
```

### Security Scanning (Skill Contract Verifier)

```bash
usb secscan                        # project-local skills (.claude/skills, skills, .cursor/rules)
usb secscan --system               # installed skill locations on this machine
usb secscan --repo owner/repo      # fetch a git/GitHub repo read-only and scan it
usb secscan ./some/skills --json   # machine-readable report
usb secscan --write-baseline .     # snapshot findings; then gate CI:
usb secscan --baseline .usb-secscan-baseline.json   # only NEW findings block
```

### Repository Scanner

```bash
usb repo-scan                     # scan the current directory (alias: usb scan)
usb repo-scan --root ./service    # scan another directory
usb repo-scan --json              # machine-readable report (usb-scanner-report/v1)
usb repo-scan --format terminal   # human-readable output
```

The read-only core engine (`@peepsick/usb-scanner`): high-signal secret detection
(AWS, GitHub, Slack, PEM keys, credential-shaped assignments), never follows
symlinks, skips dependency/build trees, binary and oversized files, and opens files
`r` only — nothing under the root is written. Exit codes: `0` clean, `1` findings,
`2` the scan could not run (reported as a failure, never a clean result). Profiles
are reported, not promised: `--profile quick` is what the engine runs today.

### Runtime Observation (MCP Probe)

```bash
usb mcprobe                       # dry run: lists what WOULD be contacted, contacts nothing
usb mcprobe --yes .               # consent, then probe every MCP server found under .
usb mcprobe --yes ./.mcp.json     # probe the servers in one config file
usb mcprobe --yes --timeout 10 .  # per-phase deadline (default 30s)
```

`usb mcprobe` discovers MCP servers in your configs (the same discovery as
`secscan`), performs the MCP handshake, records exposed tools, and reports
results. It never calls a tool, and without `--yes` it contacts nothing. Requires `python3`. Non-deterministic by design — see `docs/mcprobe.md`.

### Integrity (verify / lock / diff)

```bash
usb verify                    # re-hash installed skills vs the install-time manifest
usb verify intent-router      # one skill
usb verify --all --json       # machine-readable (CI-friendly)

usb lock                      # pin installed versions into usb.lock.json
usb lock-show                 # inspect what a lock pins
usb install --locked          # reproducible install; refuses + installs nothing on drift

usb diff intent-router        # installed copy vs latest catalog: capability/permission changes
usb diff old.md new.md        # any two local skill files or directories
usb diff old.md new.md --patch --json

usb sbom --out usb.cdx.json   # CycloneDX 1.5 SBOM of installed skills (--format spdx for SPDX 2.3)
usb update --dry-run          # classify updates for installed skills (SAFE / REVIEW / BLOCKED)
usb update                    # apply SAFE ones; --yes also applies REVIEW (never BLOCKED)
usb policy init               # sample usb.policy.json; enforced by install, install --locked, update
usb install postgres-expert --policy usb.policy.json   # --ignore-policy skips the check
usb repair --dry-run          # restore drifted skill files byte-for-byte (refuses if the catalog moved on)
usb repair                    # restore, then re-verify
usb hook install              # Claude Code SessionStart hook: warn when installed skills drift
usb hook status | usb hook uninstall
usb engines status | update   # signed python engines (only used by single-file curl installs)
usb secscan ./skills --sarif out.sarif   # also write SARIF 2.1.0 for GitHub Code Scanning
```

Every install writes a SHA-256 manifest (`usb-manifest.json`) and a per-target
ledger next to the pack; `verify` re-hashes and reports modified / missing /
unexpected files (exit `0` clean, `1` drift, `2` error). **Integrity is not
safety** — verify proves the bytes are unchanged, not that the content is
benign; that stays `secscan`'s job. `diff` reuses the secscan engine to name
added/removed capabilities, tools, frontmatter and verdict changes. All three
are local and require `python3` (stdlib only).

### MCP Server

```bash
usb mcp    # start the MCP stdio server (for AI agents)
```

Exposes `usb_scan`, `usb_mcprobe`, the Repository Scanner tools —
`usb_repo_scan`, `usb_repo_scan_profiles`, `usb_repo_scan_findings`,
`usb_repo_scan_report` — and six read-only Trust Layer tools: `usb_verify`,
`usb_diff`, `usb_sbom`, `usb_findings_export`, `usb_market_show` and
`usb_market_verify`. Requires `python3` and the `mcp` Python package
(`mcp>=1.26.0,<2.0.0`; the 2.x line removed the server API this builds on).

The MCP surface is **read-only by construction**: nothing that installs, updates,
repairs, binds or writes to a workspace is exposed. `usb_diff` compares two local
versions only (its slug form downloads the catalog), and `usb_findings_export`
writes a temporary file, returns the `usb-findings/v1` document inline and deletes
it.

### Plugins

```bash
usb plugin install --manifest plugin.json   # validate first, then install atomically
usb plugin verify usb-repo-scan             # re-validate + compare the recorded sha256
usb plugin list
usb plugin remove usb-repo-scan             # removes only that plugin's directory
```

A plugin is an installable capability, not an engine. Its manifest is enforced by
the validator: `filesystem: read-only`, `network: false`, `execute: false`,
`remediation: false`, and no bundled engine/binary. An invalid manifest writes
nothing, an installed plugin is never overwritten silently, a tampered
`plugin.json` fails `verify`, symlinked targets are refused, and a partial install
is never reported as installed. **Installed is not runnable**: the lifecycle never
runs a plugin and never starts a remediation.

### Agent binding

```bash
usb agent bind   --agent claude-code    # writes .mcp.json
usb agent bind   --agent cursor         # writes .cursor/mcp.json
usb agent bind   --agent vscode         # writes .vscode/mcp.json
usb agent bind   --agent codex          # writes .codex/config.toml (TOML, trusted projects only)
usb agent bind   --agent gemini         # writes .gemini/settings.json
usb agent bind   --agent opencode       # writes opencode.json (mcp.local, argv in one array)
usb agent bind   --agent claude-code --dry-run --json   # plan only, writes nothing
usb agent verify --agent claude-code    # 12 named checks; exit 0 clean, 1 drift, 2 cannot verify
usb agent remove --agent claude-code    # restores the config byte-for-byte
usb agent list
```

Project scope only. The entry it writes is minimal — `{"command": "usb",
"args": ["mcp"]}`, plus `type: "stdio"` where the agent requires it: no `env`, no
absolute paths, no permission keys. The engine is pinned by version and per-file
SHA-256 in `usb.agents.json`, and `verify` re-reads the written config through the
existing MCP adapter (declared == observed, no S101/S102, no P103). Refusals are
fail-closed: unparsable config, JSONC, same-name conflicts, symlinked config or
config directory, reach-widening entries, unknown agents, missing engine.

Codex is TOML and trust-gated by Codex itself: `bind` appends one
`[mcp_servers.usb]` block without re-serializing the file, and refuses unless the
project's `trust_level` is explicitly `trusted` (`unknown` and `untrusted` both
refuse). USB never writes the user-level Codex config — trust is your decision.
`verify` reports `effective` separately from `ok`, so revoked trust is visible
instead of silent.

Binding grants no execution and no remediation — it only makes the scanner
reachable.

### Marketplace (verification only)

```bash
usb market index  --root index.json --sig index.json.sig --pubkey <hex>
usb market show   --root index.json --sig index.json.sig \
                  --manifest manifest.json --manifest-sig manifest.json.sig --pubkey <hex>
usb market verify --bundle ./bundle --pubkey <hex>
usb market install (--root --sig --manifest --manifest-sig) [--artifacts <dir>] --pubkey <hex>
usb market verify --installed --root index.json --sig index.json.sig --pubkey <hex>
usb market remove --id <id> [--version <v>]
```

Verifies the signed root, then the publisher manifest against the delegation in that
root, or an offline bundle (root + manifests + artifacts) end to end. The authority
key is **always** supplied by the caller (`--pubkey` or `USB_MARKET_PUBKEY`); nothing
can establish its own trust anchor. `index` records the root sequence in
`~/.usb-market/state.json` (override with `USB_MARKET_STATE`) and refuses a sequence
that is not strictly higher, so a compromised catalog cannot roll you back.

`install` has two paths, and neither invents an installer: a plugin is installed by the
existing `usb plugin install` (its output recorded as observed, because the installer
owns the transformation), while an agent-adapter's verified artifacts are placed as-is
and must hash to the manifest. A kind with no secure local install path is refused by
name. Provenance lives in `~/.usb-market/installed.json` and keeps **source** and
**output** hashes separate; `verify --installed` re-hashes the output files, reports
drift (exit 1) and never repairs; `remove` deletes only recorded files and refuses if
you changed one.

No network fetching, no auto-repair, no auto-remove, and `install` never binds: Gate A
stays explicit.

### Update, policy, signed installers

`usb update` stages the latest catalog copy of what you installed and classifies
each change: **SAFE** is applied, **REVIEW** (new capability/tool, worse secscan
verdict, local edits) needs `--yes`, **BLOCKED** by your policy is never applied.
`usb.policy.json` (`usb policy init`) is enforced by `install`, `install --locked`
and `update`; use `--ignore-policy` to skip it.

Every installer the catalog serves is Ed25519-signed and verified before it runs;
a bad signature is always refused. Unsigned installers (self-hosted servers) are
accepted unless you set `USB_REQUIRE_SIGNATURE=1` or `"require_signed_catalog": true`
in the policy. Self-hosters sign with their own key and export
`USB_CATALOG_PUBKEY=<hex>`.

In CI, `secscan` has a ready-made GitHub Action (`PeepSick/usbplus@main`, repo-root
`action.yml`) that uploads SARIF to Code Scanning.

## Python Dependencies

| Command | Python 3 only | Extra pip package |
|---------|---------------|-------------------|
| `usb secscan` | ✅ | None |
| `usb mcprobe` | ✅ | None |
| `usb verify` / `usb lock` / `usb diff` / `usb repair` / `usb hook` | ✅ | None |
| `usb mcp` | ✅ | `mcp` |

For the MCP server:

```bash
python3 -m pip install mcp
# or, from the installed package
python3 -m pip install -r "$(npm root -g)/@peepsick/usb-cli/requirements.txt"
```

On Debian/Ubuntu, Python is an *externally-managed environment* (PEP 668) and
the commands above are refused with `error: externally-managed-environment`.
Use one of:

```bash
python3 -m pip install --break-system-packages mcp   # system-wide
python3 -m venv ~/.usb && ~/.usb/bin/pip install mcp # isolated
```

`usb mcp` checks for the package before starting and prints these commands if
it is missing, instead of surfacing a `ModuleNotFoundError` traceback to the
MCP client.

## How it works

The CLI is a bash script (zero npm dependencies; needs `curl` and `bash`) that talks to the
public [USB catalog](https://usbplus.peepsicklabs.com). Installs record what they
placed in a local registry (`~/.ai-skills/.../installed.json`). No API keys, no telemetry
by default.

Python scripts (`usb-secscan.py`, `usb-mcprobe.py`, `usb-integrity.py`,
`usb-mcp.py`) handle security scanning, runtime observation and integrity
verification. They use only Python 3 stdlib except for `usb-mcp.py` which
requires the `mcp` package.

## License

MIT — part of the USB open-source project.
