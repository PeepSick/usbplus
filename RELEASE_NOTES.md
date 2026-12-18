# Release Notes — USB v1.3.1

**Release date:** 2026-12-19

## What's new in v1.3.1

**Agent Mesh from a clean npm install, plus the USB Context Bridge ecosystem boundary.**

- **Agent Mesh package availability.** `@peepsick/usb-cli` 1.3.1 now depends on `@peepsick/usb-mesh` 0.5.0. `usb mesh init|up|bind|mcp` is packaged and resolves the mesh runtime in global and nested npm layouts; previously the published CLI tarball had no mesh runtime.
- **Agent Mesh quickstart.** The README documents the local Command Center, Claude Code MCP binding, the MCP approval/reload step and the `mesh_*` tool requirement.
- **USB Context Bridge — powered by ContextAnything.** Adds the ecosystem component description, responsibility boundaries, contract-only integration status, common usage commands and public links to the independent [ContextAnything](https://contextanything.com) product, repository and npm package. No ContextAnything code was copied or forked and no USB+ runtime adapter is claimed.
- **Landing site.** Adds the ContextAnything / USB Context Bridge product card and official website/repository links.
- **npm:** `@peepsick/usb-cli` 1.3.1; `@peepsick/usb-mesh` 0.5.0; catalog remains 1.3.0.
- **Federation posture:** Phase 7 is closed; federation remains experimental and off by default. This release does not claim a final federation release or tag.

Full release: <https://github.com/PeepSick/usbplus/releases/tag/v1.3.1>

# Release Notes — USB v1.3.0

**Release date:** 2026-12-08

## What's new in v1.3.0

**From a skill installer to the security, trust and interoperability layer.**

- **Repository Scanner.** `usb repo-scan` (alias `usb scan`): one read-only engine shared by the CLI, `@peepsick/usb-sdk/scanner`, four MCP tools and the plugin. Files are opened `r` only, symlinks are never followed, report schema `usb-scanner-report/v1`, exit 0/1/2.
- **Six agent bindings.** `usb agent bind|verify|remove|list` for Claude Code, Cursor, VS Code, Codex (TOML, trust-gated), Gemini CLI and OpenCode. **Bind only** — no execution, authorization or remediation.
- **Verified Marketplace (stages 0–2).** `usb market index|show|verify|install|remove`: pinned authority key, publisher delegation, offline bundles, provenance, drift reported (never repaired), rolled-back root refused.
- **GUARDIAN adapter (stages 1–2).** `usb findings export --format guardian` writes `usb-findings/v1` evidence; USB never applies it, GUARDIAN imports it and binds its own approval to the finding.
- **Read-only Trust tools over MCP.** `usb_verify`, `usb_diff`, `usb_sbom`, `usb_findings_export`, `usb_market_show`, `usb_market_verify` — twelve MCP tools total, none of them mutating.
- **Plugin lifecycle.** `usb plugin install|verify|remove|list` with an enforced read-only contract; installed is not runnable.
- **Installer trust chain.** Signed installers, a signed trust bundle with key ids and rotation windows, and a local high-water mark that refuses a rolled-back trust state.
- npm: `@peepsick/usb-cli` 1.3.0 (`@peepsick/usb-sdk` unchanged at 1.0.5); catalog 1.3.0 with the same 529 skills.

Full release: <https://github.com/PeepSick/usbplus/releases/tag/v1.3.0>

## What's new in v1.2.0

**Reviewed updates, your own rules, and a trustworthy delivery path.**

- **`usb update`.** Stages the latest catalog copy of every installed skill in a sandbox and classifies each change with the diff + secscan engines: **SAFE** (no new capability or tool) is applied; **REVIEW** (new capability/tool, worse verdict, local edits to overwrite) needs `--yes`; **BLOCKED** (policy) is never applied. Re-pins `usb.lock.json` and re-verifies afterwards. Claude's catalog/router layout is reported, never half-updated.
- **`usb.policy.json` + `usb policy init|show`.** A rulebook you own (`deny_capabilities`, `block_verdicts`, `deny_undeclared`, per-skill `allow`, `require_signed_catalog`) enforced by `install`, `install --locked` and `update`. Unknown keys are errors, so a typo cannot weaken it.
- **Signed catalog installers.** The server signs every generated installer (Ed25519, `X-USB-Signature`); every download in `install`, `--locked`, `diff`, `repair` and `update` is verified. A bad signature is always refused; unsigned installers (self-hosted) still work unless you require signatures. `update`/`repair` now fail with exit 2 instead of reporting "everything is current" when the catalog cannot be trusted.
- **`usb sbom`.** CycloneDX 1.5 (default) or SPDX 2.3 of the installed skills: SHA-256, targets, secscan verdict and capabilities. Reproducible with `SOURCE_DATE_EPOCH`.
- **CI on Ubuntu, macOS and Windows.** The CLI suite (215 assertions) now runs on all three; shell scripts are forced to LF.
- npm: `@peepsick/usb-cli` 1.2.0 (`@peepsick/usb-sdk` unchanged at 1.0.5)

## What's new in v1.1.0

**The Trust Layer gets an integrity half.** secscan answers *what does this skill claim and do*; the new commands answer *is the copy on disk still the one you installed, and what would an update change*. All local, none execute what they check.

- **`usb verify` / `usb lock` / `usb install --locked` / `usb diff`.** Every install writes a SHA-256 manifest; verify reports modified / missing / unexpected files (exit 0/1/2); lock pins versions and `install --locked` refuses and installs nothing on drift; diff names added/removed capabilities between two skill versions.
- **`usb repair`.** Restores drifted skill files byte-for-byte, only when the catalog still serves exactly what you installed; otherwise it refuses (that is an update).
- **`usb hook install`.** A Claude Code SessionStart hook that stays silent unless installed skills drifted. Local-only, never blocks a session.
- **Signed engines for curl installs.** A single-file `usb` fetches its python engines on first use, only after an Ed25519 signature and per-file SHA-256 check out (`usb engines status|update`). Fixes verify/lock/diff/secscan/mcprobe being unavailable after a curl install.
- **`usb secscan --sarif FILE`** and a root `action.yml` for GitHub Code Scanning.
- Tests: new offline suite `scripts/check-integrity.sh` (136 assertions), wired into CI together with `node scripts/sign-engines.mjs --check`.
- npm: `@peepsick/usb-cli` 1.1.0 (`@peepsick/usb-sdk` unchanged at 1.0.5)

## What's new in v1.0.8

- **`usb mcp` survives the `mcp` SDK's 2.x line.** A bare `pip install mcp` lands on SDK 2.x, where the low-level `Server` the stdio server is built on no longer exists — users saw a raw `AttributeError: 'Server' object has no attribute 'list_tools'`. The CLI now checks the Server API before launching and `usb-mcp.py` prints the same exact advice when imported directly; every guard hint installs the pinned range (`"mcp>=1.26.0,<2.0.0"`) instead of creating the breakage it was fixing.
- **Self-host: compose host ports are overridable.** Postgres (`5433`) and web (`3000`) were hardcoded and collide with common local dev databases; set `USB_PG_HOST_PORT` / `USB_WEB_PORT`. A `.env.example` documents the `DATABASE_URL` that host-run `npm run dev` / `npm run build` need.
- npm: `@peepsick/usb-cli` 1.0.8 (`@peepsick/usb-sdk` unchanged at 1.0.5)

## What's new in v1.0.7

- **Clearer install failures.** `usb install <unknown-slug>` now says no skill matches and points at `usb search` instead of a raw `cp` error; `--target=<typo>` is rejected with the list of valid targets instead of silently installing into `generic`.
- **Landing page fixed**: the curl one-liner now points at the installer (`/api/install?target=auto`), and the "offline engine" tile was replaced with the domain count.
- **Docs**: `usb mcprobe` examples in the CLI README now use the syntax the command accepts. `/api/mcp` reports the real release version.
- npm: `@peepsick/usb-cli` 1.0.7 (`@peepsick/usb-sdk` unchanged at 1.0.5)

## What's new in v1.0.6

- **The interactive menu can uninstall.** `usb` with no arguments now offers `Uninstall an installed skill` (entry 8): pick the runtime when more than one has skills on disk, pick the skill from what is actually installed, confirm — and the removal runs through `cmd_uninstall` itself, so every 1.0.5 guardrail (catalog-shaped slug, layout-only candidate paths, frontmatter must declare the slug) applies to the menu path unchanged. The Claude router is never offered as a skill, pack-level single-file targets are not advertised as removable, and cancel or an empty machine leave cleanly. Locked by the new K section of `scripts/check-uninstall.sh` (13 offline assertions)
- npm: `@peepsick/usb-cli` 1.0.6 (`@peepsick/usb-sdk` unchanged at 1.0.5)

## What's new in v1.0.5

- **`usb uninstall <slug>`** — the reverse of `usb install`, and the first command in the CLI that deletes files, so it is built around three safety rules: the slug must be catalog-shaped before it can touch a path, only paths the target's own layout would have written are considered, and a file is removed only when its frontmatter declares exactly that slug. Fully local (no network), supports `--dry-run`, covers claude's both layouts (with a re-index of the router's slug list), leosis/hermes flat installs, the ollama-family adapter dirs and the portable pack; single-file targets (cursor, adapter JSONs) refuse with the exact path instead of doing nothing, and `auto` refuses to guess between multiple runtimes
- **`usb install --target claude` (space form) works.** Previously `--target` hit *Unknown flag* and the value was swallowed as `slug=claude`, so the command installed a skill nobody asked for while the requested runtime was ignored
- **The served CLI was four days stale.** `public/usb` — what `curl https://usbplus.peepsicklabs.com/usb` serves — is a hand-made copy of `packages/cli/bin/usb.sh`, so the `usb mcp` dependency guard existed for npm users only. Copies are now rebuilt on every `npm run build` by `scripts/sync-cli.mjs`, and CI fails if they drift
- **`/api/skills` rejects unknown query parameters** with a 400 naming them instead of silently returning all 529 skills (`?q=` used to "work" by doing nothing)
- npm: `@peepsick/usb-cli` and `@peepsick/usb-sdk` ship together at 1.0.5 — including the SDK's exported `version` constant, which had been `1.0.1` while the package said `1.0.3`

## What's new in v1.0.4

**Release date:** 2026-10-19

Patch release focused on the first-run experience — five defects that each stopped a buyer at a different step, all now covered by regression checks.

- **`npm install -g` failed on Windows.** The Node launcher picked the first `bash.exe` on PATH, which is the WSL stub (`C:\Windows\System32\bash.exe`) on most machines; WSL eats the script path's backslashes and every command died with `No such file or directory`. It now prefers Git for Windows' MSYS bash, skips WSL/Store stubs, and prints install instructions when only WSL exists
- **`npm install -g` failed on macOS.** `bin/usb` was committed with CRLF line endings, so the published tarball shipped a `#!/usr/bin/env node\r` shebang. Linux ≥ 5.1 hides this by stripping the trailing CR; macOS does not. `bin/usb` is LF now, pinned by a scoped `.gitattributes` rule
- **Installed skills failed their own Trust Layer scan.** The installer wrote the display title into the frontmatter `name:` field, but Claude Code and `usb secscan` (rule S004) both require slug format — so `usb secscan` right after `usb install` reported 529 MEDIUM findings over our own catalog. `name:` now carries the slug; the title stays as the H1. Verified 529/529 `matches-declaration`, exit 0
- **Fresh self-host could not serve a single install.** `docker compose up -d` never created the database schema, so `/api/health` and `/api/version` looked healthy while every `/api/install` returned 500. Compose now runs a one-shot `migrate` service, and `drizzle.config.ts` reads `DATABASE_URL`
- **`usb mcp` dumped a raw `ModuleNotFoundError`** instead of saying the `mcp` pip package is missing. The CLI now checks before starting and prints the install commands, including the PEP 668 form Debian/Ubuntu require

## What's new in v1.0.3

**Release date:** 2026-10-16

- **mcprobe cwd contract** — stdio MCP servers now spawn in the config file's directory (as `docs/mcprobe.md` documents), so a server declared with relative args resolves its own scripts; locked by a new end-to-end regression
- `usb secscan --write-baseline FILE` accepts the space form of the flag
- Bare `?core=true` returns exactly the 9 core skills the API documents
- `/api/skills` reconciles the seeded pack row with the shipped catalog version, so live deployments serve the current pack version
- README: the Quickstart now carries the v1 surface — Trust Layer one-liners and a real `secscan` demo

## What is USB?

USB (Universal Systems Bridge) is a plug-and-play skill system for AI agents. Write a skill once, install it into any of 16 agent runtimes — Claude Code, Cursor, Ollama, and more — then verify what those capabilities actually do with the Trust Layer (`secscan`, `mcprobe`).

## Highlights

### Trust Layer (new in v1.0.0)

USB discovers AI capabilities inside repositories and verifies whether their observed behavior matches their declared contract. This includes:

- **Skill contracts** — S/P/A verification with file:line evidence and deterministic verdicts
- **MCP contracts** — config-layer evidence for MCP servers (transport, command line, environment)
- **Scan baselines** — CI gates only on new findings when scanning third-party collections
- **Runtime observation** — mcprobe for stdio + HTTP/SSE transport probing

### 529 Skills

9 hand-written core skills + 65 engineering domains × 8 workflows (Audit, Plan, Build, Script, Diagnose, Harden, Explain, Tune).

### 16 Provider Targets

| Tier | Targets |
|------|---------|
| Native install | claude, cursor, leosis, hermes |
| Portable bundle | openai, anthropic, langchain, mcp, openrouter, groq, mistral, ollama, lm-studio, vllm, generic |
| Auto-detect | auto |

### Filter System

Install exactly what you need. The CLI positional argument selects a **preset
name** (`web-dev`, `backend`, `infra`, `security`, `data`, `core-only`), a
**domain** (`react-state` — all 8 workflows), or an **exact skill slug**; the
interactive menu (`usb`) and the HTTP API / SDK expose the full filter
vocabulary (`slug`, `domain`, `category`, `preset`, `core`, `exclude`) and let
you combine it freely:

```bash
usb install web-dev                  # curated preset (its domains + the 9 core skills)
usb install react-state              # one domain — all 8 of its workflows
usb install intent-router            # a single skill by exact slug
usb install --dry-run web-dev        # preview the script without executing it
usb install --target=claude web-dev  # force a specific runtime

# Full filter vocabulary via the API / SDK — combine freely:
#   ?preset=web-dev&core=true     ?domain=react-state
#   ?category=Audit,Security      ?exclude=python-*,node-*
```

## Upgrade from v0.4.x

```bash
npm install -g @peepsick/usb-cli@latest
usb install --target=<your-runtime>
```

## Packages

| Package | Version | Where |
|---------|---------|-------|
| `@peepsick/usb-cli` | 1.2.0 | [npm](https://www.npmjs.com/package/@peepsick/usb-cli) |
| `@peepsick/usb-sdk` | 1.0.5 | [npm](https://www.npmjs.com/package/@peepsick/usb-sdk) |
| Community agents (`packages/community/*`) | source | this repo — publish to npm yourself |

The community packages (`@peepsick/usb-community-*`, e.g. the OAuth agent under
`packages/community/oauth-agent`) are **source-only**: they ship in this
repository and are published to npm per-package by their own maintainers, not as
part of the CLI release train.

## Links

- Website: [usbplus.peepsicklabs.com](https://usbplus.peepsicklabs.com)
- GitHub: [github.com/PeepSick/usbplus](https://github.com/PeepSick/usbplus)
- npm: [@peepsick/usb-cli](https://www.npmjs.com/package/@peepsick/usb-cli)
