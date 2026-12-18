# Changelog

All notable changes to USB — Universal Systems Bridge will be documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Agent Mesh federation 7.4 durability/soak - ENOSPC and torn-write hardening.** Adds test-only atomic-write fault injection, the 18th adversarial durability suite, and makes authority persistence failures reload the last durable ledger so no false grant/cached success is returned. Adds a loopback soak harness with latency/RSS/disk/queue/replica sampling and controlled relay/authority/node/partition/designation-renewal paths. Required 1h/24h soak runs are outstanding; release gate remains BLOCKED.
- **Agent Mesh federation 7.4 coordination metadata inventory/minimization.** Inventories all relay-visible coordination fields, removes action/payload from relay logs and state, adds a 7.3 task-description sentinel check, and documents the residual that the relay process can still read sensitive coordination payload/result in memory until a coordination E2E envelope exists. Release gate remains BLOCKED.
- **Agent Mesh federation 7.4 A - stable-node-id key rotation and authority rotation.** Adds dual-signed operator-authorized rotation records/chains, v2 node key files, relay high-water/`key.rotate` delivery, rotated pairing, chain-aware batches/receipts/coordination/revocation, E2E compatibility, the rotate-node CLI, chain-aware authority designation/checkpoint/response verification, operator-signed authority epoch rotation with fence/token preservation and stale-process fail-closed guard, and the separate replacement-authority recovery path. Remaining multi-host authority restart/partition and mixed-version qualification keeps the release gate BLOCKED.
- **Agent Mesh federation 7.4.6 - release gate.** Adds a local release-gate runner and checklist covering 7.1-7.3 regression scripts, 17 adversarial suites, vector/schema checks, evidence checksum/secret checks, qualification validation and open-blocker reporting. Current verdict BLOCKED: physical multi-machine evidence NOT_RUN, node-key rotation unimplemented, coordination metadata relay-readable, ENOSPC/soak missing; final release still requires separate approval.
- **Agent Mesh federation 7.4.5 - standardization readiness.** Adds the public versioned federation specification package, draft 2020-12 JSON Schemas, deterministic language-independent canonical/signature/batch/coordination/E2E vectors, vector checker, conformance profiles, versioning/backward-compatibility and RFC/change process, and security disclosure procedure. No new SDK/feature expansion.
- **Agent Mesh federation 7.4.4 - real multi-machine qualification preparation.** Adds host/scenario evidence schema, validator and runbook. Only three distinct non-loopback Windows/macOS/Linux hosts with WSS relay, all runtime-observed scenarios and no secret leakage can validate to PASS; same-host loopback, single-host containers and fixtures never pass. The real multi-machine gate is NOT_RUN pending user-provided host access; no paid infrastructure; 17th adversarial suite.
- **Agent Mesh federation 7.4.3 - security audit and corrupt-state hardening.** 7.0-7.4.2 audit covering privilege separation, key lifecycle, replay/rollback, workspace isolation, relay/compromised-node boundaries, metadata, bounded state and chaos/durability. Fixed corrupt-state reset-to-genesis paths (authority ledger/client high-water/replication cursors/outbound/E2E trust/nonce) to fail closed; 16th adversarial suite. Records open blockers (node-key rotation, relay-readable coordination metadata, ENOSPC/soak, physical multi-machine evidence). No final release approval.
- **Agent Mesh federation 7.4.2 - resource enforcement.** Operator-signed enforcement registry, signed grant fence tokens, reference fenced KV adapter for `custom:` resources, real stale-token rejection at mutation, serialized fence-check/mutation (TOCTOU), 15th adversarial suite, and a 76-check federation run. Filesystem/process resources remain advisory; no final release approval.
- **Agent Mesh federation 7.4.1 — authority recovery hardening.** Operator-signed authority checkpoints (sequence + previous-hash chain), safe bootstrap refusal for fresh clients, checkpoint-chain/epoch rollback rejection, a designation latch that resists `authority.json` deletion/corruption, explicit `federation authority clear --confirm` downgrade, and recovery/restore procedures with explicit external-state limitations. Adds a 14th adversarial suite (`federation-checkpoint`) and expands the loopback federation check to 69 checks. No automatic failover, consensus or final-release approval.
- **Agent Mesh federation 7.3 — distributed locks and tasks.** A single operator-designated lock/task authority per workspace owns a durable lease/fence ledger and task state machine; the relay routes signed coordination frames only. Includes take/assign/claim/ack/progress/complete/fail/cancel/handoff/reconcile, operator-scoped destructive actions, revocation fencing, fail-closed authority outages, split-brain/partition handling, reconnect reconciliation, and explicit `enforcement: "advisory"` labelling for every lock. Local WRITE/EXCLUSIVE locks are refused while a valid designation exists so local-only mode cannot bypass the federated namespace. No automatic failover, quorum, global ordering or exactly-once claim. (`@peepsick/usb-mesh` 0.5.0, `@peepsick/usb-mesh-relay` 0.2.0)
- **Evidence and tests.** `scripts/check-federation-7.3.mjs` (61 loopback runtime checks), `federation-coordination` adversarial suite in the 13-suite runner, and `evidence/federation/2026-12-14-7.3/` with checksums.

## [1.3.1] — 2026-12-18

CLI packaging release (`@peepsick/usb-cli` 1.3.1) and first npm publish of `@peepsick/usb-mesh` 0.5.0.

### Added
- **Agent Mesh CLI/MCP packaging.** `@peepsick/usb-cli` now depends on `@peepsick/usb-mesh` 0.5.0, and the CLI locates the mesh runtime in both global/hoisted and nested npm layouts. A clean `npm install -g @peepsick/usb-cli` now provides `usb mesh init|up|bind|mcp` (previously the published CLI tarball had no mesh runtime).
- **Agent Mesh Command Center + Claude Code quickstart** at the top of the README: local daemon/panel commands, `usb mesh bind --agent claude-code --project .`, the `.mcp.json` approval/reload requirement, and the `mesh_*` tool-call requirement.
- Packaging follow-up linked to issue #120.
- **USB Context Bridge ecosystem placement.** Documents ContextAnything as the standalone product behind USB Context Bridge, with responsibility boundaries, a contract-only integration status and public usage commands; adds the product card and official links to the USB+ landing. No ContextAnything runtime code was copied or forked; no automatic USB+ runtime or Agent Mesh adapter is claimed.
- **Version/**release metadata: root project version, README, landing site and release notes aligned to 1.3.1; catalog remains 1.3.0.

## [1.3.0] — 2026-12-08

CLI package release (`@peepsick/usb-cli`). The served catalog stays at 1.2.0.

### Added
- **Repository Scanner.** `usb repo-scan` (alias `usb scan`): a read-only secret scanner with one engine shared by the CLI, `@peepsick/usb-sdk/scanner`, four MCP tools (`usb_repo_scan`, `usb_repo_scan_profiles`, `usb_repo_scan_findings`, `usb_repo_scan_report`) and the plugin. Files are opened `r` only, symlinks are never followed, and the report is `usb-scanner-report/v1`.
- **Agent binding on six surfaces.** `usb agent bind|verify|remove|list` for Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`), VS Code (`.vscode/mcp.json`, `servers` + `type`), Codex (`.codex/config.toml`, TOML, trust-gated), Gemini CLI (`.gemini/settings.json`) and OpenCode (`opencode.json`, local argv). **Bind only**: a bound agent may call the scanner, never execute repository code or authorize a fix.
- **Plugin lifecycle.** `usb plugin install|verify|remove|list`, with a validator-enforced read-only contract (`filesystem: read-only`, `network: false`, `execute: false`, `remediation: false`). Installed is not runnable.
- **Verified Marketplace (stages 0–2).** `usb market index|show|verify|install|remove`: one pinned authority key, a signed root that delegates publisher keys, offline bundle verification, a provenance ledger, drift reported (never repaired) and a rolled-back root refused. Install delegates to the existing writers and never binds.
- **GUARDIAN adapter (stages 1–2).** `usb findings export --format guardian` writes `usb-findings/v1` evidence with stable ids, redacted evidence and `{type, target}` proposals only. USB never applies it; GUARDIAN imports it and binds its own approval to the finding.
- **Read-only Trust tools over MCP.** `usb_verify`, `usb_diff` (two local versions), `usb_sbom`, `usb_findings_export` (document returned inline), `usb_market_show` and `usb_market_verify`. No mutating command is exposed to agents.
- **Installer trust chain.** Signed catalog installers, a signed trust bundle with key ids and rotation windows, and a local high-water mark that refuses a rolled-back trust state.

### Changed
- `README.md` and `packages/cli/README.md` now describe the full 12-tool MCP surface, the six shipped agent surfaces, and the boundary: USB exports evidence, GUARDIAN owns remediation.

## [1.2.0] — 2026-11-14

### Added
- **`usb update [slug...] [--dry-run] [--yes] [--no-lock] [--file LOCK] [--target T]`.** Stages the latest catalog copy of every installed skill in a sandbox and classifies each change with the diff + secscan engines: SAFE (no new capability/tool, verdict not worse) is applied; REVIEW (new observed/declared capability or tool, worse verdict, local edits to be overwritten) needs `--yes` or an interactive confirm; BLOCKED (policy) is never applied. Applied through the supported per-skill installer path, then `usb.lock.json` is re-pinned if present and `verify` re-run. Skills in claude's catalog/router layout are reported, never half-updated (a stale copy would show as drift).
- **`usb.policy.json` + `usb policy init|show`.** A user-owned rulebook (`deny_capabilities`, `block_verdicts`, `deny_undeclared`, per-skill `allow`) enforced by `install`, `install --locked` and `update`: candidates are staged, analyzed by the secscan engine and refused on a violation. Discovery: `--policy FILE`, `$USB_POLICY`, `./usb.policy.json`, `~/.ai-skills/usb.policy.json`; no file means no change; `--ignore-policy` skips it. Unknown keys/categories are hard errors so a typo cannot weaken a policy.

- **Signed catalog installers.** The server signs every generated installer (Ed25519 over the exact body, `X-USB-Signature` header; key via `USB_CATALOG_SIGNING_KEY_FILE`/`USB_CATALOG_SIGNING_KEY`, see `src/lib/catalog-signing.ts`) and every download in `install`, `install --locked`, `diff`, `repair` and `update` goes through one verifying helper. A bad signature is always refused; an unsigned installer is accepted unless `USB_REQUIRE_SIGNATURE=1` or the policy sets `require_signed_catalog`. `update`/`repair` now exit 2 instead of reporting "everything is current" when a catalog copy cannot be fetched or fails verification. Separate key from the engine key.
- **`usb sbom [--format cyclonedx|spdx] [--out FILE] [--no-analysis]`.** CycloneDX 1.5 / SPDX 2.3 JSON of the installed skills from the install manifest (SHA-256, targets) plus secscan verdict and capabilities; reproducible with `SOURCE_DATE_EPOCH`.
- **CI runs the CLI suites on Ubuntu, macOS and Windows** (Git Bash). `.gitattributes` keeps shell scripts LF so a Windows checkout cannot break them; tests use a portable sha256 helper.

### Tests
- Integrity suite grew to 215 assertions: policy validation and enforcement (install, `--locked`, implicit `./usb.policy.json`, allow exceptions, `--ignore-policy`) and update classification, safe-only application, `--yes`, policy-blocked updates, lock re-pin, local-edit warning and the router-layout guard. `render-fixture-install.mjs` gained an overrides file and optional signing; new sections cover signed installers (wrong key, altered body, unsigned, required-signature) and sbom.

## [1.1.0] — 2026-11-13

### Added
- **The Trust Layer gains an integrity half: `usb verify`, `usb lock`, `usb diff`.** secscan answers *what does this skill claim and do*; these answer *is the copy on disk still the one you installed, and what would an update change*. All three are local and never execute what they check.
  - **Install-time manifest.** Every install now writes `usb-manifest.json` (schema 1: pack, source version, and a SHA-256 per installed file) plus an append-only `usb-targets.txt` ledger next to the pack, hashed from the files actually on disk *after* the target layout is written. Sequential and mixed-target installs accumulate correctly; the ledger records which targets own which skills so verify never flags a skill that was never copied to a given runtime. Hashing uses `sha256sum` → `shasum -a 256` → `python3`, and the installer degrades to a clear warning if none is present.
  - **`usb verify [slug] [--all] [--json]`** re-hashes installed files and reports modified / missing / unexpected files per skill (`[OK]`/`[WARN]`/`[ERROR]`) with a summary; exit `0` clean, `1` drift, `2` error. Covers both claude layouts (small per-skill dirs and the catalog router), leosis/hermes flat, cursor and the adapter targets. **Integrity is not safety** — verify proves the bytes are unchanged, not that the content is benign; secscan stays the content gate.
  - **`usb lock` / `usb lock-show` / `usb install --locked`.** `lock` pins installed versions into `usb.lock.json` (from the manifest, or trust-on-first-use when none exists). `install --locked` stages the current catalog into a sandboxed HOME, compares every locked hash, and installs only on a full match — on drift it refuses, installs nothing, and points at `usb diff` / `usb lock`. Subset locks install just the pinned slugs.
  - **`usb diff <slug>` / `usb diff <old> <new> [--patch] [--json]`.** Reuses the secscan engine to name added/removed observed capabilities, declared categories and tools, plus frontmatter and verdict changes — so a version bump is a reviewed decision. Slug mode compares the installed copy against the latest catalog version; two-path mode compares any local files or directories. Exit `0` identical, `1` differences, `2` error.

- **`usb repair [slug] [--dry-run] [--json]`.** Restores drifted skill files byte-for-byte: each drifted skill is staged in a sandbox and restored only when the staged file's hash equals the install-time manifest hash. If the catalog moved on it refuses (that is an update — `usb diff`, `usb install`). Pack/router/unexpected files are reported, never rewritten. `verify --json` issues now carry the owning `target`.
- **`usb hook install|uninstall|status`.** Adds a Claude Code `SessionStart` hook running `usb verify --hook`: silent when intact, one `systemMessage` warning on drift, always exit `0`, local-only (never fetches). Idempotent; preserves other settings/hooks; keeps a one-time `settings.json.usb-bak`.
- **Signed engines for curl installs (`usb engines status|update`).** A single-file `usb` now fetches its python engines on first use from `/engines/` into `~/.ai-skills/engines/` — only after an Ed25519 signature over `engines.json` and a SHA-256 per file verify (pure-stdlib verifier embedded in `usb`; public key embedded, private key kept off the server). The cache is re-verified on every use; tampered or wrongly-signed engines are refused. `scripts/sign-engines.mjs` publishes/signs (`--check` in CI); `USB_SIGNING_PUBKEY` lets self-hosters use their own key. Fixes `verify`/`lock`/`diff`/`secscan`/`mcprobe` being unavailable after a curl install.
- **`usb secscan --sarif FILE`** writes findings as SARIF 2.1.0 (stable `partialFingerprints`, deterministic) for GitHub Code Scanning; stdout and exit codes unchanged. New root `action.yml` composite Action runs the scan, uploads the SARIF and gates on findings.

### Tests
- Integrity suite grew to 136 assertions covering repair, the hook, SARIF and the signed-engine bootstrap (wrong key, post-signing swap, tampered cache, hook never fetches).
- New offline suite `scripts/check-integrity.sh` (69 assertions) exercises the whole installer → manifest → verify/lock/diff chain against sandboxed HOMEs, with no network or database: a node helper (`scripts/render-fixture-install.mjs`) renders fixture installers straight from `src/lib/install-script.ts` and a python stub (`scripts/stub-catalog.py`) serves them as `/api/install`. Covers clean/tampered/missing/unexpected verify, both claude layouts + router tamper, mixed-target accumulation, lock + TOFU, `--locked` full-match/subset/drift-refusal, and diff capability/frontmatter/verdict changes. Wired into the CI `cli` job.

## [1.0.8] — 2026-11-02

### Fixed
- **`usb mcp` now refuses cleanly when the installed `mcp` SDK cannot run it.** A bare `pip install mcp` lands on the SDK's 2.x line, where the low-level `Server` the stdio server is built on no longer exists — users got a raw `AttributeError: 'Server' object has no attribute 'list_tools'`. The CLI now checks the Server API before launching, and `usb-mcp.py` prints the same exact advice when imported directly. Both dependency-guard install hints are pinned (`"mcp>=1.26.0,<2.0.0"`, matching `packages/cli/requirements.txt`) instead of an unpinned `pip install mcp` that would re-create the breakage. The served CLI copies (`public/usb`, `bin/usb`) were resynced to the source.

### Changed
- **docker-compose.yml host ports are overridable.** Postgres (`5433`) and web (`3000`) were hardcoded, colliding with common local dev databases; override with `USB_PG_HOST_PORT` / `USB_WEB_PORT`.
- **`src/middleware.ts` → `src/proxy.ts`** to follow Next 16's renamed file convention (the old name emitted a deprecation warning on every build); exported function renamed accordingly, `config.matcher` unchanged.
- npm: `@peepsick/usb-cli` 1.0.8; `@peepsick/usb-sdk` stays at 1.0.5 (nothing in it changed this release)

### Docs
- Added `.env.example` and a README note that host-run `npm run dev` / `npm run build` need a reachable `DATABASE_URL` (the README "Local development" section), plus port-override hints for the compose stack.

### Tests
- `cli_matrix.sh` H1 now steps the stdio MCP dialog like a real client — initialize reply, `notifications/initialized`, then tools/list reply, paced — instead of firing a raw 3-line JSON-RPC burst that could drop the reply depending on the python/SDK combination running the matrix.
- `check-installer-prompt.py` detaches the non-interactive case with `setsid`: in a terminal-backed harness the installer reads `/dev/tty` by design before falling back, which the test miscounted as a hang (CI, with no controlling tty, passed).
- `check-links.py` now probes every internal reference the landing actually carries — tag anchors, asset tags, and the internal API path literals the page bundle calls (`/api/health`, `/api/skills`, ...) — and fails when it finds nothing at all (bot-blocked fetch) instead of silently passing on zero links; fetching switched to curl for identical behavior on Linux CI, WSL and Windows.
- Footer keeps the plain `<img>` with an explicit `@next/next/no-img-element` disable — the repo lints with zero warnings.

## [1.0.7] — 2026-10-21

### Fixed
- **`usb install <unknown-slug>` died on a raw `cp: cannot stat '.../skills/*.md'`.** The server answers an unknown slug with a valid installer for zero skills; the CLI now spots the empty installer before running it and says `no skill matches '<slug>' — try: usb search <keyword>` (exit 1)
- **`usb install --target=<typo>` silently installed into `generic`.** The server maps unknown targets to `generic` and reports success, so `--target=cluade` looked fine. The CLI now rejects unknown targets with the valid list (exit 2). Skill names are also checked against the catalog slug charset before they reach the URL
- **`usb install --dry-run` ignored a failed download** and exited 0 with nothing printed; it now reports the failure and exits 1
- **Next app's fallback page (`src/app/page.tsx`) showed `curl …/usb | bash`** — `/usb` serves the CLI itself, so piping it to bash opened the interactive menu on a stdin that was already the script. It now shows `…/api/install?target=auto | bash`, matching the README; its "100% offline engine" tile (install needs the network) became "65 engineering domains". Note: nginx serves `/` from the static landing in `/var/www/usbplus-land`, whose content was already consistent; it got the 1.0.7 version strings and the missing `usb uninstall` row
- `/api/mcp` reported `serverInfo.version` `1.0.0` regardless of release; it now follows `DEFAULT_PACK.version`

### Docs
- `packages/cli/README.md`: `usb mcprobe` examples used `stdio:` / `https://` target syntax the command does not accept (targets are config paths or scan roots); "~6 KB" and "no local state" were wrong (the script is ~40 KB and installs write a registry)
- `README.md`: "the529-skill" typo; "Sixteen targets" now says fifteen runtimes plus `auto`

### Changed
- npm: `@peepsick/usb-cli` 1.0.7; `@peepsick/usb-sdk` stays at 1.0.5

## [1.0.6] — 2026-10-19

### Added
- **The interactive menu can uninstall** — `usb` with no arguments now offers `Uninstall an installed skill` (entry 8): when more than one runtime has skills on disk the menu asks which one, then lists what is actually installed for it, then asks for a yes/no confirmation. The removal itself is delegated to `cmd_uninstall`, so every 1.0.5 guardrail holds on the menu path with no exceptions — the slug charset check, candidate paths taken only from the target's own layout, and the frontmatter declaring the slug before anything is deleted. The listing mirrors the same per-target paths uninstall deletes from (claude both layouts, leosis/hermes flat, the ollama family, the portable pack), the Claude router is never offered — it is infrastructure, not a skill — and pack-level single-file targets stay unlisted rather than being advertised as removable. Cancel, empty input and an empty machine all leave cleanly (`set -e` would otherwise kill the whole menu on a picker's non-zero return); the picker's prompts go to stderr so they survive the `$( )` capture — the shipped catalog pickers print to stdout and are silently swallowed there, which is why their UI never reached the screen. Locked by the new K section of `scripts/check-uninstall.sh` (13 offline assertions, catalog reachable via a `file://` stub so the suite still runs without network)

### Changed
- npm: `@peepsick/usb-cli` 1.0.6; `@peepsick/usb-sdk` stays at 1.0.5 (nothing in it changed this release)

## [1.0.5] — 2026-10-19

### Added
- **`usb uninstall <slug>`** — the reverse of `usb install`. Fully local (no network, no catalog): it removes one skill from a runtime target, covering claude's both layouts (the ≤10 `/<slug>/SKILL.md` directories and the catalog's `usb/skills/` reference files, re-indexing the router's slug list so no entry points at a deleted file), leosis/hermes flat installs, the ollama/lm-studio/vllm adapter directories, and the portable pack itself for generic. Because it is the first command in the CLI that deletes files, three rules hold before any `rm`: the slug must be catalog-shaped (`[a-z0-9-]`, 1–64 chars, no leading dash) before it can reach a path; candidate paths come only from the target's own layout (mirroring `src/lib/install-script.ts`); and a file is removed only when its frontmatter declares exactly that slug — a hand-written note sitting at the same path is reported and kept, since a wrong deletion is unrecoverable and a missed one is a follow-up command. Targets installed as a single file (cursor's router `.mdc`, the openai/langchain/... adapter JSONs) refuse with the exact path instead of no-op'ing, and `auto` refuses to guess between multiple runtimes (destructive + ambiguous = stop and ask). `--dry-run` lists actions without deleting; exit codes follow the product contract (0 removed / 1 nothing found or kept / 2 usage or safety stop), locked by `scripts/check-uninstall.sh` — an offline suite of 40+ assertions against a sandboxed HOME
- `usb install --target claude` accepts the **space form** of the flag. Before, `--target` fell into the unknown-flag branch and the value became `slug=claude`, so the command installed a skill nobody asked for while the requested runtime was silently ignored — `cmd_install` now parses with a while/shift loop that can consume the next token, exactly like `secscan --write-baseline FILE`

### Fixed
- **The served CLI (`https://usbplus.peepsicklabs.com/usb`) shipped a four-days-old build.** `public/usb` and `bin/usb` are byte-for-byte copies of `packages/cli/bin/usb.sh` maintained by hand, so the `usb mcp` dependency guard from 1.0.4 reached npm users only while the `curl | sh` one-liner — the README's "no review step" path — kept serving the traceback version. `scripts/sync-cli.mjs` rebuilds both copies in `prebuild` (so every local build, CI build and deploy regenerates them) and `--check` mode fails CI with the exact remediation when the committed copies drift. Pinned to LF alongside the npm launcher by `.gitattributes`
- **`/api/skills` silently ignored unknown query parameters**: `?q=postgres` answered 200 with all 529 skills, so a client believed it had searched. Unknown parameter names now return 400 naming them and listing the accepted set (`target`, `slug`, `domain`, `category`, `preset`, `core`, `exclude`)
- `tests/release/http_matrix.py` and `tests/release/cli_matrix.sh` hardcoded the release version in their assertions, so every release made them fail against the very server they exist to validate — both now read the `VERSION` file

### Changed
- npm: `@peepsick/usb-cli` and `@peepsick/usb-sdk` bump to 1.0.5 together with the site. The SDK's exported `version` constant had been `1.0.1` while the package declared `1.0.3` — a consumer checking it saw a version that never existed; both now report `1.0.5`
- `.gitattributes` pins LF for `packages/cli/bin/usb.sh` and its two served copies, closing the class of bug where a CRLF shebang breaks execution on macOS

## [1.0.4] — 2026-10-19

### Fixed
- **`usb mcp` surfaced a raw traceback instead of a missing-dependency message.** The stdio server is the only command needing a pip package, and nothing checked for it: a buyer who installed the npm CLI got `ModuleNotFoundError: No module named 'mcp'` dumped on the MCP client's stderr, which reads like a crashed server. The documented `pip install mcp` also fails on stock Debian/Ubuntu, where Python is externally managed (PEP 668). `usb mcp` now checks for the package up front and prints the exact install commands (including the `--break-system-packages` and virtualenv forms); the npm README documents all three. Verified: missing package → exit 2 with guidance and no traceback; installed → the server answers `initialize`, and `scripts/check-mcp.py` passes in full
- **Fresh self-host could not serve a single install.** `docker compose up -d` never created the database schema: nothing ran a migration, so `/api/health` and `/api/version` (which don't touch Postgres) returned 200 while every `/api/install` failed with `relation "skill_packs" does not exist` and the 500 stub *Installer could not be generated* — the site looked healthy and was unusable. Compose now runs a one-shot `migrate` service (waits for Postgres, runs `drizzle-kit push`) that `app` depends on, `drizzle.config.json` became `drizzle.config.ts` so it reads `DATABASE_URL`, and `npm run db:push` was added. Verified on a fresh clone of the pushed commit: `/api/install` returns a 6.01 MB installer, `install-sha256` matches byte-for-byte, and the catalog seeds 529 skills
- **Windows launcher picked the WSL bash stub and every command failed.** `bin/usb` searched PATH for `bash.exe` first; on most Windows boxes the first hit is `C:\Windows\System32\bash.exe` (WSL) or the Microsoft Store stub. WSL forwards the script path to the Linux side, which eats the backslashes — `C:\Users\...\usb.sh` arrived as `C:Users...\usb.sh` and bash died with `No such file or directory` before any command ran. The launcher now prefers **Git for Windows' MSYS bash** (the only bash that understands `C:\...` script paths natively), falls back to any non-stub `bash.exe` on PATH (Cygwin, MSYS2), and — when only WSL is present — exits with install instructions instead of a cryptic path error
- **Installed skills failed their own Trust Layer scan.** The installer wrote the human-readable title (`A/B Testing Framework: Audit`) into the frontmatter `name:` field. Both Claude Code and `usb secscan` (rule **S004**) require `name` to match `^[a-z0-9][a-z0-9_-]{0,63}$`, so `usb secscan ~/.claude/skills` right after `usb install` reported **529 MEDIUM structural findings** and exit 1 over the project's own catalog. The installer now writes the **slug** into `name:`; the display title stays as the H1. Verified:529/529 skills now come back `matches-declaration`, exit 0
- **`npm install -g` broke on macOS.** `bin/usb` was committed with CRLF line endings, so the published tarball shipped a `#!/usr/bin/env node\r` shebang. npm executes the bin entry directly on macOS/Linux, where `/usr/bin/env` receives `node^M` and fails with `No such file or directory`. Linux ≥ 5.1 hides the bug by stripping the trailing CR (which is why it worked on Linux), macOS does not. `bin/usb` is now LF, and a scoped `.gitattributes` rule keeps it that way

## [1.0.3] — 2026-10-16

### Added
- `scripts/check-mcprobe.py` case **D2 — cwd contract**: a stdio server declared with relative args must probe end-to-end with its cwd equal to the config directory; the stub asserts its cwd against a config-declared env var, so the contract is locked exactly

### Fixed
- `mcprobe` stdio servers now spawn with **cwd = the config file's directory** (as `docs/mcprobe.md` documents: `spawn(command, args, env) # cwd: config dir`). Before, the child searched *mcprobe's* cwd for its own relative args and died on the handshake
- `usb secscan --write-baseline FILE` now consumes the file in the space form exactly like the engine's optional-value argument; previously the file name was silently treated as a scan root and the baseline landed elsewhere
- `/api/skills` reconciles the seeded `skill_packs` row with the shipped catalog version: a deployment seeded at an older release now serves the current pack version on first use (before, the row kept its seed-time version forever — version checks and install scripts reported a stale pack version)

### Changed
- README: the Quickstart carries the v1 surface — `usb secscan` / `usb mcprobe` one-liners plus a real streaming `secscan` demo (replacing the v0.x runtime-picker gif); contact addresses moved to `info@peepsicklabs.com`

## [1.0.2] — 2026-10-15

### Added
- `usb install <domain>` now works as documented: a bare domain sent as `slug=` falls back to a domain-wide install (all 8 workflows) across `/api/install`, `/api/install-sha256`, `/api/skills` and the MCP catalog — hash verification included
- `usb secscan --emit-contracts <file>` forwarded from the CLI wrapper (contract artifacts without invoking the engine directly)
- README: dedicated **mcprobe** documentation — consent model, transports, redaction, report contract and exit codes

### Changed
- README restructured for the release: contents navigation, secscan's deep-dive collapsed into an expandable section, preset counts corrected (73 skills each), portable-target count corrected (11 + `auto`), `usb version` behavior documented
- Preset labels state the exact count (`Web Dev Pack (73 skills)`) instead of rough estimates
- `curl -fsSL https://usbplus.peepsicklabs.com/usb` now serves the same CLI as the npm package — Trust Layer commands included; a missing engine file points to `npm install -g @peepsick/usb-cli` instead of failing opaquely
- Engine-missing errors for `mcprobe`/`mcp` name the missing file and the install path

### Fixed
- Bare `?core=true` now returns only the 9 core skills, as the API always documented (it previously returned the full pack; combined with another selection filter it still adds the core skills to that selection)
- `.github/workflows/ci.yml`: removed an invalid second workflow document appended to the file (Actions rejected the whole workflow); added `scripts/check-mcp.py` (stdio MCP conformance) to CI
- `CONTRIBUTING.md` duplicate section removed
- Removed stray artifacts that never belonged to the published tree (unrelated-project `docs/` stubs, placeholder `tests/` that broke `typecheck`, a corrupted README duplicate, a stale `usbv2.zip`)

## [1.0.1] — 2026-08-31

### Fixed
- SDK `@peepsick/usb-sdk` version aligned with CLI `@peepsick/usb-cli` (both 1.0.1)
- README and landing page inconsistencies
- `usb list` command broken output

## [1.0.0] — 2026-08-28

### Added
- **Trust Layer** — USB discovers AI capabilities inside repositories and verifies whether their observed behavior matches their declared contract
- **secscan** — Skill Contract Verifier: deterministic verdicts per skill (matches-declaration, purpose-mismatch, excessive-authority, unverifiable)
- **mcprobe** — MCP runtime observation: stdio + HTTP/SSE transport probing, consent-enforced, report-only v1
- **MCP server** — `usb_scan` + `usb_mcprobe` tools over stdio transport, 26/26 conformance tests
- **Scan baselines** — `--baseline` flag so CI gates only on new findings
- **Contract artifacts** — `--emit-contracts` with conformance suite proving re-derivation
- **MCP adapter** — config-layer contract verification for `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`
- **User-scope MCP configs** — `--system` flag reads `~/.claude.json`, `~/.cursor/mcp.json`, etc.
- **Declared tool lists** — depth stage 2 reads entry `tools` + Cursor `mcpAllowlist`
- **Claude Code permissions** — settings-layer rules as authority scope
- **Excessive authority analysis** — P103 advisory for MCP authority scope
- **Stage 3 idiom parser** — tool registrations as CapabilityEvidence from Python/TypeScript source
- **Agent/command adapter** — declared tool surface from frontmatter
- **E2E reference corpus** — acme-agent 18 units with normalized goldens
- **529 skills** — 9 hand-written core skills + 65 domains × 8 workflows
- **16 provider targets** — claude, cursor, leosis, hermes, openai, anthropic, langchain, mcp, openrouter, groq, mistral, ollama, lm-studio, vllm, auto, generic
- **Filter system** — slug, domain, category, preset, core, exclude query params
- **6 presets** — core-only, web-dev, backend, infra, security, data
- **Community packages** — `@peepsick/usb-community-oauth-agent`
- **Playground** — `/playground/[slug]` for interactive skill preview
- **Installations API** — opt-in installation logging (`USB_LOG_INSTALLATIONS=on`)
- **CI workflow** — readme-check.yml with 9 verification scripts + conformance runners

### Changed
- Legacy SSE transport explicitly unsupported (spec deprecated, real servers return 405)
- `auth_required` vs `bot_blocked` distinction locked (403 with WWW-Authenticate = auth_required)

### Fixed
- `DISCOVERY_SKIP_DIRS` unified — dependency/build dirs never walked
- mcprobe UA hotfix for remote servers
- mcprobe remote auth detection calibrated

## [0.4.7] — 2026-08-20

### Fixed
- README/landing page inconsistencies
- `usb list` broken output

## [0.4.6] — 2026-08-18

### Fixed
- Interactive picker hanging on Windows (CRLF stripped from select/read input)
- CLI failing on Windows when bash isn't on PATH
- Installer prompt spinning forever instead of waiting for input

### Changed
- README restructured: landing page flow, not documentation

## [0.4.2] — 2026-08-15

### Added
- Initial public release
- Skill catalog with domain × workflow matrix
- CLI installer with runtime auto-detection
- SHA256 verification for install scripts
