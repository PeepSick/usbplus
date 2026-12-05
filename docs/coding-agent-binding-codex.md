# Codex TOML binding — design

Status: design record for the fourth adapter. **No code in this change.** The
implementation is a separate PR behind its own approval gate, and nothing here
authorizes execution or remediation.

Gate A only, exactly as the three shipped adapters: discover, register, verify.
A finished binding means Codex can *call* the scanner — never that it may act.

## Decisions (accepted)

| Question | Accepted | Why |
|---|---|---|
| Trust `unknown` | **refuse**, fail-closed | an unknown value has no defined meaning; treating it as inert-but-fine would hide a misread config, and the user's config is never modified |
| Reader locator | **`#mcp_servers/<name>`** | the Codex key's own snake_case form; one canonical locator per surface, no CamelCase alias |
| Python floor | **3.11+**, refuse below with an exact message | `tomllib` is the stdlib parser from 3.11; no auto-install, no silent fallback, no lenient hand-rolled parser |

Consequences already reflected above: only an explicitly `trusted` project is
bindable, `verify` fails closed on `unknown` and `untrusted`, and the reader's unit
identity uses the snake_case locator (with `usb agent` unaffected, since it selects by
config path and name).

Frozen acceptance input: [`contracts/fixtures/codex-toml/`](../../contracts/fixtures/codex-toml/EXPECTED.md).
Predecessor design and shared rules: [`docs/coding-agent-binding.md`](coding-agent-binding.md).

## Why Codex is a design problem, not a port

Three things make this different from Claude Code, Cursor and VS Code:

1. **TOML, not JSON.** A JSON writer can re-serialize a document and lose nothing
   that matters to us (and even there we restore bytes on remove). A TOML writer
   that parses and re-serializes destroys comments, ordering, quoting style and
   spacing — the user's own concern, and the reason this design is text-surgical.
2. **Project config is trust-gated.** Codex loads `.codex/config.toml` **only in
   trusted projects**. Trust lives in the *user-level* config. A binding written into
   an untrusted project is inert.
3. **The scanner cannot read TOML yet.** Every shipped adapter's `verify` relies on
   one invariant: the scanner reads back what we wrote. That reader does not exist
   for TOML, so Codex needs a prerequisite stage.

## Facts (as of 2026-12-05)

Confirmed across current Codex documentation and integrations; the implementation PR
must re-confirm against the current docs — the corpus below is frozen, these facts
are not.

| Fact | Detail |
|---|---|
| User scope | `$CODEX_HOME/config.toml`, default `~/.codex/config.toml` |
| Project scope | `.codex/config.toml` in the project root, **loaded only in trusted projects** |
| Server table | `[mcp_servers.<name>]` |
| stdio shape | `command`, `args`, optionally `env` |
| HTTP shape | `url` — a server is stdio **or** HTTP, never both |
| Optional keys | `enabled`, `enabled_tools`, `disabled_tools`, `startup_timeout_sec` (10s), `tool_timeout_sec` (60s), `startup_timeout_ms` alias |
| Trust storage | user-level `[projects."<abs path>"]` with `trust_level = "trusted" \| "untrusted"` |
| Untrusted consequence | an explicit `untrusted` entry **also disables project-local config** |

Sources: [agent approvals & security](https://learn.chatgpt.com/docs/agent-approvals-security),
[project trust levels](https://openrouter.ai/docs/cookbook/coding-agents/codex-cli),
[project-scoped config](https://chainstack.com/how-to-connect-chainstack-mcp-server-to-codex/),
[config keys](https://github.com/jmillpps/codex-manager/blob/main/docs/protocol/config-security-and-client-rules.md),
[enabled/disabled tools](https://safeguard.sh/resources/blog/codex-mcp-config-toml-enabled-tools-and-approval-modes).

## The trust gate decides this design

Writing `.codex/config.toml` in an untrusted project produces a binding that looks
installed and does nothing. The only way to make it effective is to write
`[projects."…"] trust_level = "trusted"` into the **user-level** config — which is
both (a) user scope, excluded by the accepted decisions, and (b) a security consent
grant, excluded by Gate A.

So: **USB observes trust, never grants it.** It never edits `~/.codex/config.toml`,
and it never marks a project trusted. Only an explicitly `trusted` project is
bindable — anything else is a refusal, because we cannot tell an inert binding from
an active one and must not guess.

| Trust observed | `bind` | `verify` |
|---|---|---|
| `trusted` | append; `effective: true` | `ok: true`, `effective: true` |
| `untrusted` | **refuse** — Codex provably ignores the file | `ok: false`, `effective: false`, exit `1` |
| `unknown` (no entry, unreadable, or ambiguous path match) | **refuse**, fail-closed, with the exact next step | `ok: false`, `effective: false`, exit `1` |

Rationale (accepted decision): an unknown trust value has no defined meaning to us, so
treating it as "inert but fine" would silently hide a misread configuration. Known
values behave normally; an unknown value refuses, and the user's existing config is
never modified. The refusal prints the next step — open the project in Codex and
accept its trust prompt — because granting trust is the user's decision, not ours.

The output still separates the two questions — *is the artifact what we wrote*
(`ok`) and *will Codex load it* (`effective`) — so nothing can read "bound" as
"active".

This is an **additive contract change**: `usb-agent-binding/v1` gains `trust`
(`trusted` \| `untrusted` \| `unknown` \| `n/a`) and `effective` on `bind`/`verify`
for every agent (`n/a` / `true` for the three JSON adapters). No existing key changes;
the suite's pinned key sets are updated in the implementation PR.

## 1. Parser

- **`tomllib` only** (Python stdlib, 3.11+), and only to *validate* and to compute a
  **semantic view** — never to produce output.
- Semantic, not textual, because a server can exist without a
  `[mcp_servers.usb]` header: an inline table, dotted keys, a quoted key, or a
  sub-table all mean "usb is already configured" (fixtures 10–13). A header-only
  matcher would append a duplicate table and produce invalid TOML.
- Encoding: strict UTF-8; a BOM is refused (`tomllib` already rejects it — fixture
  17); NUL refused; size cap 1 MiB.
- Python floor **3.11**. On anything older, refuse with the exact message. Never fall
  back to a hand-rolled TOML parser: a lenient parser here is a security bug, not a
  compatibility feature.

## 2. Writer

Append-only and span-based. It never `dumps()` a parsed tree — that is precisely the
failure mode this design exists to avoid.

- **String-aware line scanner** tracks `"""`/`'''` multi-line strings, `#` comments
  and escapes, so a `[mcp_servers.usb]` *inside* a string is not a header (fixture
  15). It locates the insertion point; `tomllib` decides whether the result is valid.
- **Line endings are preserved, never normalised**: CRLF stays CRLF (fixture 04); a
  missing final newline stays missing (05); mixed CRLF/LF is refused as ambiguous
  (19). A new file gets LF.
- **Insertion**: at end of file, preceded by exactly one blank line when the file is
  non-empty and does not already end in a blank line. Every original byte keeps its
  position.
- **Writes**: backup `.codex/config.toml.usb-bak`, temp file in the same directory,
  single atomic rename, then the sidecar (`usb.agents.json`) records the config
  fingerprint, the entry fingerprint, the detected EOL style and the engine pin.
- **What it may touch**: exactly one appended span. No reformatting, no reordering,
  no key normalisation, no comment rewriting.
- **Refusals** (all fail-closed, file byte-identical): invalid TOML · BOM · mixed EOL
  · over size cap · symlinked config or `.codex/` · `usb` present in any form
  (section, inline, dotted, quoted, parent of a sub-table) · duplicate declaration ·
  HTTP transport under our name · unreadable file · missing engine · project
  explicitly untrusted.

## 3. Round-trip — the prerequisite stage

The scanner reads `.mcp.json`, `.cursor/mcp.json` and `.vscode/mcp.json` today
(`MCP_CONFIG_RELPATHS` in `packages/cli/bin/usb-secscan.py`); there is **no TOML
support**, so the round-trip invariant the other three adapters depend on cannot be
satisfied for Codex.

Two options, one recommendation:

- **(A) Ship a `secscan` TOML MCP reader first — recommended.** The writer's output
  is then judged by an independent reader, exactly like the other three.
- **(B) Ship the binding without independent verification — rejected.** It would be
  the only adapter whose `verify` is self-referential, and the asymmetry would rot.

Reader scope (its own PR, its own fixtures):

- parse `[mcp_servers.*]` with `tomllib`, one unit per server;
- emit the same four artifacts as every other adapter (declared / observed /
  authority / evidence), so the existing core and verdict vocabulary apply unchanged;
- locator `#mcp_servers/<name>` — the Codex TOML key's own snake_case form, as an
  accepted decision (one canonical locator per surface, rather than reusing the
  `#mcpServers` normalisation the JSON adapters share). `usb agent` selects its unit
  by config path and server name, not by the locator key, so the differing locator
  needs no change there;
- transports from `command` vs `url`; `env` keys recorded as authority signals;
  `enabled_tools` / `disabled_tools` recorded as declared tools.

Gate: one unit for every row where the server ends up present (01, 02, 03, 04, 05, 06,
09, 15, 20); no invented capabilities; refusal rows never reach the reader.

## 4. Conflict

Fail-closed and never merged into: a semantically identical entry is a no-op
(`changed: false`), anything else is refused with a diff and leaves the file
byte-identical. A quoted key or an inline table is *still the user's config* —
rewriting it into our preferred shape is a policy change dressed as a formatting fix.

## 5. Remove

- Only when the current bytes match the fingerprint recorded at bind.
- Restore the backup **byte-for-byte** (EOL, final newline, comments); if we created
  the file, delete it; if we created `.codex/`, remove it only when empty.
- Refuse when the file changed after the bind, so we never revert someone's edit.
- Removal does **not** depend on trust state: unbinding must always be possible.

## 6. Cross-platform

| Concern | Rule |
|---|---|
| Line endings | preserve; fixtures 04 / 05 / 19 are the platform-differing rows |
| Trust key match | compare the absolute project path; case-insensitive **only on win32**, exact elsewhere; separators normalised; a mismatch is `unknown`, never a silent `trusted` |
| Symlinks | refuse a symlinked config file and a symlinked `.codex/`; Windows junction case is exercised like Cursor/VS Code |
| Atomic replace | temp file + rename in the same directory (same-file semantics on all three) |
| Python | 3.11+ required; CI runs 3.12 on ubuntu/windows/macos |
| Portability | the entry writes `command = "usb"` (bare), never an absolute path |

## Stages

| Stage | PR | Gate | Status |
|---|---|---|---|
| 0 | `secscan` TOML MCP reader | one unit per valid fixture; no findings invented; 3 OS | **shipped** |
| 1 | binding: writer, verify, remove, CLI | the 20 frozen rows + the 12-case matrix + cross-agent | **shipped** |
| 2 | docs / README | every documented command actually run | **shipped** |

Stage 0 landed first: without it, stage 1's `verify` could not make the promise the
other adapters make.

### Stage 0 as built

`packages/cli/bin/usb-secscan.py` gains a TOML layer; the JSON path is untouched.
`scripts/check-mcp-toml.py` pins 39 assertions over the frozen corpus.

- `.codex/config.toml` is discovered at project scope, next to the three JSON
  configs; `--system` (user scope) is deliberately unchanged.
- Locator: `<config>#mcp_servers/<name>` — the snake_case key, as decided.
- The shared artifact builder (`build_mcp_adapter_result`) is reused, so no
  capability category was added: command/args/url/env/Tools flow through the
  existing observation, declaration and authority logic.
- `enabled_tools` is translated to the shared `tools` field (Codex's only tool
  declaration). `disabled_tools` is a restriction, not a claim, so it is not
  folded into the declaration. `http_headers` / `env_http_headers` / timeout /
  `enabled` are recognized options; their values are never analyzed as
  capabilities.
- Fail-closed, each with S101 and no artifact: invalid TOML, a BOM (the raw text
  reaches the parser, so it is refused rather than stripped), an unrecognized
  server option, `enabled = false`, `command` and `url` together, neither present,
  and `mcp_servers` that is not a table.
- Python < 3.11 refuses with a message instead of falling back to another parser.

### Stage 1 as built

`usb-agent-bind.mjs` gains a TOML format beside the JSON one; the JSON adapters'
behavior is unchanged. `scripts/check-agent-bind.mjs` runs 4 agents × 12 cases, the
20 frozen fixtures, the trust gate and a cross-agent case (163 assertions).

- **Writer**: append-only. It appends one `[mcp_servers.<name>]` block at end of
  file, in the file's own line endings, adding a newline/blank line only when the
  file needs one. It never parses-and-dumps, so comments, ordering, quoting,
  spacing and a missing final newline survive. The semantic view (does `usb` already
  exist, and where) comes from `tomllib` via a small Python helper — the same parser
  the scanner uses, never a hand-rolled one.
- **No-op vs refusal**: an already-present block is a no-op only when the file
  carries it exactly as we would write it (canonical header + identical table). The
  same entry expressed as an inline table, dotted keys or a quoted key is **refused**,
  not blessed: blessing a form we do not write would make `remove` unsafe, and
  rewriting it would be a policy change dressed as formatting.
- **Trust**: `bind` refuses unless the project's `trust_level` is explicitly
  `trusted`; `unknown` and `untrusted` are both refusals. `verify` reports
  `project-trusted` as a check, so a revoked trust fails verification while
  `entry-present` still shows the artifact intact. USB reads the user-level config
  and never writes it (asserted byte-for-byte).
- **Remove**: restores the backup only when the current bytes match the fingerprint
  recorded at bind; otherwise it refuses rather than reverting someone's edit. Without
  a backup it refuses instead of editing TOML in place, and it deletes a `.codex/`
  directory it created only when that directory is empty.
- **Contract**: `bind` and `verify` report `trust` (`trusted` | `untrusted` |
  `unknown` | `n/a`) and `effective` separately from `ok`/`changed`. The `unit`
  object now also carries the engine's `source` locator, so a caller can see which
  unit was read (`#mcpServers/<name>` vs `#mcp_servers/<name>`).

## Non-goals

- reading or writing user-scope `~/.codex/config.toml`, and **never** writing
  `[projects."…"] trust_level` — that is the user's consent decision;
- HTTP (`url`) server entries; `enabled_tools` / `disabled_tools`; timeout keys;
- TOML re-serialization of any kind;
- Gate B: no execution, no remediation, no permission grant.

## Decisions requested

Resolved — see **Decisions (accepted)** above. This section is deliberately no longer
a question list: the answers are recorded there so the implementation PR cannot
re-litigate them.
