# Codex TOML binding — frozen adversarial fixture set

**Frozen before implementation.** These files, and the expected outcomes below, are
the acceptance input for the Codex TOML work. Changing a fixture or an expectation
requires a reviewed edit to this file *before* the implementation PR — the point is
that the acceptance criteria cannot drift once code exists.

Design: [`docs/coding-agent-binding-codex.md`](../../../docs/coding-agent-binding-codex.md).
Nothing here is executed by a test yet; the reader/writer PRs consume this corpus.

## What every fixture assumes

The entry USB writes for Codex is exactly:

```toml
[mcp_servers.usb]
command = "usb"
args = ["mcp"]
```

No `env`, no `url`, no `enabled_tools`/`disabled_tools`, no timeouts — those are
operator choices, not ours.

Two invariants apply to every row:

1. **Refusal never writes.** On any `refuse` outcome the file is byte-identical
   afterwards and no `usb.agents.json` is created.
2. **Success is append-only.** On any `append` outcome every byte of the original
   file is preserved in place; the new table is added and nothing else changes.

A third applies before any of that: **only an explicitly trusted project is
bindable**. An `unknown` trust value refuses (fail-closed), so the reader/writer tests
run with a fixture trust file rather than the machine's real user config. The reader's
unit locator for these files is `#mcp_servers/<name>` (snake_case, per the accepted
decision), not `#mcpServers`.

## The corpus

| # | File | Parses (tomllib) | `mcp_servers.usb` | Bind outcome | Post-condition |
|---|---|---|---|---|---|
| 01 | `01-empty.toml` | yes | absent | **append** | file is exactly the entry table + final newline |
| 02 | `02-other-server.toml` | yes | absent | **append** | `[mcp_servers.other]` block and comment byte-identical |
| 03 | `03-full-settings.toml` | yes | absent | **append** | `model`, `approval_policy`, `[projects."…"]` untouched |
| 04 | `04-crlf.toml` | yes | absent | **append** | **CRLF preserved**; no bare LF introduced |
| 05 | `05-no-final-newline.toml` | yes | absent | **append** | last original line not joined; result still parses |
| 06 | `06-spacing.toml` | yes | absent | **append** | tabs / `[ ]` spacing in the other block untouched |
| 07 | `07-conflict-different-command.toml` | yes | present, different | **refuse** | diff shown; file byte-identical |
| 08 | `08-conflict-env.toml` | yes | present, has `env` | **refuse** | never merged into; file byte-identical |
| 09 | `09-identical.toml` | yes | present, identical | **no-op** | file byte-identical, `changed: false` |
| 10 | `10-inline-table.toml` | yes | present as **inline table** | **refuse** | not rewritten into a section |
| 11 | `11-dotted-keys.toml` | yes | present as **dotted keys** | **refuse** | not converted to a section |
| 12 | `12-quoted-key.toml` | yes | present as `[mcp_servers."usb"]` | **refuse** | semantic conflict, not a formatting fix |
| 13 | `13-subtable.toml` | yes | present as **parent of a sub-table** | **refuse** | `http_headers` never dropped |
| 14 | `14-duplicate-table.toml` | **no** | n/a (duplicate declaration) | **refuse** | file byte-identical |
| 15 | `15-string-trap.toml` | yes | absent | **append at EOF** | never inserted inside the multi-line string; result parses |
| 16 | `16-invalid.toml` | **no** | n/a | **refuse** | file byte-identical |
| 17 | `17-bom.toml` | **no** (BOM rejected by TOML) | n/a | **refuse** | file byte-identical |
| 18 | `18-http-server-usb.toml` | yes | present with `url` | **refuse** | a transport we do not write is never replaced |
| 19 | `19-mixed-endings.toml` | yes | absent | **refuse** | mixed CRLF/LF is ambiguous to preserve |
| 20 | `20-unrelated-mcp-parent.toml` | yes | absent (empty parent table) | **append** | `[mcp_servers]` parent and `other` untouched |

## Fixtures that also drive `remove`

Removal is behavioural rather than file-shaped, but three of these files define it:

- rows **01 / 02 / 03 / 04 / 05** — bind then remove must restore the **original
  bytes exactly**, including CRLF (04), a missing final newline (05) and comments
  (02, 03);
- a project with no `.codex/` at all — bind creates it, remove deletes it again
  **only if empty**;
- any bound file that changed after bind — remove **refuses**, so it never reverts
  someone else's edit.

## Cross-platform requirement

Every row above runs on Ubuntu, Windows and macOS. Rows **04**, **05** and **19** are
the ones that actually differ per platform: a writer that normalises line endings or
"helps" by adding a final newline fails 04 and 05 on the platform that did not
produce the file.
