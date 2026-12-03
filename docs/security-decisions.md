# Security decisions and documented exceptions

Short records of security-relevant choices, so that "why is this like this"
does not live only in a pull request. Each entry names the check that reported
the issue, what was decided, which test locks it, and what would change the
decision.

## 2026-12-03 — `py/clear-text-logging-sensitive-data` in `usb-mcprobe.py`

**Reported at**: the `print(json.dumps(doc, ...))` sink in
`packages/cli/bin/usb-mcprobe.py` (mirrored to `public/engines/`), rule
`py/clear-text-logging-sensitive-data`, high.

**Decision: fixed at the source; no suppression in the code.**

The first attempt masked values by substitution — every configured secret
replaced by `${KEY}` inside otherwise free-form strings. That reads as safe but
is the weaker guarantee: the secret value still travelled through the output
string, and only the substitution table stood between the report and a leak.
CodeQL rightly refused to model that, and the code now removes the flow instead
of hiding it:

- `launch_line_redacted` carries the command name and an argument **count**;
  argument values (where `--token=...` lives) never enter the report.
- Remote targets report `scheme://host/path`; query strings, where tokens are
  commonly carried, are dropped.
- Free text (tool descriptions, JSON-RPC error messages, spawn errors) is
  shape-masked for `sk-` style credentials, or replaced wholesale with
  `<redacted>` when it mentions a configured value.
- The final document is walked once more and masked by key: a string filed
  under `token`, `password`, `authorization`, `api_key`, `cookie`,
  `private_key`, … becomes `<redacted>` regardless of what it looks like,
  nested dicts and lists included.
- Booleans and numbers under secret-looking names (`session_id_present`) are
  deliberately untouched: they carry no credential, and masking them would make
  the report lie about what was observed.

**Locked by** `scripts/check-mcprobe.py`: the probe case (configured env secret
and argv token absent from the report, argument count present), the dry-plan
case (`?key=` and its value absent before consent), and the redaction case
(key-driven masking, nesting, facts preserved).

**What would reopen this**: a report field that carries a credential under a key
name outside `SECRET_KEY_RE`, or a new field built from a configured value.
Both must be masked at the source, not at the sink.

## 2026-12-03 — `py/path-injection` in `scripts/stub-catalog.py`

**Decision: fixed by removing the path construction, not by validating it.**

The stub joined URL-supplied values into a path and then resolved it; the guard
was correct at runtime but invisible to dataflow, and the join was the actual
weakness. The served directory is now listed and the request matched against
existing entries, so a traversal string matches nothing, a symlink is never
served (it is not a regular file), and no request value reaches a path
expression. Locked by `scripts/check-stub-catalog.py` (traversal, symlink and
encoded-path cases) in the three-OS CLI matrix.
