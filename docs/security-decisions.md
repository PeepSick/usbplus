# Security decisions and documented exceptions

Short records of security-relevant choices, so that "why is this like this"
does not live only in a pull request. Each exception names the check that
reports it, why the code is safe, which test locks it, and what would change
the decision.

## 2026-12-03 — `py/clear-text-logging-sensitive-data` in `usb-mcprobe.py`

**Reported at**: `print(json.dumps(doc, ...))` in `packages/cli/bin/usb-mcprobe.py`
(mirrored to `public/engines/`), rule `py/clear-text-logging-sensitive-data`.

**Why it fires**: the report is built from MCP config values (env, headers,
URLs). CodeQL correctly treats those as sensitive, and its dataflow does not
model `redact_document()` / `redact()` as sanitizers, so the sink still looks
tainted even though every value is replaced before serialisation.

**Why the code is safe**:
- The document is masked twice immediately before that line: by key
  (`token`, `password`, `authorization`, `api_key`, …, nested dicts and lists
  walked) and by value (configured secrets plus `sk-`-style tokens).
- The pre-consent dry plan strips URL query strings and masks configured
  secret values, so nothing sensitive is printed before `--yes`.
- Probe error text (`spawn_error`, JSON-RPC messages) is masked at the point
  it is recorded, before it can reach the document.
- The mask is applied to the whole document again as a final pass, so a future
  probe that forgets to mask its own field still cannot leak a known key.

**Locked by**: `scripts/check-mcprobe.py`
- `probe: … redacted` — configured env secret and argv token absent from output;
- `dry plan: query stripped, no secret values printed`;
- `redaction: key-driven, nested, facts preserved`.

**What would reopen this**: a report field that carries a credential under a
key name outside `SECRET_KEY_RE` *and* was not produced through `redact()`.
Adding such a field requires extending the key list or masking at the source,
not removing the suppression.

**Suppression**: inline `# codeql[py/clear-text-logging-sensitive-data]` on the
sink line, with the reasoning kept next to it. Removing the suppression without
replacing the sink (for example, writing the report to a caller-provided file
descriptor instead of stdout) would reopen the alert — and that is the change
that would actually remove the risk CodeQL is pointing at.
