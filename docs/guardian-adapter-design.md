# GUARDIAN adapter — contract (v1)

Status: **shipped, stages 1–2.** USB exports the evidence document
(`usb findings export --format guardian`, stage 1, PR #67) and GUARDIAN imports it by hand
through its UI, binding approvals to the finding with `evidence_ref` (stage 2, GUARDIAN
PR #1, merged 2026-12-05). Still no endpoint and never an agent-key intake.

Predecessors: [`docs/roadmap.md`](roadmap.md) (the adapter boundary),
[`docs/marketplace-design.md`](marketplace-design.md) (provenance, drift),
[`docs/coding-agent-binding.md`](coding-agent-binding.md) (Gate A).

## What this is, and what it is not

| Is | Is not |
|---|---|
| A versioned JSON document USB writes and a human imports | A live API between the two products |
| Evidence: what a scan found, with stable ids | Authorization: nothing in the file permits an action |
| A proposal of at most `{type, target}` per finding | A command, a diff, or content to write |

**Two independent repositories.** USB gains no remediation authority: it keeps writing
and never applies. GUARDIAN gains no copy of USB's scanner: it keeps its own risk,
policy, approval, recovery and audit. The only shared artifact is `usb-findings/v1`.

## Decisions (accepted)

| Question | Accepted |
|---|---|
| Intake | **v1: file + manual import via the GUARDIAN UI.** No endpoint, and never an agent-key intake |
| `evidence_ref` | **Included in GUARDIAN's payload hash**, so an approval binds both the operation and the finding it is based on |
| Proposal depth | USB proposes **`{type, target}` only** — never `content`, never a command |
| Writes from USB output | **No `command.run` in v1.** Drift findings are advisory; USB output never triggers a command |

## The document: `usb-findings/v1`

```json
{
  "schema": "usb-findings/v1",
  "generated_at": "2026-12-06T00:00:00Z",
  "source": {
    "tool": "usb-secscan",
    "tool_version": "1.5.0",
    "scan_root": ".",
    "report_sha256": "<sha256 of the underlying report>"
  },
  "findings": [
    {
      "id": "usb-1f3c…",
      "kind": "secret" | "contract" | "advisory",
      "rule": "secret/aws-access-key",
      "path": "config/aws.py",
      "line": 12,
      "severity": "high",
      "evidence": "aws_key = \"AKIA***LE\"",
      "verdict": null,
      "requires_workspace": true,
      "proposed_operation": { "type": "file.modify", "target": "config/aws.py" }
    },
    {
      "id": "usb-9a02…",
      "kind": "advisory",
      "rule": "P103",
      "path": ".mcp.json",
      "line": 4,
      "severity": "low",
      "evidence": "env keys: OPENAI_API_KEY",
      "verdict": "excessive-authority",
      "requires_workspace": true,
      "proposed_operation": null
    }
  ]
}
```

Rules:

1. **`id` is stable** across runs and machines: the finding's own `fingerprint` when the
   source report has one (`secscan` does: rule + quote), otherwise
   `sha256(ruleId | path | line)`. Same finding ⇒ same id ⇒ the same `evidence_ref`.
2. **`evidence` is already redacted** by USB (the scanner never emits raw secrets). The
   export must remain safe to attach to a ticket.
3. **`proposed_operation` is `{type, target}` or `null`.** Any other key is refused by
   the schema; `content`, `command`, `newPath` are not representable in v1.
4. **Advisory findings carry `null`.** `P101`/`P103` and drift are advisory: a
   contract violation is not a file edit, and a drifted file is not a restore command.
5. **No `command.run` value is allowed anywhere in v1**, drift included. If a future
   version wants it, it is a new schema version with its own gate.
6. **Paths are POSIX, relative to `scan_root`**, with no `..` and no absolute paths; a
   finding outside any GUARDIAN workspace sets `requires_workspace: true`.
7. **Deterministic bytes**: findings sorted by `id`; `generated_at` honours
   `SOURCE_DATE_EPOCH` (the same rule `usb sbom` already follows), so a re-export of the
   same report is byte-identical.
8. **Evidence is capped** (4 KiB per finding); truncation sets `evidence_truncated: true`
   rather than silently cutting.
9. **Unknown rule classes become `advisory`**, never a write. A rule USB adds later
   cannot accidentally become an actionable proposal.

## Mapping: finding → proposal

| Finding class | `kind` | `proposed_operation` |
|---|---|---|
| `secret/*` (exposed credential in a file) | `secret` | `{type: "file.modify", target: <path>}` |
| `S101` / `S102` (unreadable config) | `contract` | `{type: "file.modify", target: <config path>}` |
| `P101` / `P103` (undeclared capability, excessive authority) | `advisory` | `null` — policy/config decision, not an edit |
| drift (`market verify --installed`) | `advisory` | `null` — restore stays an explicit operator action |

The proposal names **where**, never **what**. GUARDIAN re-assesses risk from the path
and its own workspace policy; the operator composes the content in GUARDIAN, and the
approval binds to that final payload.

## Approval binding: what `evidence_ref` must do

GUARDIAN's approval today binds to
`payloadHashOf([opId, planId, sessionId, type, target, newTarget, content, beforeHash])`
(`src/core/engine.ts`), with a 15-minute window and user-only decisions.

For this adapter, GUARDIAN adds a single optional field to an operation —
`evidence_ref` (the finding `id`, plus `schema` and `report_sha256`) — and **includes it
in that hash**. Then:

- an approval covers the operation **and** the finding it is based on;
- re-pointing an approval at a different finding invalidates the hash;
- the audit trail records finding id → plan id → approval → execution, verifiable end to
  end;
- if `evidence_ref` is absent (an operation composed by hand), behaviour is exactly as
  today — the field is additive, not a new mandatory path.

GUARDIAN shipped that field in stage 2 (PR #1): `evidence_ref` is part of the payload hash,
so "this approval is based on that finding" is now asserted by GUARDIAN, and re-pointing or
removing it invalidates the approval. On the USB side nothing changed — the export still
claims no authority, and an operation composed by hand behaves exactly as before.

## Fail-closed rules

USB side (export):

- missing/unreadable source report ⇒ exit `2`, no file written;
- unknown finding shape ⇒ refused, not guessed;
- export writes exactly one file and nothing else (read-only scan, no network).

GUARDIAN side (import):

- unknown `schema` version ⇒ refuse the file;
- `proposed_operation` with an unrepresentable key or an unknown type ⇒ refuse that
  finding (not the whole file), and record why;
- `requires_workspace: true` outside every registered workspace ⇒ refuse the operation
  with GUARDIAN's existing boundary error — USB does not pre-empt it;
- a finding whose `id` does not match its payload (tampered export) ⇒ refuse.

## Acceptance gates (frozen before code)

**Export (USB)**
1. `schema`, `source` and `source.report_sha256` present; report hash matches the file.
2. Determinism: two exports of the same report are byte-identical (`SOURCE_DATE_EPOCH`
   honoured), findings sorted by `id`.
3. Stable ids: same finding, different run and cwd ⇒ same `id`.
4. Evidence redaction: the exported file contains no raw secret (asserted by scanning
   the export with our own `repo-scan`).
5. Advisory findings have `proposed_operation: null`, and the key exists.
6. Proposal is exactly `{type, target}`; a fixture with an extra key is refused.
7. No `command.run` anywhere; a fixture that tries it is refused by the schema.
8. Unknown rule ⇒ `advisory`.
9. Path rules: relative POSIX, no `..`, no absolute; violations refused.
10. Oversized evidence truncated at 4 KiB with the flag set.
11. Missing/invalid source report ⇒ exit `2`, nothing written.
12. Export writes only the out file (tree snapshot) and makes no network call.

**Import (GUARDIAN, its own repo)**
13. Unknown `schema` version refused.
14. `evidence_ref` participates in the payload hash: changing it invalidates an approval.
15. Finding id → plan → approval → execution is reconstructable from the audit trail.
16. An operation with an unrepresentable `proposed_operation` is refused without
    cancelling the rest of the file.

**Boundary**
17. The export contains nothing that authorizes an action: no content, no command, no
    token, no signature.
18. USB code contains no import/execute path (asserted), and GUARDIAN gains no scanner.

## Staging

| Stage | Scope | Status |
|---|---|---|
| 1 | `usb findings export` (offline, read-only) + the schema, with gates 1–12, 17–18 | shipped (#67) |
| 2 | GUARDIAN-side import + `evidence_ref` in the payload hash, with gates 13–16 | shipped (GUARDIAN PR #1) |
| 3 | Optional: operator-token intake endpoint (never an agent key), if manual import hurts | not started |

No stage adds remediation authority to USB, and no stage copies USB's engine into
GUARDIAN.
