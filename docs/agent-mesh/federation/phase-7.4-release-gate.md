# Phase 7.4 release gate

Status: **BLOCKED. Final federation release is NOT approved.**

The gate is a verification checklist plus a local runner, not an approval. A
green PR, 3-OS CI, same-host loopback evidence or a single-host container run is
never final release qualification.

## Runner

```bash
node scripts/check-federation-7.4-release-gate.mjs
node scripts/check-federation-7.4-release-gate.mjs --json
node scripts/check-federation-7.4-release-gate.mjs --skip-heavy  # logic/artifacts only
```

Exit codes: `0` = READY_FOR_APPROVAL (still requires a separate human release
approval), `2` = BLOCKED, `1` = internal/runner error. The current expected
result is **2 / BLOCKED**.

The runner performs:

1. Artifact presence: public spec, nine wire schemas, vectors, multi-machine
   runbook/validator.
2. Regression checks (sequential, avoiding the known parallel-load flake):
   - `check-federation-7.1.mjs` (relay/pairing/revocation)
   - `check-federation-7.1-hardening.mjs` (operator authority/high-water)
   - `check-federation-7.2.mjs` (batches/receipts/E2E/durability)
   - `check-federation-7.3.mjs` (single authority/locks/tasks/enforcement)
   - `run-mesh-adversarial.mjs` (19 suites)
   - `check-federation-vectors.mjs` (vectors + schemas)
   - `check-mesh-6.mjs` (phase-6/adapter/evidence suite)
3. Evidence bundle checksum verification (SHA-256 of every listed file) and a
   secret-marker scan of `evidence/federation/**` (private-key blocks, operator
   token values, pairing-code values, `operator_token` values).
4. Physical multi-machine gate: validates every
   `evidence/federation/*multimachine*/evidence.json` through
   `validateFederationQualification`. The 2026-12-15 and 2026-12-18
   independent-host bundles are both `PASS` (`independent_hosts`,
   `physical_multi_machine: true`); the 2026-12-18 run is the C-candidate rerun.
5. Open-blocker scan: node-key/authority rotation presence, C coordination E2E
   relay-confidentiality evidence, instrumented C soak evidence, physical gate
   and the separate final approval.
6. Separate final release approval is always required and is not implied by a
   READY_FOR_APPROVAL internal verdict.

## Latest full run

Full run on 2026-12-18 (Windows checkout of C candidate `be81aff`, with the C
soak and independent-host evidence in `evidence/federation/`): all heavy checks
passed — 7.1 (80/80), 7.1 hardening (39/39), 7.2 (49/49), 7.3 (78/78), 19-suite
adversarial (134 tests, 0 skipped), vectors/schemas (19/19), check-mesh-6
(84/84), evidence integrity (8 bundles, 67 files), evidence secret scan,
artifact presence, and the physical multi-machine gate **PASS** (both the
`8a9c86c` and `be81aff` independent-host bundles validate). Verdict:
**BLOCKED only for the separate human final-release approval**.
`release_approved` remains false. A prior full-gate attempt hit the recorded 7.1
hardening `nodeA connected` flake; the check passed alone (39/39) and the full
rerun above passed; no assertion was weakened. Full result:
`evidence/federation/2026-12-18-7.4-release-gate.json` (working copy
`artifacts/final-gate-c.json`).

## Current blockers

1. **Final release approval** is a separate human decision; this gate does not
   grant it.

The physical multi-machine, node-key/authority rotation, coordination
confidentiality and long-duration soak blockers are closed on the C candidate
`be81aff`. Final delivery PR `#115` (product runtime `be81aff` plus D/soak
evidence and this gate) passed fresh final-head 3-OS CI + CodeQL and was merged
as `c304e8e4778a005b1b7b538bd4252256fd67d9d7` after the owner accepted the
final qualification results. The product-only draft `#114` was closed as
superseded. C coordination E2E and its independent-host relay log/state/SIGUSR2
heap test are evidenced in `evidence/federation/2026-12-18-7.4-multimachine/`;
the instrumented final 1h+24h soak is in
`evidence/federation/2026-12-18-7.4-soak-c/`; older `8a9c86c` evidence remains
preserved and is not counted for the new candidate. Phase 7 is closed; federation
remains experimental and off by default. The gate still reports BLOCKED because
it never grants the separate final-release approval; no final release or tag
has been approved.

## Advisory/enforced boundary checks

- Default lock enforcement is `advisory`; grants become `enforced` only through
  an operator-signed registry matching resource/adapter/contract/identity.
- The reference KV adapter enforces fences for `custom:` resources only.
  Filesystem/process resources remain advisory; alias/mount/hardlink/case
  assessment is in the 7.4.2 documentation.
- No claim of global exactly-once, global ordering, automatic failover,
  quorum/consensus, or general filesystem/process protection is permitted.
- Physical multi-machine qualification is shown as PASS only because the
  2026-12-15 and 2026-12-18 real independent-host bundles validate; loopback/CI
  evidence is still never accepted for it.

## What would unblock

- The C implementation and final-qualification evidence are merged (#115), and
  the owner accepted the final qualification results. Obtain separate approval
  for any final federation release; no tag/release is implied by qualification
  acceptance.
- Keep previous evidence intact and keep the release commit/evidence mapping
  recorded.
- Final release approval is still required; Phase 7 is closed and Phase 8 must
  remain unstarted. Federation stays experimental and off by default.
- FileStore retention, incremental event reading and completed-task archiving
  are tracked in owner issue
  [#116](https://github.com/PeepSick/usbplus/issues/116); current capacity
  limits are in [capacity-limits.md](capacity-limits.md).
