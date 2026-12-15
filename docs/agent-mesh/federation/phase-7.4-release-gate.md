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
   `validateFederationQualification`. The 2026-12-15 independent-host bundle is
   `PASS` (`independent_hosts`, `physical_multi_machine: true`).
5. Open-blocker scan: rotation implementation presence, the documented metadata
   residual, soak evidence and the separate final approval.
6. Separate final release approval is always required and is not implied by a
   READY_FOR_APPROVAL internal verdict.

## Latest full run

Full run on 2026-12-15 (Mac checkout of product commit `8a9c86c` with the D
evidence copied in): all heavy checks passed — 7.1 (81/81), 7.1 hardening
(38/38), 7.2 (49/49), 7.3 (77/77), 19-suite adversarial (131 tests, 0 skipped),
vectors/schemas (19/19), check-mesh-6 (84/84), evidence integrity (5 bundles,
28 files), evidence secret scan, artifact presence, and the physical
multi-machine gate **PASS**. The verdict remains **BLOCKED** for the blockers
below. A PASS of these checks does not approve a release.

## Current blockers

1. **Coordination metadata confidentiality** is open: coordination frames are
   signed but readable by the relay process. DIRECT content remains E2E-only.
2. **Long-duration soak evidence on the final release candidate** is still in
   progress: the B 1h soak completed and B 24h is running; a final-candidate
   `8a9c86c` 1h+24h soak is running after an earlier attempt was interrupted by
   host sleep (not counted). Soak commit/config/results must be attached.
3. **Final release approval** is a separate human decision; this gate does not
   grant it.

The previous physical multi-machine blocker and node-key/authority rotation
blocker are closed on `8a9c86c`.

## Advisory/enforced boundary checks

- Default lock enforcement is `advisory`; grants become `enforced` only through
  an operator-signed registry matching resource/adapter/contract/identity.
- The reference KV adapter enforces fences for `custom:` resources only.
  Filesystem/process resources remain advisory; alias/mount/hardlink/case
  assessment is in the 7.4.2 documentation.
- No claim of global exactly-once, global ordering, automatic failover,
  quorum/consensus, or general filesystem/process protection is permitted.
- Physical multi-machine qualification is shown as PASS only because the
  2026-12-15 real independent-host bundle validates; loopback/CI evidence is
  still never accepted for it.

## What would unblock

- Run the required independent-host scenarios (Windows/Linux/macOS + WSS relay)
  with the runbook, collect real host attestations/scenario evidence, and
  validate the resulting bundle to PASS.
- Implement and test node-key rotation (or get explicit risk acceptance).
- Address coordination metadata confidentiality (or get explicit risk
  acceptance).
- Run ENOSPC and long-duration soak validation (or document a concrete accepted
  limit).
- Re-run this gate and obtain separate approval for the final federation
  release. Phase 8 must remain unstarted.
