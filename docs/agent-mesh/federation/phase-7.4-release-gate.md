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
4. Physical multi-machine gate: validates any
   `evidence/federation/*multimachine*/evidence.json` through
   `validateFederationQualification`. The current bundle directory has only a
   NOT_RUN README, so the result is `NOT_RUN`.
5. Open-blocker scan: node-key/authority rotation implementation presence and
   the documented metadata/ENOSPC/soak gaps.
6. Separate final release approval is always required and is not implied by a
   READY_FOR_APPROVAL internal verdict.

## Latest full run

Full run on 2026-12-14 (Windows, sequential): all 11 checks passed — 7.1
(74/74), 7.1 hardening (39/39), 7.2 (49/49), 7.3 (76/76), 17-suite adversarial
(116 tests, 0 skipped), vectors/schemas (19/19), check-mesh-6 (84/84), evidence
integrity (4 bundles, 8 files), evidence secret scan, artifact presence. The
physical multi-machine gate is **NOT_RUN** and the verdict is **BLOCKED** for
the blockers below. A PASS of these checks does not approve a release.

## Current blockers

1. **Physical multi-machine evidence NOT RUN as a complete bundle.** Windows,
   macOS and Linux hosts are reachable and host attestations plus a real 3-host
   concurrent-lock smoke exist, but the full required scenario set has not been
   executed and validated on one final release-candidate commit. Loopback/
   container/CI are separate classes and cannot pass.
2. **Node-key/authority rotation** is implemented in draft PR #112
   (stable-node-id chains, relay high-water/`key.rotate`, rotated pairing,
   chain-aware verification, authority epoch rotation and replacement paths).
   The release blocker stays until the PR is merged and its final multi-host/
   mixed-version qualification passes.
3. **Coordination metadata confidentiality** is open: coordination frames are
   signed but readable by the relay. DIRECT content remains E2E-only.
4. **ENOSPC fault injection is implemented and the 1h soak completed**, but the
   required 24h soak and a final release-candidate scope/evaluation are not yet
   complete. The soak commit/config is recorded in evidence; results from an
   older commit are not counted automatically for a newer one.
5. **Final release approval** is a separate human decision; this gate does not
   grant it.

## Advisory/enforced boundary checks

- Default lock enforcement is `advisory`; grants become `enforced` only through
  an operator-signed registry matching resource/adapter/contract/identity.
- The reference KV adapter enforces fences for `custom:` resources only.
  Filesystem/process resources remain advisory; alias/mount/hardlink/case
  assessment is in the 7.4.2 documentation.
- No claim of global exactly-once, global ordering, automatic failover,
  quorum/consensus, or general filesystem/process protection is permitted.
- Physical multi-machine qualification must not be shown as PASS until a real
  bundle validates; current gate output explicitly says NOT_RUN.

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
