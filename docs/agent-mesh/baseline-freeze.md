# Frozen adversarial baseline — freeze record (PR A)

Status: **frozen**. This record is the authoritative statement that the AEL adversarial
baseline is unchanged and must stay unchanged. It is a documentation freeze only: no AEL
file was edited, no AEL PR or CI result is claimed (AEL has no remote and no CI), and no
USB+ test asserts anything about AEL.

## 1. Protected files

| File | SHA-256 |
|---|---|
| `C:\Users\bohem\Desktop\projeler\AEL — Agent Execution Layer\tests\adversarial.test.ts` | `9a577ca55175fe2de7a30effdda10c581acd3ea1b78759ee906e3d6007deb129` |
| `C:\Users\bohem\Desktop\projeler\AEL — Agent Execution Layer\tests\adversarial.vitest.ts` | `c05643f6baf9e4e33c021f044883fc355b3c7673ce45a7bfac241182bd1b01a6` |

Recorded 2026-12-13. The wrapper's eight gates, child-process execution, `CRITICAL GATES`
section check, per-gate `[PASS]` check and `VERDICT: PASS` check are part of the protected
surface. Any change to these two files, or to the wrapper's assertions/scoring, is a
separate reviewed change with explicit justification — never to make CI green.

## 2. Verification (run from AEL, no network)

```bash
sha256sum tests/adversarial.test.ts tests/adversarial.vitest.ts
npx vitest run tests/adversarial.vitest.ts
```

On Windows PowerShell:

```powershell
Get-FileHash tests\adversarial.test.ts,tests\adversarial.vitest.ts -Algorithm SHA256
npx vitest run tests/adversarial.vitest.ts
```

If a hash differs, stop: the baseline changed. Do not update this record to match; restore
the file or open the separately reviewed change.

## 3. Ownership boundary

| Area | Owner | Contains |
|---|---|---|
| AEL | AEL repository | The frozen baseline, its runner and (once a remote exists) its CI |
| USB+ | `packages/mesh/tests/adversarial/` | Mesh-specific adversarial suites, USB+ CI, report artifacts |

The two suites are **never** combined, cross-imported, or reported as one result. USB+ CI
runs only USB+ tests; AEL CI is added when AEL gets a remote.

## 4. AEL CI (deferred, not faked)

AEL has no `.github/` and no git remote today. This record does **not** pretend a PR or CI
run exists. When a remote is added, a separate change adds:

```yaml
name: adversarial-baseline
on: [push, pull_request]
jobs:
  baseline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: 22, cache: npm }
      - run: npm ci --no-audit --no-fund
      - run: npx vitest run tests/adversarial.vitest.ts
```

Until then, the baseline is verified locally with the commands in §2.

## 5. What USB+ does instead

USB+ builds its **own** independent adversarial infrastructure (PR B): Vitest, a
machine-readable report schema, and suites against the real mesh runtime for identity,
authorization, audit integrity, event replay, recovery and MCP. Simulated agents are
labelled simulated; vendor runs are a separate opt-in profile that records versions and
capabilities. `INCOMPLETE` is never reported as `PASS`, and critical suites block merge.
