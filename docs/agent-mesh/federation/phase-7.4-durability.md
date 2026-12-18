# Phase 7.4 durability and soak

Status: fault-injection tests implemented; B and final-candidate (`8a9c86c`)
1h and 24h soak runs are **complete with 0 errors** in
`evidence/federation/2026-12-17-7.4-soak/`; the C candidate (`be81aff`)
instrumented 1h and 24h soak is complete with 0 errors in
`evidence/federation/2026-12-18-7.4-soak-c/` (memory results in
`phase-7.4-soak-memory-analysis.md`).

This work is same-host loopback durability validation, not physical
multi-machine qualification. It does not change the final-release approval
status.

## 1. ENOSPC / torn-write injection

`packages/mesh/src/store/fsutil.ts` has a **test-only** atomic-write hook:

| Variable | Value | Effect |
|---|---|---|
| `USB_MESH_TEST_FAULT_WRITE` | `enospc` | throw `ENOSPC` before replacing the target |
| `USB_MESH_TEST_FAULT_WRITE` | `partial-write` | write a truncated `.tmp` file then throw `ENOSPC`; the final target stays at its previous durable version |
| `USB_MESH_TEST_FAULT_WRITE_MATCH` | path substring | restrict the fault to matching state files |

The hook is never set by production code. Tests set it around one operation and
clear it in `afterEach`. It lets the durability suite simulate disk-full/torn
writes without a native module or a platform-specific filesystem.

## 2. What the tests prove

`packages/mesh/tests/adversarial/federation-durability.test.ts` is the 18th
adversarial suite:

- **Authority ledger ENOSPC:** a lock request returns a refusal, no in-memory
  lock/seen-request success is retained, the durable ledger still has no lock,
  and after the fault is cleared the same request can be retried safely.
- **Partial temporary write:** the truncated `.tmp` does not become the ledger;
  the final durable file remains parseable, no grant is returned, and recovery
  works after the fault is cleared.
- **Replication origin ENOSPC:** the batch is not applied and no destination
  receipt can be produced; after recovery the same batch applies exactly once.

The authority now reloads the last durable ledger when a persist fails instead
of leaving an in-memory grant or cached successful response that was never
persisted. This closes a real no-false-grant gap found by the fault injection.

Existing 7.4.3 state-integrity tests cover corrupt authority/client state,
checkpoint, replication origin/outbound cursors, E2E trust pins and nonce
registry. Existing 7.4.2 tests cover adapter fence stale-token/TOCTOU behavior.
Task, fence and epoch state live in the authority ledger and are therefore
covered by the corrupt-ledger fail-closed path.

## 3. Soak harness

`scripts/run-federation-7.4-soak.mjs` keeps a real self-hosted relay, an
in-process authority ledger/coordinator and two node clients alive. It uses the
real WSS relay and protocol for replication, advisory locks and task workflows.

```bash
# short validation (same-host loopback, not qualification evidence)
node scripts/run-federation-7.4-soak.mjs --duration-ms 30000 --no-restarts --out artifacts/soak-quick.json

# planned 1 hour run
node scripts/run-federation-7.4-soak.mjs --duration-ms 3600000 --out <path>

# planned 24 hour run (after the 1 hour run)
node scripts/run-federation-7.4-soak.mjs --duration-ms 86400000 --out <path>
```

Workload per loop:

- append a local event on A and wait for B and C replicas (replication latency);
- B and C concurrently acquire the same WRITE lock; one wins, one conflicts,
  the winner releases (lock latency, conflict accounting);
- create/assign/claim/acknowledge/progress/complete a task on B/C every
  `--task-every-ms` (default 30s; bounded by the 4096-task ledger limit).

Controlled events:

- authority designation renewal every 8 minutes (operator scope TTL is 10 min);
- authority-only restart (new authority from the durable ledger) every 20 min;
- B client partition every 25 min for `--partition-ms` while A queues batches
  and B reconnects to drain them;
- full topology restart (relay + node clients + authority runtime) every 30 min.

Metrics recorded in JSON:

- iterations, replicated events, lock attempts/acquires/conflicts, completed
  tasks, unexpected errors;
- p50/p95/max latency for lock, task and replication operations;
- RSS (harness process and relay child), relay open FD count on POSIX, state
  directory bytes, relay queue, A outbound queue, B/C replica event counts,
  connection state, restart counts and designation renewals;
- periodic samples persisted while the run is in progress.

A short local validation run (30s, no restarts) completed with 0 errors and
produced the expected 1-winner/1-conflict behavior per iteration. A 25s run with
short restart/renewal/partition intervals exercised all restart paths with 0
errors. The required runs were then executed on the Linux VPS: B 1h (3,573
iterations, 116 tasks, 0 errors), B 24h (17,260 iterations, 1,329 tasks, 0
errors), final-candidate 1h (3,578 iterations, 59 tasks, 0 errors) and
final-candidate 24h (17,259 iterations, 1,329 tasks, 0 errors); raw metrics,
trend analyses, status/config and checksums are in the evidence bundle.

## 4. Interpretation and limits

- The soak topology is **same-host loopback**; it is not physical multi-machine
  evidence and cannot make the qualification gate PASS.
- The soak uses the in-process authority coordinator rather than a separate
  authority daemon; relay, node protocol, pairing, coordination signatures,
  durable ledgers and restarts are real.
- State is intentionally bounded by the existing limits (4096 tasks/locks,
  2048 ledger events, bounded outbound/receipt arrays). Disk growth should
  plateau; a monotonic growth after the bounds is a finding.
- Designation renewal is part of the harness because the operator authority
  designation has a 10-minute maximum TTL. Production operators must renew it
  before expiry; no silent extension exists.
- The 1h and 24h results are recorded in the evidence bundle. Remaining release
  blockers are independently tracked (coordination metadata residual and the
  separate human release approval); the soak result itself is complete.
