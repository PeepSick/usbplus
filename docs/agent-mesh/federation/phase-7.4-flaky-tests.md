# Phase 7.4 flaky-test register

This register records observed intermittent failures, their suspected root
cause, the mitigation, and whether an assertion was weakened. No assertion has
been weakened to get a green run; fixes either strengthen the wait or leave the
test unchanged and rely on a healthy CI rerun.

| Test | Observation | Suspected root cause | Disposition |
|---|---|---|---|
| `scripts/check-federation-7.1.mjs` raw-relay socket step | local parallel run of 7.1 + 7.2 + hardening + 7.3: `timed out waiting for raw relay message`; rerun alone 74/74 | raw socket test has a fixed wait and competes with several relay/node child processes on the same host; scheduling/CPU contention on Windows | no assertion change; run long federation scripts sequentially or in separate CI jobs. CI matrix was green for 7.4.1/7.4.2. Root cause is test-harness timing, not a federation protocol failure. |
| `scripts/check-federation-7.2.mjs` destination-receipt link assertion | Windows CI: `sentAllDest` false when the receipt list had two entries but the second per-batch link was still null | two persistence writes (receipt list and per-batch link) observed one poll apart on a slow runner | fixed in commit `f66fe49` by waiting for both links; assertion strengthened, not weakened |
| `packages/mesh/tests/adversarial/recovery.test.ts` two cases | local Vitest run reported 2 pending / INCOMPLETE plus “Some tests are still running” worker warning; rerun 94/94 passed | Vitest worker/reporting race, not a test failure; counts as INCOMPLETE by policy | no test skipped; runner correctly refuses to report PASS on the incomplete run; rerun was clean and CI is the gate |
| `check-federation-7.2` earlier third-receipt timing | occasional receipt read before all writes settled on Windows | same two-write race as above | fixed by waiting for the per-sent receipt link |
| `check-mesh-6` / `check-mesh-6d` historical transients | occasional first-run failures reported in earlier phase closure, passed on rerun | child-process/socket timing in phase-6 adapter fixtures | tracked here; no assertion weakened; CI matrix follows. |
| `scripts/check-federation-7.2.mjs` “receiver cursor survives a daemon restart; next batch continues the chain; no duplicate application” | PR #106 fresh CI after rebase onto main: Windows `cli` failed once; local Windows run 49/49 passed and the CI rerun passed (run `49397295029`, 9m47s); macOS/Ubuntu passed on the same commit. PR #107 Windows CI again failed on this check before a successful rerun. | timing-sensitive read of the receiver's persisted origin cursor/pending state around daemon restart and destination receipt; no `federation_state_corrupt` or daemon crash in the failed log; not reproduced locally | no assertion weakened; fresh rerun is required for this commit; durability/soak work must investigate the restart/cursor window. |
| `scripts/check-federation-7.1.mjs` raw-relay socket step | PR #107 fresh/repeat Windows CI: `timed out waiting for raw relay message` after the replay test, twice; local Windows 74/74 and a later CI rerun passed. The raw client attaches its message listener after awaiting WebSocket `open`, so a fast challenge can arrive in that gap. | test-harness race (listener attach after open), exposed more often under Windows CI load; product relay behavior was correct in the same run | no assertion weakened; fresh rerun required until the harness race is fixed in the durability/test-stability work. |
| `scripts/check-mesh-6c.mjs` backlog ACK check | PR #106 docs commit CI on Ubuntu: `every backlog message is ACKed exactly once` failed once (4/5 ACKs); full rerun passed. | timing-sensitive poll/ACK observation under runner load; historical 6c/6d transient | no assertion weakened; rerun required; investigate in the adapter stability work. |
| `scripts/check-mesh-6b.mjs` replay ACK check | PR #108 fresh CI on macOS: `the replayed message is ACKed exactly once` failed once; rerun passed. | timing-sensitive push-adapter ACK observation under runner load; historical 6b/6c transient | no assertion weakened; rerun required; investigate in the adapter stability work. |
| macOS GitHub-hosted runner queue | PR #106 runs: one macOS cli job was canceled after 15 minutes queued with no runner (`runner_id: 0`); retry later ran and passed. | GitHub-hosted runner availability, not a repository test failure | rerun when a runner is available; do not treat a queued/canceled job as a code failure. |

## Policy

- A run with any skipped/pending test is **INCOMPLETE**, never PASS.
- CI must be green on Ubuntu, macOS and Windows plus CodeQL before merge.
- Flakes are recorded with the failing output and rerun evidence; a green CI
  run does not erase the register entry.
- If a test is timing-sensitive, the fix is an explicit condition wait or a
  process/job isolation change; a fixed sleep extension alone is avoided.
