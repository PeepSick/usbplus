# Phase 7.4 durability/soak evidence

This bundle records the completed B durability soak and the final-candidate
(`8a9c86c`) 1h + 24h soak. Both are **same-host loopback** runs on the Linux VPS
(`peepsickserver`); they are not the physical multi-machine qualification (that is
`evidence/federation/2026-12-15-7.4-multimachine/`). No product code was changed
between the two final-candidate runs.

## Tested commits

| Run | Commit | Worktree | Result |
|---|---|---|---|
| B 1h | `5e726b71ffeb313f04848f160654c9a3b9fff8d9` | `/tmp/usbplus-qual` | completed; 0 errors |
| B 24h | `5e726b71ffeb313f04848f160654c9a3b9fff8d9` | `/tmp/usbplus-qual-24` | completed; 0 errors |
| Final 1h | `8a9c86c59f8414acedd58b99258d62a2c354c1ec` | `/tmp/usbplus-qual-main` | completed; 0 errors |
| Final 24h | `8a9c86c59f8414acedd58b99258d62a2c354c1ec` | `/tmp/usbplus-qual-main` | completed; 0 errors |

B 1h started 2026-12-15T00:03:47Z and finished 2026-12-15T01:03:47Z. B 24h
started only after B 1h validated, at 2026-12-15T01:04:13Z, and finished
2026-12-16T01:04:18Z. Final 1h started only after B 24h validated, at
2026-12-16T01:04:42Z; final 24h started after final 1h validated, at
2026-12-16T02:04:48Z, and finished 2026-12-17T02:04:53Z.

B 1h's exact full command line was not persisted with the original run; the raw
JSON records duration 3,600,000 ms, interval 1,000 ms, and the restart counts.
The B 24h command is in `soak-24h.cmd`. The final-candidate 1h and 24h commands
and their sequencing are in `soak-final-status.json`.

## Results

| Run | Iterations | Tasks | Samples | Errors | Restarts (relay/authority/node/partition) | Designation renewals |
|---|---:|---:|---:|---:|---|---:|
| B 1h | 3,573 | 116 | 118 | 0 | 1 / 3 / 3 / 2 | 7 |
| B 24h | 17,260 | 1,329 | 1,331 | 0 | 3 / 8 / 7 / 4 | 179 |
| Final 1h | 3,578 | 59 | 120 | 0 | 2 / 5 / 3 / 1 | 7 |
| Final 24h | 17,259 | 1,329 | 1,331 | 0 | 3 / 8 / 7 / 4 | 179 |

All samples in all four runs were connected; the relay queue maximum was 0.
The B 24h and final 24h both completed the full planned 86,400,000 ms duration.
The final 1h and 24h each completed their planned duration and exited 0.

## Resource and latency trends

- Final 24h RSS: 79,650,816 bytes first -> 345,952,256 bytes last, peak
  483,987,456 bytes. Final 1h last RSS was 353,726,464 bytes. RSS therefore
  did not grow monotonically over the 24h run; it remained bounded and ended
  below the 1h endpoint. Relay RSS ended at 80,961,536 bytes (peak 81,481,728).
  This is a bounded/replica-retention trend, not proof of absence of all
  allocation churn.
- B 24h RSS: 79,302,656 bytes first -> 444,321,792 bytes last, peak
  517,427,200 bytes; relay RSS ended at 79,630,336 bytes (peak 80,678,912).
- Final 24h disk: 27,681 bytes first -> 61,717,196 bytes last. B 24h disk:
  25,674 -> 61,719,551 bytes. Growth tracks the retained event/replica log.
- Final 24h p50/p95 lock latency: 163/210 ms; task 522/644 ms; replication
  242/364 ms. B 24h p50/p95: lock 166/213 ms; task 533/657 ms; replication
  242/371 ms.
- Final 24h reconnect/availability: 1,331/1,331 samples had all three nodes
  connected; 4 partition and 3 relay restart events were exercised. B 24h:
  1,331/1,331 connected; equivalent restart/partition coverage.
- Queue/leak indicators: relay queue max 0, outbound queue max 0, errors 0 in
  both 24h runs. No unbounded queue or reconnect growth was observed.

Raw metrics are in the four `soak-*.json` files; the corresponding
`soak-*-analysis.json` files contain the machine-readable trend summaries.

## Counting and exclusions

The Windows final-candidate attempts were interrupted/stopped (host sleep and an
unexplained exit code 1) and are **not** part of this bundle or counted as
qualification. The final-candidate soak was moved to the always-on VPS and ran
only after B 24h completed successfully, so B's final soak window was not
overlapped by another soak.

The later D qualification bundle (`2026-12-15-7.4-multimachine`) is the real
Windows + Mac Mini + Linux evidence and is separate from these same-host soak
runs.
