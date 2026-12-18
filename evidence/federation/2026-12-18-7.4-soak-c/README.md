# Phase 7.4 C-candidate durability soak evidence

This bundle records the final-candidate (`be81aff`) 1h + 24h soak **with the C
coordination E2E path active** and with the new memory/retention instrumentation.
It is a same-host loopback soak on the Linux VPS, not physical multi-machine
evidence. The previous B/final `8a9c86c` soak bundle
(`evidence/federation/2026-12-17-7.4-soak/`) is preserved separately and is not
counted as evidence for this candidate.

## Tested commit and sequence

- Commit: `be81aff33cade323d839e6f81d6471a35d5a5a39`
- 1h: started 2026-12-17T04:25:04.271Z, finished 2026-12-17T05:25:04.804Z
- 24h: started 2026-12-17T05:25:11.080Z, finished 2026-12-18T05:25:13.228Z
- The 24h run started only after the 1h run completed and validated. The watcher
  status/commands are in `soak-final-status.json`.
- No product code changes were made during the soak. Previous evidence bundles
  were not overwritten.

## Results

| Run | Iterations | Tasks | Samples | Errors | Restarts (relay/authority/node/partition) | Designation renewals |
|---|---:|---:|---:|---:|---|---:|
| 1h | 3,576 | 59 | 120 | 0 | 2 / 5 / 3 / 1 | 7 |
| 24h | 17,259 | 1,329 | 1,331 | 0 | 3 / 8 / 7 / 4 | 179 |

All samples were connected; relay queue and outbound queue max were 0. The 24h
run completed the full planned 86,400,000 ms duration and exited 0. The 1h run
also completed its planned duration and exited 0.

## Memory and retention observations (24h)

- RSS: 80,650,240 -> 308,719,616 bytes (last sample), peak 504,651,776; final
  summary RSS 311,078,912. The last sample and final summary are both recorded.
- heapUsed: 14,954,736 -> 93,843,896 bytes, peak 243,101,424; heapTotal:
  21,250,048 -> 229,679,104, peak 376,455,168.
- external: 4,787,147 -> 4,790,907 (max 8,992,138), arrayBuffers: 806,596 ->
  749,771 (max 4,950,490); native contexts stayed 1 and detached contexts 0.
- Old space grew 8,674,640 -> 50,240,024 bytes; large-object space fluctuated
  (peak 142,843,576, last 30,859,464). These allocations are consistent with
  retained event history and full-history source/ledger serialization churn,
  not with an unbounded external/native or queue leak.
- The passive GC observer recorded 45,411 gc entries and 272,106.976 ms
  cumulative. Kind-2 major classifications were observed as 0 and are **not**
  used as a claim that no major collection happened; it is recorded as an
  observer limitation. No `global.gc()` or forced collection was used.
- Retained state at the end: source A 17,267 events/index entries; replica B and
  C 17,267 events each; authority tasks 1,329 (cap 4,096), locks capped at 4,096,
  seen requests 512, audit events 2,048; coordinator known-tasks maps are
  bounded by current coordinator lifetime and were reset by designation
  renewals. Relay RSS stayed 65.2-81.0 MB.
- Disk: 31,075 -> 61,722,697 bytes. Queues were 0 throughout.

The full trend data is in the raw files and analyses; the source-level analysis
and the distinction between retained history, transient allocation high-water,
and an actual unreachable-object leak is in
`docs/agent-mesh/federation/phase-7.4-soak-memory-analysis.md`.

`soak-final-1h.json` / `soak-final-24h.json` are the raw instrumented runs.
`soak-final-status.json` records the tested commit, command sequence and phase.
Checksums are in `checksums.json`.
