# Phase 7.4 soak memory investigation

Status: **interim analysis completed; final instrumented 1h+24h soak on the C
candidate is required before declaring the RSS question closed.** No forced GC
or extra restart is used as a substitute for diagnosis.

## 1. What the previous 8a9c86c soak recorded

The accepted 2026-12-17 soak evidence (`evidence/federation/2026-12-17-7.4-soak/`)
measured whole-process RSS every 30/60 seconds, relay RSS, disk, queues, restart
counts, replica event counts and latency. It did not record heapUsed, heapTotal,
external/ArrayBuffers, heap spaces, GC activity, or per-structure retention
counters.

| Run | RSS first -> last | Peak | Avail. | Errors | Relay RSS | Disk | Queue |
|---|---:|---:|---:|---:|---|---:|---:|
| Final 24h | 79.65 MB -> 345.95 MB | 483.99 MB | 1,331/1,331 samples | 0 | 65.13 -> 80.96 MB | 61.72 MB | 0 |
| Final 1h | 79.99 MB -> 353.73 MB | 399.20 MB | 120/120 samples | 0 | 65.08 -> 75.97 MB | 17.31 MB | 0 |
| B 24h (5e726b7) | 79.30 MB -> 444.32 MB | 517.43 MB | 1,331/1,331 samples | 0 | 65.07 -> 79.63 MB | 61.72 MB | 0 |

The final 24h run had 17,259 replicated events, 1,329 completed tasks, 34,518
lock attempts and the scheduled relay/authority/node/partition restarts. RSS was
not monotonic: it had many large sample-to-sample drops (for example ~203 MB
between two samples at ~13.4 h), the 24h endpoint was below the 1h endpoint, and
the B 24h endpoint differed by ~98 MB from the final 24h endpoint at the same
event/task/restart counts. Relay queue, outbound queue and relay FD counts stayed
flat. The 1h and 24h runs also used different operation rates (1s vs 5s
interval), sample cadence (30s vs 60s), event volume and task volume; they were
not like-for-like controls. The last sample RSS and `summary.final_rss_bytes`
can differ because the final summary is taken after the last sample.

Conclusion from that evidence alone: the relay/queue/FD paths are not the source,
and RSS was reclaimed without process exit. It cannot distinguish bounded
retained state plus V8/allocator high-water from an unreachable-object leak
without heap measurements.

## 2. Source-level retention and transient allocation analysis

### 2.1 Unbounded retained event history (strongest retained growth)

`FileStore` keeps every event in `events: MeshEvent[]` and an idempotency Map
`eventById` (`packages/mesh/src/store/filestore.ts`). Its constructor recovers
the entire `events.jsonl`, and `append()` adds every event to both. There is no
trim/segment/age policy. The soak has:

- source A's `storeA` `FileStore`;
- one replica `FileStore` in each of `FederationReplicationRuntime` B and C.

At the end of the final 24h run that is roughly 17,259 + 2 × 17,267 retained
event objects plus Map entries. Disk growth to 61.7 MB is consistent with this
history. This is **retained state, not an unreachable-object leak**, and it is
**not bounded by a protocol limit**. It is intentionally needed for replay and
deduplication, so if the process is expected to run indefinitely this needs an
explicit retention/segmentation decision or a documented bytes-per-event budget.

### 2.2 O(history) transient copies (explains high peaks and sawtooth RSS)

- The soak harness previously called `readReplica()` (read the entire events
  file, split and JSON.parse every line) in the per-iteration catch-up wait and
  in every sample. For a growing 17k-event log this is a large repeated
  allocation and it contaminated the RSS signal. It has been removed from the
  hot path in the instrumented harness; runtime diagnostics provide counts, and
  the product replication path is exercised through its normal APIs.
- The product `replication.ts` `readLocalStoreEventsAfter()` still reads and
  parses the whole source event file, then filters by cursor, on source ticks.
  The retained state is bounded by the outbound limits, but this is O(history)
  transient work as the source log grows.
- `CoordinationAuthority.persist()` serializes the whole ledger with
  `JSON.stringify(this.ledger, null, 2)` on each request; the ledger contains
  bounded locks/tasks/fences/seen-requests/events. With ~59.8k coordination
  requests per 24h this creates recurring full-ledger strings/buffers. The
  retained ledger is bounded, but the transient allocation is large and
  increases as tasks grow toward their 4,096 cap.
- Replication state files are reloaded/re-written per batch/receipt; their
  logical bounds are explicit (seen events 4,096; accepted 64; held 32; outbound
  queue 128; sent 256; receipts 64), so they are not unbounded, but they churn
  memory transiently.

These transient full-history copies are the best explanation for RSS peaks
around 484 MB and the large GC-like drops without a restart. They are allocation
high-water, not evidence of an unreachable-object leak.

### 2.3 Bounded authority/coordinator/replication state

- Authority ledger: locks 4,096; tasks 4,096 (completed tasks are not pruned;
  the soak reached 1,329); fences 4,096; seen requests 512; audit events 2,048;
  seen operator nonces 2,048.
- Coordinator: `knownTasks` is populated from task responses and is never
  pruned within one coordinator instance; the client fence maps are persisted
  and bounded by the task/resource ledgers. They grow progressively in 24h but
  are far below the size of the event history.
- Replication outbox/receipt data is file-backed and bounded; relay queue and
  outbound queue were 0 throughout. Relay caches have explicit caps; relay RSS
  stayed around 65–81 MB.
- E2E nonce/key caches were not exercised by the old soak. C now adds
  coordination E2E; the requester key is ephemeral per pending request and the
  authority has one node E2E key, so the new path does not add per-event
  retained plaintext. The new instrumented soak must confirm this.

### 2.4 Conclusion

The previous RSS rise is best classified as **intended retained history
(especially unbounded FileStore event history) plus large transient full-history
allocations causing V8/allocator high-water**, not a proven classic memory leak.
That is not a clean bill of health: FileStore retention is unbounded and must be
explicitly accepted or bounded, and the missing heap/external/GC/retention
measurements prevented a quantitative leak distinction.

## 3. Instrumentation added without forced GC or restart

`scripts/run-federation-7.4-soak.mjs` now records, at every sample:

- `process.memoryUsage()`: `process_rss_bytes`, `heap_used_bytes`,
  `heap_total_bytes`, `external_bytes`, `array_buffers_bytes`;
- `v8.getHeapStatistics()`: heap size limit, malloced/peak malloced memory,
  native/detached contexts; selected `v8.getHeapSpaceStatistics()` spaces;
- passive `PerformanceObserver` GC counts/duration (`gc_cycles`,
  `gc_major_cycles`, `gc_total_ms`) — no `global.gc()` call;
- retention counters: authority locks/tasks/fences/seen requests/events/operator
  nonces; source A event count and event-map size; replica event count and map
  size; outbound queued/sent/receipt counts; coordinator pending, known tasks and
  fence-map sizes; relay queue/FD/RSS and disk;
- the per-iteration catch-up uses runtime event counts rather than parsing the
  entire replica JSONL; sampling no longer parses the replica history.

The final summary also records final heap/external/GC values and a final
retention snapshot. `scripts/analyze-federation-soak.mjs` now emits trend stats
for all of these series and records both the last-sample RSS and the final
summary RSS separately.

The final 1h and 24h runs must be run with this instrumentation on the C product
candidate. Acceptance will use heapUsed/retention/cache counters and the
instrumented retention series, not RSS alone. The existing run's evidence is
preserved; no old-commit soak is counted for the new candidate.
