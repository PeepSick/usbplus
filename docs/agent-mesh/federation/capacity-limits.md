# Federation capacity limits and known retention gaps

Status: **Phase 7 is closed; federation remains experimental and off by default.**
This is the capacity baseline at closure (2026-12-18). The explicit retention
work is tracked separately in owner issue **#116** (the issue is the source of
follow-up scope; no unbounded claim is silently accepted here).

## 1. Unbounded / progressive items

1. **FileStore event history is unbounded.** `FileStore` retains every event in
   `events[]` and the `eventById` idempotency map; there is no trim, segment or
   age limit. The 24h C soak had 17,267 source-A events and 17,267 events in each
   of replica B and C, with disk at ~61.72 MB. This is retained history, not an
   unreachable-object leak, but it is not bounded by a protocol limit.
2. **Replication source reads are O(history).** `readLocalStoreEventsAfter()`
   reads/parses the source `events.jsonl` and then filters by cursor on source
   ticks. The resulting transient allocation high-water is visible in RSS and
   heap-space peaks. Issue #116 covers incremental event reading.
3. **Completed tasks are not pruned.** The authority task ledger is capped at
   4,096, but terminal tasks remain in the ledger until the cap; the 24h soak
   reached 1,329 completed tasks and every authority persist serializes the full
   ledger. Issue #116 covers completed-task archiving.

## 2. Coordination authority

| Resource | Limit |
|---|---:|
| Lock records (`locks`) | 4,096 (old finished locks pruned only after overflow) |
| Task records (`tasks`) | 4,096 (terminal tasks not pruned) |
| Resource fence records (`fences`) | 4,096 |
| `seen_requests` response cache | 512 |
| Audit `events` | 2,048 |
| `seen_operator_nonces` | 2,048 |
| Accepted request sequence lag | 10,000 |
| Request freshness / max TTL | 5 min / 2 min |
| Operator scope max age / TTL | 5 min / 10 min |
| Lock lease max | 1 hour |
| Task claim lease max | 10 minutes |

## 3. Replication

| Resource | Limit |
|---|---:|
| Batch size | 256 events / 1 MiB |
| Seen event ids per origin | 4,096 |
| Accepted/seen batches per origin | 64 |
| Held gap batches | 32 |
| Maximum gap | 64 batches |
| Outbound queued batches | 128 |
| Outbound sent records | 256 (4 x accepted-batch window) |
| Destination receipts | 64 |
| Relay receipts | 64 |
| Origins | 64 |
| Per-origin batch rate | 120 / minute |

## 4. Relay defaults

| Resource | Limit |
|---|---:|
| Frame size | 2 MiB |
| Concurrent connections | 64 |
| Messages per minute per connection | 240 |
| Store-and-forward queue (`queueLimit`) | 64 |
| Queued batches total / per origin | 512 / 64 |
| Queued bytes | 32 MiB |
| Queue batch TTL | 24 hours |
| Pending pairing requests | 512 |

Relay and node nonce/hello caches are separately bounded (4,096 entries with
their TTLs); the E2E nonce cache is 8,192 and the node key-rotation chain is
capped at 64. These are not substitutes for the FileStore/task work in #116.

## 5. Experimental / default-off posture

Federation is not enabled by default. It remains an experimental, opt-in
federation layer: no federation state, relay socket or network call exists until
the operator initializes and explicitly starts it. Local-only mesh behavior is
unchanged and must remain fully usable. Phase 7 is closed; Phase 8 has not
started. No final federation release or tag has been approved.
