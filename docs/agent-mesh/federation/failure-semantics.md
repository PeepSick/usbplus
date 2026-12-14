# Federation failure semantics

Status: specification (7.0). These are the behaviors 7.1+ must implement and test.

## 1. Guarantees (and non-guarantees)

**Guaranteed:**
- At-least-once batch delivery per origin while a relay link exists.
- Per-origin ordering (`origin_node_id, origin_seq`); duplicate suppression by event id.
- Fail-closed cross-node WRITE/EXCLUSIVE lock requests during a partition.
- Local-only operation continues when the relay is unavailable.
- Every rejected batch/lock is audited; no partial batch application.

**Not guaranteed (must not be claimed anywhere):**
- Global exactly-once execution.
- Global ordering or a total order across nodes.
- Cross-node atomic transactions.
- That a partitioned node's stale lock cannot have side effects on external resources —
  hence the **advisory** classification when fencing cannot be enforced.

## 2. Relay outage (availability failure)

| Situation | Behavior |
|---|---|
| Relay unreachable at startup | federation stays DEGRADED; local agents unaffected |
| Relay drops mid-batch | sender retries with the same `batch_id` + `origin_seq` (idempotent receive) |
| Relay stores while peer offline | bounded TTL (24 h default); expired batches are dropped and the gap is reported |
| Relay returns | nodes `peer.hello`, resume from last accepted `(origin, seq)`, replay gap |
| Relay permanently lost | operators re-pair against a new relay; federation state stays consistent |

No local feature depends on the relay; the daemon never blocks local operations on network I/O.

## 3. Partition and split-brain

- **Definition:** two or more nodes cannot exchange batches for longer than the federation
  heartbeat timeout (default 30 s).
- **While partitioned:** cross-node WRITE/EXCLUSIVE lock requests return
  `federation_lock_fail_closed`; the requesting agent must degrade (wait, work elsewhere, or
  ask the operator). Local-only locks keep working.
- **Split-brain:** two nodes may both believe they hold the same *advisory* lock. That is
  exactly why cross-node WRITE is fail-closed and why fencing is required for any lock
  classified as enforced.
- **Heal:** exchange cursors; apply missing batches; any conflicting lock/task becomes a
  conflict record. No automatic "last writer wins" for privileged state; operator resolves.

## 4. Fencing and lease expiry

- Each resource has a monotonically increasing `fence`, **incremented at the origin on every
  grant**; the holder includes `fence` in every write/claim.
- A holder whose lease expired cannot renew with the old fence (`fence_stale`); a new grant
  gets `fence+1`.
- The protected resource (or its sidecar) must reject writes with a lower fence than the
  last seen. **If it cannot, the lock is advisory.** The system records
  `enforcement: "advisory"` and never presents it as a safety boundary.
- Lease expiry is decided by the **origin node's clock**, not the requester's; the receiver
  records receipt time for audit only.

## 5. Stale holder scenarios

| Scenario | Result |
|---|---|
| Holder process dies, lease not expired | lock remains held until `expires_at`; no double grant |
| Lease expires, holder returns | renew refused (`lease_expired`/`fence_stale`); must re-request (new fence) |
| Node partitioned while holding a lock | local lock remains; remote grant is fail-closed; on heal the conflict is recorded |
| Operator force-unlock | allowed locally, audited; remote peers see `lock.revoked` |
| Resource deleted/recreated | fence namespace is per resource id; recreated resource starts at a new epoch (documented) |

## 6. Duplicate and reordered delivery

- Receiver dedupes by `event_id` and rejects `origin_seq <= last_seq`.
- A valid batch may arrive twice (at-least-once); handlers must be idempotent by event id.
- Non-idempotent remote actions (e.g., a task transition) are guarded by expected-state
  checks; a duplicate that no longer matches the state is refused, not re-applied.

## 7. Clock skew

- No ordering or lease decision depends on remote clocks.
- `created_at` is informational; `expires_at` is origin-clock based; receivers bound trust by
  receipt time and reject batches older than a configured max age (replay window).

## 8. Crash recovery

| Crash point | Recovery |
|---|---|
| Sender before signing | nothing sent; retry with same batch id |
| Sender after signing, before send | resend; receiver dedupes by batch id/seq |
| Receiver mid-apply | local store is append-only; replay from last committed batch; no partial apply |
| Relay crash | store-and-forward restarts from durable queue; peers resync by cursor |
| Key rotation mid-flight | old-key grace window; batches signed by either accepted until `not_after` |

## 9. Data-loss bounds

- Lost batches are detectable as sequence gaps (never silent).
- Relay TTL expiry surfaces `federation_sequence_gap`; operator chooses resync or accept loss.
- No local data is deleted by federation; revocation stops future delivery but does not erase
  already-applied audited events.

## 10. Operator-visible failure surface

Every failure maps to a stable code (`protocol.md` §8), an audit entry, and a Command Center
state (node DEGRADED, gap, conflict, lock fail-closed, revocation). The UI never shows
"connected" when the relay link is down or the chain is unverified.

## 9. Hardening failure semantics (7.1-hardening, appended)

These were additive to 7.1; 7.2 batch behavior is appended below; 7.3 lock/task behavior is appended in section 11.

| Failure | Node behavior | Relay behavior |
|---|---|---|
| Operator signature missing on `federation.revoke` | local revocation record is written (defense in depth) but the global action reports `broadcast: refused` with the relay code | refuses `relay.operator_signature_required`; no revoked-set write; refusal persisted in `relay.json.refusals` |
| Operator signature invalid / operator key not pinned | frame refused (`operator_signature_invalid` / `operator_not_authorized`) | same, no state change |
| Scope mismatch (workspace/target/action) or expired scope | refused | `relay.workspace_mismatch` or `relay.operator_scope_invalid`, no state change |
| Replayed operator nonce | refused | `relay.operator_nonce_replayed`, no state change |
| Revocation generation ? high-water | local high-water never lowered; stale frame refused | `relay.revocation_stale`, no revoked-set write |
| Relay restored from an older `relay.json` (rolled-back snapshot generation) | freshness fails closed with `federation_revocation_stale`; the node keeps its own high-water and refuses federated authorization until a snapshot ? high-water is presented | serves whatever generation it has; it does not lower anything implicitly |
| Relay state file lost/reset | nodes with a prior high-water fail closed; operators must restore relay state or explicitly re-establish authority | starts at generation 0 (new installation semantics) |
| Operator key unavailable | `federation revoke`/`distrust` fail with `federation_operator_required`; pairing fails the same way; transport/pairing frames already pinned still authorize | unaffected |
| Local distrust | authorization returns `federation_distrusted`; inbound pairing/revoke/unpair frames from that peer are recorded and refused; peer record is left intact | unaffected and unaware (nothing is sent) |
| Windows ACL cannot be applied/verified | key creation/load fails with `federation_node_key_permissions` (fail closed) | n/a (relay key is not in this scope) |

Fail-closed rule of thumb: a missing, malformed, stale, rolled-back or unpinned operator
statement never becomes "trusted"; it becomes a refusal that is visible locally (status/log)
and, for relay actions, durably recorded.

## 10. Phase 7.2 failure semantics (appended 2026-12-14)

7.2 implements the row-level batch behaviour for replicated events; the cross-node lock/task
rows are implemented by the 7.3 single authority (section 11).

| Failure | Node / relay behavior |
|---|---|
| Relay unreachable | local Store and daemon continue; outbound signed batches are persisted in a bounded queue (default 128) and no new batch is accepted while full (`federation_queue_full`); retry uses the same batch id/seq |
| Relay drops mid-batch | sender resends the same signed batch; receiver dedupes batch id and event ids, so no duplicate apply |
| Relay stores while peer offline | bounded durable queue (TTL 24 h default, total/per-origin/byte caps); on reconnect the relay flushes the queue; expiry surfaces as `federation_sequence_gap` and no jump |
| Missing batch | held, gap reported; replay of missing batches drains held batches in origin order; beyond the gap bound needs operator resync |
| Duplicate/reordered delivery | exact duplicate batch id/seq is idempotent; a different batch at an old seq is `federation_replay`; events dedupe by event id |
| Crash mid-apply/cursor | cursor/chain + pending events commit in one atomic rename; restart replays pending idempotently - no loss and no duplicate apply |
| Receipt forged/mismatched | refused as `federation_receipt_invalid`; relay receipt is never accepted as destination delivery |
| Encrypted content cannot decrypt | whole batch refused with `federation_decrypt_failed`; no partial apply |
| Relay captures traffic | sees routing metadata and E2E ciphertext only; never DIRECT plaintext or an unwrapped content key |
| Revoked node | relay drops its queued batches and routes nothing new to it; local authorization/recipient selection stop and reconnect fails `federation_revoked` |
| Relay upgraded without pairing records | store-and-forward routing is refused until operators re-pair through the upgraded relay |

Guarantees remain per-origin ordering and at-least-once delivery; global ordering and
exactly-once are not claimed. 7.3 lock/task failure semantics are appended in section 11.
## 11. Phase 7.3 failure semantics (appended 2026-12-14)

7.3 implements the cross-node lock/task rows that were specification in sections 1-10.
The authority model and its limitations are in
[phase-7.3-authority.md](phase-7.3-authority.md).

| Failure | Node / authority behavior |
|---|---|
| Authority unreachable | no new cross-node WRITE/EXCLUSIVE grant; acquire/renew/claim fail closed (`federation_authority_unavailable`); relay never queues coordination frames; local-only mode without a designation is unaffected |
| Relay drops mid-request | requester times out fail-closed; an applied request's response is cached by request id and an exact retry returns the same signed response; no second apply |
| Authority crashes/restarts | durable ledger reloads fences, leases, tasks, request cache and clock floor; old fences are not reused; in-flight retry is idempotent or refused as replay |
| Authority restored from an older snapshot | clients that saw a higher epoch/fence reject the response (`federation_authority_rollback` or task fence stale); a brand-new client with no high-water is a documented residual risk |
| Wall clock rollback at authority | `effectiveNow` stays at the persisted monotonic floor; leases do not move backwards; rollback is recorded |
| Wall clock jump (suspend/resume) | leases expire conservatively on the authority clock |
| Stale/expired holder | renew/release/claim refused (`federation_lock_expired`, `federation_fence_stale`, task stale attempt); next grant has a higher fence |
| Operator force-revoke / node revocation | active locks revoked, task attempts invalidated; revoked node cannot acquire/renew/claim/complete; irreversible started work becomes `UNKNOWN` |
| Duplicate task assignment | refused (`federation_task_already_assigned` or version conflict); no second assignment |
| Lost acknowledgement | exact request retry returns cached response; version/attempt unchanged |
| Duplicate completion | exact request retry is idempotent; a different completion after the attempt is no longer current is refused |
| Agent crash during irreversible work | claim lease expiry moves task to `UNKNOWN` with reconciliation required; no automatic retry/reassignment; operator-scoped reconcile only |
| Asymmetric partition | isolated holder cannot renew; its lease expires at the authority; another node gets a higher fence; stale renewal refused; reconnect sync drops stale local knowledge |
| Cross-workspace or alias lock | canonical id includes workspace; aliases normalize to one id; wrong workspace is refused before state change; node-prefixed namespace is invalid |
| Malicious relay | cannot forge requests/responses, mutate signed results or mint operator scopes; may delay/drop frames, which fails closed |
| Local bypass attempt | local daemon refuses local WRITE/EXCLUSIVE in a workspace with a valid designation; local READ/SHARED remains available |
| Storage exhaustion | bounded lock/task/request/event/operator-nonce state; request/field limits; relay queue/frame/rate limits remain in force |
| Real-resource safety | default `advisory`; `enforced` only for operator-registered adapter-backed resources with a signed fence checked at mutation; filesystem/process resources stay advisory; a non-cooperating writer is outside the mesh fence |

Guarantees remain explicit: single designated authority, durable monotonic fencing under
the stated rollback limitation, signed request/response, idempotent retry and fail-closed
partition behavior. No global ordering, exactly-once execution, automatic failover or
Byzantine consensus is claimed.
## 12. Phase 7.4.1 authority recovery failure semantics (appended 2026-12-14)

| Failure | Behavior |
|---|---|
| Fresh client without checkpoint | coordination refused with `federation_authority_bootstrap_required`; no authority request is sent |
| Checkpoint tampered/wrong workspace/wrong authority/wrong epoch/unpinned operator | refused (`federation_authority_checkpoint_invalid`, `federation_workspace_mismatch`, `federation_operator_not_authorized`, `federation_authority_epoch_mismatch`) |
| Checkpoint sequence regression or same-sequence fork | `federation_authority_checkpoint_rollback`; local high-water is never lowered |
| Broken checkpoint link (`previous_checkpoint_hash`) | `federation_authority_checkpoint_rollback` |
| Authority re-designation without a new checkpoint | `federation_authority_bootstrap_required` |
| Designation file deleted or corrupted | latch still reserves local WRITE; daemon remains fail-closed |
| Explicit `authority clear --confirm` | designation, checkpoint and latch removed; local-only WRITE allowed after daemon restart; other nodes are not notified |
| Full snapshot rollback + old valid checkpoint + fresh client | indistinguishable from a legitimate fresh bootstrap; documented external-state limitation |
| Authority node self-bootstrap | seeds from its own durable ledger; no external checkpoint required |
## 13. Phase 7.4.2 enforcement failure semantics (appended 2026-12-14)

| Failure | Behavior |
|---|---|
| Enforced request for resource/adapter not in operator registry | `federation_fence_unenforceable`; no advisory fallback |
| Enforcement registry invalid/unpinned | authority refuses enforced grants; advisory grants still follow their own labels |
| Forged/tampered fence token or advisory token at enforced adapter | `federation_fence_unenforceable`; no mutation |
| Stale signed fence token after a higher fence reached the adapter | `federation_fence_stale`; value/fence unchanged |
| Concurrent mutations with fence N and N+1 | adapter lock serializes; final value is fence N+1; older token is rejected if it runs later |
| Corrupt adapter fence/value state | fail closed (`federation_fence_unenforceable`) |
| Stale/busy adapter lock | fail closed (`federation_enforcement_unavailable`); no auto-break |
| Crash after fence persistence before value write | old token is already stale; stale lock must be cleared by operator |
| Filesystem resource | always advisory; symlink/hardlink/case/8.3/mount-bind alias assessment reasons are explicit |
| Non-cooperating writer | outside adapter/mesh fence; no general filesystem/process protection claim |

No automatic failover, global ordering or exactly-once claim is added.