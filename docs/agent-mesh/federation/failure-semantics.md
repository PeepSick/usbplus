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

These are additive to 7.1; 7.2/7.3 behavior is still unimplemented.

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
