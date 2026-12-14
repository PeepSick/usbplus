# Federation state machines

Status: specification (7.0). Transitions are normative for 7.1 tests.

## 1. Node lifecycle

States: `UNPAIRED → PAIRING → PAIRED → DEGRADED → REVOKED`; `PAIRED ↔ ROTATING`.

| From | Event | Guard | To | Side effects |
|---|---|---|---|---|
| UNPAIRED | `operator.pair.start` | relay reachable, workspace valid | PAIRING | signed pairing request, one-time code (TTL 10 min) |
| PAIRING | `pair.approve` (both sides) | code valid, fingerprints confirmed | PAIRED | membership records, audit, `peer.hello` |
| PAIRING | `code.expire` / `pair.deny` | — | UNPAIRED | code invalidated, audit |
| PAIRED | relay disconnect | — | DEGRADED | local work continues; federation queues/retries |
| DEGRADED | relay reconnect + hello | node key proof ok | PAIRED | resume from per-origin cursors |
| PAIRED/DEGRADED | `operator.revoke` | local operator | REVOKED | signed revocation broadcast, batches to/from node refused |
| REVOKED | operator re-pair | explicit operator action | PAIRING | new pairing, fresh node key recommended |
| PAIRED | `operator.rotate` | old key signs new key | ROTATING | announce, grace window, then PAIRED with new key |

A node never leaves REVOKED by itself; only an operator action can re-pair it.

## 2. Pairing handshake

```
A: pair_request(sig_A, ws, nonceA, expires)
B: operator enters code = H(request)
B: pair_approve(sig_B, code_hash, ws, nonceB)
A: peer_hello(sig_A, relay_nonce)
B: peer_hello(sig_B, relay_nonce)
both: PAIRED (membership only; no trust granted)
```

Failure at any step leaves both sides UNPAIRED; partial approvals expire with the code TTL.

## 3. Batch receive (per origin)

States per `(workspace, origin_node_id)`: `NO_PEER → TRUSTED_PEER → IN_SYNC ⇄ GAP → REVOKED`.

| State | Condition | Action |
|---|---|---|
| NO_PEER | no pairing record | drop, audit `federation_not_paired` |
| TRUSTED_PEER | paired, chain/seq valid | apply, append receipt, IN_SYNC |
| IN_SYNC | `seq == last+1`, `prev_hash` matches | apply, advance cursor |
| GAP | `seq > last+1` | hold, request resync; never jump |
| REVOKED | revocation seen | drop all batches from origin |

Any signature/chain/version failure → drop the **whole batch**, audit, no partial apply.

## 4. Cross-node resource lock

States: `FREE → REQUESTING → GRANTED → RELEASING → FREE`; `GRANTED → EXPIRED`;
`GRANTED → REVOKED (operator)`; `REQUESTING → FAIL_CLOSED`.

| From | Event | Guard | To |
|---|---|---|---|
| FREE | lock.request (WRITE/EXCLUSIVE) | origin node reachable, fencing enforceable | GRANTED |
| FREE | lock.request during partition | cross-node WRITE/EXCLUSIVE | FAIL_CLOSED |
| GRANTED | lease.renew | holder, before expiry, fence matches | GRANTED |
| GRANTED | lease.expire | origin clock passes expires_at | EXPIRED |
| GRANTED | operator.force_unlock | local operator, audited | REVOKED |
| EXPIRED/REVOKED | new lock.request | — | GRANTED with `fence+1` |
| GRANTED | stale holder renew (after expiry) | fence lower than current | refused `fence_stale` |

If the resource cannot enforce a fencing token (no atomic CAS/sidecar check), the grant is
recorded as **advisory**: it may coordinate cooperative agents but is not a safety
guarantee, and the UI/CLI must label it so.

## 5. Partition behavior

States: `CONNECTED → PARTITIONED → HEALING → CONNECTED`.

- **CONNECTED:** batches flow; locks as above.
- **PARTITIONED:** local agents keep working; federation outbound queues (bounded); inbound
  absent. Cross-node WRITE/EXCLUSIVE lock requests are **refused** (fail-closed).
  Cross-node READ/SHARED may continue only for local data; remote reads are stale-labeled.
- **HEALING:** exchange cursors, replay missing batches, resolve conflicts:
  - lock conflicts → conflict record + operator decision (deny / revoke holder / requeue);
  - task conflicts → last-writer is not automatically trusted; task state conflicts are
    surfaced, not silently merged;
  - duplicate events → dedupe by event id.
- Partition never promotes a stale holder; fencing prevents a post-partition write.

## 6. Defaults

- Federation is **disabled** until `usb mesh federation init` + explicit pairing.
- A node with no relay runs exactly as today (local-only).
- No background federation process starts without operator opt-in.

## 7. Implementation notes — phase 7.1 (appended)

Implemented in 7.1: §1 node lifecycle (except `ROTATING`, which is not implemented), §2 pairing
handshake (token + operator approval on both nodes, then the relay-key-proof handshake), and
the revocation/freshness rules that gate those transitions. §3 (batch receive), §4
(cross-node lock) and §5 (partition/merge of batches/tasks/locks) are **not implemented**;
7.2 is appended below; 7.3 is appended in section 9.

| Spec transition | 7.1 implementation |
|---|---|
| `UNPAIRED → PAIRING` | `federation pair` writes an OUTBOUND PENDING token (hashed) and sends `pair.request`; the target stores an INBOUND PENDING token. |
| `PAIRING → PAIRED` | target operator `federation approve --code` sends a node-signed `pair.approve`; the initiator verifies workspace, both node ids, token hash, request nonce, signature and expiry, then both persist a `PAIRED` peer record. |
| `PAIRING → UNPAIRED` | token TTL expiry or `pair.deny` (the CLI exposes expiry; deny is handled by the library). |
| `PAIRED → DEGRADED` | relay session close; the daemon persists `DEGRADED` and keeps retrying with exponential backoff. Local mesh work is untouched. |
| `DEGRADED → PAIRED` | successful challenge/`node.hello`/`relay.ready` handshake. A *new* relay session is required; no state is rewritten. |
| `PAIRED/DEGRADED → REVOKED` | local operator `federation revoke` writes and signs the record locally first; a received signed revocation for this node also forces `REVOKED`. The relay terminates live connections and refuses reconnects. |
| `REVOKED` never leaves by itself | the node refuses to pair/connect; only a fresh operator action on a new identity can pair again. 7.1 deliberately has no un-revoke. |

Additional 7.1 rules enforced by tests:

- Membership requires a **local operator action on both nodes**; the relay cannot move a node to
  `PAIRED` and any relay authorization claim is refused and recorded.
- A revoked node is refused **and** its live relay connection is terminated immediately; the
  local revocation set and relay revoked set both survive restarts.
- Authorizing a peer requires pairing **and** verifiable revocation freshness. If the signed
  relay snapshot is missing, stale (default window 5 minutes), rolled back or wrongly signed,
  authorization returns `federation_revocation_unverified` (fail-closed).
- Revocation is not key deletion: the revoked node id stays in the set so replayed messages from
  that identity stay rejected.


## 8. Implementation notes - phase 7.2 (appended 2026-12-14)

7.2 implements the batch-receive state machine in section 3 for replicated events:
`NO_PEER -> TRUSTED_PEER -> IN_SYNC <-> GAP` and `REVOKED`. The cursor, chain hash, seen
event ids and held gap batches persist under `<state>/federation/replication/origins/`.
A gap is held and reported (`federation_sequence_gap`), drained in origin order once the
missing batch arrives, or surfaced to the operator for explicit resync when it exceeds the
bound. No state silently jumps the sequence. Duplicate/reordered delivery is idempotent by
event id; an exact duplicate batch is not re-applied.

Section 5's batch partition/heal behaviour is implemented at the replication level: local
events continue while the relay is down, outbound is queue-bounded, and missing batches on
heal are recovered by cursor/gap handling. Cross-node **lock/task** conflict merging and
fencing (section 4 and the lock/task parts of section 5) are **not implemented** - phase 7.3
is not started. Receipts are split: relay receipt = accepted/stored/forwarded; destination
receipt = durably applied by the destination.
## 9. Implementation notes - phase 7.3 (appended 2026-12-14)

Sections 4 and 5 (cross-node lock/task state machines, partition/heal for them) are now
implemented by the single workspace authority described in
[phase-7.3-authority.md](phase-7.3-authority.md). Historical "7.3 not started" notes in
sections 7-8 remain phase-accurate history.

| Specification transition | 7.3 implementation |
|---|---|
| `FREE -> GRANTED` | authority grants after mode-conflict check; fence and lease generation increment in the durable ledger |
| `GRANTED -> GRANTED` (renew) | holder node+agent, lock id and current fence required; lease must still be active |
| `GRANTED -> RELEASED` | holder node+agent, active lease |
| `GRANTED -> EXPIRED` | authority monotonic clock passes `expires_at`; no requester clock is consulted |
| `GRANTED -> REVOKED` | operator scope on `lock.revoke`, or signed node revocation at the authority |
| `FAIL_CLOSED` | authority/relay unavailable: new WRITE/EXCLUSIVE grant refused, no local fallback, no queued authority request |
| partition/heal | reconnect `coordination.sync`; stale holders cannot renew; new holders get a higher fence; conflicts can be resolved by explicit operator revoke |

Task transitions are documented in section 4 of the authority note. Every task mutation
names the current `attempt_id` and claim fence; an attempt superseded by handoff/cancel,
expired by the authority clock, or owned by a revoked node is refused. `UNKNOWN`
(reconciliation required) is preserved for ambiguous irreversible outcomes and cannot be
auto-retried, auto-cancelled or auto-reassigned.

At 7.3 time the mesh labelled every distributed lock `enforcement: "advisory"`; 7.4.2 adds an operator-registered enforced adapter path. It does not
intercept arbitrary real-resource writes. A local daemon in a workspace with a valid
authority designation refuses local WRITE/EXCLUSIVE locks. This is a fail-closed
namespace guard, not an OS-level fence.
## 10. Phase 7.4.1 authority bootstrap/checkpoint states (appended 2026-12-14)

- Fresh remote coordinator: `NO_HIGH_WATER -> (no checkpoint) BOUNDARY_REFUSED`
  (`federation_authority_bootstrap_required`); `NO_HIGH_WATER -> (valid
  operator checkpoint) BOOTSTRAPPED`, pinning epoch/fence/task high-water and
  checkpoint sequence/hash.
- Existing client: `OBSERVED -> (checkpoint seq == stored && hash matches)
  OBSERVED`; `OBSERVED -> (seq < stored or same-seq fork or broken link)
  CHECKPOINT_ROLLBACK_REFUSED`; `OBSERVED -> (next linked seq) OBSERVED`.
- Authority node: `FRESH_AUTHORITY -> seeded from own durable ledger`, no
  external checkpoint required.
- Local designation: `DESIGNATED(latch) -> delete/corrupt authority.json ->
  LATCH_HELD (local WRITE still refused) -> authority clear --confirm ->
  LOCAL_ONLY`. A latch is never removed by deleting only the designation file.