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
