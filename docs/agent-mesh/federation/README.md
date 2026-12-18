# Phase 7.0 - federation specification and implementation record

Status: **Phase 7 closed 2026-12-18.** The 7.0-7.4 federation implementation and final qualification on C candidate `be81aff` are complete and the owner accepted the results. Federation remains **experimental and off by default**; no final federation release or tag has been approved, and Phase 8 has not started. The release gate's only remaining blocker is the separate final-release approval. Current capacity limits and retention follow-up are in [capacity-limits.md](capacity-limits.md) and issue #116.


## Documents

| Document | Covers |
|---|---|
| [protocol.md](protocol.md) | `usb-mesh-federation/v1`: node identity, pairing, signed batches, replay protection, origin sequence, protocol binding, E2E encryption |
| [threat-model.md](threat-model.md) | trust boundaries (especially the untrusted relay), attackers, mitigations, residual risk |
| [state-machines.md](state-machines.md) | node, pairing, batch receive, cross-node lock, partition states |
| [failure-semantics.md](failure-semantics.md) | partition, split-brain, fencing, lease expiry, stale holder, fail-closed vs advisory |
| [key-lifecycle.md](key-lifecycle.md) | node keys, E2E keys, pairing codes, rotation, revocation, recovery |
| [compatibility.md](compatibility.md) | modes, protocol versions, capability matrix, local-only guarantees |
| [adversarial-test-plan.md](adversarial-test-plan.md) | 7.1+ security suites and evidence bar |
| [capacity-limits.md](capacity-limits.md) | Current capacity limits, unbounded FileStore retention and retention follow-up (issue #116) |

## Non-negotiable boundaries (from the approval)

1. The relay is **not** an identity authority; node identity is a persistent Ed25519 key.
2. Pairing, revocation and rotation are **operator-controlled** on each node.
3. Signed messages carry **replay protection, origin sequence and protocol version binding**.
4. **DIRECT payloads are end-to-end encrypted**; the relay operator cannot read them.
5. During a network partition, **cross-node WRITE locks fail closed**.
6. Split-brain, fencing tokens, lease expiry and stale holders are explicitly specified.
7. If a fencing token cannot be enforced on the resource, the lock is **advisory**, and the
   system says so.
8. **No global exactly-once or global ordering** is claimed. Ordering is per origin.
9. Local mode keeps working independently when the relay is down; federation is **off by
   default**; the relay is **self-hosted** (no mandatory SaaS).

This directory is documentation, not a feature flag: no distributed code, dependency or CI
job exists until 7.1 is approved.

## Implementation status — phase 7.1 (appended 2026-12-14)

**7.1 was implemented first; 7.2, 7.3 and 7.4 are appended below. Phase 7.4 and C are complete and Phase 7 is closed; federation remains experimental and off by default.** The normative text above is unchanged.
Only this scope exists today:

| 7.1 deliverable | Location |
|---|---|
| persistent Ed25519 node key (`node_id`, challenge signing, relay pin) | `packages/mesh/src/federation/{identity,paths}.ts` |
| federation state (`UNPAIRED/PAIRING/PAIRED/DEGRADED/REVOKED`), peer records, revocation set, hashed pairing tokens, atomic 0600 persistence | `packages/mesh/src/federation/state.ts` |
| one-time ≤10 min token bound to workspace + both node ids; `pair`/`approve` operator actions | `packages/mesh/src/federation/pairing.ts` |
| WSS client: TLS 1.3, pinned relay key, relay-signed nonce, node proof, replay cache | `packages/mesh/src/federation/client.ts` |
| operator pairing, revocation, unpair, fail-closed authorization, daemon | `packages/mesh/src/federation/node.ts` |
| revocation records, broadcast, relay-signed freshness, fail-closed evaluation | `packages/mesh/src/federation/revocation.ts` |
| self-hosted relay package (WSS server, registry, routing, revocation fanout, limits, health) | `packages/mesh-relay/` |
| CLI | `usb mesh federation init\|status\|pair\|approve\|revoke\|unpair\|health\|up` |
| tests (3 OS, offline) | `scripts/check-federation-7.1.mjs` |
| evidence (same host / loopback, **not** physical multi-machine) | `evidence/federation/2026-12-14/` |

Implementation notes that matter to the spec above:

- Federation remains **off by default**: no key, state, socket or background process exists until
  `usb mesh federation init`; the local daemon never imports federation at startup.
- The relay is **not** an identity or policy authority. Membership exists only as a peer record
  created by the two operators' `pair`/`approve` actions. A relay frame that claims
  authorization (`relay.authorize`, `pair.grant`, …) is refused and recorded as
  `federation_not_paired`.
- Pairing tokens are stored as `sha256(code | workspace_id | requester_node_id | target_node_id)`
  only; the raw code never touches disk. Single use is enforced on both nodes and at the relay.
- **No batch replication, no receive/ordering, no E2E DIRECT content and no cross-node locks or
  tasks exist in 7.1** (`protocol.md` §3–§5, `state-machines.md` §3–§4 are still specification).
  The relay has no store-and-forward queue: only pairing/revocation/health control frames are
  routed, and only between live sessions.
- Revocation freshness is the relay's signed revocation generation/digest. It is a liveness
  statement, not authorization: a missing, stale, rolled-back or wrongly signed snapshot makes
  peer authorization fail closed (`federation_revocation_unverified`).
- Crypto/dependencies: `node:crypto` Ed25519 only, `ws` for transport. Self-hosted relay only;
  no hosted service and no extra npm dependency.
- The TLS fixture under `packages/mesh/tests/fixtures/tls/` is committed **test-only** and
  explicitly not a secret.
- Evidence is labelled `same_host_loopback`, `physical_multimachine: false`; real two-host
  validation still requires its own recorded run.

**Historical 7.1 boundary:** 7.2 event replication/receipts/cursors and 7.3 cross-node
locks/tasks with fencing were not part of the 7.1 change. **7.2 is now implemented** (see the
appended 7.2 and 7.3 sections); **7.3 is implemented** with code, CLI authority commands and tests.
Phase 7.4 and the C qualification are complete; Phase 7 is closed.

### 7.1 residual risks (recorded, not hidden)

- Superseded by the 7.1 hardening section below: a node key can no longer ask the relay to
  revoke another node. A federation-wide revocation requires an **operator** signature over a
  scoped statement, and the relay verifies it plus its pinned operator registry and generation
  high-water mark before applying anything.
- Traffic analysis (who/when/size) remains visible to the relay operator; 7.1 has no payload
  content to hide yet, and 7.2's E2E design is unchanged.
- Same-host loopback evidence is not physical multi-machine validation; two-host runs remain a
  separate manual gate.
- The relay's health endpoint is unauthenticated on its bind address (default loopback). It now
  exposes only `{ok,status,protocol_version}` (no ids/counts/versions). Bind it carefully if
  exposed via a reverse proxy.

## 7.1 security hardening (appended 2026-12-14)

**Additive hardening on top of the merged 7.1. At the time of this hardening 7.2/7.3 were not started; both are appended below.**

- **Operator identity is separate from the node key.** `federation init` (or
  `federation operator-init`) creates `<state>/federation/operator.key`
  (`usb-mesh-operator:<base32>`), which signs membership-affecting actions. It is owner-only:
  POSIX 0600 / Windows `icacls`-verified ACL (see `protocol.md` §10.6).
- **`distrust` ? `revoke`.** `federation distrust <node>` is local-only (no frame, peer
  membership untouched). `federation revoke <node>` is federation-wide and requires an operator
  signature over `{workspace_id, target_node_id, action:"revoke", generation, issued_at,
  expires_at, nonce}`; the relay refuses node-key-only revocation, bad/forged/unpinned operator
  signatures, wrong workspace/target/action, expired scopes and replayed nonces.
- **Rollback protection.** The relay keeps a durable per-workspace high-water mark and the node
  keeps its own; a lower/equal generation or a rolled-back snapshot fails closed
  (`federation_revocation_stale`) and is never accepted silently.
- **Minimal health.** `GET /health` and `relay.health`: `{ok,status,protocol_version}` only.
- **Tests/evidence:** `scripts/check-federation-7.1-hardening.mjs` (3-OS CI, no skips) and
  `evidence/federation/2026-12-14-hardening/` (same-host loopback, `physical_multimachine:false`).
- **Residual risk:** a compromised *operator* key is workspace authority (protect/backup it);
  operator pinning is trust-on-first-use from a fully verified pairing; local distrust is local;
  deleting the relay state file resets the relay high-water (nodes fail closed until restored);
  Windows ACL protection is best-effort against local administrators.



## Implementation status - phase 7.2 (appended 2026-12-14)

**7.2 is implemented: replicated events, receipts, durable cursors and E2E DIRECT/TEAM/BROADCAST.
7.3 is appended in section 12.**

| 7.2 deliverable | Location |
|---|---|
| signed batch envelope, canonical payload, chain hash, shape/limits, destination & relay receipts | `packages/mesh/src/federation/batch.ts` |
| per-origin inbound cursor/chain/gap/held/replay/rate/storage engine; outbound bounded queue and local FileStore pull; crash-atomic pending apply | `packages/mesh/src/federation/replication.ts` |
| daemon runtime: local events -> signed batches -> relay; apply inbound idempotently to a replica FileStore; verify and record both receipt kinds | `packages/mesh/src/federation/replication-runtime.ts` |
| E2E X25519 + HKDF-SHA256 + AES-256-GCM, per-agent key store/rotation retention, signed key records, trust pins, nonce registry | `packages/mesh/src/federation/e2e.ts` |
| relay store-and-forward queue (durable TTL / per-origin / byte bounds), pairing-derived routing, relay receipts, destination receipt forwarding | `packages/mesh-relay/src/{server,state,protocol}.ts` |
| tests (3 OS, offline, real relay + real node daemons) | `scripts/check-federation-7.2.mjs` |
| evidence (same host / loopback, **not** physical multi-machine) | `evidence/federation/2026-12-14-7.2/` |
| adversarial suites | `packages/mesh/tests/adversarial/federation-{batch,e2e}.test.ts` in the 12-suite runner |

Design facts and boundaries:

- **Batch:** canonical Ed25519 signature over `{batch_id, workspace_id, origin_node_id,
  origin_seq, prev_batch_hash, created_at, protocol_version, recipients[], events[], receipt_for}`
  (all fields except `signature`). `origin_seq` is strictly increasing per origin and
  `prev_batch_hash = sha256(canonical previous signed batch)`. At most 256 events / 1 MiB. The
  signed `recipients` list is routing metadata the untrusted relay may see.
- **Receive:** per origin, signature/workspace/protocol/recipient/replay-window/rate checks,
  duplicate batch id is idempotent, old seq with new content is `federation_replay`, a wrong
  `prev_batch_hash` is `federation_chain_mismatch`, a missing seq is held and reported as
  `federation_sequence_gap` (never jumped), excess gap state is bounded, and the cursor/chain
  plus pending events are written in one atomic rename before idempotent event-id application.
  A crash mid-apply/cursor is recovered by replaying pending events; no loss and no duplicate.
- **Local-first:** outbound batches are signed and persisted before any network I/O; the queue
  is bounded and local events continue to append while the relay is down. The relay stores
  batches for paired offline peers with TTL/per-origin/byte limits and drops them on revocation.
- **Receipts:** a relay receipt (signed by the relay) proves only acceptance/storage/forwarding
  and is never delivery. A destination receipt (signed by the paired destination node) carries
  batch id, origin id, origin_seq and applied_seq and is created only after durable apply.
  Forged/mismatched receipts are refused; relay receipts are never recorded as destination proof.
- **E2E:** each agent has a persistent X25519 key; the public half is signed by the agent's
  Ed25519 identity. A random content key encrypts the payload with AES-256-GCM; the key is
  wrapped per recipient with X25519 ECDH + HKDF-SHA256. AAD binds schema/mode/workspace/
  protocol/message id/sender identity+key id/public key and every recipient identity. Nonces
  are random and tracked so reuse/replay is refused. Sender keys resolve only through pinned
  signed records; substitution and rollback are refused. Rotation retains old keys for a
  bounded window; expired retention is a hard decrypt failure. A content-bearing batch that
  cannot be decrypted is refused whole (`federation_decrypt_failed`).
- **Access control:** workspace-bound signed batches, explicit recipients, paired-only relay
  routing, and revoked/distrusted checks at both relay and destination. A revoked node gets no
  new content (queued batches dropped, local authorization/recipient selection stop, reconnect
  refused).
- **No global ordering / no exactly-once:** ordering is per origin; delivery is at-least-once
  with idempotent event-id application. No UI or evidence may imply a total order.
- **Tests:** `scripts/check-federation-7.2.mjs` (offline, 3 OS, real relay + real node daemons)
  covers batch integrity, replay/rollback/gap, limits, cursor crash/restart, receipts, E2E
  capture/keys/nonces/rotation, cross-workspace/unauthorized/revoked and local-first partition.
  The adversarial runner now required twelve suites at 7.2 (the original ten plus `federation-batch`
  and `federation-e2e`) with strict PASS/FAIL/INCOMPLETE and no skips; 7.3 adds a thirteenth suite, `federation-coordination`.
- **7.3 (now implemented in section 12):** at 7.2 time no distributed locks/tasks existed;
  the 7.3 authority, fencing and task state machines are recorded in phase-7.3-authority.md.

### 7.2 residual risks (recorded, not hidden)

- Loopback evidence is not physical multi-machine validation; clock skew, NAT and real partition
  behavior on two hosts remain a separate release exercise.
- The relay remains untrusted for integrity/confidentiality but is trusted for availability: it
  can delay/drop batches and cause TTL-expiry gaps, and it sees routing metadata. DIRECT
  ciphertext content stays opaque to it.
- E2E protects payload, not metadata. Agent private-key compromise or a compromised operator
  key defeats the corresponding authority; there is no escrow.
- The replication daemon applies verified inbound events into a dedicated append-only replica
  FileStore; wiring arbitrary application semantics (locks/tasks/Councils) is 7.3+ work.
- Rotation announcements are signed key records with retention; there is no online attestation
  and no automatic key-erasure guarantee beyond the local bounded-retention store.
- Receipts are not a durable ledger at the relay: if the origin is offline a destination receipt
  can be dropped and is re-emitted on idempotent re-delivery. Delivery is at-least-once.
- If a relay was upgraded from 7.1 without re-pairing, it has no pairing record for existing
  peers and refuses store-and-forward until operators re-pair through the upgraded relay.
## 12. Implementation notes - phase 7.3 (appended 2026-12-14)

**7.3 distributed locks/tasks is implemented.** The authority model is recorded in
[phase-7.3-authority.md](phase-7.3-authority.md). In short:

- one operator-designated authority node per workspace owns durable lock and task state;
- the relay only routes signed `coordination.request` / `coordination.response` frames and
  cannot mint a grant, fence, lease, task transition or receipt;
- grants bind `authority_node_id`, `authority_epoch`, `workspace_id` and
  `canonical_resource_id`; a per-resource monotonic fence and lease generation persist in
  `<state>/federation/coordination/authority-ledger.json`;
- there is no automatic authority failover, quorum or leader election. An unreachable
  authority means cross-node WRITE/EXCLUSIVE acquire/renew and task mutations fail closed;
- lease expiry uses the authority's own monotonic clock (wall-clock rollback cannot make a
  lease live again); clients pin the highest epoch and per-resource fence they have seen;
- at 7.3 time every distributed lock was explicitly `enforcement: "advisory"`; 7.4.2 adds operator-registered enforced mode. The mesh does not
  intercept arbitrary real file/port/process writes; a stale holder cannot renew/claim in
  the mesh, but a real safety boundary requires a resource adapter that checks the fence;
- when a valid authority designation exists, the local mesh daemon refuses local
  `WRITE`/`EXCLUSIVE` locks in that workspace (`federation_lock_authority_required`), so the
  local-only namespace cannot bypass the federated namespace. Local READ/SHARED and the
  entire local-first mode without a designation are unchanged.

Historical statements in sections 9-11 that say 7.3 was not started are retained as
phase-accurate history. Current code and tests implement 7.3 and 7.4; Phase 7 is closed.
## 7.4 hardening — 7.4.1 authority recovery (appended 2026-12-14)

Phase 7.4 and C are complete; Phase 7 is closed. Phase 8 and the final federation release are not approved; federation remains experimental and off by default.
7.4.1 adds operator-signed authority checkpoints, safe bootstrap for fresh clients,
checkpoint-chain/epoch continuity, a designation latch that resists file deletion
or corruption, and an explicit `federation authority clear --confirm` local-only
downgrade. See [phase-7.4-authority-recovery.md](phase-7.4-authority-recovery.md).
Full rollback remains undetectable without external trusted state; this is stated
explicitly rather than solved by trusting the relay or adding consensus.
## 7.4 hardening — 7.4.2 resource enforcement (appended 2026-12-14)

7.4.2 adds the advisory/enforced protocol distinction, operator-signed
enforcement registry, signed grant fence tokens, resource-adapter contract and
the reference fenced KV adapter for `custom:` resources. Stale signed tokens are
rejected at the real mutation, with a per-resource lock serializing fence-check
and write. Filesystem resources remain advisory; symlink/hardlink/case/8.3/
mount-bind cases are assessed and documented, not claimed as enforced. See
[phase-7.4-resource-enforcement.md](phase-7.4-resource-enforcement.md).
## 7.4 hardening — 7.4.3 security audit and durability (appended 2026-12-14)

The 7.0-7.4.2 security audit re-checked privilege separation, key lifecycle,
replay/rollback/forgery, workspace isolation, relay/compromised-node boundaries,
metadata confidentiality, bounded state and chaos/durability. It found and fixed
corrupt-state reset paths (authority ledger, client high-water, replication
cursors/outbound, E2E trust/nonce) that now fail closed with
`federation_state_corrupt`. At the time of this audit, open blockers were node-key rotation, relay-readable coordination metadata, ENOSPC/long-duration soak and physical multi-machine evidence; all were subsequently closed by the 7.4/C qualification. Final release remains unapproved. See
[phase-7.4-security-audit.md](phase-7.4-security-audit.md) and
[phase-7.4-flaky-tests.md](phase-7.4-flaky-tests.md). Final federation release is
not approved.
## 7.4 hardening — 7.4.4 multi-machine qualification preparation (appended 2026-12-14)

The 7.4.4 runbook and evidence validator are prepared; **physical/independent-host
qualification is PASS** (2026-12-15 and C rerun 2026-12-18). Same-host loopback, single-host containers, fixtures,
incomplete scenarios and secret-containing bundles never validate to PASS. The
validator requires three distinct non-loopback hosts with Windows/Linux/macOS
coverage, WSS relay, all required scenarios runtime-observed PASS and no secret
flags. See
[phase-7.4-multimachine-qualification.md](phase-7.4-multimachine-qualification.md)
and evidence/federation/2026-12-14-7.4-multimachine/README.md. User-provided
host access/provisioning is required before the multi-machine gate can run.
## 7.4 hardening — 7.4.5 standardization readiness (appended 2026-12-14)

Public specification package added under [spec/](spec/README.md): versioned
`usb-mesh-federation/v1` specification, draft-2020-12 wire schemas,
language-independent canonical/signature/batch/coordination/E2E vectors,
conformance profiles, version/compatibility policy, RFC/change process and
security disclosure procedure. `scripts/check-federation-vectors.mjs` validates
the committed vectors and schemas. No new language SDKs or feature expansion;
final release remains unapproved; physical multi-machine qualification is PASS.
## 7.4 hardening — 7.4.6 release gate (appended 2026-12-14)

Release-gate verification is added as a local runner and checklist. Current
verdict is **BLOCKED only for the separate final-release approval** and final
release is **NOT approved**. The owner accepted final qualification and merged PR #115; federation remains experimental and off by default. The independent-host D rerun, C coordination E2E
relay-confidentiality check and instrumented 1h+24h soak are complete on
`be81aff`; node-key/authority rotation is merged (#112) and the coordination
metadata residual is closed by C. See
[phase-7.4-release-gate.md](phase-7.4-release-gate.md).
## 7.4 hardening — durability and soak (appended 2026-12-15)

ENOSPC/torn-write fault injection now covers the authority ledger and
replication origin: failed persistence cannot leave a false grant/cached
success or apply/ACK an uncommitted batch, and durable state recovers on retry.
A local soak harness (`scripts/run-federation-7.4-soak.mjs`) keeps a real relay,
authority ledger/coordinator and two clients alive and measures latency, RSS,
disk, queue, replica growth and controlled restart/partition behavior. B and
final-candidate (`8a9c86c`) 1h and 24h soak runs are complete with 0 errors;
the C-candidate instrumented 1h+24h soak (`be81aff`) is complete in
`evidence/federation/2026-12-18-7.4-soak-c/`. The older
`evidence/federation/2026-12-17-7.4-soak/` bundle is preserved, not counted for
the new candidate. The release gate remains BLOCKED only for separate human
approval. See [phase-7.4-durability.md](phase-7.4-durability.md) and
[phase-7.4-soak-memory-analysis.md](phase-7.4-soak-memory-analysis.md).

## 7.4 hardening — coordination metadata (appended 2026-12-15)

Coordination metadata inventory and relay log/state minimization are recorded in
[phase-7.4-coordination-metadata.md](phase-7.4-coordination-metadata.md): the
relay no longer logs `action` or any payload, does not persist coordination
frames, and C now protects payload/result with signed X25519/AES-GCM E2E
envelopes. The independent-host C rerun passed a relay log/state/SIGUSR2 heap
snapshot leakage check; see
[phase-7.4-coordination-e2e.md](phase-7.4-coordination-e2e.md). Metadata that
remains relay-visible (routing, action, timing, ciphertext size) is documented.
The gate remains BLOCKED only for separate human release approval.

## 7.4 hardening — node-key and authority rotation (appended 2026-12-15)

Stable-node-id key rotation is implemented end-to-end on loopback: key files,
relay high-water/`key.rotate`, rotated pairing, chain-aware batches, receipts,
coordination and revocation, E2E compatibility, rotate-node CLI, and
operator-signed authority epoch rotation with checkpoint-chain continuity,
fence/token preservation and a stale-process fail-closed guard. Compromised
authority replacement remains a separate procedure. Independent-host authority restart/partition, D qualification and final soak are complete on `be81aff`; the gate is blocked only for separate final-release approval. See [phase-7.4-node-key-rotation.md](phase-7.4-node-key-rotation.md).