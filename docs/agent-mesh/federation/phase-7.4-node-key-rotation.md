# Phase 7.4 A — node signing-key rotation (closed/qualified)

Status: **implemented and qualified on candidate `be81aff`; Phase 7 is closed.** Relay/peer/CLI integration, independent-host restart/partition coverage and the C qualification evidence are complete. Federation remains experimental and off by default; no final federation release or tag is approved.

## 1. Chosen identity model

`node_id` is the **stable identity anchor** derived from the genesis node key:

```
node_id = usb-mesh-node:<base32(sha256(genesis_public_key))>
key_id  = ed25519:<base32(sha256(public_key))>
```

Rotation changes the authorized signing key and `key_id`, not `node_id`.
Pairing records, relay routing, revocation entries, replication origin cursors,
coordination request/fence namespaces and enforcement fence namespaces remain
keyed by the stable node id. A rotated node is not a new principal.

This resolves the ambiguity in key-lifecycle.md §4: `old_id`/`new_id` are the
old/new **key ids**; a future spec revision should rename them explicitly to
`old_key_id`/`new_key_id` and document the genesis-anchor rule.

Compromise recovery remains distinct: a compromised key is handled by
operator-signed node revocation plus re-pairing a fresh identity; normal
rotation requires the old key's dual signature and operator authorization and
must never be accepted as recovery from a compromised identity. A compromised
old key can still sign during its grace window, so normal rotation is not a
remediation for key compromise; the operator must revoke the stable node id and
onboard a new node identity. Operator-key compromise is the root trust failure
(see phase-7.4-authority-recovery.md).

Mixed-version behavior is fail-closed: a relay or peer that predates the
rotation fields will reject a rotated node's hello/pairing/batch signatures
rather than silently downgrade to old-key-only acceptance. Rotate only after all
participants that must verify the chain are upgraded.

## 2. Rotation record and chain

New wire constants/types in `packages/mesh/src/federation/protocol.ts`:

- `usb-mesh-federation-key-rotation/v1`
- `usb-mesh-federation-key-rotation-scope/v1`
- `FEDERATION_NODE_KEY_ROTATION_MAX_CHAIN = 64`
- `FEDERATION_NODE_KEY_ROTATION_MAX_GRACE_MS = 24h`

A rotation record contains stable `node_id`, monotonic `generation`, old/new
key ids and public keys, `previous_record_hash`, `not_before`/`not_after`,
`reason`, an operator-signed rotation scope, and `old_key_signature` /
`new_key_signature` over the canonical record payload. The operator scope binds
workspace, target node, action (`rotate`), generation, old/new key ids, grace
window, issuance/expiry and a nonce. Both node keys and the operator signature
must verify; the operator key must be pinned/authorized by the verifier.

`packages/mesh/src/federation/key-rotation.ts` provides:

- scope/record/chain canonical payloads and record hashing;
- `createNodeKeyRotationRecord` (dual signs and operator-signs);
- `verifyNodeKeyRotationRecord` (dual signature, operator authorization,
  key-id derivation, workspace/node/generation/previous-hash bindings, grace
  bound);
- `verifyNodeKeyRotationChain` (genesis anchor, contiguous hash-linked chain,
  monotonic generation, current key head);
- key-window resolution (`keyRotationAcceptedKeys` / `resolveKeyRotationKey`)
  for current and grace-accepted retired keys.

New stable error codes: `federation_key_rotation_invalid`,
`federation_key_rotation_stale`, `federation_key_rotation_fork`,
`federation_key_chain_invalid`, `federation_key_retired`,
`federation_key_unknown`.

## 3. Local identity v2

`NodeIdentity` now carries `key_generation`, `rotation_chain` and
`genesis_public_key`; v1 key files still load as generation 0. `writeNodeIdentity`
persists a v2 file after rotation, `createRotatedNodeIdentity` builds the dual-
signed/operator-authorized successor while preserving `node_id`/fingerprint, and
`nodeIdentityFromFile` verifies the genesis anchor, chain head and current key
before returning a rotated identity. Owner-only file permissions remain. A v2
file stores only the current private key; the retired private key is discarded
at rotation while retired public keys/records stay in the chain for grace and
audit. Peers reject retired signing keys after their `not_after`.

The network paths below (relay handshake, `key.rotate`, batches, receipts and
coordination request verification) are now partially chain-aware. Pairing,
revocation, enforcement, CLI and some authority paths are not; a rotated key
file still must not be deployed for a full workload until those are complete.

## 3b. Relay handshake and peer key-chain delivery (partial)

The relay now verifies a rotated `node.hello` chain (dual signatures, operator
scope, genesis anchor, generation/previous-hash continuity), stores a per-node
key high-water/chain record in durable relay state, refuses generation rollback
and forks, and delivers the signed chain to paired peers as `key.rotate` before
queued batches. A node that receives `key.rotate` verifies it against pinned
operator keys and its stored peer chain, refuses rollback/forks, and updates the
peer's current key/generation/chain.

Unrotated nodes keep the original `node.hello` shape (the new fields are
optional). The relay-side verifier is a standalone copy (relay has no dependency
on the node runtime). After a local rotation the running node must reconnect
with the v2 identity; no CLI/daemon reload yet.

Pairing messages (request and approval) now carry optional requester/approver
rotation-chain fields signed by the node key; the relay and peer verification
resolve the chain head and require the rotation operator to match the pairing
operator. Pairing records store the peer's current key, genesis anchor,
generation and chain so a rotated node can be paired with a new peer without a
separate `key.rotate`. The real-relay 7.1 check now proves a rotated node pairs
through the relay, the paired target goes offline, the relay restarts and the
target receives the signed rotation chain, while the old-key hello is refused
using the persisted key-generation high-water. This is loopback-only, not
physical multi-machine evidence.

## 3c. Chain-aware batch, receipt and coordination request verification

`FederationNode.peerKeyring(nodeId, now)` verifies the peer's stored chain
against pinned operator keys and returns the current key plus retired keys still
inside grace. The replication runtime passes this keyring to batch verification
(origin) and destination-receipt verification (recipient); old/new keys both
work during grace and retired keys fail with `federation_key_retired`.
Coordination requester resolution now carries the same keyring and
`verifyCoordinationRequestSignature` checks the request's `key_id` against it.

Revocation records now verify the signer against the same keyring (the node's
own or the paired revoker's current+grace keys); the relay also accepts a
revoker key from its stored node-key chain within grace and rejects retired keys.

### Authority designation, checkpoint and response rotation

Authority designations and checkpoints now carry optional stable-node-id rotation
chain fields; the verifier resolves the chain head to the current authority key
and binds the operator-signed authority identity. A designation can additionally
carry explicit previous-epoch/previous-authority-node/previous-key transition
fields. Authority responses are verified with a **current-key-only** keyring;
old authority keys are not accepted for grants/responses. Checkpoints verify the
authority chain and epoch/key binding and continue the checkpoint sequence.

Normal authority rotation is a separate operator procedure:
`usb mesh federation authority rotate` requires the authority daemon stopped and
a valid current designation, requires the durable ledger epoch to match the
designation, generates a dual-signed key rotation under the same stable authority
node id, writes an operator-signed higher-epoch designation carrying the rotation
chain and previous-epoch/key fields, and writes the next checkpoint
(`previous_checkpoint_hash` continues the chain). The old private key is
discarded. On startup the new authority keeps fences, locks and tasks; it bumps
the durable ledger epoch, re-signs cached responses and active grant tokens with
the new key, and persists them. `CoordinationAuthority` also has a fail-closed
`isCurrent` guard: if a live authority's on-disk designation epoch/key/chain no
longer matches the running process, it refuses requests instead of issuing
grants.

**Compromised authority recovery is a different procedure.** It replaces the
authority node identity and uses a fresh ledger/checkpoint for the new authority,
with the operator-signed replacement designation recording the previous
authority node/key. Clients with the old authority require the new designation
and fresh checkpoint; old authority state cannot be carried across. This is the
authority-replacement path in phase-7.4-authority-recovery.md, not normal
rotation.

Under the normal single-authority procedure, old and new authority processes
cannot both produce accepted authority: the rotation record is signed by the old
and new authority keys, the CLI refuses while the old daemon is running, and the
stale live-process guard fails closed if a newer designation is written. With no
consensus/quorum (a deliberate non-goal), a fully isolated copy of an old
authority state/key is indistinguishable from a compromised authority; clients
that have the new designation/checkpoint reject old-epoch/old-key objects and the
operator must revoke/replace a compromised authority. This limitation is
documented rather than hidden behind the rotation mechanism.

## 3d. rotate-node CLI

`usb mesh federation rotate-node [--reason TEXT]` loads the local v2 identity,
requires a pinned operator, refuses while a federation daemon is alive,
generates the successor key, dual-signs the rotation with operator authorization
and writes the v2 chain atomically. It can run before or after pairing; pairing
with a rotated node is supported through the optional pairing chain fields. It
prints the stable node id, generation, old/new key ids, grace window and record
hash, then the operator restarts `federation up` so the relay/peers receive the
chain. It never prints private key material.

## 4. Tests currently present

`packages/mesh/tests/adversarial/federation-rotation.test.ts` validates record
creation, dual/operator signatures, tampered/missing signatures, unauthorized
operator keys, generation/rollback/fork/gap rejection, stable node id on a
two-step chain, old-key grace-window acceptance, v2 key file round-trip,
two-step local rotation and chain-tamper rejection, relay-delivered `key.rotate`
application with rollback/fork refusal against stored peer state, old/new-key
batch and destination-receipt acceptance during grace with retired-key refusal,
old/new-key coordination request and revocation verification, the `rotate-node`
CLI writing a v2 chain, retired-key refusal, a rotated requester/approver
pairing exchange with stable node ids, agent E2E DIRECT content carried in a
batch signed by a rotated node, authority designation/checkpoint/response
rotation with old-key rejection, fence/token preservation across the epoch
transition, stale-process fail-closed guard, replacement-authority designation,
and the `authority rotate` CLI continuing the checkpoint chain. A real-relay 7.1
check proves rotated `node.hello` acceptance, stale-generation refusal, rotated
pairing and offline chain delivery after a relay restart (7.1 now 80 checks).

The full adversarial runner passes with the new suite; this suite is a
foundation test, not full node integration evidence.

## 5. Still required before the blocker can close

1. **Node key file v2 / local identity**: implemented (generation, chain,
   genesis anchor, v2 round-trip, owner-only files). Exposure of key generation
   in the general `federation status` surface and automatic old-key pruning after
   grace remain.
2. **CLI**: `federation rotate-node` is implemented with operator authorization,
   generation, dual signing, reason/status output, daemon-stop check and no
   private key material; automatic retired-key deletion/retention policy remains.
3. **Peer keyring**: chain head/generation storage, `key.rotate` verification,
   rollback/fork refusal, old/new key acceptance for batches, destination
   receipts, coordination requests and revocation, and pairing with a rotated
   node are implemented; enforcement tokens and real-relay pairing qualification
   remain. Distrust/revocation stay keyed by the stable node id, so every key in
   the chain is covered.
4. **Relay**: rotated `node.hello` chain verification, durable per-node key
   registry/high-water, `key.rotate` delivery (before queued batches on connect
   and on update), rollback/fork refusal, rotated pairing and offline chain
   delivery after a relay restart are implemented and tested on loopback.
   Remaining: mixed-version behavior and a queued-batch-plus-chain restart
   qualification.
5. **Enforcement/authority**: pairing, revocation, authority designation,
   checkpoint and response verification are chain-aware; normal authority
   rotation and compromised-authority replacement are separate procedures.
   `FencedKvAdapter` accepts the rotated authority chain/current key, and active
   grant tokens are re-signed on the authority epoch transition. Remaining:
   end-to-end authority rotation/restart/partition evidence on multiple hosts
   and mixed-version qualification; no automatic failover/quorum/consensus.
6. **Offline/pending behavior**: unknown/newer-key batches must be held or
   refused; queued old/new-key batches must behave per grace; rotation records
   must not depend on frame ordering; acks/retention/deletion must survive
   restart.
7. **Tests**: real-relay pairing/offline-chain delivery, E2E compatibility,
   authority chain/response/checkpoint verification, fence/token preservation,
   rollback guard and replacement designation are covered on loopback/library
   paths. Real multi-host authority restart/partition and mixed-version
   qualification remain.

Until these are done, node-key rotation remains an **open release-gate
blocker**; final federation release is not approved.
