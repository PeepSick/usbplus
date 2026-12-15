# Phase 7.4.1 — authority recovery, safe bootstrap and downgrade resistance

Status: **implemented as an independent PR; phase 7.4 continues in further PRs.**

This note closes the authority-rollback gaps left by 7.3 without adding
automatic failover or consensus. It defines the operator checkpoint, the
bootstrap rule for a fresh client, the checkpoint chain, and the explicit
local-only downgrade path.

## 1. What changed from 7.3

7.3 pinned an authority epoch and per-resource fence high-water in each client's
durable state. That protects a client that has already seen a higher value, but a
brand-new client with no local high-water has no way to distinguish a fresh
authority from one restored to an older snapshot. The relay is untrusted and
there is no external monotonic witness.

7.4.1 therefore adds:

- an **operator-signed authority checkpoint** (`usb-mesh-coordination-checkpoint/v1`);
- a **safe bootstrap rule**: a fresh remote coordinator refuses to operate until
  it verifies a checkpoint signed by an operator pinned for the workspace;
- a **checkpoint chain**: every checkpoint carries `checkpoint_seq` and
  `previous_checkpoint_hash`; a client stores the highest accepted sequence and
  hash and rejects regression, a same-sequence fork, or a broken link;
- a **local latch** written with the designation; deleting or corrupting
  `authority.json` does not re-enable local-only WRITE locks;
- an explicit `federation authority clear --confirm` operator downgrade.

The authority node itself seeds from its own durable ledger; it does not need a
checkpoint to operate.

## 2. Checkpoint format

```json
{
  "schema": "usb-mesh-coordination-checkpoint/v1",
  "workspace_id": "ws_...",
  "authority_node_id": "usb-mesh-node:...",
  "authority_public_key": "...",
  "authority_epoch": 1,
  "checkpoint_seq": 1,
  "previous_checkpoint_hash": null,
  "fence_high_water": { "file:src/a.ts": 7 },
  "lease_generation_high_water": { "file:src/a.ts": 7 },
  "task_claim_fence_high_water": { "task_...": 3 },
  "clock_ms": 1800000000000,
  "issued_at": "2026-...Z",
  "nonce": "cp_...",
  "operator_id": "usb-mesh-operator:...",
  "operator_public_key": "...",
  "signature": "..."
}
```

The operator key signs the canonical payload of every field except `signature`.
The authority public key must derive to `authority_node_id`; the operator id
must derive to `operator_public_key`; that operator must be this node's own
operator key or pinned for the workspace by pairing. A tampered, unsigned,
wrong-workspace, wrong-authority, wrong-epoch or unpinned-operator checkpoint is
refused (`federation_authority_checkpoint_invalid`,
`federation_operator_not_authorized`, `federation_workspace_mismatch`,
`federation_authority_epoch_mismatch`).

The checkpoint does not expire. Its freshness is an operator responsibility: an
old but valid checkpoint is indistinguishable from a current one to a client
that has never seen a newer value (section 6).

## 3. Safe bootstrap

When a coordinator starts without a local authority:

1. Load local client state (`client-state.json`).
2. If local state already observed an epoch, fence or checkpoint, the 7.3
   high-water rules continue to apply; a checkpoint is optional.
3. If local state is fresh (no observed high-water), load `checkpoint.json`.
   - Missing checkpoint -> `federation_authority_bootstrap_required`; the
     coordinator does not send any request.
   - Invalid checkpoint -> refuse and keep coordination off.
   - Valid checkpoint -> seed `authority_epoch_high_water`,
     `fence_high_water`, `task_claim_fence_high_water`,
     `checkpoint_seq_high_water` and `checkpoint_hash`; then continue.
4. If the checkpoint names another authority node/key than the designation,
   refuse. Re-designation requires a fresh operator checkpoint for the new
   authority; old fence high-water belongs to the old authority's key namespace.
5. If the designation epoch is below the client's pinned high-water, refuse
   (`federation_authority_rollback`).

`federation authority checkpoint [--out FILE]` is run on the designated
authority node. It reads the authority ledger and signs the snapshot with the
operator key. The command always advances the local chain head
(`<state>/federation/coordination/checkpoint.json`); `--out` additionally copies
the same signed checkpoint to the requested path. Copy the newest head to every
fresh client. A client that sees a checkpoint chain must accept only the next
sequence linked by the previous hash.

This makes a fresh client fail closed instead of trusting the first authority
response it happens to receive. It does **not** create an external witness: the
operator-supplied checkpoint is the trust anchor.

## 4. Designation deletion, corruption, rollback and local-only downgrade

- `writeCoordinationAuthorityConfig` writes a persistent latch
  (`authority.latch`, containing the workspace id) whenever a designation is
  installed.
- The local mesh daemon reserves local WRITE/EXCLUSIVE locks if either the
  designation file or the latch is present for this workspace.
- Deleting only `authority.json` leaves the latch: local WRITE remains refused.
- Corrupting `authority.json` leaves the latch and/or fails closed: local WRITE
  remains refused.
- Restoring an older designation below the client's pinned epoch fails
  `federation_authority_rollback`; the latch still blocks local WRITE.
- Replacing the authority node requires a fresh designation and a fresh
  operator checkpoint; a client will not silently switch authority namespaces.
- **Explicit** local-only downgrade is `federation authority clear --confirm`.
  It removes the designation, checkpoint, latch and any local enforcement
  registry and prints that other federated nodes are not notified. This is an operator policy action, not a
  remote or accidental bypass. Other nodes may still rely on cross-node locks;
  the operator must coordinate the downgrade (or revoke/unpair this node) before
  relying on local-only locking. A daemon must be restarted to observe the
  cleared guard (the guard is fail-closed at startup).
- An attacker with write access to the local state directory or daemon process
  can remove both latch and guard; local OS-user compromise is outside this
  threat model. The latch protects against accidental deletion and simple
  file-only downgrade attempts, not same-user root.

## 5. Recovery and restore procedures

### 5.1 Normal authority restart

Keep `authority-ledger.json`. Restart the authority daemon. Fences, leases,
tasks, request cache and the monotonic clock floor reload. Clients continue to
use their pinned high-water. No checkpoint is required for an already-observed
client.

### 5.2 Restore the authority from a backup

1. Stop the authority daemon.
2. Restore the chosen `authority-ledger.json` and authority/operator state under
   the same workspace and authority node identity.
3. Start the authority daemon and confirm the expected epoch/fence high-water.
4. Export a new operator checkpoint (next sequence, linked to the previous
   checkpoint hash) and install it on clients.
5. Clients that had observed a higher fence/epoch will refuse the restored
   response; either restore a newer ledger or treat this as an operator-approved
   rollback event and re-bootstrap only with an explicitly accepted checkpoint.

### 5.3 Lost authority state

If the ledger is lost, a fresh ledger starts at the genesis fences with the same
designation epoch unless the operator re-designates with a higher epoch. Clients
with pinned high-water will reject its lower fences. Operators must not treat
this as a normal recovery: an explicit re-designation and fresh checkpoints are
required, and any old grants must be considered invalid. The relay cannot
reconstruct authority state.

### 5.4 Normal authority signing-key rotation (same stable authority identity)

Use this only when the old authority key is not compromised. It preserves the
authority node identity, ledger, fences, locks and tasks.

1. Stop the authority daemon; `authority rotate` refuses while its runtime PID
   is alive.
2. On the authority node run `usb mesh federation authority rotate`. The command
   generates a new key, dual-signs the stable-node-id rotation chain, signs a
   higher-epoch designation with explicit previous epoch/node/key fields, and
   writes the next checkpoint without breaking checkpoint sequence continuity.
3. Start the authority on the new epoch. The durable ledger keeps all fences,
   locks and tasks; cached responses and active grant tokens are re-signed with
   the new authority key. Old private key material is discarded.
4. Distribute the new designation and checkpoint to every client. Clients pin
   the new epoch/checkpoint; old-authority-key responses/checkpoints and old
   epochs are rejected. A stale live authority process fails closed via the
   designation/current-epoch guard.

### 5.5 Compromised authority / authority node replacement

Use this separate procedure when the authority key or authority state is
compromised. Do not treat it as normal rotation: the old authority node identity
is revoked/replaced and a fresh ledger/checkpoint chain is required.

1. Stop or fence the old authority at the relay/network layer and revoke its
   node identity through the operator path.
2. Create a new authority node identity and a fresh ledger for the workspace.
3. Sign an operator replacement designation with a higher epoch, the new
   authority node/key, and explicit previous-authority node/key transition
   fields (the previous stable authority node id records the replacement).
4. Export a fresh checkpoint for the new authority (sequence starts its own
   chain) and install it, with the new designation, on every client.
5. Clients with the old authority node/key require that checkpoint; they do not
   carry fence high-water across authority namespaces. Old-authority state and
   keys cannot produce accepted new-epoch objects.

### 5.6 Local-only downgrade

1. Ensure no other node relies on federated locks/tasks for this workspace, or
   revoke/unpair this node through the operator path.
2. Stop local daemons.
3. Run `federation authority clear --confirm` on the node(s) being downgraded.
4. Restart local daemons. Local WRITE locks are allowed again.
5. Do not delete only `authority.json`; the latch will keep local WRITE refused.

## 6. What cannot be detected without external trusted state

- A full authority snapshot rollback that is accompanied by an old but valid
  operator checkpoint, and a fresh client with no local high-water or checkpoint
  chain, is indistinguishable from a legitimate fresh bootstrap. There is no
  external monotonic witness, transparency log, relay trust or quorum in the
  protocol.
- A checkpoint is operator-signed, not time-bounded. An old checkpoint still
  verifies. Freshness must come from the operator's distribution channel and
  the client's checkpoint chain/high-water.
- An operator key compromise can sign both a rolled-back checkpoint and a
  designation. Operator key compromise is the root trust failure and is outside
  the protocol's ability to detect.
- A same-user attacker who can delete the latch and the daemon's guard can
  re-enable local WRITE. Local OS-user compromise is outside this model.
- The relay cannot prove freshness; it only routes signed frames. Adding relay
  trust, consensus or automatic failover is explicitly not part of 7.4.

## 7. Tests

- `packages/mesh/tests/adversarial/federation-checkpoint.test.ts` (new 14th
  adversarial suite): safe bootstrap refusal, valid checkpoint seeding, tamper /
  wrong-workspace / wrong-authority / wrong-epoch / unpinned-operator refusal,
  contiguous checkpoint chain, rollback and same-sequence fork rejection,
  designation epoch rollback, authority-change re-bootstrap, and local-authority
  seed from its own ledger.
- `scripts/check-federation-7.3.mjs` (77 checks after the 7.4 C metadata sentinel addition;
  real relay + daemon + node clients) additionally covers: no checkpoint ->
  fresh client refuses; operator
  checkpoint verifies on peer; corrupting `authority.json` does not re-enable
  local WRITE; deleting `authority.json` while the latch survives still refuses
  local WRITE; explicit `authority clear --confirm` restores local-only WRITE.
- The 7.3 evidence generator now installs/verifies an operator checkpoint and
  records its sequence and peer verification.

**Residual risk remains:** same-host loopback evidence is not physical
multi-machine validation; no automatic failover, global ordering, exactly-once
or Byzantine consensus is claimed; full rollback detection without external
trusted state is impossible and is recorded above.
