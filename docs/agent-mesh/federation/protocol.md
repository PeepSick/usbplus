# Federation protocol — `usb-mesh-federation/v1`

Status: specification. No implementation. This protocol composes with the existing local
`usb-mesh-protocol/v1`; it does not replace it.

## 1. Identities

| Identity | Key | Derived id | Notes |
|---|---|---|---|
| Node (machine/daemon) | Ed25519, persistent, `0600` | `usb-mesh-node:<base32(fp)>` | signs batches, pairing and control messages |
| Operator (human authority) | Ed25519, persistent, owner-only file | `usb-mesh-operator:<base32(fp)>` | **distinct from the node key**; signs membership-affecting actions (pairing, federation-wide revoke, local distrust) |
| Agent (already local) | Ed25519 (existing) | `usb-mesh:<base32(fp)>` | unchanged; a node may host many agents |
| E2E content key pair | X25519, persistent per agent | `x25519:<base32(fp)>` | encrypts DIRECT payloads; private key never leaves the node |
| Relay | Ed25519 transport identity | `wss://…` + pinned fingerprint | authenticates the channel only; **no trust authority** |

The relay may route, queue and drop; it cannot mint, rotate or vouch for a node. A node's
identity file is created locally (`usb mesh federation init`) and never uploaded.

**An authenticated node is not an authorized operator.** A node key proves which machine is
talking; it cannot authorize a federation-wide revocation by itself. That is why the operator
identity exists and is created separately (7.1 hardening, §10).

## 2. Pairing (operator-controlled)

1. Node A (operator) runs `usb mesh federation pair --relay wss://… --workspace ws_…`.
   A creates a pairing request signed with its node key: `{workspace_id, node_id,
   relay_url, nonce, expires_at (≤10 min), requested_capabilities}`.
2. Node B (operator) displays a one-time code derived from the request hash; A's operator
   enters it on B (or B scans A's local QR). B records the pairing approval in its audit,
   signed with B's node key.
3. Both nodes exchange `peer.hello` over the relay, each proving possession of its node key
   by signing a relay nonce. The relay binds a session to `node_id` but is not trusted for
   the proof itself.
4. Pairing creates **workspace membership only**. It never grants trust level, resources,
   approvals or Council authority. Those stay local operator decisions.
5. Unpair (`federation unpair`) records a signed revocation; peers refuse future batches
   from that node_id immediately, even if the relay still forwards them.

Pairing codes are single-use, short-lived, bound to workspace + both node ids, and stored
only as hashes. A code is never a credential by itself.

## 3. Batch envelope

Every cross-node delivery is a signed batch:

```json
{
  "schema": "usb-mesh-federation-batch/v1",
  "batch_id": "fb_<ULID>",
  "workspace_id": "ws_...",
  "origin_node_id": "usb-mesh-node:...",
  "origin_seq": 42,
  "prev_batch_hash": "sha256:<hex>",
  "created_at": "2026-…Z",
  "protocol_version": "usb-mesh-federation/v1",
  "events": [ { "event": { }, "content": "optional-e2e-ciphertext" } ],
  "receipt_for": null,
  "signature": { "alg": "Ed25519", "key_id": "ed25519:...", "value": "base64url" }
}
```

- `signature` covers a canonical (JCS/RFC 8785) encoding of **all fields except
  `signature`**, including `protocol_version` and `prev_batch_hash`. Changing any byte
  invalidates the signature.
- `origin_seq` is a per-origin, strictly increasing integer starting at 1. `prev_batch_hash`
  links batches into an origin chain (`sha256` of the canonical prior batch). A receiving
  node rejects a batch whose `prev_batch_hash` does not match the last accepted batch from
  that origin (except a genesis batch with seq 1).
- `events` are existing mesh events (`message.*`, `presence.*`, `lock.*`, `task.*`,
  `decision.*`, `federation.*`). Non-message events carry plaintext coordination metadata.
- **DIRECT message payloads are E2E encrypted** (see §5). The relay sees routing metadata
  (workspace, origin/recipient ids) but not the message text.
- Batches are capped (events ≤ 256, bytes ≤ 1 MiB) and rate-limited per origin.

## 4. Receive, ordering and replay protection

Per origin, the receiver keeps `{last_seq, last_batch_hash, seen_window}`.

1. Verify schema + `protocol_version` is supported; otherwise `federation_version_unsupported`.
2. Verify workspace membership and that the origin is paired (not revoked).
3. Verify Ed25519 signature and `prev_batch_hash` chain.
4. Reject `origin_seq <= last_seq` (`federation_replay`) and `origin_seq > last_seq +
   max_gap` (`federation_sequence_gap`); a gap is closed by replaying missing batches or by
   an explicit operator resync, never by silently jumping.
5. Dedupe individual events by `event_id`; at-least-once delivery is assumed, exactly-once is
   **not** claimed.
6. Append locally in origin order, record a signed receipt batch (`receipt_for=batch_id`)
   and emit local `federation.batch_accepted`.
7. A rejected batch is audited and surfaced; it never partially applies.

**Ordering:** only per origin (`origin_node_id, origin_seq`) and per local scope. There is no
global order and no cross-origin total order; the UI must show the origin node and must not
imply one.

## 5. End-to-end encryption for DIRECT

- Each agent has a persistent X25519 key; the public half is published in its signed agent
  record inside the workspace (never via the relay).
- Sender derives a per-message key with X25519 ECDH (sender private × recipient public) and
  HKDF-SHA256 with `message_id`, `sender_agent_id`, `recipient_agent_id` as context, then
  encrypts with XChaCha20-Poly1305 (or AES-256-GCM where XChaCha is unavailable).
- The ciphertext, nonce and sender E2E public key go into `content`; the relay only sees
  ciphertext. The recipient decrypts locally; a decryption failure is a hard refusal.
- **Multi-recipient** (TEAM/BROADCAST/task channels): a random content key encrypts the
  payload; that key is wrapped per recipient with X25519+HKDF. The relay never receives an
  unwrapped key.
- Key rotation is described in [key-lifecycle.md](key-lifecycle.md). A rotated key is
  announced in a signed `key.update`; old ciphertext stays readable only with retained keys
  (bounded retention policy).
- The relay cannot read DIRECT content even with full relay access; it can still observe
  traffic analysis (who/when/how much), which is documented as residual metadata leakage.

## 6. Control messages

| Type | Direction | Purpose |
|---|---|---|
| `federation.pair_request` / `pair_approve` | node ↔ node (via relay) | operator-approved membership |
| `peer.hello` | node → relay | node key proof + protocol version |
| `batch` | node → relay → peers | signed events |
| `receipt` | peer → origin | signed acceptance receipt |
| `federation.revoke` | operator → relay → peers | federation-wide revocation; requires an operator signature over the scope (§10) |
| `federation.distrust` | local only | never sent: local operator refusal, not a broadcast |
| `key.rotate` / `key.update` | node → peers | node/E2E key rotation announcement |
| `federation.resync` | operator → peer | explicit gap recovery |

All control messages are signed node-to-node; the relay cannot forge them. A
`federation.revoke` additionally carries an **operator** signature; node keys alone never
constitute revocation authority.

## 7. Relay role and transport

- Self-hosted `usb-mesh-relay` (Node process, WSS only, TLS 1.3). No hosted SaaS is required.
- Relay authenticates nodes by node key challenge, routes batches to paired peers, stores
  and forwards while a peer is offline (bounded TTL, e.g. 24 h), and rate-limits.
- Relay is **untrusted for integrity and confidentiality**: it can delay/drop/observe
  metadata, but cannot alter signed batches or read E2E DIRECT payloads.
- Local daemon behavior is unchanged; if the relay is down, local agents continue and
  federation queues/retries or pauses per [failure-semantics.md](failure-semantics.md).

## 8. Error codes (stable)

`federation_version_unsupported`, `federation_not_paired`, `federation_revoked`,
`federation_signature_invalid`, `federation_chain_mismatch`, `federation_replay`,
`federation_sequence_gap`, `federation_workspace_mismatch`, `federation_batch_too_large`,
`federation_rate_limited`, `federation_decrypt_failed`, `federation_lock_fail_closed`.

Failures are audited and never downgraded to "trusted".

## 9. Implementation notes — phase 7.1 (appended)

7.1 implements §1 identities (node + relay), §2 pairing (token/approval) and §6 control
messages limited to pairing/revocation/health. It does **not** implement §3 (batch envelope),
§4 (receive/ordering/replay) or §5 (E2E DIRECT content); at 7.1 time 7.2 and 7.3 were not started; 7.2 is appended in section 11 and 7.3 in section 12.

### 9.1 Transport handshake (`usb-mesh-relay/v1`)

```
relay -> node   relay.challenge  {relay_id, relay_public_key, nonce, issued_at, signature}
node  -> relay  node.hello       {node_id, public_key, workspace_id, nonce, relay_nonce,
                                  issued_at, capabilities[], signature}
relay -> node   relay.ready      {relay_id, session_id, issued_at, revocation, signature}
```

- `wss://` + TLS 1.3 only. The node refuses a relay whose presented key does not hash to its
  pinned `usb-mesh-relay:` id (`--relay-key`), and refuses a plaintext `ws://` URL.
- The relay signs the challenge with its own Ed25519 key; the node verifies the signature,
  requires a fresh `issued_at`, and remembers the nonce for the challenge TTL so a captured
  challenge cannot be replayed in the same process (`federation_challenge_replayed`).
- `node.hello` binds the node key to the relay nonce. The relay verifies the signature,
  derives `node_id` from the public key, enforces a timestamp window, and keeps a per-node
  nonce replay cache. A replayed hello fails `relay.challenge_mismatch`; a spoofed node id fails
  `relay.node_id_mismatch`; a revoked node fails `relay.revoked` and is disconnected.
- `relay.ready` carries a relay-signed revocation snapshot (generation + digest of the sorted
  revoked node ids). It is a **freshness/liveness** statement only; it never authorizes a peer.
  Unknown, stale, rolled-back or badly signed snapshots make peer authorization fail closed.

### 9.2 Pairing and revocation frames

`pair.request`, `pair.approve`, `pair.deny`, `federation.revoke` and `federation.unpair` are
signed by the node key, not by the relay. The relay only validates addressing/binding and
forwards them between live sessions. It sends `pair.forwarded`/`federation.revoke_ack` acks,
never a membership decision.

- Token hash: `sha256(normalized_code | workspace_id | requester_node_id | target_node_id)`.
  Only the hash is stored; the raw code is shown once.
- `federation.revoke` fans out, the relay records the revoked node id, terminates that node's
  live connections, and broadcasts a new signed revocation snapshot. The local node-side
  revocation set is written before the broadcast, so a relay outage cannot un-revoke a peer.
- Health: authenticated `relay.health` over WSS and unauthenticated `GET /health` on the relay's
  loopback HTTP listener return **liveness/readiness only** —
  `{ok, status, protocol_version}`. They never expose node/workspace ids, counts, keys, TLS
  version or dependency versions (7.1 hardening, §10.5).

### 9.3 Error-code mapping (7.1 additions)

Relay errors are mapped to the stable node codes: `relay.revoked → federation_revoked`,
`relay.challenge_mismatch|relay.challenge_replayed|relay.timestamp_skew → federation_replay`,
`relay.signature_invalid → federation_signature_invalid`,
`relay.node_id_mismatch|relay.unauthenticated → federation_not_paired`,
`relay.peer_unavailable → federation_peer_unavailable`,
`relay.rate_limited|relay.connection_limit → federation_rate_limited`, and pairing binding
failures → `federation_pairing_binding_mismatch`. Unknown revocation freshness is
`federation_revocation_unverified` and is always fail-closed.


## 10. Security hardening � authenticated node ? authorized operator (appended 7.1-hardening)

This section is additive to section 9. At the time of 7.1 hardening 7.2/7.3 were unimplemented; 7.2 is appended in section 11 and 7.3 in section 12. It closes the gap where a
compromised node key could act as workspace authority.

### 10.1 Two identities per node

`usb mesh federation init` creates **two** persistent Ed25519 keys:

| File (under `<state>/federation/`) | Identity | Purpose |
|---|---|---|
| `node.key` | node | transport handshake, node-to-node frames |
| `operator.key` | operator | authorizes pairing, federation-wide revocation and local distrust |

They are separate files with separate public keys; `operator_id` is
`usb-mesh-operator:<base32(sha256(pub))>` and is never equal to a node id. Losing the operator
key does not change the node id, and a compromised node key cannot sign an operator scope.
`federation operator-init` creates only the operator identity (idempotent).

### 10.2 `distrust` vs `revoke` are different operations

| Command | Scope | Frame | Effect |
|---|---|---|---|
| `federation distrust <node>` | **local only** | none (never sent) | this node stops authorizing/receiving from that peer; survives locally; the peer's membership and the relay registry are untouched |
| `federation revoke <node>` | **federation-wide** | `federation.revoke` + operator signature | relay applies it only after verifying the operator signature/scope, then fans it out |

Distrust is the *only* action a node key (or a compromised paired node) can request on its own.
Global revocation requires the operator key.

### 10.3 Operator-signed revocation scope

The operator signature covers exactly:

```json
{
  "workspace_id": "ws_�",
  "target_node_id": "usb-mesh-node:�",
  "action": "revoke",
  "generation": 7,
  "issued_at": "2026-�Z",
  "expires_at": "2026-�Z",
  "nonce": "�"
}
```

Canonical JSON (JCS shape) is signed with Ed25519. The frame carries
`revocation.operator_scope` + `revocation.operator_signature`, and the node key still signs the
whole revocation (`signature`). The relay applies the revocation only when **all** hold:

1. the node signature is valid and the signer is the authenticated node;
2. `operator_scope` + `operator_signature` are present;
3. the workspace matches the revocation and the connection;
4. the target matches `revoked_node_id`; action is `revoke`;
5. `issued_at`/`expires_at` are inside the clock window (?5 min old, ?10 min TTL);
6. the operator nonce was never used for that workspace;
7. the operator public key is in the relay's **pinned per-workspace registry**;
8. `generation` is strictly greater than the durable per-workspace high-water mark.

Operator keys are learned from signed pairing records: `pair.request` and `pair.approve` carry
an operator signature over the pairing binding, and the relay pins both operator public keys
for the workspace only when a complete, matching, node-and-operator-signed pairing has been
verified. The registry and the high-water mark persist across relay restarts.

### 10.4 Generation rollback / stale snapshots

- Relay: `relay.json` stores `revocation_high_water[workspace_id]`. A lower/equal generation is
  refused (`relay.revocation_stale`) and no revoked-set write happens.
- Node: `state.json` stores `revocation_high_water`. A relay-signed snapshot below it (including
  after a relay restored from an older backup) fails freshness closed
  (`federation_revocation_stale`); the high-water mark is never lowered. A fresh snapshot at or
  above it verifies again.
- Replay: operator nonces are cached per workspace for the replay window; a reused nonce is
  refused (`relay.operator_nonce_replayed`).

### 10.5 Minimal health

`GET /health` and `relay.health` return only:

```json
{ "ok": true, "status": "ok", "protocol_version": "usb-mesh-relay/v1" }
```

Node/workspace ids, connection or node counts, revoked counts, TLS versions, limits and
dependency versions are deliberately removed (they aided reconnaissance and leaked deployment
details). Observability of refusals stays in the relay's durable `refusals` audit (codes and
ids only; no keys/tokens).

### 10.6 Key file protection

- POSIX: `0600` is required at load; a group/world-readable key is refused, never repaired.
- Windows: POSIX mode bits are ignored by the OS, so the ACL is enforced. New keys are hardened
  with `icacls <file> /inheritance:r /grant:r <CURRENT_USER>:F` and then **verified**: the ACL
  must contain only the current user (name or SID), no inherited `(I)` entries and no
  group/well-known principal. A key granted to `Everyone` is refused at load.
- Best-effort limits (documented): the check is a point-in-time ACL read and an administrator,
  SYSTEM or the owner can change it later; `icacls`/NTFS is required (non-NTFS or a host without
  `icacls` fails closed at create/load); a short create�harden window exists and a crash in it
  leaves a key that fails load-time verification; POSIX ACLs (`setfacl`) are not inspected � the
  mode-bit gate is authoritative there.

## 11. Implementation notes - phase 7.2 (appended 2026-12-14)

7.2 implements �3 (signed batch envelope), �4 (receive/ordering/replay) and �5 (E2E
DIRECT/TEAM/BROADCAST). 7.3 (cross-node locks/tasks) is implemented in section 12.

### 11.1 Batch envelope and chain

- Signed canonical payload (Ed25519): `{batch_id, workspace_id, origin_node_id, origin_seq,
  prev_batch_hash, created_at, protocol_version, recipients[], events[], receipt_for}` - every
  field except `signature`. `signature.key_id` must derive from the paired origin's node key.
- `origin_seq` starts at 1, is strictly increasing per origin, and `prev_batch_hash` is
  `sha256:<hex>` over the canonical *previous signed batch* (genesis is 64 zero hex digits).
- Bounds: at most 256 events and 1 MiB canonical batch. Per-origin receiver rate limit,
  24 h replay window, bounded gap window (64), bounded held batches (32) and bounded seen
  event ids (4096). Outbound queue is bounded (128 batches).
- The `recipients[]` field is signed routing metadata. The relay sees workspace/origin/seq/
  recipients and the event envelopes, but DIRECT content is E2E ciphertext.
- Canonical batch bytes are bound to `protocol_version`; an unknown version is
  `federation_version_unsupported` before any signature/event work.

### 11.2 Receive, ordering and crash atomicity

- Per origin, the receiver keeps `{last_seq, last_batch_hash, seen_event_ids,
  accepted_batches, held[], pending_events[]}` in an atomic 0600 file under
  `<state>/federation/replication/origins/`.
- Exact duplicate batch id with identical hash/seq is idempotent (no second apply). A
  different batch at `seq <= last_seq` is `federation_replay`. A wrong previous hash is
  `federation_chain_mismatch`. A missing sequence is held and surfaces
  `federation_sequence_gap`; a gap beyond the bound requires explicit operator resync. Held
  batches drain in origin order once the gap is filled. There is no automatic jump.
- Event application is deduped by `event_id`. The cursor/chain and pending event set are
  committed in one atomic rename, then events are materialized into the local append-only
  store and pending is cleared. A crash between commit and apply (or apply and clear) is
  recovered by re-applying pending events idempotently: no lost event, no duplicate apply.
- There is no global order and no exactly-once claim.

### 11.3 Receipts

- `usb-mesh-relay-receipt/v1` (`kind:"relay"`) is signed by the relay and means only
  accepted/stored/forwarded. It is never delivery or destination persistence.
- `usb-mesh-federation-receipt/v1` (`kind:"destination"`) is signed by the destination node
  and carries `receipt_for`, `batch_id`, `origin_node_id`, `origin_seq`, `applied_seq`
  (destination origin cursor), `recipient_node_id` and `workspace_id`. It is created only
  after durable application.
- Signature, signer-key/node-id binding, batch id, sequence, workspace and recipient are
  verified before recording; forged or mismatched receipts are `federation_receipt_invalid`.
- Receipts can be lost if the origin is offline; the origin retries the same signed batch
  and an idempotent destination re-emits the destination receipt.

### 11.4 E2E content

- Per-agent persistent X25519 keypairs live at `<state>/federation/e2e/<agent>.key` (same
  owner-only gate as node keys). Public halves are published in Ed25519-signed
  `usb-mesh-federation-e2e-key/v1` records (signed by the agent's existing identity).
- DIRECT uses one recipient wrap; TEAM/BROADCAST wrap one random 256-bit content key per
  recipient. Each wrap is X25519 ECDH(sender private, recipient public) + HKDF-SHA256 with a
  random salt and context, then AES-256-GCM. The payload is AES-256-GCM with the content key.
- AAD binds schema, mode, purpose, workspace, protocol version, message id, sender agent/key
  id/public key and every recipient agent/key id/public key. Workspace or version mismatch is
  refused (`federation_workspace_mismatch` / `federation_version_unsupported`); any
  authentication/trust failure is a hard `federation_decrypt_failed` (or
  `federation_e2e_key_untrusted`) with no partial plaintext.
- Payload and wrap nonces are random 96-bit values tracked per sender key; reuse/replay is
  `federation_nonce_reused`.
- Sender keys resolve through a persistent trust store of pinned signed records
  (`<state>/federation/e2e/trust.json`). Same key id with another public key, a forged
  record, or a lower/equal generation for a new key is refused. Rotation creates a new
  generation/key and retires the old key with `not_after` (default 30 days); ciphertext
  decrypts while retained and fails after retention.
- A batch carrying content either decrypts for this node or the whole batch is refused
  (`federation_decrypt_failed`) before any event applies. The relay never receives an
  unwrapped content key or DIRECT plaintext.

### 11.5 Relay store-and-forward

- A relay records a pairing only from a complete, matching, node-and-operator-signed pair
  exchange; batches route only to recipients paired with the origin in the same workspace
  and not revoked.
- Bounded durable queue: default TTL 24 h, total 512 batches, 64 per origin, 32 MiB; an
  overflow is `relay.queue_full`. Queued batches are dropped on TTL expiry (receiver sees a
  gap) and immediately when either party is revoked. On reconnect the relay flushes the
  recipient's queue. Relay receipts prove acceptance/storage/forwarding only.
- The relay may delay/drop/observe metadata but cannot forge node-signed batches or read
  DIRECT content. Local mode continues while the relay is unavailable.

### 11.6 Tests and evidence

- `scripts/check-federation-7.2.mjs` (offline, 3 OS, real relay + >=2 real node daemons):
  batch/chain/tamper/replay/rollback/gap/limits, cursor crash/restart, receipt semantics,
  E2E capture/keys/nonces/rotation, cross-workspace/unauthorized/revoked and local-first
  partition, plus relay store-and-forward for an offline peer.
- Adversarial vitest suites `federation-batch` and `federation-e2e` are required by
  `scripts/run-mesh-adversarial.mjs` (12 suites, strict PASS/FAIL/INCOMPLETE, no skips).
- Evidence: `evidence/federation/2026-12-14-7.2/` (same-host loopback label retained; no
  keys/tokens/plaintext).
- 7.3 is implemented in section 12; 7.4 and the C qualification are complete; Phase 7 is closed.
## 12. Implementation notes - phase 7.3 (appended 2026-12-14)

7.3 adds explicit signed coordination frames; the relay routes them but never signs them.

### 12.1 Wire messages

- `coordination.request` carries `CoordinationRequest` (`usb-mesh-coordination-request/v1`):
  `{schema, request_id, request_seq, workspace_id, authority_node_id, requester_node_id,
  action, payload, issued_at, expires_at, protocol_version, signature}`.
- `coordination.response` carries `CoordinationResponse`
  (`usb-mesh-coordination-response/v1`): the request binding plus `{ok, result, error,
  authority_epoch, issued_at, protocol_version, signature}`. The authority node key signs
  every response; a response signed by a relay or other key is refused.
- The signature covers every field except `signature` (canonical JSON), including the
  result/error and authority epoch.

The relay validates schema/workspace/node bindings, requires the sender to be the
authenticated requester (or authority), requires a paired routing pair, refuses revoked
participants and self-addressed requests, and never queues these frames. An unavailable
authority returns `relay.peer_unavailable`; the node maps that to a fail-closed federation
error. No delayed grant is delivered later.

### 12.2 Actions

Lock: `lock.acquire`, `lock.renew`, `lock.release`, `lock.inspect`, `lock.revoke`.
Task: `task.create`, `task.assign`, `task.claim`, `task.acknowledge`, `task.progress`,
`task.renew`, `task.complete`, `task.fail`, `task.cancel`, `task.handoff`,
`task.reconcile`, `task.inspect`. Reconnect reconciliation: `coordination.sync`.

Authority-only application lives in `CoordinationAuthority.handleRequest`; clients use
`FederationCoordinator`. The durable ledger is
`<state>/federation/coordination/authority-ledger.json`; per-node request sequences and
epoch/fence high-water live in `client-state.json`; the operator designation is
`authority.json`.

`lock.revoke`, `task.cancel` and `task.reconcile` additionally require an operator-signed
scope (`usb-mesh-coordination-operator-scope/v1`) bound to workspace, authority, action,
target and request id, with a single-use nonce and a pinned operator key. A node key alone
never satisfies these actions.

### 12.3 State and error additions

Lock states: `GRANTED`, `RELEASED`, `EXPIRED`, `REVOKED`. Task states add `CLAIMED`,
`ACKNOWLEDGED`, `IN_PROGRESS`, `UNKNOWN`, `RECONCILIATION_REQUIRED` (the local phase-4
task registry vocabulary is unchanged). Stable error codes added in 7.3 include
`federation_authority_unconfigured`, `federation_authority_unavailable`,
`federation_authority_rollback`, `federation_authority_epoch_mismatch`,
`federation_lock_authority_required`, `federation_lock_conflict`, `federation_lock_denied`,
`federation_lock_expired`, `federation_lock_not_held`, `federation_lock_revoked`,
`federation_fence_stale`, `federation_lease_revoked`, `federation_request_replay`,
`federation_request_invalid`, `federation_request_expired`, `federation_task_not_found`,
`federation_task_invalid_transition`, `federation_task_stale_attempt`,
`federation_task_already_assigned`, `federation_task_version_conflict`,
`federation_task_claim_expired`, `federation_task_reconciliation_required`,
`federation_task_fence_stale`, `federation_permission_required`,
`federation_fence_unenforceable`.

**Phase 7.4 and C are complete; Phase 7 is closed.** 7.3 was same-host loopback evidence, not physical multi-machine validation; no automatic failover, quorum, global ordering or exactly-once claim exists.
### 12.4 Phase 7.4.1 authority checkpoint extension

`usb-mesh-coordination-checkpoint/v1` is an operator-signed statement of
`{workspace, authority_node_id, authority_public_key, authority_epoch,
checkpoint_seq, previous_checkpoint_hash, fence_high_water,
lease_generation_high_water, task_claim_fence_high_water, clock_ms, issued_at,
nonce, operator_id, operator_public_key, signature}`. It is not a relay frame and
the relay never supplies or validates it. Fresh clients require a verified
checkpoint before coordination is allowed (`federation_authority_bootstrap_required`);
clients that already observed high-water continue under the 7.3 rules. A client
rejects checkpoint sequence regression, same-sequence forks and broken
`previous_checkpoint_hash` links (`federation_authority_checkpoint_rollback`).
See phase-7.4-authority-recovery.md for the full recovery procedure and the
external-state limitation.
### 12.5 Phase 7.4.2 enforcement extension

`lock.acquire` may carry `enforcement: {mode:"enforced", adapter_id,
contract_version, canonical_identity}`. The authority labels a grant
`enforcement:"enforced"` only when an operator-signed enforcement registry
(`usb-mesh-coordination-enforcement/v1`) binds the canonical resource to exactly
that adapter/contract/identity. Otherwise the request is refused with
`federation_fence_unenforceable`; it is never downgraded silently. The default
grant remains `enforcement:"advisory"`.

Every grant carries `token_signature`: the authority node-key signature over
the stable grant/fence fields (`fencingTokenSigningPayload`). An enforced
resource adapter verifies that signature with the authority public key, then
checks the monotonic fence at the actual mutation. Enforcement is currently
demonstrated by the reference fenced KV adapter for `custom:` resources; all
filesystem/process resources remain advisory. See
phase-7.4-resource-enforcement.md.