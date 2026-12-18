# `usb-mesh-federation/v1` — public specification

Status: **draft public specification derived from implemented 7.1–7.4 behavior.**

## 1. Scope and roles

The federation protocol composes with `usb-mesh-protocol/v1` (local mesh). Its
wire objects are signed with Ed25519 over deterministic canonical JSON.

| Role | Identity | Authority |
|---|---|---|
| Node | `usb-mesh-node:<base32(sha256(pubkey))>` | transport/session proof, batches, receipts, coordination requests |
| Operator | `usb-mesh-operator:<base32(sha256(pubkey))>` | pairing authorization, federation-wide revoke, local distrust, authority designation, enforcement registry, destructive coordination actions |
| Agent | `usb-mesh:<base32(sha256(pubkey))>` | local mesh identity; E2E content keys are X25519 per agent |
| Relay | `usb-mesh-relay:<base32(sha256(pubkey))>` | TLS endpoint identity only; transport and bounded batch queue; no membership/authority |

A node signature proves which machine is speaking, not operator authority. An
authenticated node MUST NOT be able to mint a federation revocation or an
operator-scoped coordination action without an operator signature.

The relay MUST NOT sign batches, destination receipts, grants, checkpoints,
enforcement registries or membership decisions. It MAY delay, drop, duplicate
or reorder frames; these are availability failures, never authorization.

## 2. Canonical serialization and signatures

`canonicalJson` is RFC 8785-shaped deterministic JSON:

- object keys sorted by UTF-16 code unit order;
- no insignificant whitespace;
- `undefined` object properties omitted, `undefined` array entries become `null`;
- non-finite numbers rejected;
- strings encoded as JSON with normal escaping.

Signatures are Ed25519 over UTF-8 bytes of the canonical serialization of the
documented signing payload. `signature` is excluded from the signing payload;
all other named fields are included. Key ids are derived from public keys and
MUST match (`ed25519:<base32>` for node/operator/agent keys, `x25519:<base32>`
for E2E content keys). Verification fails closed on any mismatch, wrong version,
wrong workspace or wrong binding.

Language-independent vectors: [vectors/federation-v1-vectors.json](vectors/federation-v1-vectors.json).

## 3. Relay transport and handshake

- Relay listeners use WSS with TLS. Plaintext `ws://` is refused by the node.
- The node pins the relay id/fingerprint from its state before trusting a
  handshake. The relay sends a fresh signed challenge; the node returns
  `node.hello` containing a node-key signature over the challenge/workspace/
  node binding and a bounded timestamp. Challenges are single-use.
- The relay records a routing pair only from a completed, operator-signed
  pairing exchange. It refuses revoked nodes, unpaired pairs, wrong-workspace
  frames and self-addressed coordination frames.
- Relay messages are versioned `usb-mesh-relay/v1`; federation payloads are
  `usb-mesh-federation/v1`. Unknown protocol versions are refused.

## 4. Pairing and revocation

1. A node creates a signed pairing request bound to workspace, requester,
   target, short-lived nonce/hash and an operator-signed authorization leg.
2. The target operator approves with a second operator-signed leg; the pairing
   is complete only when both legs verify.
3. Pairing establishes workspace routing/membership only. It never grants
   trust level, resources, approvals, execution permission or Council authority.
4. Revocation is operator-signed, scoped to workspace/target/action/generation,
   and broadcast through the relay. Both relay and nodes keep a durable
   generation high-water and refuse stale/replayed revocation generations.
   A revoked node receives no new content/connection and its queued batches
   are dropped.
5. Local distrust is not federation revocation. It is a local-only refusal with
   no broadcast and no membership change.

## 5. Signed batches, chains and receipts

A batch is `usb-mesh-federation-batch/v1` (schema:
[schemas/federation-batch-v1.schema.json](schemas/federation-batch-v1.schema.json))
with `batch_id`, `workspace_id`, `origin_node_id`, strictly increasing
`origin_seq`, `prev_batch_hash`, `created_at`, `protocol_version`, signed
`recipients`, bounded `events` and optional `receipt_for`.

- `origin_seq` starts at 1 and increases by one per origin.
- `prev_batch_hash` is `sha256:` of the canonical full previous signed batch;
  sequence 1 uses 64 zero hex digits.
- Max 256 events and 1 MiB canonical batch.
- Receivers verify signature, version, workspace, recipient, sequence and chain
  before applying. Duplicate/old sequence or wrong chain is refused. Gaps are
  held/visible and never skipped; bounded replay/resync applies.
- Cursor and pending events are persisted atomically; restart replays pending
  events idempotently by event id. No global order or exactly-once claim is made.

Two receipts are distinct types:

- **Relay receipt** (`usb-mesh-relay-receipt/v1`, `kind:"relay"`) proves only
  relay acceptance/storage/forwarding.
- **Destination receipt** (`usb-mesh-federation-receipt/v1`, `kind:"destination"`)
  proves durable destination application and binds batch id, origin, sequence
  and applied sequence. It must be signed by the destination node.

A relay receipt MUST NOT be treated as delivery or durability.

## 6. E2E content (DIRECT/TEAM/BROADCAST)

A batch event with content carries `usb-mesh-federation-e2e/v1`:
X25519 ECDH per recipient, HKDF-SHA256 key-wrap key derivation, AES-256-GCM
wrapped content key per recipient, and AES-256-GCM payload encryption with AAD
binding schema, mode, workspace, protocol version, message id, sender
agent/key/public key and every recipient agent/key/public key.

Nonces are 12 bytes; reuse is rejected. Sender public keys are resolved through
signed, pinned key records with generation/rotation/retention rules; sender key
substitution is refused. DIRECT plaintext MUST NOT be visible to the relay.
TEAM/BROADCAST wrap the same random content key per recipient. A wrong
recipient/key, tampered ciphertext/tag or AAD mismatch fails hard; no partial
plaintext is returned.

Exact deterministic test vector: see `e2e_direct` in the vectors file. The
deterministic inputs are vector-only; production implementations MUST use a
CSPRNG for content keys, salts and nonces.

## 7. Coordination authority (locks/tasks)

- **Single authority per workspace.** An operator-signed designation names one
  authority node/key and epoch. The relay is transport only. There is no
  automatic failover, quorum or Byzantine consensus.
- **Stable authority identity rotation.** A designation/checkpoint MAY carry
  optional `authority_genesis_public_key`, `authority_key_generation` and
  `authority_rotation_chain` fields; the authority's stable `node_id` remains
  anchored to the genesis key. A rotated designation carries explicit
  `previous_epoch`, `previous_authority_node_id` and
  `previous_authority_public_key` fields and is operator-signed at a higher
  epoch. Normal rotation keeps the same authority node id and durable
  fence/lease/task ledger, must be signed by both old and new authority keys,
  and makes authority responses/checkpoints accept the new key only. Compromised
  authority recovery is a separate replacement procedure with a new authority
  node identity and fresh ledger/checkpoint. Old private authority keys are
  discarded; old-epoch/old-key objects are rejected by clients that have the new
  designation/checkpoint. With no consensus, an isolated old authority copy is a
  compromised-authority case, not a second accepted authority; fail-closed
  behavior and operator revocation/replacement apply.
- Requests `usb-mesh-coordination-request/v1` carry a durable per-requester
  `request_seq`, unique `request_id`, bounded expiry, action and payload,
  signed by the requester node key. Responses
  `usb-mesh-coordination-response/v1` are signed by the authority node key and
  bind the request; result/error and authority epoch are signed.
- Exact request retries return the cached signed response idempotently; old
  sequences are refused. Destructive actions (`lock.revoke`, `task.cancel`,
  `task.reconcile`) additionally require an operator-signed scope bound to
  workspace/authority/action/target/request id with a single-use nonce.
- Locks bind workspace, canonical resource id, holder node/agent, mode, durable
  monotonic `fence`, `lease_generation`, expiry and authority epoch. Lease
  expiry is decided by the authority's monotonic clock (wall-clock rollback
  cannot make a lease live again). Stale holders cannot renew/acquire/claim;
  revoked nodes cannot acquire/renew/claim/complete.
- Task state machine: `CREATED`, `QUEUED`, `ASSIGNED`, `CLAIMED`,
  `ACKNOWLEDGED`, `IN_PROGRESS`, `COMPLETED`, `FAILED`, `CANCELLED`, `UNKNOWN`,
  `RECONCILIATION_REQUIRED`. Attempt identity and claim fence are required for
  claim/ack/progress/complete/fail/handoff. Assignment is not local execution
  permission. Ambiguous irreversible outcomes stay `UNKNOWN` with no automatic
  retry; only operator-signed reconcile resolves them.
- Every grant carries `token_signature` over stable grant/fence fields.
- `enforcement` defaults to `advisory`. A grant may be `enforced` only when an
  operator-signed enforcement registry (`usb-mesh-coordination-enforcement/v1`)
  binds the resource to the requested adapter/contract/canonical identity.
  The adapter MUST verify the signed token and enforce the monotonic fence at
  the actual mutation. The reference `usb-mesh-kv-fence/v1` adapter covers
  `custom:` logical resources only; filesystem/process resources remain
  advisory. No general filesystem/process protection is claimed.

### 7.1 Authority checkpoints and safe bootstrap

`usb-mesh-coordination-checkpoint/v1` is an operator-signed snapshot of
workspace, authority node/key, epoch, `checkpoint_seq`,
`previous_checkpoint_hash`, fence/lease-generation/task-claim high-water, clock
and operator signature.

A fresh client (no observed epoch/fence/checkpoint) MUST refuse coordination
until a checkpoint verifies (`federation_authority_bootstrap_required`). A
client rejects sequence regression, same-sequence forks, broken previous-hash
links and designation epoch rollback. Full snapshot rollback remains
undetectable without external trusted state; the replay of an old but valid
checkpoint to a fresh client is a documented limitation.

## 8. Qualification and evidence classes

Evidence bundles are `usb-mesh-federation-qualification/v1`. Same-host
loopback, single-host containers, independent hosts and physical multi-machine
runs are distinct classes. Gate PASS is allowed only for a bundle with three
distinct non-loopback hosts covering Windows/macOS/Linux, a WSS relay, all
required scenarios runtime-observed PASS with evidence refs, no secret flags and
no fixture marker. A loopback/container/fixture/incomplete bundle MUST be
reported as NOT_RUN, never PASS. Physical qualification was not run at the time
of this initial specification package; subsequent independent-host qualification
PASS bundles are recorded under `evidence/federation/`.

## 9. Version negotiation and compatibility

- `protocol_version` is exact-match for the signed batch, coordination, E2E,
  receipt and handshake payloads. Unknown versions are refused with
  `federation_version_unsupported`/`relay.version_unsupported`.
- Any change to signed fields or canonical signing payload requires a protocol
  version change. Additive signed fields cannot be introduced under the same
  version because existing signatures would not bind them.
- The relay may add non-signed operational frames only through a versioned
  relay wire change; nodes ignore unknown non-security frames only if the spec
  says so. Unknown message types currently fail closed.
- Backward-compatibility policy and the RFC process are in
  [change-process.md](change-process.md).

## 10. Security and non-goals

The protocol does not provide: global ordering, exactly-once execution,
automatic authority failover, Byzantine consensus, protection from a
compromised operator key, protection from a same-OS-user attacker, or
confidentiality of coordination metadata from the relay. It does not grant
GUARDIAN approvals, USB+ trust or filesystem/network/execution capabilities.
The relay sees routing and coordination metadata; DIRECT message plaintext is
E2E-only. See the 7.4 security audit and threat model for details.
