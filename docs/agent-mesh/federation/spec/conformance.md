# Federation conformance requirements

Protocol: `usb-mesh-federation/v1` · Relay: `usb-mesh-relay/v1`

An independent implementation may claim conformance only for the profile it
actually implements and tests. Conformance is never a claim of vendor-agent
support, physical multi-machine validation, exactly-once execution, global
ordering, automatic failover, Byzantine consensus or filesystem/process
protection.

## 1. Profiles

| Profile | Minimum surface |
|---|---|
| `node-core` | identities, canonical JSON/Ed25519, handshake, pairing/revocation handling, batches/chains/replay/cursor, destination receipts |
| `node-e2e` | `node-core` + E2E DIRECT/TEAM/BROADCAST and key records/rotation |
| `coordination-client` | `node-core` + coordination request/response signing, lock/task state, checkpoint/bootstrap and retry/sequence rules |
| `coordination-authority` | `coordination-client` + durable authority ledger, monotonic authority clock, signed grants/checkpoints, registry-backed enforcement labels, revocation |
| `relay` | WSS/TLS pinning, challenge/nonce handshake, pairing routing, operator revocation fanout/high-water, bounded batch store-and-forward, receipt forwarding, transport-only coordination routing |
| `resource-adapter` | adapter contract classification + signed-token verify + fence-before-mutation + TOCTOU lock + fail-closed state |

An implementation MUST declare which profiles it supports and MUST NOT claim a
higher profile because it passes a subset.

## 2. Normative requirements

### 2.1 All node profiles

- MUST parse and emit RFC-8785-shaped canonical JSON per
  `usb-mesh-federation-v1.md` §2 and reproduce the committed canonical vectors.
- MUST verify Ed25519 signatures from pinned keys, check derived key ids and
  node/agent/operator ids, and fail closed on any mismatch.
- MUST reject unknown protocol versions and wrong-workspace objects.
- MUST validate batch shape, sequence, previous hash, recipient/workspace
  binding, signatures and bounded limits before applying any event.
- MUST persist cursor/pending state atomically; MUST NOT silently jump a gap,
  reset a corrupt cursor, or apply a duplicate event.
- MUST distinguish destination receipts from relay receipts and never treat a
  relay receipt as delivery/durability.
- MUST refuse revoked participants; revocation generation high-water MUST persist
  across restart.
- MUST NOT log private keys, operator scopes, pairing codes or message plaintext.

### 2.2 E2E profile

- MUST implement X25519 ECDH + HKDF-SHA256 key-wrap derivation and AES-256-GCM
  payload/key-wrap encryption with the specified AAD bindings.
- MUST use 12-byte nonces, reject reuse and reject wrong recipient/key, tampered
  ciphertext/tag, AAD mismatch and sender-key substitution.
- MUST resolve sender keys through signed, pinned records with generation/
  rotation/retention rules.
- MUST reproduce and decrypt the committed `e2e_direct` vector; production
  implementations MUST use a CSPRNG for content keys/salts/nonces.

### 2.3 Coordination profiles

- MUST have exactly one explicitly designated authority per workspace; the
  relay MUST NOT be treated as the authority.
- MUST verify request/response signatures, request sequence/anti-replay,
  response binding, epoch/fence high-water and cached idempotent responses.
- MUST enforce lease expiry with the authority's monotonic clock and refuse
  stale/expired holders.
- MUST persist fences/lease generations/tasks/request high-water and fail closed
  on corrupt/truncated state.
- MUST require operator-signed scopes for `lock.revoke`, `task.cancel`,
  `task.reconcile` and reject nonce replay.
- MUST implement the task states/attempt identity and preserve ambiguous
  irreversible outcomes as `UNKNOWN`/`RECONCILIATION_REQUIRED`.
- MUST verify operator-signed checkpoints and refuse fresh-client operation
  without one; MUST reject checkpoint sequence regression/fork/broken links.
- MUST label locks advisory by default; an `enforced` grant requires an exact
  operator registry binding. Adapters MUST verify the signed token and enforce
  the fence at the mutation point. Filesystem/process resources MUST remain
  advisory unless an explicitly scoped adapter can establish trusted identity.

### 2.4 Relay profile

- MUST use WSS/TLS; pinned relay identity; fresh nonce challenge; replay refusal.
- MUST NOT mint, sign or alter node/operator-signed statements or receipts.
- MUST route only paired workspace pairs and refuse revoked/unpaired/self-
  addressed frames.
- MUST enforce bounded queues/TTL/rates and drop revoked recipients' queued
  content.
- Coordination requests/responses MUST NOT be queued; unavailable authority is
  a fail-closed error.
- MUST NOT log payloads or secrets; only routing/status metadata.

### 2.5 Resource-adapter profile

- MUST implement `usb-mesh-resource-adapter/v1` classification and mutation.
- MUST verify the authority-signed token and reject stale fences.
- MUST serialize fence-check + mutation, persist the higher fence before the
  mutation, and fail closed on corrupt/busy adapter state.
- MUST classify resources with unverifiable canonical identity as
  advisory/unsupported, never enforced.

## 3. Required test artifacts

An implementation SHOULD run the language-independent vectors and should
include them in its own test suite:

- all `canonical_json` cases;
- all `ed25519_signatures` cases;
- `batch_chain` (batch1/batch2 hashes, chain link and signatures);
- `coordination_request` signing payload/signature;
- `e2e_direct` deterministic encryption reproduction, key-record verification
  and decryption.

The USB+ reference repository additionally runs:

- `check-federation-7.1.mjs` (relay/pairing/revocation);
- `check-federation-7.1-hardening.mjs` (operator authority/scope/high-water);
- `check-federation-7.2.mjs` (batches/receipts/E2E/local-first);
- `check-federation-7.3.mjs` (single authority/locks/tasks/enforcement/
  checkpoint bootstrap and corruption handling);
- the 17-suite adversarial runner (`scripts/run-mesh-adversarial.mjs`).

Passing these reference suites is evidence for the reference implementation,
not proof that an independent implementation conforms.

## 4. Conformance statement

A conformance claim MUST state:

1. implementation name/version and commit;
2. supported profiles;
3. protocol/relay version;
4. vectors and test suites run, results, OS/runtime;
5. known limitations and unsupported capabilities;
6. whether any multi-machine qualification was run and its classification
   (`same_host_loopback`, `container_single_host`, `independent_hosts`,
   `physical_multi_machine`).

A `same_host_loopback` or CI-only run MUST NOT be presented as physical
multi-machine qualification. No implementation may claim exactly-once, global
ordering or Byzantine consensus.

## 5. Interoperability test matrix

At minimum, an independent implementation should test against the reference
implementation for:

- node↔relay handshake + pairing + revocation;
- node↔node signed batch/chain and both receipt types;
- E2E DIRECT where one side is the reference and the other is independent;
- coordination request/response with one side as authority;
- checkpoint/corrupt-state refusal;
- reference adapter enforcement with stale-token refusal.

Cross-version compatibility tests are only required for versions explicitly
declared compatible by the change process.
