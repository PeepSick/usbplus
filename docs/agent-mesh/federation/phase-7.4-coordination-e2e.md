# Phase 7.4 C — coordination payload/result end-to-end confidentiality

Status: **implemented and qualified on candidate `be81aff`** (coordination
payload/result E2E; relay-visible metadata inventory and fail-closed
compatibility documented below). Independent-host D and final 1h+24h soak
evidence exist for this candidate; this does not approve a final federation
release.

## 1. Construction

Coordination requests and responses keep their existing node-signed envelope.
The sensitive parts move into an authenticated E2E envelope:

- **Request:** `payload_e2e` is a `usb-mesh-coordination-e2e/v1` envelope. On the
  wire `payload` is an empty object. The requester's node signature covers the
  routing fields, the empty `payload`, and the full `payload_e2e` envelope.
- **Response:** `result_e2e` carries an AEAD envelope whose plaintext is the
  actual `{ok, result, error}` outcome. The outer response is deliberately
  fail-closed for old peers: `ok:false`, `error:{code:
  "federation_coordination_e2e_required"}`, `result:null`. The authority node
  signature covers the outer fields and `result_e2e`. New clients verify the
  signature first, then require and open `result_e2e`; an unprotected response to
  an encrypted request is rejected with `federation_coordination_e2e_required`.
  The real `ok`/result/error (including error detail) is inside the envelope.
- **Crypto:** X25519 ECDH + HKDF-SHA256 + AES-256-GCM, using the same node:crypto
  primitives as the 7.2 message E2E. A random 32-byte content key and random
  nonces are generated per envelope; the content key is wrapped once to the
  recipient X25519 key.
- **AAD binding:** both the wrapped content key and payload ciphertext are bound
  to the outer signed request/response metadata: schema, ids, sequence, action,
  workspace, authority/requester node ids, issued/expires or authority epoch and
  protocol version, plus sender/recipient key ids/public keys and the salt. Moving
  an envelope to another request/response, changing a routing field, swapping a
  key or tampering with ciphertext fails closed.
- **Requester key:** the requester creates a fresh ephemeral X25519 key per
  request. Its private half stays in the in-flight `PendingRequest` and is
  discarded with the pending entry. The authority has no long-lived requester
  E2E key to track; cached idempotent responses are re-encrypted to the fresh
  retry key. Error timing uses the existing bounded request timeout.

## 2. Key distribution and authority rotation

- Each node has a persistent X25519 coordination key in its node-local E2E
  keystore. The public key and derived key id are announced in the node-signed
  `pair.request` / `pair.approve` exchange. The relay's pairing signature
  verification includes those optional fields; it never needs the private key.
- The operator-signed authority designation carries
  `authority_e2e_public_key` and `authority_e2e_key_id`, and the authority
  designation signature covers them. A requester requires this field before it
  will construct a coordination request.
- A client setting a remote authority uses the paired peer's announced key. If
  the paired peer has no E2E key (an old/unsupported peer), `authority set` fails
  closed and the coordinator also refuses the designation.
- The authority E2E private key is retained across a stable-node-id signing-key
  authority rotation; the new designation/checkpoint remains operator-signed and
  points at the same X25519 public key. A replacement authority node or a newly
  paired node has its own X25519 key and designation. Old authority signing keys
  still cannot decrypt coordination plaintext, and existing old-key grant,
  receipt and checkpoint invalidation is unchanged.
- Node/operator signing keys, pairing authorization, revocation, key rotation
  chains, authority epoch/fences, request sequence/replay cache, idempotent
  cache, fencing-token signatures and restart recovery are not replaced by
  E2E. They remain the outer security layer.

## 3. Relay-visible metadata (minimum necessary)

The relay terminates TLS and must route the frame. With C, it can still observe:

| Surface | Relay-visible now |
|---|---|
| Request routing/auth | schema, protocol version, request id/sequence, workspace, authority/requester node ids, action, issued/expires, signature |
| Request ciphertext | `payload_e2e` schema, kind, algorithm, sender/recipient key ids/public keys, salt, nonces, wrapped key, tag, ciphertext/tag, ciphertext size |
| Response routing/auth | request id/sequence, workspace, authority/requester ids, action, authority epoch, issued_at, protocol version, signature |
| Response ciphertext | `result_e2e` same envelope fields; outer `ok:false`, generic E2E-required error, `result:null` |
| Traffic analysis | who/when/how often, request/response size, timing, reconnect/partition patterns |

The relay cannot read `payload`, `result`, actual `ok`/error code/error detail,
task titles/descriptions/results, resource paths/canonical ids, lock/task
records, enforcement identities or operator-scoped payload evidence. It can
still learn operation type (`action`) and participation/timing; that is the
documented minimum routing/operation metadata. Metadata confidentiality beyond
this is not claimed. The relay also must not log or persist ciphertext beyond
its existing bounded forwarding/queue behavior.

The authority's local durable ledger still contains result state in plaintext
so it can answer and recover idempotent requests. That is trusted authority
state, not relay state. The relay receives and stores only the encrypted
response envelope. On an idempotent retry the authority re-encrypts the cached
outcome to the retry's fresh ephemeral key; no plaintext is returned on wire.

## 4. Fail-closed compatibility and downgrade prevention

- **Old authority / missing designation key:** a new client throws
  `federation_coordination_e2e_required` at construction; it does not send a
  plaintext fallback. The relay/authority never offers a downgrade switch.
- **New authority / old plaintext requester:** the relay-facing request handler
  requires `payload_e2e`. A signed plaintext request receives an error and no
  payload action is applied; it cannot acquire a lock or task.
- **New client / plaintext response:** after signature verification the client
  requires `result_e2e`; a plaintext response is rejected, so an unsupported
  authority cannot make the client accept an empty result or fake success.
- **Old client / new protected response:** the outer response is deliberately
  not a success shape (generic E2E-required error, no result). An old client
  fails closed and cannot treat an encrypted response as an empty successful
  grant.
- **Malformed envelope/error path:** signature and shape checks happen first;
  malformed E2E envelopes fail decryption, no partial plaintext is returned, and
  the authority's outer error path is guarded so a malformed protected request
  cannot crash the handler or fall back to a grant.
- **Old pairing record:** if a peer was paired before E2E keys were announced,
  authority set/coordinator refuses that authority until it is re-paired. Pairing
  membership itself is not silently treated as E2E capability.

## 5. Tests and evidence

- `federation-coordination.test.ts` (7.4 C describe) covers E2E round-trip AAD
  binding, ciphertext/key/kind tamper refusal, wire sentinel absence, fresh
  re-encryption on idempotent retry, plaintext request refusal, missing
  designation key refusal, plaintext response refusal, and malformed envelope
  fail-closed behavior. The rest of the 19-suite adversarial set remains green
  with the key/authority rotation, replay, fencing, task and recovery checks.
- `check-federation-7.3.mjs` runs real relay + authority daemon + node clients;
  it checks signed pairing key exchange, protected payload/result sentinel
  absence from relay logs/state, and the pre-existing lock/task/partition/
  authority-restart/revocation paths with the new wire shape.
- `run-federation-7.4-multimachine.mjs` adds the
  `coordination-e2e-relay-confidentiality` scenario: a protected coordination
  success and an authority-offline error-path request with a random marker, a
  relay log/durable-state search, and a `SIGUSR2` relay heap snapshot search.
  The snapshot is taken on the real Linux relay process and removed after
  recording size/hash-absence evidence; it is a leak test, not a memory-diagnosis
  substitute. The new scenario is in addition to the eight required independent-
  host scenarios. It ran PASS on 2026-12-18 in
  `evidence/federation/2026-12-18-7.4-multimachine/`; the 7,524,553-byte relay
  heap snapshot contained no marker, and the relay log/state contained none.
- `run-federation-7.4-soak.mjs` exercises the E2E request/response path for the
  full 1h/24h runs; its memory instrumentation is described separately in
  `phase-7.4-soak-memory-analysis.md`.

## 6. Limits

- This protects coordination payload/result content from the relay process. It
  does not protect endpoints, does not hide action/participation/timing metadata,
  and does not claim resistance to traffic analysis or a compromised authority
  node/private key.
- The authority's static X25519 key provides the same static-key envelope model
  as the existing 7.2 E2E construction; per-request requester keys make the
  response key ephemeral. Forward secrecy against later compromise of the
  authority's persistent key is not claimed.
- Existing advisory-vs-enforced resource fencing semantics are unchanged.
