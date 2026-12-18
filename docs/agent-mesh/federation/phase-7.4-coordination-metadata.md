# Phase 7.4 coordination metadata inventory and minimization

Status: **inventory + relay log/state minimization implemented; coordination
payload/result E2E confidentiality is implemented and documented in
[phase-7.4-coordination-e2e.md](phase-7.4-coordination-e2e.md).** Relay-visible
routing/operation metadata remains as documented below.

The relay is transport only. It must route and authenticate frames, but it must
not persist or log sensitive resource/task content. This document inventories
what the relay can see and records the residual visibility that remains.

## 1. Relay-visible surface

### 1.1 Coordination request frame

The frame is signed by the requester node key and forwarded by the relay:

| Field | Purpose | Sensitivity |
|---|---|---|
| `schema`, `protocol_version` | versioning | public |
| `request_id`, `request_seq` | anti-replay/idempotency/response correlation | routing/operational |
| `workspace_id` | workspace binding | membership metadata |
| `authority_node_id`, `requester_node_id` | routing | membership metadata |
| `action` | lock/task operation (`lock.acquire`, `task.create`, ...) | **operation metadata** |
| `payload` | action arguments | **sensitive** |
| `issued_at`, `expires_at` | freshness | timing metadata |
| `signature` | node proof | public verification data |

Sensitive `payload` examples: resource path/canonical id, lock mode/lease,
agent id, lock id/fence, task id, task title/description/result, task
assignment/attempt/version fields, operator-authorized destructive action scope,
enforcement adapter/contract/canonical identity.

### 1.2 Coordination response frame

| Field | Purpose | Sensitivity |
|---|---|---|
| `request_id`, `request_seq`, `workspace_id` | correlation/binding | operational |
| `authority_node_id`, `requester_node_id` | routing | membership metadata |
| `action` | operation | operation metadata |
| `ok`, `result`, `error` | outcome; `result` can contain lock/task records and task descriptions/results | **sensitive** |
| `authority_epoch` | fence/authority binding | operational |
| `issued_at`, `signature` | freshness/proof | timing/public |

### 1.3 Pairing and batch surfaces

- Pairing frames expose workspace/node ids, node public keys and operator public
  keys needed to establish membership. They do not contain private keys.
- Batch frames expose origin/recipient node ids, batch/sequence metadata and
  event envelopes. Event payloads without E2E `content` are relay-visible; a
  batch `content` field is the 7.2 E2E envelope. The relay must not inspect,
  log or persist batch content; it stores queued batches only for offline
  store-and-forward.

### 1.4 Relay logs/state

The relay logs routing/status metadata, never coordination `payload` or task/
resource content. It does not persist coordination requests or responses.
Pairing records (`workspace_id`, paired node ids) and the bounded batch queue
are the only runtime state beyond revocation/operator-key/generation state.
The request-forward log no longer includes `action`; this minimizes unnecessary
operation metadata in logs but does not hide `action` from the in-memory frame.

## 2. Minimization implemented

1. Coordination `payload` and response `result` are never logged or written to
   relay state.
2. `action` is removed from the relay coordination-forward structured log;
   logs retain only request id and routing node ids.
3. Relay validation reads only schema/version/route/action/shape needed to route
   and perform its security checks; it does not copy payload into state.
4. The 7.3 check now carries a task-description sentinel through the real relay
   and verifies it never appears in relay logs or durable relay state.
5. Coordination requests/responses are never queued; the relay forwards frames
   only to live paired connections, and drops responses for revoked/offline
   targets.

## 3. Threat-model alignment

The existing threat model already treats the relay as untrusted for integrity
and confidentiality and documents traffic/metadata visibility. The relay still
cannot forge node/operator signatures, receipts, grants, checkpoints or
membership. These controls are unchanged and re-run by the 7.1–7.4 suites.

## 4. Residual visibility after coordination E2E

The relay terminates TLS and must route the ciphertext envelope. C moved the
protection against the relay process to signed `payload_e2e` / `result_e2e`
envelopes (see [phase-7.4-coordination-e2e.md](phase-7.4-coordination-e2e.md)).
The relay can no longer inspect `payload`, `result`, the actual `ok`/error code
or error detail, task/resource content, lock/task records, enforcement bindings
or operator-scoped payload evidence.

What necessarily remains relay-visible:

- workspace/requester/authority node ids, request id/sequence, action, authority
  epoch, timestamps and signature;
- coordination E2E public key ids/public keys, salt, nonces, ciphertext/tags and
  ciphertext size/timing;
- traffic analysis (who/when/how often and reconnect/partition patterns);
- the outer fail-closed response shape (`ok:false`, generic E2E-required error,
  `result:null`) and the encrypted `result_e2e` envelope.

The relay still cannot mint or alter a valid signed object. It still learns the
operation type (`action`), participation and timing; this metadata confidentiality
is not claimed. Key distribution is by node-signed pairing and operator-signed
authority designation; an unsupported/old peer is refused rather than silently
downgraded. The authority ledger remains trusted local state; relay logs/state
and a heap snapshot are checked for plaintext leakage in the final multi-host
qualification. Removing logging/persistence still reduces accidental disclosure
but is no longer the confidentiality mechanism.

The prior open release-gate C blocker is closed by this implementation and its
tests/evidence; final release approval remains a separate human decision.
