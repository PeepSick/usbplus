# Federation protocol — `usb-mesh-federation/v1`

Status: specification. No implementation. This protocol composes with the existing local
`usb-mesh-protocol/v1`; it does not replace it.

## 1. Identities

| Identity | Key | Derived id | Notes |
|---|---|---|---|
| Node (machine/daemon) | Ed25519, persistent, `0600` | `usb-mesh-node:<base32(fp)>` | signs batches, pairing and control messages |
| Agent (already local) | Ed25519 (existing) | `usb-mesh:<base32(fp)>` | unchanged; a node may host many agents |
| E2E content key pair | X25519, persistent per agent | `x25519:<base32(fp)>` | encrypts DIRECT payloads; private key never leaves the node |
| Relay | Ed25519 transport identity | `wss://…` + pinned fingerprint | authenticates the channel only; **no trust authority** |

The relay may route, queue and drop; it cannot mint, rotate or vouch for a node. A node's
identity file is created locally (`usb mesh federation init`) and never uploaded.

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
| `federation.revoke` | operator → peers | unpair / revoke node |
| `key.rotate` / `key.update` | node → peers | node/E2E key rotation announcement |
| `federation.resync` | operator → peer | explicit gap recovery |

All control messages are signed node-to-node; the relay cannot forge them.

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
