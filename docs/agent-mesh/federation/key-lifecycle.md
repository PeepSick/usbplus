# Federation key lifecycle

Status: specification (7.0). All key operations are **operator-controlled**; none are
automatic or relay-driven.

## 1. Key inventory

| Key | Algorithm | Storage | Lifetime | Purpose |
|---|---|---|---|---|
| Node identity | Ed25519 | `<state>/federation/node.key` (`0600`) | long-lived, rotated by operator | signs batches, pairing, control |
| Agent E2E | X25519 | `<state>/federation/e2e/<agent>.key` (`0600`) | long-lived, rotated by operator | DIRECT content encryption |
| Relay auth | Ed25519 (relay's own) | relay host | operator-managed | transport session proof only |
| Pairing code | random 128-bit | stored as SHA-256 hash, never plaintext | ≤10 min, single use | binds pairing request |
| Content key | random 256-bit per message | ephemeral in memory | message lifetime | encrypts DIRECT payload |
| Receipt key | node identity (same key) | — | — | signs batch receipts |

Private keys never leave their node. Public keys are published in signed workspace records;
the relay receives only what routing requires (node id, workspace, recipients) and ciphertext.

## 2. Creation

- `usb mesh federation init` creates the node key and each local agent's E2E keypair if
  missing; prints the node fingerprint for out-of-band verification.
- Keys are generated locally with a CSPRNG; no upload, no escrow, no relay involvement.
- A node refuses to start federation with a world-readable key file.

## 3. Pairing codes

- Derived from the pairing request hash + a random salt; shown once on the initiating node.
- Single-use, workspace- and node-bound, ≤10 min, stored only hashed.
- Consumed atomically on approval; replay of an old code fails and is audited.

## 4. Rotation

### Node key
1. Operator runs `usb mesh federation rotate-node`; the node generates a new Ed25519 key.
2. A `key.rotate` control message is signed by **both** the new key and the old key
   (dual-sign), containing `old_id, new_id, not_before, not_after, reason`.
3. Peers accept batches signed by either key during the grace window (default 24 h); after
   `not_after` only the new key is accepted.
4. After all peers ack (or grace expires), the old key is deleted; the event stays audited.

### Agent E2E key
1. Operator rotates the agent's X25519 key; a signed `key.update` announces the new public
   key (signed by the agent's Ed25519 identity).
2. New messages use the new key; old ciphertext remains decryptable only while the old
   private key is retained (retention default 30 days, operator-configurable).
3. After retention, old ciphertext is unreadable by design; the policy is documented.

## 5. Revocation

- `usb mesh federation revoke <node_id>` (local operator) writes a signed revocation, expires
  membership and broadcasts `federation.revoke`.
- Receivers immediately refuse batches and control messages from that node (even if the
  relay still forwards them); pending locks/tasks from it surface as conflicts.
- Revocation is **not** key deletion: the revoked key id is retained in a revocation set so
  replayed old batches stay rejected.
- Revocation of an agent identity is a local Trust operation; it does not require the relay.

## 6. Compromise response

1. Operator revokes the node/agent immediately (local action; no relay dependency).
2. Rotate keys and re-pair with a fresh pairing code; fingerprints verified out of band.
3. Audit the window; treat any events from the compromised key after the last known-good
   receipt as suspect; the origin chain makes this scoping possible.
4. Relay credentials are rotated independently; the relay cannot restore the compromised
   node's membership.

## 7. Recovery and backup

- Keys are included in the node's operator backup (exported only under explicit operator
  command, encrypted at rest by the operator's own mechanism).
- Losing the node key means losing that node's identity: re-pair as a new node; old
  revocation entries remain.
- Losing an E2E key means losing the ability to decrypt that agent's old DIRECT history;
  there is no escrow by design.

## 8. Guarantees and limits

- The relay can never mint, rotate, revoke or recover a key.
- A revoked key cannot be resurrected by replay (revocation set + origin chain).
- Rotation never creates a window where *only* the relay's claim is trusted; both old and
  new proofs are node-signed.
- No key is ever written to logs, evidence bundles, or the Command Center UI.

## 9. Operator key lifecycle (7.1-hardening, appended)

7.1 introduced a persistent node key per machine. Hardening adds a **second**, independent key:

| Key | File | Created by | Purpose |
|---|---|---|---|
| Operator | `<state>/federation/operator.key` | `usb mesh federation init` (or `federation operator-init`) | signs membership-affecting actions: pairing, federation-wide `revoke`, local `distrust` |

Rules:

- **Never reuse the node key as the operator key.** Different files, different public keys,
  different ids (`usb-mesh-node:` vs `usb-mesh-operator:`). The code refuses an operator identity
  whose id equals the node id and refuses an operator scope signed by a node key.
- **Creation is operator-local.** The relay never generates, receives or rotates an operator
  private key; it only pins the public half learned from signed pairing records.
- **Protection at rest.** Same gate as the node key: POSIX 0600 (group/world-readable refused),
  Windows owner-only ACL applied with `icacls /inheritance:r /grant:r <user>:F` and verified at
  load (see protocol.md �10.6 for the best-effort limits). Existing pre-hardening keys that fail
  the Windows ACL check are refused; re-run `federation operator-init` on a fresh state root or
  fix the ACL explicitly.
- **Backup/rotation.** The operator key is long-lived and has no online rotation in 7.1-hardening.
  Rotating it means creating a new operator key and re-pairing the workspace (which pins the new
  operator key); old revocations remain valid and the generation high-water keeps rising. Do not
  copy one operator key onto many hosts � that re-creates the shared-authority problem.
- **Loss.** Losing the operator key blocks new federation-wide revocations from that node (local
  `distrust` also needs it). Recovery is a fresh operator identity + re-pair; it does not change
  the node id or the existing revocation set.
- **Evidence.** Key files are never logged, printed or committed. Evidence records only booleans
  (owner-only? distinct? verified?) and platform details.

## 10. Phase 7.2 E2E key notes (appended 2026-12-14)

- Agent E2E X25519 keypairs are stored under `<state>/federation/e2e/<agent>.key` with the
  same owner-only protection gate as node keys (POSIX 0600; Windows owner-only ACL checked).
- Public halves are published in `usb-mesh-federation-e2e-key/v1` records signed by the
  agent's existing Ed25519 identity. Peers pin verified records in
  `<state>/federation/e2e/trust.json`; same key id with another public key, forged records
  and generation rollback are refused.
- Operator rotation creates a new key with a new generation and retires the old key with a
  `not_after` retention window (default 30 days). New messages use the active key; old
  ciphertext stays decryptable only while the old key is retained, then decryption fails as
  `federation_decrypt_failed`.
- Per-message content keys are random 256-bit values and never leave the node unwrapped;
  nonces are random and tracked in a bounded local nonce registry so reuse/replay is refused.
- No escrow. Losing an agent E2E private key means losing that agent's old DIRECT history.
  `key.update`/rotation announcement control frames beyond signed key records are not part
  of 7.2. Node-key rotation (`key.rotate`) is implemented and qualified; 7.3 lock/task coordination and 7.4 qualification are complete; Phase 7 is closed.