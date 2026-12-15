# Federation compatibility and modes

Status: specification (7.0).

## 1. Modes

| Mode | Trigger | Behavior |
|---|---|---|
| **Local-only (default)** | no `federation init`, no pairing | exactly the shipped phases 1–6 behavior; no relay, no network |
| **Federated read** | paired nodes, outbound enabled | remote presence/messages/tasks/decisions visible; cross-node WRITE refused unless separately enabled |
| **Federated write** | operator enables `federation.write` per workspace | cross-node WRITE/EXCLUSIVE locks and task handoff allowed; fail-closed on partition; fencing or advisory classification required |
| **Relay-less degraded** | relay unreachable | local mode fully functional; federation queues bounded, surfaces DEGRADED |

Federation is **off by default** at three levels: no keys/init, no pairing, no write. Each
requires a local operator action; nothing auto-enables after an upgrade.

## 2. Versions

| Component | Version | Compatibility rule |
|---|---|---|
| Local mesh protocol | `usb-mesh-protocol/v1` | unchanged; all existing suites must keep passing |
| Federation protocol | `usb-mesh-federation/v1` | receiver requires an exact major match; unknown version → refuse batch (`federation_version_unsupported`), never silent drop |
| Batch schema | `usb-mesh-federation-batch/v1` | schema change requires a new major |
| Relay API | `usb-mesh-relay/v1` | node ↔ relay handshake negotiates a supported range; mismatch refuses the session |
| Node/agent keys | Ed25519 / X25519 | algorithm ids in signatures; no silent downgrade |

Negotiation: `peer.hello` carries `protocol_versions[]` and `capabilities[]`; both sides pick
the highest common **major**, then the relay session is established. No "best effort" parsing
of unknown fields that could change meaning; unknown critical fields → refuse.

## 3. Upgrades and downgrades

- **Upgrade:** a node may run a newer minor while older peers stay on v1; all new fields must
  be optional for the old reader, and features gate on negotiated capability.
- **Downgrade:** a node that cannot speak v1 refuses federation and falls back to local-only;
  it never half-processes a batch.
- **Mixed versions:** the Command Center shows each peer's version/capabilities; writes that
  require an unsupported capability are refused, not approximated.
- **Relay upgrade:** relay upgrades are independent; a node reconnects and renegotiates; no
  local state is rewritten.

## 4. Capability matrix (federation-level)

| Capability | Local | Federated read | Federated write |
|---|---|---|---|
| presence/agents visible across nodes | — | yes | yes |
| DIRECT messages | yes | yes (E2E) | yes (E2E) |
| TEAM/task channels | yes | yes (E2E per recipient) | yes |
| tasks (read) | yes | yes | yes |
| task handoff across nodes | — | no | yes (operator/owner rules preserved) |
| cross-node WRITE/EXCLUSIVE lock | — | **refused** | yes if fencing enforced, else advisory |
| decisions/Council records | yes | yes (record-only) | yes (record-only; never executes) |
| audit receipts | — | yes | yes |
| trust/approval/operator authority | local | local | local |

## 5. Backward compatibility guarantees

1. All phases 1–6 local suites (`check-mesh-1..6d`, adversarial 10 suites) must pass
   unchanged in local-only mode; federation code is additive behind the off-by-default flag.
2. D11 removability: deleting `packages/mesh`/federation packages leaves USB+ working; the
   local daemon must not import federation at startup unless federation is enabled.
3. No existing MCP tool, DB schema, plugin rule or catalog behavior changes.
4. The static site and app build must pass with the federation UI routes absent (removal
   assertion, like the D11 build gate).

## 6. Relay hosting compatibility

- Self-hosted `usb-mesh-relay` is the only supported topology; no hosted SaaS is required.
- Minimal deployment: one Node process + WSS certificate (or behind a reverse proxy).
- Relay stores only queued signed batches and routing metadata; no agent keys, no plaintext.
- Multiple relays per workspace are out of scope in v1; a relay is replaceable by re-pairing.

## Phase 7.2 compatibility notes (appended 2026-12-14)

- 7.2 is additive to 7.1: existing node/relay identities, pairing, revocation and health
  frames are unchanged; batch/receipt/E2E schemas are new. An old daemon that does not send
  batches keeps working locally.
- Both packages must carry the same `usb-mesh-federation/v1` and batch/receipt schema strings;
  the 7.2 gate asserts parity.
- The relay's store-and-forward routing requires a pairing record learned from a complete
  pair exchange. A relay upgraded from 7.1 has no historical pairing records; peers must
  re-pair through the upgraded relay before batches are routed.
- No new npm dependency: node:crypto (Ed25519, X25519, HKDF-SHA256, AES-256-GCM) and the
  existing `ws` transport only. Local-only mode (federation not initialized) is unchanged.
- Unknown batch protocol versions are refused (`federation_version_unsupported`). No mixed
  version batch translation is claimed. Node-key and authority rotation are implemented as
  compatible v1 extensions with fail-closed mixed-version behavior; lock/task federation and
  7.4 hardening are implemented in their own models. Multi-host mixed-version qualification
  remains outstanding.
## Phase 7.3 compatibility notes (appended 2026-12-14)

- The federation protocol version stays `usb-mesh-federation/v1`; 7.3 adds control frames
  plus an explicit authority designation. A 7.1/7.2-only node ignores the new frames, but
  it also cannot participate in 7.3 locks/tasks: only a node with the designation and
  coordinator runtime sends/verifies them.
- Existing local phase 3-4 lock/task behavior is unchanged when no coordination
  designation exists (federation default OFF). With a designation, local WRITE/EXCLUSIVE
  locks are intentionally refused to prevent a bypass.
- Local task state (`CREATED` ... `CANCELLED`) is unchanged. Distributed task coordination
  is a separate authority-owned record with additional attempt/claim/UNKNOWN states; it
  does not migrate or reinterpret local task records.
- The relay's 7.2 queue remains batch-only. Coordination frames are not queued and the
  relay does not store authority responses.
- There is no automatic upgrade to an authority: an operator must set/copy the signed
  designation and restart the node coordinator. Existing 7.2 event replication remains
  available and is not used as the lock/task authority.
- At 7.3 time every lock was advisory; 7.4.2 adds operator-registered enforced mode for adapter-backed resources, while filesystem/process resources remain advisory
  (7.4 or later), not claimed here.
## Phase 7.4.1 compatibility notes (appended 2026-12-14)

- Existing 7.3 clients with local epoch/fence high-water continue to work without
  a new checkpoint; a fresh client (no observed high-water) now requires an
  operator-signed checkpoint (`federation authority checkpoint`).
- `writeCoordinationAuthorityConfig` also writes `authority.latch`. Deleting only
  `authority.json` no longer downgrades local WRITE locking; use
  `federation authority clear --confirm` for an explicit local-only downgrade.
- Checkpoint files carry no secrets beyond public keys and fence high-water.
  They are operator-signed and must be distributed out of band; the relay never
  supplies or validates them.
- A checkpoint does not expire; freshness is the operator's responsibility. This
  is an external-state limitation, not a hidden guarantee.
## Phase 7.4.2 compatibility notes (appended 2026-12-14)

- Existing grants without enforcement fields remain valid and are interpreted as
  `advisory`; the new enforcement fields are additive on new grants. 7.3 ledger
  records without `token_signature` remain readable and are not used by enforced
  adapters.
- `lock.acquire` callers that do not send `enforcement` keep the 7.3 behavior.
  An explicit enforced request is refused unless the authority has a verified
  operator registry; there is no implicit upgrade.
- The enforcement registry is local operator state on the authority node; it is
  not relayed or replicated. It is not part of checkpoints.
- The reference adapter only supports `custom:` logical resources. File,
  directory, worktree, process and port resources remain advisory.