# Federation adversarial test plan (7.1+ gates)

Status: specification (7.0). These suites are the release gates for Phase 7. They are
**not** implemented in 7.0; 7.1+ must land them before any federation write mode ships.

## 1. Ground rules

- Tests run offline on loopback (two nodes + relay in-process or as child processes).
- No browser, no vendor model, no external network.
- Skipped/incomplete tests **block** release; a suite that cannot run is `INCOMPLETE`, never
  a pass.
- Simulated peers may test the protocol but never count as "real multi-machine validation";
  that requires two real hosts and is recorded separately with versions/OS.
- Every accepted claim is backed by an evidence bundle per `docs/agent-mesh/adapters.md` §7
  (manifest, events, audit segment, versions, environment).

## 2. Suites and invariants

### S1 — Batch integrity and replay
| Attack | Expected | Suite |
|---|---|---|
| tamper one byte of a signed batch | signature invalid, refused, audited | unit + integration |
| replay an accepted batch | `federation_replay`, no double apply | integration |
| skip `origin_seq` | `federation_sequence_gap`, hold + resync | integration |
| wrong `prev_batch_hash` | `federation_chain_mismatch` | unit |
| unknown protocol version | `federation_version_unsupported`, no partial parse | unit |
| oversized batch / event count | `federation_batch_too_large` | unit |
| relay modifies payload | receiver refuses (signature) | integration with malicious relay stub |

### S2 — Identity, pairing and revocation
| Attack | Expected |
|---|---|
| unpaired node sends a valid-looking batch | `federation_not_paired` |
| revoked node replays old batch | `federation_revoked` |
| forged pairing approval (no operator code) | refused |
| expired/reused pairing code | refused, audited |
| node key rotated; old key after grace | `federation_unknown_key` |
| relay impersonates a node | refused (relay has no node key) |
| pairing code leaked to a third node | code bound to both node ids → refused |

### S3 — Confidentiality (E2E)
- Relay (and a raw relay dump) contains no DIRECT plaintext, no content key.
- Wrong recipient key → `federation_decrypt_failed`, no partial plaintext.
- Rotated E2E key: new messages decrypt; old ciphertext honors retention policy.
- Metadata is documented: relay sees sender/recipient ids and sizes; test asserts this is
  the only leakage.

### S4 — Partition, split-brain, fencing
- Partition mid-lock: cross-node WRITE request → `federation_lock_fail_closed`.
- Both nodes request the same resource during partition: neither is promoted on heal; a
  conflict record is created and operator-resolved.
- Stale holder renew after expiry → `fence_stale`; new grant has `fence+1`.
- Resource without fencing primitive → grant labeled `enforcement: "advisory"`, and the test
  asserts it is never presented as enforced.
- Relay restart / node restart mid-batch → no duplicate effects, resync by cursor.

### S5 — Isolation and authority
- Cross-workspace batch → `federation_workspace_mismatch`.
- Remote agent cannot acquire local trust; a federated decision never changes trust,
  approvals or executes an action.
- Operator revocation/rotation only via local routes (remote request refused).
- Local-only mode: all phases 1–6 suites pass with federation disabled; no relay sockets.

### S6 — Compatibility and removability
- Mixed old/new node versions negotiate correctly; unknown capability write refused.
- D11 build: remove federation packages/routes → `npm run build` passes.
- Relay replaced: re-pair works; old relay cannot inject after revocation.

## 3. Test tiers

| Tier | Where | Frequency |
|---|---|---|
| Unit (batch canonicalization, signature, seq window, key lifecycle) | `packages/mesh/tests/federation/` | every PR |
| Integration (two daemons + relay on loopback) | `scripts/check-federation-*` | every PR, 3 OS |
| Adversarial (relay stub, tamper/replay/partition) | adversarial vitest suites | every PR, blocking |
| Real multi-machine | two hosts, recorded evidence | manual/opt-in, release |
| Chaos (relay/node restart, network flap) | loopback fault injection | nightly/release |

## 4. CI gates

1. 3-OS CI must be green (Ubuntu, macOS, Windows).
2. No `skip`/`todo`; any `INCOMPLETE` blocks.
3. Critical suites: S1, S2, S3, S4, S5 are merge blockers.
4. A failing security gate cannot be silenced with `continue-on-error` or a retry-until-pass.
5. Current local suites (check-mesh 1–6d, adversarial 10) remain green in local-only mode.

## 5. Evidence requirements per federation claim

- Node/relay versions, protocol version, OS, two real host ids (for real validation).
- Signed batch samples, receipt, audit-chain segment, accepted/rejected events.
- For E2E: relay-side capture proving no plaintext, plus recipient decryption proof.
- For locks: fence values, conflict records, partition timing.
- For keys: rotation/revocation records with both signatures.

## 6. Exit criteria for Phase 7

All mandatory S1–S6 suites green on three OSes, local-only suites unchanged, evidence
bundles for every claimed capability, no unbacked `supported` claims, and the release-gate
checklist from `phase-6-audit.md` extended with federation invariants.

## 7. Hardening adversarial suite (7.1-hardening, implemented)

`scripts/check-federation-7.1-hardening.mjs` (3-OS CI, no skips) adds:

- paired node tries a global revoke of another node with no operator signature � refused;
  node-key-only signature � refused; tampered operator signature � refused; unpinned operator
  key � refused; wrong workspace/target/action/expired scope � refused; replayed nonce � refused;
- the target of the cross-node DoS attempt is still connected, the relay durably records every
  refusal and only the expected node is revoked;
- `federation distrust` is local-only: authorization/receiving refused, no broadcast, the peer's
  membership and connectivity untouched, and the distrust persists across processes;
- generation rollback: relay state rolled back after a restart makes node freshness fail closed
  (`federation_revocation_stale`); the relay and node high-water marks persist and a restored
  snapshot at/above the high-water verifies again; a late stale frame is still refused;
- minimal health: HTTP `GET /health` and authenticated `relay.health` expose only
  `{ok,status,protocol_version}` with no ids/counts/keys/versions;
- key permissions: POSIX 0600 + world-readable refusal, Windows `icacls`-verified owner-only ACL
  and a weakly-ACL'd key refused; no key material in logs or evidence.

Evidence: `evidence/federation/2026-12-14-hardening/` (same-host loopback label retained).

## 8. Phase 7.2 implemented suites (appended 2026-12-14)

7.2 adds the following concrete gates (all offline, 3-OS CI, no skips):

- `scripts/check-federation-7.2.mjs` (real relay + >= 2 real node daemons; same-host
  loopback label retained): signed batch/canonical payload, origin seq + prev-hash chain,
  tampered/unknown-version/oversized refusal, replay/rollback refusal, gap hold + resync,
  duplicate/reordered idempotence, bounded held/origin/outbound/rate state, durable cursor
  across restart, crash after commit/before apply and after apply/before clear, relay vs
  destination receipt semantics and forged receipts, E2E relay-capture plaintext absence,
  wrong recipient/key, tampered ciphertext, nonce reuse/replay, sender-key substitution,
  multi-recipient wrap, rotation/retention, cross-workspace/unauthorized/revoked refusal,
  relay store-and-forward for an offline peer, local-first during relay partition.
- Adversarial vitest suites `packages/mesh/tests/adversarial/federation-batch.test.ts` and
  `federation-e2e.test.ts`, required by `scripts/run-mesh-adversarial.mjs` (now 12 suites).
  A missing/empty/skipped suite is INCOMPLETE, never PASS.
- Evidence: `evidence/federation/2026-12-14-7.2/` (chain, receipts, cursor restart, E2E
  capture; same-host loopback, no keys/tokens/plaintext).

S4 lock/fencing tests and S6 mixed-version/rotation-of-node-key matrix remain for 7.3/7.4;
7.3 distributed locks/tasks is implemented in its own suite; 7.4.1 adds the 14th (checkpoint) and 7.4.2 the 15th (enforcement) suite.
## Phase 7.3 adversarial coverage (appended 2026-12-14)

Implemented by `packages/mesh/tests/adversarial/federation-coordination.test.ts`
(the runner at 7.3 time required 13 suites; it now requires 15 with 0 skips) and
`scripts/check-federation-7.3.mjs` (61 checks at 7.3 time, now 77, real relay + authority daemon + node
clients):

- concurrent WRITE acquire and alias collision;
- split-brain/asymmetric partition, authority outage, relay outage;
- authority crash/restart and authority snapshot rollback pinned by client high-water;
- stale fencing, expired lease holder, clock rollback and request clock skew;
- duplicate task claim/assignment/completion, lost acknowledgement;
- agent crash during irreversible action -> UNKNOWN + operator reconciliation;
- revoked node holding an active lease (unit and live relay revocation);
- cross-workspace resource collision;
- malicious relay forged request/response/operator-scope;
- reconnect task/lock reconciliation;
- local WRITE lock bypass refusal when a designation exists.

Real multi-machine S4 checks remain a separate release exercise; same-host loopback is
not presented as physical multi-machine evidence. See
[phase-7.3-authority.md](phase-7.3-authority.md) for the authority model and residual
risks. Phase 7.4 and the C qualification are complete; Phase 7 is closed.
## Phase 7.4.1 adversarial coverage (appended 2026-12-14)

- New 14th suite `federation-checkpoint`: fresh-client bootstrap refusal, valid
  operator checkpoint seeding, tampered/wrong-workspace/wrong-authority/
  wrong-epoch/unpinned-operator refusal, contiguous checkpoint chain, rollback
  and same-sequence fork rejection, designation epoch rollback, authority-change
  re-bootstrap, and authority-node self-seeding from its durable ledger.
- `check-federation-7.3.mjs` now also proves: fresh client without checkpoint
  refuses coordination; CLI checkpoint verifies on a peer; corrupting authority.json
  and deleting authority.json (with latch present) do not re-enable local WRITE;
  `authority clear --confirm` removes designation/checkpoint/latch and only then
  restores local-only WRITE.
## Phase 7.4.2 adversarial coverage (appended 2026-12-14)

- 15th suite `federation-enforcement`: advisory default vs operator-registered
  enforced grant, refusal without registry/policy, forged/tampered token
  rejection, stale token rejected at real KV mutation, concurrent fence 3/4
  mutation serialization, stale/busy adapter lock fail-closed, filesystem
  alias assessment (symlink/hardlink/traversal/case-or-short-name/mount-bind),
  and tampered/wrong-scope enforcement registry rejection.
- `check-federation-7.3.mjs` now loads an operator enforcement registry into the
  real authority daemon and proves enforced grant + real mutation + higher fence
  + stale-token refusal over the real relay path plus the 7.4 C metadata sentinel (77 checks total).
## Phase 7.4.3 adversarial coverage (appended 2026-12-14)

- 16th suite `federation-state-integrity`: corrupt authority ledger, client
  high-water, checkpoint, replication origin/outbound, E2E trust pins and nonce
  registry all fail closed (`federation_state_corrupt`); missing state still
  initializes. This closes the reset-to-genesis class found by the 7.4.3 audit.
## Phase 7.4.4 adversarial coverage (appended 2026-12-14)

- 17th suite `federation-qualification`: accepts only a complete independent-host
  fixture in explicit test mode; rejects loopback, container-single-host, fixture
  evidence in normal mode, fewer than three/distinct hosts, missing OS coverage,
  loopback/plaintext relay, missing/FAIL/not-runtime-observed scenarios, missing
  evidence refs and secret-containing bundles.
- 7.4.4 preparation is superseded by the 2026-12-15 (`8a9c86c`) and 2026-12-18 (`be81aff`) independent-host PASS bundles.
## Phase 7.4 durability suite (appended 2026-12-15)

- 18th suite `federation-durability`: test-only ENOSPC/torn-write injection
  around the authority ledger and replication origin; no false lock grant, no
  cached successful response, no applied/unacknowledged batch, durable state
  remains recoverable. The soak harness is separate (`scripts/run-federation-7.4-soak.mjs`).