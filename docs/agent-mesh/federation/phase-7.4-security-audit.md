# Phase 7.4.3 — federation security audit and durability review

Status: **audit of 7.0–7.4.2, with the state-integrity fix in this PR. Phase 7.4
is not complete and final federation release is not approved.**

This is a source-and-test review, not an external penetration test and not
physical multi-machine validation. It re-checks the trust boundaries and
invariants from `threat-model.md` across the 7.1–7.4.2 implementations.

## 1. Privilege separation

| Identity / role | Authority | Verified by | Audit result |
|---|---|---|---|
| Node | transport handshake, batches, receipts, coordination requests | Ed25519 node key, pinned per pairing | node key cannot sign operator scopes or designations; 7.1 hardening |
| Operator | pairing authorization, federation-wide revoke, local distrust, designation/enforcement registry, destructive coordination actions | separate Ed25519 operator key, pinned for workspace | distinct id/key; operator id derived and matched; scope bound to workspace/target/action/request; nonce replay refused |
| Agent | local registration/messages/E2E, local execution policy | agent Ed25519 + local session | federation never grants local trust; assignment is not execution permission; local policy defaults deny |
| Coordination authority | lock/task state, fences, signed grants/checkpoints | operator designation + pinned node key | relay is transport only; no relay-signed grant; no automatic failover or consensus |
| Relay | TLS transport, pairing routing, revocation fanout, bounded batch queue | relay Ed25519 transport key; operator scope for revocation | cannot mint node/operator frames; cannot read DIRECT plaintext; does see coordination metadata |

No role can promote itself to another. A compromised node can act only as itself
within its workspace until revoked. A compromised operator is the root of
membership/designation authority and is documented as a residual risk.

## 2. Key lifecycle and rotation

- **Node key rotation** (`key.rotate`) is still **not implemented**; the
  7.0 specification describes dual-signed rotation but no code/CLI path exists.
  This is a release blocker if rotation is required for the final release. The
  current safe operator path is revoke + fresh node identity + re-pair.
- **Operator key rotation** is not online; it requires a new operator key and
  re-pairing to pin it. Old revocation high-water remains.
- **Agent E2E key rotation** is implemented in 7.2: signed key records,
  generation high-water, retention window and key-substitution refusal.
  `key.update` control frames beyond signed records are not implemented.
- **Revocation propagation:** operator-signed revocation, relay durable
  revoked set + high-water, node local set + high-water, immediate connection
  termination, no new queued content to the revoked node. Tested in 7.1/7.1
  hardening and 7.3 (live revocation).
- **Key storage:** POSIX `0600` gate; Windows owner-only ACL gate with an
  explicit best-effort limit (administrator/SYSTEM can read). Node/operator/E2E
  keys are never logged or committed. No secure erase/HSM; same-OS-user
  compromise is out of scope.

## 3. Replay, rollback and forgery

- Batch replay/chain/gap/cursor: 7.2 tests, including corrupted-cursor fix in
  this PR.
- Coordination request sequence/high-water and cached signed responses: 7.3.
- Operator scope replay/nonce and revocation generation high-water: 7.1
  hardening.
- Authority epoch/fence rollback and checkpoint chain rollback/fork: 7.3/7.4.1.
- Forged grant/receipt/token, malicious relay authorization and compromised
  paired node requests: 7.2/7.3/7.4.2 tests. Signed grant tokens are verified by
  the reference adapter; a forged higher fence cannot be accepted.
- **Finding fixed in 7.4.3:** several state files used a JSON reader that
  returned `null` on a corrupt/truncated file, which could reset an authority
  ledger, client high-water, replication cursor/outbound sequence, E2E trust
  pins or nonce replay registry to genesis. These paths now distinguish missing
  from corrupt and fail closed with `federation_state_corrupt`. Tests are in
  `federation-state-integrity.test.ts`.

## 4. Cross-workspace, relay and compromised-node boundaries

- Workspace binding is enforced on pairing, batches, receipts, coordination
  requests/responses, authority state and enforcement registry. Cross-workspace
  tests cover batch/coordination/registry refusal.
- Malicious relay: can delay/drop/reorder/duplicate; cannot alter signed
  batches, forge receipts/grants or read DIRECT plaintext. Coordination
  requests/responses are signed but **not E2E encrypted**.
- Compromised paired node: can act as itself, request advisory or registered
  enforced locks/tasks, and can withhold its own content/receipts. It cannot
  forge another node's signatures, read peers' DIRECT plaintext, mint operator
  authority or bypass local agent execution policy.
- Revoked node: no new content, no acquire/renew/claim/complete; active leases
  are revoked at the authority (listener + defense in depth).

## 5. Coordination metadata confidentiality and data minimization

**Gap (not fixed here):** coordination frames are signed but not encrypted, so
the relay can read coordination metadata and payloads it forwards: canonical
resource ids, holder node/agent ids, task titles/descriptions, progress and
result values, and enforcement registry identifiers. Relay logs record only
routing ids/action/request id, not payloads, and bounded fields are validated,
but the relay process itself can inspect the frames.

- Do not put secrets in task titles/descriptions/results or resource ids.
- An E2E coordination envelope (or carrying only digests and a separate
  encrypted payload) is a future hardening item and remains a final-release
  consideration if metadata confidentiality is required.
- DIRECT message plaintext remains E2E-only as implemented in 7.2.
- The reference KV adapter's data values are local to its data directory and
  are not sent through coordination frames.

## 6. Secret leakage, bounded state and resource exhaustion

- No private key or operator scope is written to logs/evidence; tested across
  federation checks and evidence checks.
- Bounded batches, queue TTL/size, origins, held batches, seen events/requests,
  locks, tasks, resource fences, adapter lock wait, frame size and message rate
  are enforced and tested. Authority ledger corruption now fails closed.
- State growth limits: 4096 lock/task/resource records, 2048 events, 512 cached
  responses, 4096 registry entries, 4096 operator nonces, relay queue caps.
- No disk-full ENOSPC fault-injection test exists; atomic temp+rename is used
  for authority/adapter state and FileStore fsync paths, but a full disk remains
  an operational failure to validate on real hosts (residual gap).

## 7. Chaos and durability matrix

| Scenario | Evidence / test | Status |
|---|---|---|
| Relay crash/restart | 7.2 relay restart + queue capture; 7.3 relay outage/reconcile | covered on loopback |
| Authority crash/restart | 7.3 authority outage + restart, fence not reused; 7.4.1 checkpoint | covered on loopback |
| Node crash/restart | 7.2 daemon restart/cursor; 7.3 reconnect sync | covered on loopback |
| Asymmetric partition | 7.3 isolated holder expiry + higher fence + stale renew refusal | covered |
| Delayed/duplicated/dropped/reordered frames | 7.2 duplicate/gap/replay/chain, 7.3 replay/cache; relay queue tests; no physical packet-loss injection | partially covered (protocol-level) |
| Disk full / ENOSPC | none | **gap** |
| Interrupted persistence / corrupt state | 7.4.3 corrupt-state fail-closed tests; 7.2 crash mid-apply/cursor; later ENOSPC/partial-persistence tests | covered |
| Snapshot restore / state rollback | 7.4.1 checkpoint/rollback tests; 7.3 authority rollback | covered, external-state limitation documented |
| Clock rollback / suspend-resume | 7.3 monotonic authority clock + forward jump expiry | covered |
| Irreversible task ambiguity | 7.3 UNKNOWN + operator reconcile | covered |
| Long reconnect / queue pressure | 7.2 bounded queue/backpressure/resume; later 1h+24h soak (0 errors) | covered |
| Cursor/receipt/fencing/task consistency | 7.2/7.3/7.4.1/7.4.2 suites + check scripts | covered |
| Physical multi-machine | not run at audit time; later independent-host runs PASS on `8a9c86c` (2026-12-15) and `be81aff` (2026-12-18) | **PASS** |

## 8. Filesystem/process enforcement audit

The reference KV adapter proves signed-fence rejection at a real mutation for
`custom:` logical resources. Filesystem resources are deliberately advisory:
symlink, hardlink, case-insensitive, Windows 8.3, mount/bind and traversal cases
are assessed, and physical identity is not trusted. No general filesystem or
process protection claim exists. See phase-7.4-resource-enforcement.md.

## 9. Findings and release blockers

1. **Fixed:** corrupt/truncated federation state could reset security high-water
   or cursors; now fails closed (`federation_state_corrupt`), tests added.
2. **Open blocker:** node key rotation is still unimplemented.
3. **Open gap:** coordination metadata/payload is readable by the relay; no
   coordination E2E confidentiality.
4. **Open gap:** disk-full/ENOSPC fault injection and long-duration soak not
   run.
5. **Open blocker:** physical multi-machine evidence (Linux/macOS/Windows hosts)
   has not been run; same-host loopback/container evidence is not physical
   multi-machine evidence.
6. **Residual:** operator key compromise is root authority; full authority
   snapshot rollback without external trusted state is undetectable; same-OS-user
   compromise is out of scope; no secure erase/HSM.

These blockers mean the final federation release is **not** approved by this
audit. Phase 8 is not started.

## 10. Flaky-test handling

See [phase-7.4-flaky-tests.md](phase-7.4-flaky-tests.md). Known flakes are
recorded with root-cause analysis; no assertion was weakened to obtain green
CI.

## Addendum — node-key and authority rotation (2026-12-15)

Stable-node-id node signing-key rotation and operator-signed authority epoch
rotation are implemented and merged in #112 (dual-signed chains, relay
high-water, rotated pairing, chain-aware batch/receipt/coordination/revocation
verification, v2 key files/CLI, authority designation/checkpoint/response
chains, fence/token preservation and the stale-authority fail-closed guard).
The final independent-host qualification passed on `8a9c86c`; the original
rotation blocker is closed. This addendum does not approve a release; the
documented coordination metadata residual and separate human approval remain.

## Addendum — coordination metadata minimization (2026-12-15)

The 7.4 coordination metadata inventory is in
[phase-7.4-coordination-metadata.md](phase-7.4-coordination-metadata.md). The
relay no longer logs action/payload or persists coordination frames, and a 7.3
sentinel check covers task-description content. The audit's original finding
remains: the relay process can still read sensitive coordination payload/result
fields in memory; no coordination E2E envelope exists. This addendum does not
close that blocker or approve a release.

## Addendum â€” coordination E2E closure (2026-12-18, candidate `be81aff`)

The prior C finding is closed on the C candidate. Coordination payloads and
results now travel in signed `payload_e2e` / `result_e2e` X25519/HKDF/AES-GCM
envelopes; the relay routes only routing/operation metadata and ciphertext. The
requester uses a fresh ephemeral X25519 key per request; the authority key is
announced through signed pairing and the operator-signed designation. Old
plaintext requests are rejected at the wire handler, old clients receive a
fail-closed outer response shape, missing/mismatched keys fail closed, and a
malformed envelope cannot crash the authority or produce a grant. The
construction, metadata inventory, compatibility and limits are in
[phase-7.4-coordination-e2e.md](phase-7.4-coordination-e2e.md).

Evidence: the 7.4 C adversarial tests (all green), 7.3 real-relay 78-check run,
fresh CI/CodeQL on `be81aff`, new three-host D run
`evidence/federation/2026-12-18-7.4-multimachine/` (8 required + new
relay-confidentiality scenario, including log/state and a 7,524,553-byte relay
heap snapshot with the marker absent), and the instrumented C soak
`evidence/federation/2026-12-18-7.4-soak-c/`. The prior D/soak evidence for
`8a9c86c` is preserved and not counted for the new candidate. This closes the C
audit finding, not the separate human final-release approval.