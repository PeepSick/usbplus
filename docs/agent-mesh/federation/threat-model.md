# Federation threat model and trust boundaries

Status: specification (7.0). Companion to [protocol.md](protocol.md).

## 1. Assets

- Agent and node private keys; E2E content keys.
- DIRECT message plaintext and task/decision payloads.
- Workspace membership and pairing approvals.
- Audit chains and cross-node receipts.
- Operator authority (trust elevation, destructive actions, revocation).

## 2. Trust boundaries

| # | Boundary | Trusted side | Untrusted side | Rule |
|---|---|---|---|---|
| B1 | Node ↔ relay (WSS) | node key holder | relay operator, network | relay routes only; never signs/vouches |
| B2 | Node ↔ node batches | origin node key | any other node | verify signature, chain, seq, workspace, pairing |
| B3 | Agent ↔ agent (DIRECT content) | sender + recipient keys | relay, peers, operator UI | E2E ciphertext; relay sees metadata only |
| B4 | Local agent ↔ local daemon | local operator token | local agents | unchanged local rules (phases 1–6) |
| B5 | Operator ↔ pairing/revocation | local operator | remote node, relay | pairing/revocation/rotation only locally approved |
| B6 | Council/approvals ↔ federation | local Trust Security | fed. decisions | federation never grants trust/approval/execution |

The relay is **outside** the integrity and confidentiality boundary: it is a transport with
authorization for routing, not an identity or policy authority.

## 3. Adversaries and threats

### A1 — Malicious or compromised relay operator
- **Threats:** alter/drop/reorder batches, replay old batches, read content, inject events,
  impersonate a node, enumerate workspaces.
- **Controls:** node-signed batches (tamper/replay rejected), origin chain + seq window,
  E2E DIRECT encryption, pairing membership at the receiving node, relay nonce challenge,
  receipts signed by recipients, relay can only delay/drop (availability).
- **Residual:** traffic analysis (who/when/size), selective dropping (detected as gaps, not
  prevented), DoS.

### A2 — Network attacker (MITM)
- **Threats:** intercept, modify, replay.
- **Controls:** TLS 1.3 to the relay (self-hosted cert pinning recommended), plus signed
  batches and E2E payloads; TLS is defense-in-depth, not the trust anchor.

### A3 — Compromised node with a valid key
- **Threats:** send valid but malicious events, read its own workspace plaintext, forge
  its own agent actions.
- **Controls:** least privilege per node (workspace membership), per-origin sequence and
  audit attribution, operator revocation, receipts make actions attributable. A compromised
  node is **not** prevented from acting as itself; it cannot act as another node (no key).
- **Residual:** until revocation propagates, the compromised node can send within its
  membership; revocation latency is bounded by pairing TTL/heartbeat policy.

### A4 — Malicious agent on a node
- **Threats:** spoof another agent, escalate via federation, exfiltrate E2E keys.
- **Controls:** existing local identity/session rules; E2E private keys are node-local,
  never sent; remote agents cannot acquire a peer's trust; DIRECT isolation is enforced on
  receive as well as locally.
- **Residual:** a local root/OS compromise can read keys; out of scope (documented).

### A5 — Replay / duplicate delivery
- **Threats:** re-send a valid old batch, duplicate side effects.
- **Controls:** per-origin `origin_seq`, `prev_batch_hash` chain, replay window, event-id
  dedupe, receipts; no global exactly-once claim. Non-idempotent actions must be guarded by
  the consuming handler (documented).

### A6 — Split-brain / partition
- **Threats:** two nodes believe they own the same resource/task.
- **Controls:** cross-node WRITE locks are **fail-closed** while partitioned; fencing tokens
  on the resource; lease expiry only at the origin; conflict records on heal. Where fencing
  cannot be enforced (e.g., a file on a shared filesystem without an atomic primitive), the
  lock is classified **advisory** and the UI says so.

### A7 — Rogue pairing / social engineering
- **Threats:** pair an attacker node via a leaked code.
- **Controls:** one-time codes bound to workspace + both node ids, ≤10 min, operator
  approval on both sides, signed pairing records, immediate revocation; codes stored hashed.

### A8 — Key compromise / rotation failure
- **Threats:** stolen node/E2E key, stale key used after rotation.
- **Controls:** rotation announcements signed by the new key and countersigned by the old
  key; revocation lists; `not_before/expires_at`; old keys rejected after a grace window.
  See [key-lifecycle.md](key-lifecycle.md).

### A9 — Cross-workspace/cross-tenant leak
- **Threats:** a node in workspace A reads B.
- **Controls:** pairing is workspace-scoped; batches carry workspace; receivers verify
  membership; relay routes only within a workspace; E2E key discovery is workspace-scoped.

### A10 — Federation as an authority bypass
- **Threats:** use a remote decision/lock to bypass local operator approval or Trust Security.
- **Controls:** federation events are data; they never execute. Trust elevation, approvals,
  Council authority and destructive actions remain local operator actions. A federated
  decision record is marked record-only, exactly like the local Council.

## 4. Assumptions

- The local OS and local operator are trusted; local root compromise is out of scope.
- Operators verify pairing fingerprints out of band when possible.
- Self-hosted relay runs a current TLS stack; cert pinning is recommended, not required.
- Clocks may skew; ordering never depends on wall-clock time.

## 5. Out of scope

- Preventing a compromised node from acting as itself within its membership.
- Hiding traffic volume/timing from the relay (metadata leakage documented).
- Protecting against a compromised local root or keylogger.
- Global exactly-once, global ordering, or a trusted global clock.

## 6. Security invariants (testable)

1. An unsigned or tampered batch never applies.
2. A replayed `origin_seq` never applies twice.
3. A batch from an unpaired/revoked node never applies.
4. DIRECT plaintext is never visible to the relay.
5. A cross-node WRITE lock cannot be granted during a partition; if fencing is unenforceable
   the lock is advertised as advisory.
6. A federated event never changes trust, approvals or executes an action.
7. Local-only operation is unaffected by relay outage.

## 8. Hardening notes � node authority vs operator authority (7.1-hardening, appended)

The 7.1 relay/federation shipped with node-key-signed revocation, which meant a compromised
paired node could ask the relay to revoke an unrelated node (cross-node denial of service).
7.1-hardening closes that:

| Threat | Before | Hardened behavior |
|---|---|---|
| Compromised paired node revokes another node | node key was enough | refused: `operator_signature_required` unless a **pinned operator** signs the exact scope |
| Forged/self-declared operator key | n/a | operator must be pinned per workspace from a signed pairing record; otherwise `operator_not_authorized` |
| Scope abuse (other workspace/target/action) | n/a | refused (`workspace_mismatch` / `operator_scope_invalid`) |
| Replay of an old revocation | old frame re-applied | operator nonce replay cache + generation high-water mark |
| Rolled-back relay state | stale snapshot accepted | node compares relay-signed generation to a durable local high-water; fail closed (`federation_revocation_stale`) |
| Local-only refusal needs no consensus | unpair/broadcast | `federation distrust` is never sent and never changes the peer's membership |
| Recon via health | counts/ids/versions leaked | `{ok,status,protocol_version}` only |

Residual risks after hardening (do not overclaim):

- **A compromised operator key is authority.** The operator key is the root of membership
  authority; whoever holds it can revoke in that workspace. Protect it like a CA key: owner-only
  file (POSIX 0600 / Windows verified ACL), offline backup, no sharing between hosts.
- **First-use operator pinning.** The relay pins operator keys it sees in a fully verified
  pairing. If both sides of a pairing are compromised before the first legitimate pairing, the
  attacker's operator key can be pinned for that workspace. Operators must pair deliberately on
  a fresh workspace/relay and confirm fingerprints out of band.
- **Local distrust is local.** It stops this node's authorization/receiving, not the peer's
  traffic to other nodes and not the relay's routing. Global removal still needs
  `federation revoke` with the operator key.
- **High-water is per relay state.** A relay operator who deletes `relay.json` resets the relay
  high-water (nodes still refuse a snapshot below their own local high-water, so they fail
  closed rather than silently trust it). Recovering requires the operator to restore the relay
  state file; nodes then need a fresh snapshot above their high-water.
- **Windows ACL is best-effort at rest.** A local administrator/SYSTEM can always read the key;
  the ACL excludes non-privileged principals and detects a weakened file at load, nothing more.
- **No secure erase / no HSM.** Keys are files; disk-level remanence and swap are out of scope.

## Phase 7.2 threat-model notes (appended 2026-12-14)

- A malicious relay can drop, delay, reorder or duplicate batches and can observe routing
  metadata (workspace, origin/recipient node ids, sequence numbers, sizes, timing). It cannot
  alter signed batches, forge node or destination receipts, or read DIRECT plaintext.
- A relay receipt is explicitly not delivery; only a destination-signed receipt proves the
  destination applied the batch. Forging either is `federation_receipt_invalid`.
- A compromised paired node cannot read others' DIRECT ciphertext (it lacks recipient private
  keys), cannot forge another node's destination receipts, and cannot make the relay route to
  an unpaired/revoked recipient. It can withhold its own content/receipts and can attempt
  replay/rollback, which the origin chain and idempotent receiver refuse.
- Key substitution by a relay or peer fails because sender E2E public keys must match pinned
  signed agent records. Nonce reuse/replay is refused. Compromise of an agent's X25519 private
  key or of an operator key defeats the corresponding authority and is a documented residual risk.
- 7.2 does not protect against traffic analysis or relay availability failures (bounded queue
  expiry -> visible gap). 7.3 distributed locks/tasks are implemented in their own authority model.
## Phase 7.3 threat-model additions (appended 2026-12-14)

- **Malicious relay / forged authorization.** Coordination requests and responses are
  Ed25519-signed by node keys; destructive actions need an operator-signed scope. The
  relay only routes. Forged frames fail `federation_signature_invalid` /
  `federation_operator_*`; the adversarial suite and 7.3 check cover both.
- **Split-brain and asymmetric partition.** One authority serializes grants; isolated
  holders cannot renew; expiry is decided by the authority's monotonic clock; the next
  holder receives a higher fence. Cross-node WRITE during authority unavailability fails
  closed. There is no automatic failover.
- **Authority state rollback.** Per-node durable high-water for authority epoch and
  resource fence rejects regressed responses. Full-snapshot rollback to a fresh node is a
  documented residual risk (no external witness).
- **Revoked node with active lease.** Revocation is applied at the authority (through the
  revocation listener and again as defense in depth on the next request): held locks are
  revoked and task attempts invalidated. A revoked node cannot acquire, renew, claim or
  complete.
- **Stale fencing / expired lease holder.** Stale fences are refused; expired leases are
  non-renewable and release after expiry is refused. Real-resource fencing is advisory by default; 7.4.2 adds operator-registered enforced mode for adapter-backed resources, and filesystem/process resources remain advisory
  until an adapter enforces it.
- **Task ambiguity.** Ambiguous irreversible outcomes stay `UNKNOWN` and cannot be
  automatically retried, cancelled or reassigned; only an operator-signed reconcile
  resolves them.
- **Local bypass.** A valid authority designation makes the local daemon refuse local
  WRITE/EXCLUSIVE locks; local-only operation (no designation) is unchanged.
- **Boundary preservation.** Coordination grants no GUARDian approval, USB+ trust,
  filesystem/network/execution permission or Council authority. Assignment is not local
  execution permission; the node's local policy is called before claim/ack/progress/
  complete/fail and defaults to deny.

Same-host loopback evidence is not physical multi-machine evidence. See
[phase-7.3-authority.md](phase-7.3-authority.md) for residual risks.