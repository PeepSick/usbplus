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
