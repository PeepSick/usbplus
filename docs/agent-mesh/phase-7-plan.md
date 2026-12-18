# Phase 7 — distributed / multi-machine architecture (plan only)

Status: **design proposal. No implementation approved or started.** Phase 6 closed at
`bd8147d`; this document defines how USB Agent Mesh could coordinate agents on different
machines without weakening the local-first security model. It requires explicit approval
before any code lands.

## 1. Goal and non-goals

**Goal:** two or more machines (each running a local mesh daemon) can share one workspace:
agents see each other's presence, exchange messages, coordinate tasks/locks, and the operator
keeps a single Command Center view — with the same fail-closed identity/audit rules.

**Non-goals for v1 distributed:** global exactly-once semantics, a hosted multi-tenant SaaS,
remote code execution, bypassing local operator authority, vendor API integration, reading
agent reasoning. Local-only mode must remain fully functional and unchanged.

## 2. Threat model additions

| Threat | Required control |
|---|---|
| Network attacker / MITM | WSS (TLS 1.3) + signed envelopes; relay is untrusted for content integrity |
| Spoofed node | Node identity is an Ed25519 keypair; `node_id` is derived, signed in every batch |
| Replay across nodes | Per-origin monotonic sequence + replay window + idempotency keys |
| Rogue/compromised relay | Relay cannot alter signed batches; detects and rejects tampering; optional E2E payload encryption |
| Split-brain / partition | Leases carry fencing; partition → local work may continue but cross-node privileged actions fail closed |
| Clock skew | Ordering is per-origin sequence, never wall-clock; leases use both local clock and origin receipt time |
| Cross-workspace leak | Pairing is per workspace; batches are workspace-scoped and verified |
| Privilege inheritance | Remote agents bring only their own trust level; Council/approval/operator authority never transfers |
| Operator authority | Pairing, trust elevation and destructive actions stay local-operator approved |

## 3. Design principles

1. **Local-first stays the default.** No relay required for one machine; all existing suites
   and the local daemon behavior remain unchanged.
2. **Signed state, not trusted transport.** Every cross-node event is an Ed25519-signed
   envelope inside a signed batch; the relay is a store-and-forward pipe, not an authority.
3. **Origin ordering.** Each node keeps its own append-only sequence; cross-node ordering is
   explicitly not global. Conflict handling is per resource/task, not a global clock.
4. **Fail closed.** If a node cannot verify a peer, batch signature, sequence window or
   pairing, it refuses the batch and surfaces the refusal; it does not degrade to trust.
5. **No authority transfer.** Federation never grants trust, resources, approvals or Council
   authority; those remain local operator decisions.
6. **Auditability across nodes.** Each node keeps its own hash chain; batches carry the
   origin chain segment hash and the receiving node records a receipt, so cross-node
   provenance is verifiable without trusting the relay.

## 4. Architecture options

| Option | Shape | Pros | Cons |
|---|---|---|---|
| **A. Relay hub (recommended)** | one `usb-mesh-relay` service per workspace (self-hosted), nodes connect out over WSS | NAT-friendly, works behind firewalls, simple pairing, store-and-forward | relay availability; must be hardened |
| B. Full peer mesh | nodes connect directly (mTLS) | no central service | NAT traversal, N² connections, harder revocation |
| C. Shared Postgres | nodes share the catalog-style DB | simple replication | coupling, no offline, violates local-first |

**Recommendation: A**, with the relay treated as untrusted for integrity and optionally
end-to-end encrypted. B is a later extension behind the same signed-batch protocol; C is
rejected.

## 5. Protocol sketch (`usb-mesh-federation/v1`)

- **Node identity:** `node_id = "usb-mesh-node:" + base32(Ed25519 fingerprint)`; key file 0600.
- **Pairing:** operator runs `usb mesh federation pair --relay wss://… --workspace ws_…` and
  approves a short-lived pairing code on the other node; pairing grants workspace membership,
  never trust.
- **Batch:** `{batch_id, workspace_id, origin_node_id, origin_seq, prev_batch_hash, events[],
  origin_chain_head, signature}`; events are existing mesh event records.
- **Receive:** verify signature → verify origin sequence in window → verify workspace →
  dedupe by `(origin_node_id, origin_seq)` / event id → append locally with a receipt event
  `federation.batch_accepted` → update cursor. Rejections are audited.
- **Replay:** per-origin cursor; a node resumes from its last accepted `(origin, seq)`.
- **Conflicts:** resource/task conflicts across nodes are recorded as conflict records;
  advisory locks gain `origin_node_id` + fencing; a partitioned node's lease cannot be
  renewed after the origin's lease expires (fencing).
- **Transport:** WSS only, TLS 1.3; optional E2E payload encryption (X25519 + Ed25519 keys)
  so the relay sees ciphertext. Local loopback remains plain HTTP for the local daemon.

## 6. Components and layout (proposed)

```
packages/mesh-relay/            self-hosted WSS relay: auth, pairing, batch store-and-forward
  src/{server,pairing,batch-store,limits}.ts
  bin/usb-mesh-relay.mjs
packages/mesh/src/federation/   node-side: node identity, pairing client, batch sign/verify,
  src/{node,batch,pairing,receive,conflicts,receipts}.ts
CLI: usb mesh federation pair|status|peers|unpair
UI: /mesh/settings adds nodes/peers; Command Center shows origin node per agent/message
```

## 7. Phased delivery (each its own PR, 3-OS CI)

| Phase | Scope | Acceptance gate |
|---|---|---|
| 7.0 | `usb-mesh-federation/v1` spec + batch signing/verification library + fixtures | tampered batch, bad signature, wrong workspace, replayed seq refused; no daemon change |
| 7.1 | Relay + pairing + node identity + status | two nodes pair over loopback WSS; unpair revokes; relay down → local mode unaffected |
| 7.2 | Replicated events + receipts + cursors (read-only federation) | two-node loopback: presence/messages visible on both; replay/resume exactly once; partition → no cross-node duplication |
| 7.3 | Cross-node tasks/locks with fencing + conflicts | simultaneous lock on two nodes → one winner, holder named; partitioned stale holder cannot renew; operator resolves |
| 7.4 | Hardening: TLS/E2E option, rate limits, load, audit receipts, docs, adversarial suites | full security gate suite; no unbacked support claims; D11 intact |

## 8. Test strategy

- **Unit:** batch canonicalization/signature/sequence window, pairing code lifecycle.
- **Integration:** two daemons + relay over loopback; partition simulation (drop relay
  connection), replay, duplicate batch, clock skew injection, tamper.
- **Adversarial:** spoofed node, replayed batch, wrong workspace, forged receipt, relay
  modifying payload, revocation, cross-node DIRECT isolation.
- **Chaos:** relay restart, node restart, network flap; assert no duplicate privileged
  effects and no fail-open.
- All offline on loopback; no browser; no vendor models. 3-OS CI; security suites block merge.

## 9. Release gates (proposed)

1. No unbacked cross-node `supported` claim; matrix evidence per capability.
2. Tamper/replay/spoof/partition suites green; no skip.
3. Local-only feature parity tests unchanged (phases 1–6 suites still pass).
4. Pairing/trust/approval never delegated to the relay or a remote node.
5. Audit receipts verify cross-node provenance; failed verification is a security failure.
6. D11 removal still holds; AEL baseline untouched.

## 10. Risks and open questions

- **Relay availability** becomes a coordination dependency; local work must degrade gracefully.
- **Revocation latency** for an unpaired/compromised node (needs a short-lived membership token).
- **E2E encryption** adds key management; decide before 7.2.
- **Global ordering vs per-origin ordering**: UI must not imply a total order across nodes.
- **Operator UX** for pairing and resolving cross-node conflicts.
- **NAT/relay hosting**: self-hosted by default; no hosted service in scope.

## 11. Decision requested

Approve or reject option **A (relay hub)** and the phase boundaries above. Until then, no
Phase 7 code, dependency, or CI job is added; the local First-Center remains the shipped
product.

## Implementation status (appended 2026-12-14)

Phase 7.1 and 7.2 from the delivery table above are implemented. **7.3 (cross-node
tasks/locks with fencing + conflicts) is not started.** 7.4 hardening is not started; the
7.2 E2E/rate-limit/store-and-forward work landed early as part of the 7.2 scope. The 7.2
acceptance gate is met on loopback with at-least-once/idempotent semantics: the plan's
"exactly once" wording is intentionally not claimed - the implementation provides
per-origin ordering and idempotent event-id application, with no global order and no
exactly-once guarantee. See `docs/agent-mesh/federation/README.md` and
`evidence/federation/2026-12-14-7.2/`.
## Phase 7.3 implementation status (appended 2026-12-14)

Phase 7.3 (cross-node tasks/locks with fencing and conflicts) is implemented as an
independent PR. The authority is a single operator-designated node per workspace; the
relay is transport only; there is no automatic failover, quorum or global ordering claim.
The design rationale, state machines, limits and residual risks are in
`docs/agent-mesh/federation/phase-7.3-authority.md`; implementation notes are appended to
the federation protocol/state-machine/failure/threat/compatibility/adversarial documents.

Acceptance evidence: `scripts/check-federation-7.3.mjs` (61 checks at 7.3 time,
now 76 after 7.4.1/7.4.2 additions; same-host loopback),
`packages/mesh/tests/adversarial/federation-coordination.test.ts` (13 tests at 7.3
time; the adversarial runner now requires 19 suites with 0 skips), and the evidence bundle under
`evidence/federation/2026-12-14-7.3/`. Distributed locks are explicitly advisory until a
real resource adapter enforces the fence.

Phase 7.4 hardening is in progress: 7.4.1 authority recovery is implemented. The older "7.3 not started" wording in section 11 is retained
as the status at the time of the 7.1/7.2 appends.
### Phase 7.4.2 status (appended 2026-12-14)

7.4.2 resource enforcement is implemented as a stacked independent PR: advisory
vs enforced grant distinction, operator-signed enforcement registry, signed
grant tokens, reference fenced KV adapter for `custom:` resources, TOCTOU
serialization, and filesystem alias assessment (filesystem/process resources
remain advisory). Phase 7.4.3+ remain in progress; no final release approval.
### Phase 7.4.3 status (appended 2026-12-14)

Security audit and durability review is implemented as a stacked independent PR.
Corrupt-state reset paths now fail closed (16th adversarial suite); the audit
records remaining blockers (node-key rotation, coordination metadata
confidentiality, ENOSPC/soak, physical multi-machine evidence). No final release
approval.
### Phase 7.4.4 status (appended 2026-12-14)

Multi-machine qualification preparation is implemented as a stacked independent
PR: runbook, host/scenario evidence schema, validator and NOT_RUN marker. Real
qualification is not run and cannot pass without independent Windows/macOS/Linux
host access; no paid infrastructure. The multi-machine gate remains NOT_RUN.
### Phase 7.4.5 status (appended 2026-12-14)

Standardization readiness is implemented as a stacked independent PR:
versioned public spec, wire schemas, deterministic vectors and a vector checker,
conformance, version compatibility, change/RFC process and security disclosure.
No new SDK or feature expansion. Final release approval and physical
multi-machine evidence remain outstanding.
### Phase 7.4.6 status (appended 2026-12-14)

Release-gate verification script/checklist added; current verdict BLOCKED only
for separate human final-release approval. Independent-host D, C coordination
E2E relay confidentiality and the instrumented 1h+24h soak are complete on
`be81aff`; node-key/authority rotation is merged (#112). Phase 8 not started.
### Phase 7.4 durability/soak status (appended 2026-12-15)

ENOSPC/torn-write tests and a soak harness are implemented. Authority persist
failure now reloads the durable ledger and cannot return a successful grant.
B and final-candidate 1h then 24h soak runs are complete with 0 errors; evidence
is in `evidence/federation/2026-12-17-7.4-soak/`. The C candidate `be81aff`
instrumented 1h+24h soak is in `evidence/federation/2026-12-18-7.4-soak-c/`;
test flake observations are in the federation flaky register.

### Phase 7.4 coordination metadata status (appended 2026-12-15)

Relay-visible metadata is inventoried; relay logs/state no longer include
action/payload data and a 7.3 sentinel check covers task-description leakage.
C coordination E2E payload/result encryption is implemented and qualified on
`be81aff` (including relay log/state/heap leak tests); the minimum remaining
relay-visible metadata is documented. Gate remains BLOCKED only for separate
human final-release approval.

### Phase 7.4 A node-key and authority rotation status (appended 2026-12-15)

Stable-node-id rotation is implemented across key files, relay high-water,
pairing, batches/receipts/coordination/revocation, E2E, CLI and chain-aware
authority designation/checkpoint/response verification with operator-signed
epoch rotation and fence/token preservation. Real multi-host authority restart/
partition and mixed-version qualification remain open; gate remains BLOCKED.
