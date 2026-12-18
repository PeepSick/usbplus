# Phase 7 - distributed / multi-machine architecture (closed)

Status: **Phase 7 closed 2026-12-18.** Implementation and final qualification are complete on C candidate `be81aff`; federation remains experimental and off by default. No final federation release or tag has been approved, and Phase 8 has not started. The design sections below are retained as the original proposal; the closure record is at the end.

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

## Implementation and closure status (updated 2026-12-18)

Phase 7 is **closed**. Implementation and final qualification are complete on
C candidate `be81aff`; federation remains **experimental and off by default**.
Local-only mesh behavior is unchanged, no final federation release or tag has
been approved, and Phase 8 has not started.

- 7.0 public spec/schemas/vectors, 7.1 relay + node identity/pairing/revocation,
  7.2 replicated events/receipts/E2E, 7.3 single coordination authority/locks/
  tasks, and 7.4 hardening (node/authority rotation, checkpoints, resource
  enforcement, security audit, multi-machine qualification, durability/soak,
  coordination E2E, release gate) are implemented and represented in the
  corresponding federation documents.
- Independent-host D passed on Windows + Mac Mini + Linux VPS on 2026-12-15
  (`8a9c86c`) and again on 2026-12-18 (`be81aff`, run `20261218d`). The C rerun
  adds `coordination-e2e-relay-confidentiality` with relay log/state and
  `SIGUSR2` heap-snapshot checks. Evidence:
  `evidence/federation/2026-12-15-7.4-multimachine/` and
  `evidence/federation/2026-12-18-7.4-multimachine/`.
- Final C 1h+24h soak on `be81aff` completed with 0 errors and instrumented
  memory/retention samples: `evidence/federation/2026-12-18-7.4-soak-c/`.
  Previous `8a9c86c` soak evidence is preserved and not counted for `be81aff`.
- Owner accepted the final qualification results on 2026-12-18 and approved
  merging PR #115. The release gate's only remaining blocker is the separate
  human final-release approval; `release_approved` remains false and no tag has
  been created.
- Current capacity limits and the known unbounded/progressive items are in
  [federation/capacity-limits.md](federation/capacity-limits.md). Follow-up
  work for FileStore retention, incremental event reading and completed-task
  archiving is owner issue #116.
- Earlier per-subphase “in progress / not started” status appendices were
  historical snapshots and have been superseded by this closure record. Detailed
  evidence and post-mortems remain under [federation/](federation/README.md).
