# Phase 7.0 — federation specification (design only)

Status: **specification complete, implementation not started.** Phase 6 closed at
`728f60b`; Phase 7 Option A (self-hosted relay hub) was approved as the direction. This
directory defines 7.0 only. **7.1 implementation starts only after this spec is reviewed.**

## Documents

| Document | Covers |
|---|---|
| [protocol.md](protocol.md) | `usb-mesh-federation/v1`: node identity, pairing, signed batches, replay protection, origin sequence, protocol binding, E2E encryption |
| [threat-model.md](threat-model.md) | trust boundaries (especially the untrusted relay), attackers, mitigations, residual risk |
| [state-machines.md](state-machines.md) | node, pairing, batch receive, cross-node lock, partition states |
| [failure-semantics.md](failure-semantics.md) | partition, split-brain, fencing, lease expiry, stale holder, fail-closed vs advisory |
| [key-lifecycle.md](key-lifecycle.md) | node keys, E2E keys, pairing codes, rotation, revocation, recovery |
| [compatibility.md](compatibility.md) | modes, protocol versions, capability matrix, local-only guarantees |
| [adversarial-test-plan.md](adversarial-test-plan.md) | 7.1+ security suites and evidence bar |

## Non-negotiable boundaries (from the approval)

1. The relay is **not** an identity authority; node identity is a persistent Ed25519 key.
2. Pairing, revocation and rotation are **operator-controlled** on each node.
3. Signed messages carry **replay protection, origin sequence and protocol version binding**.
4. **DIRECT payloads are end-to-end encrypted**; the relay operator cannot read them.
5. During a network partition, **cross-node WRITE locks fail closed**.
6. Split-brain, fencing tokens, lease expiry and stale holders are explicitly specified.
7. If a fencing token cannot be enforced on the resource, the lock is **advisory**, and the
   system says so.
8. **No global exactly-once or global ordering** is claimed. Ordering is per origin.
9. Local mode keeps working independently when the relay is down; federation is **off by
   default**; the relay is **self-hosted** (no mandatory SaaS).

This directory is documentation, not a feature flag: no distributed code, dependency or CI
job exists until 7.1 is approved.

## Implementation status — phase 7.1 (appended 2026-12-14)

**7.1 is implemented; 7.2 and 7.3 are not started.** The normative text above is unchanged.
Only this scope exists today:

| 7.1 deliverable | Location |
|---|---|
| persistent Ed25519 node key (`node_id`, challenge signing, relay pin) | `packages/mesh/src/federation/{identity,paths}.ts` |
| federation state (`UNPAIRED/PAIRING/PAIRED/DEGRADED/REVOKED`), peer records, revocation set, hashed pairing tokens, atomic 0600 persistence | `packages/mesh/src/federation/state.ts` |
| one-time ≤10 min token bound to workspace + both node ids; `pair`/`approve` operator actions | `packages/mesh/src/federation/pairing.ts` |
| WSS client: TLS 1.3, pinned relay key, relay-signed nonce, node proof, replay cache | `packages/mesh/src/federation/client.ts` |
| operator pairing, revocation, unpair, fail-closed authorization, daemon | `packages/mesh/src/federation/node.ts` |
| revocation records, broadcast, relay-signed freshness, fail-closed evaluation | `packages/mesh/src/federation/revocation.ts` |
| self-hosted relay package (WSS server, registry, routing, revocation fanout, limits, health) | `packages/mesh-relay/` |
| CLI | `usb mesh federation init\|status\|pair\|approve\|revoke\|unpair\|health\|up` |
| tests (3 OS, offline) | `scripts/check-federation-7.1.mjs` |
| evidence (same host / loopback, **not** physical multi-machine) | `evidence/federation/2026-12-14/` |

Implementation notes that matter to the spec above:

- Federation remains **off by default**: no key, state, socket or background process exists until
  `usb mesh federation init`; the local daemon never imports federation at startup.
- The relay is **not** an identity or policy authority. Membership exists only as a peer record
  created by the two operators' `pair`/`approve` actions. A relay frame that claims
  authorization (`relay.authorize`, `pair.grant`, …) is refused and recorded as
  `federation_not_paired`.
- Pairing tokens are stored as `sha256(code | workspace_id | requester_node_id | target_node_id)`
  only; the raw code never touches disk. Single use is enforced on both nodes and at the relay.
- **No batch replication, no receive/ordering, no E2E DIRECT content and no cross-node locks or
  tasks exist in 7.1** (`protocol.md` §3–§5, `state-machines.md` §3–§4 are still specification).
  The relay has no store-and-forward queue: only pairing/revocation/health control frames are
  routed, and only between live sessions.
- Revocation freshness is the relay's signed revocation generation/digest. It is a liveness
  statement, not authorization: a missing, stale, rolled-back or wrongly signed snapshot makes
  peer authorization fail closed (`federation_revocation_unverified`).
- Crypto/dependencies: `node:crypto` Ed25519 only, `ws` for transport. Self-hosted relay only;
  no hosted service and no extra npm dependency.
- The TLS fixture under `packages/mesh/tests/fixtures/tls/` is committed **test-only** and
  explicitly not a secret.
- Evidence is labelled `same_host_loopback`, `physical_multimachine: false`; real two-host
  validation still requires its own recorded run.

**Not started (explicit):** 7.2 event replication/receipts/cursors and 7.3 cross-node
locks/tasks with fencing. No code, CLI command, capability claim or test in this change
implements them.

### 7.1 residual risks (recorded, not hidden)

- Superseded by the 7.1 hardening section below: a node key can no longer ask the relay to
  revoke another node. A federation-wide revocation requires an **operator** signature over a
  scoped statement, and the relay verifies it plus its pinned operator registry and generation
  high-water mark before applying anything.
- Traffic analysis (who/when/size) remains visible to the relay operator; 7.1 has no payload
  content to hide yet, and 7.2's E2E design is unchanged.
- Same-host loopback evidence is not physical multi-machine validation; two-host runs remain a
  separate manual gate.
- The relay's health endpoint is unauthenticated on its bind address (default loopback). It now
  exposes only `{ok,status,protocol_version}` (no ids/counts/versions). Bind it carefully if
  exposed via a reverse proxy.

## 7.1 security hardening (appended 2026-12-14)

**Additive hardening on top of the merged 7.1. 7.2/7.3 are still not started.**

- **Operator identity is separate from the node key.** `federation init` (or
  `federation operator-init`) creates `<state>/federation/operator.key`
  (`usb-mesh-operator:<base32>`), which signs membership-affecting actions. It is owner-only:
  POSIX 0600 / Windows `icacls`-verified ACL (see `protocol.md` �10.6).
- **`distrust` ? `revoke`.** `federation distrust <node>` is local-only (no frame, peer
  membership untouched). `federation revoke <node>` is federation-wide and requires an operator
  signature over `{workspace_id, target_node_id, action:"revoke", generation, issued_at,
  expires_at, nonce}`; the relay refuses node-key-only revocation, bad/forged/unpinned operator
  signatures, wrong workspace/target/action, expired scopes and replayed nonces.
- **Rollback protection.** The relay keeps a durable per-workspace high-water mark and the node
  keeps its own; a lower/equal generation or a rolled-back snapshot fails closed
  (`federation_revocation_stale`) and is never accepted silently.
- **Minimal health.** `GET /health` and `relay.health`: `{ok,status,protocol_version}` only.
- **Tests/evidence:** `scripts/check-federation-7.1-hardening.mjs` (3-OS CI, no skips) and
  `evidence/federation/2026-12-14-hardening/` (same-host loopback, `physical_multimachine:false`).
- **Residual risk:** a compromised *operator* key is workspace authority (protect/backup it);
  operator pinning is trust-on-first-use from a fully verified pairing; local distrust is local;
  deleting the relay state file resets the relay high-water (nodes fail closed until restored);
  Windows ACL protection is best-effort against local administrators.


