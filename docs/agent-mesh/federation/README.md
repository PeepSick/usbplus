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
