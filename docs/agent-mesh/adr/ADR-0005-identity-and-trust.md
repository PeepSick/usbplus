# ADR-0005 — Identity and trust for mesh participants

Status: **accepted** (design phase). Design-only record; no runtime code exists yet. Applies to
agent identities, adapter publishers and session tokens. Related:
[ADR-0006](ADR-0006-capability-negotiation.md), [design-brief.md](../design-brief.md) D4/D11,
`../trust-operations.md` (bundle and key rotation), `packages/plugin/src/index.ts` (the strict
read-only contract whose conventions this borrows).

## Context

Several vendors' agents share one machine and one repository, and the mesh will be trusted for
locks, task ownership and messages. Three constraints shape the design:

- **Local-first, one daemon, no network in v1** (D3, D8): no central authority can vouch for a
  participant, so identity must be verifiable offline.
- **An existing trust culture.** USB+ signs catalog installers with Ed25519 (`X-USB-Signature`),
  ships a signed trust bundle with key ids and rotation (`scripts/build-trust-bundle.mjs`), and
  signs Python engines. Fail-closed is the norm: unsigned or mismatched artifacts are refused.
- **Several vendors, one operator.** The operator, not a vendor, decides what runs; an identity
  must be provable and revocable by the operator alone.

Two outcomes must be impossible: an agent claiming to be another agent, and "trusted for
coordination" turning into "may execute or remediate" (D4, D11).

## Decision
1. **Ed25519 keypair identity.** Each participant generates a keypair locally; the private key
   never enters a repository file (memory or OS keychain). The public key is the identity.
2. **`agent_id = usb-mesh:<base32(fingerprint)>`**, derived from that key: self-certifying, so a
   claim is verifiable without a directory. Display names are labels with no authority.
3. **Signed adapter manifests** (`usb-mesh-adapter/v1`): publisher identity, capabilities, required
   permissions, entrypoint, integrity hash, Ed25519 signature over the canonical document. Publisher
   key ids resolve through the **existing** trust bundle. Adapters are not plugins and are not
   installed through the plugin path (D11) — they reuse the bundle and its fail-closed conventions.
4. **Short-lived, scoped session tokens** bound to `workspace + project + agent`, with an explicit
   TTL. Scopes are the intersection of manifest declaration and operator approval; not refreshable.
5. **Signed messages.** Every envelope carries the sender `agent_id` and a signature over the
   canonical payload; provenance is verified before anything is stored (D7, D9). Replay
   protection ships with the protocol, not later.
6. **Trust levels gate operations, not identity.** `TRUSTED | VERIFIED | RESTRICTED | UNTRUSTED`.
   New participants start `RESTRICTED`; `VERIFIED` needs operator approval plus a verified
   manifest; `TRUSTED` is for operator-owned components. Only `VERIFIED`+ may hold an `EXCLUSIVE`
   lock, and no level implies execution authority.
7. **No permission inheritance.** Messaging, task handoff or any adapter call cannot transfer a
   permission between agents. Authority is per-session and per-agent, always.
8. **The mesh adds its own audit chain** (SHA-256 hash chain) and does not re-implement, replace or
   weaken the Trust Layer's checks, keys or bundle format (D11); secrets are filtered as elsewhere.

## Consequences

- **Key loss means a new `agent_id`**; there is no recovery authority, and the operator UI says so.
- **Rotation and revocation reuse the bundle.** A retired signing key fails manifest verification;
  a revoked publisher fails the next handshake. Live sessions persist until their TTL — which is
  precisely why tokens are short-lived and revocation is bounded by that TTL.
- **Operator approval is a step, not a setting**: required for `VERIFIED` and any scope above
  baseline, recorded in the audit chain with the approving actor (never an agent).
- **Unsigned is refused.** No `allowUnsignedAdapter` hatch, unlike the SDK installer path; a local
  adapter is signed with a locally generated publisher key.
- **Removable.** Nothing existing may depend on the mesh identity layer; removing
  `@peepsick/usb-mesh` must leave USB+ working (D11).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| **Shared static workspace token** | no attribution, no per-participant revocation; a leaked token impersonates everyone |
| **OS user identity (uid / SID)** | conflates "same human" with "same agent"; three agents under one user become one principal, and distributed mode breaks. An additional signal at most |
| **Agent-supplied id** (self-declared name) | trivially spoofable; audit and message provenance would be decorative |
| **Vendor-issued identity / OIDC** | contradicts local-first (D8) and makes a vendor the authority over the operator's machine |
| **Reuse the plugin manifest as adapter identity** | folds adapters into the plugin contract, which D11 forbids; different lifecycle, reviewer and install path |
| **Long-lived session tokens** | revocation becomes unbounded; short TTLs bound a leaked token |
