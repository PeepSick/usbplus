# ADR-0007 — Security in the core, not a later feature

Status: **accepted** (design phase, 2026-12-13). Applies to every phase in [plan.md](../plan.md);
decisions D4, D9, D11 in [design-brief.md](../design-brief.md).

## Context

The mesh is not a read-only dashboard. It **grants** authority: an agent asks for an exclusive lock
on a file or port and the runtime says yes; a task is assigned; a decision becomes the shared
record. The first protocol version also fixes the envelope, identity and storage format that later
versions cannot silently change.

The trust assumptions are thinner than they look:

- **Loopback is not a boundary.** Every process running as the same local user reaches `127.0.0.1` — agents, test runners, a compromised postinstall script. "Local" describes the deployment, not the permission.
- **Agents claim their own identity.** Without a keypair and a signed manifest, any local process can call itself `claude-code` and inherit the operator's trust in that name.
- **Coordination data is authority data.** A forged `RESOURCE_GRANTED` is a lock takeover, a replayed `TASK_COMPLETED` is a false record, a tampered manifest an unverified claim.
- **The repository is already fail-closed.** Signed installers, the trust bundle, secscan verdicts and bind-only agent wiring refuse rather than warn; a mesh accepting unsigned messages "for now" would be the one exception.

The tempting sequence — presence now, signatures when adapters arrive, audit when a UI exists — is
what this ADR rejects.

## Decision

**Identity, provenance, scopes, audit and replay protection ship in phase 1, with the first line of
runtime code.** Phase 1 is not accepted unless all of these exist and are tested offline:

| Control | Mechanism |
|---|---|
| Identity | Ed25519 keypair per agent; `agent_id = usb-mesh:<base32 fingerprint>`; keys `0600` under `~/.usb-mesh/identity/` |
| Adapter authenticity | signed adapter manifest (publisher, capabilities, permissions, integrity hash); unknown or tampered manifest refused |
| Message provenance | sender signature on every agent envelope, verified before store; unsigned agent messages refused |
| Scope | short-lived session tokens bound to workspace + project + agent; `403 workspace_mismatch`, never a partial view |
| Trust levels | `TRUSTED \| VERIFIED \| RESTRICTED \| UNTRUSTED` gate operations (`EXCLUSIVE`/`WRITE` locks need VERIFIED+) |
| Audit | SHA-256 hash chain over operator and runtime actions; `usb mesh audit verify` exits `1` on a break |
| Local bind | `127.0.0.1` only; no LAN listener, no implicit TLS substitute for authorization |
| Rate limits | per-session message and command limits enforced by the daemon, mirrored by the UI |
| Replay protection | per-sender `nonce` window + `message_id` idempotency; a replayed envelope refused and audited |
| Authority boundary | no execution, no remediation, no permission inheritance; Gate B is not representable in the schema |

Two points are part of the decision, not implementation detail: **operator authority is independent
of mesh identity** (human actions use the server-side operator token per
[ADR-0004](ADR-0004-command-center-ui.md); no agent obtains it by sending a message), and **mesh
security extends the Trust Layer, never bypasses it** (D11: same Ed25519 + SHA-256, same detached
signatures and fail-closed refusals; the mesh adds an audit chain, it does not weaken the installer
path).

## Consequences

- Every later phase inherits the cost: phase 2 tests sign envelopes, phase 3 tests present trust
  levels, phase 6 adapters ship signed manifests. That is the point — the alternative is
  retrofitting signatures into a protocol already in use.
- Phase 1's demo is slower and less impressive than a happy-path presence demo, and it is the only
  version whose envelope will not need a breaking change. Key management becomes an operator concern
  from day one (backup, rotation, loss), reusing the existing key-id/rotation pattern.
- Stated gaps, so nobody over-claims: v1 does not encrypt the store at rest, does not defend against
  a hostile local root, and detects (not prevents) log tampering. Distributed mode must add
  authentication and encrypted transport, and may not weaken these local defaults.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Security as a later hardening phase | Identity and provenance are fields in the envelope and the manifest. Adding them later is a protocol version bump plus a migration of live logs, and every adapter written before it needs rework. D9 forbids it, and phase 6's evidence bar would be unverifiable for earlier work. |
| Rely on OS permissions and same-user trust | OS permissions distinguish users, not agents. Every local agent runs as the same user, so the OS cannot tell Claude Code from a test script, and it provides no provenance, per-agent scope, audit chain or replay protection. |
| Trust the UI to enforce limits | A limit enforced only in the browser is a limit an agent bypasses by calling the loopback API directly. The daemon enforces; the UI mirrors. |
| Sign messages but not manifests | An agent could claim any capability it likes and the capability badges would be self-reported — the failure mode ADR-0006 exists to prevent. |

## What would reopen this

A protocol change removing a signature field, a lock mode granting authority without a trust level,
an operator action expressible as a mesh message, or adapter support shipped without a verified
manifest. Each is a design defect to fix in the design, not an exception to record here.
