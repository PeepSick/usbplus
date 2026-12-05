# Marketplace — design

Status: design record for roadmap row 6. **No code in this change.** Implementation
is staged, and stage 0 does not start before the schema decisions below are settled.

Predecessors: [`docs/coding-agent-binding.md`](coding-agent-binding.md) (the adapter
contract), [`docs/coding-agent-binding-codex.md`](coding-agent-binding-codex.md) (the
TOML adapter), `packages/plugin/README.md` (the plugin contract), and the trust stack
in [`docs/security-decisions.md`](security-decisions.md).

## What this is not

A plugin store. If the marketplace only distributed plugins, the next four
integrations would each grow their own discovery, versioning and signature story —
which is exactly the failure the shared core exists to prevent.

**The marketplace is the distribution surface for everything USB can install**, and
every artifact passes the same trust chain:

| Artifact | Declares | Must be verifiable without trusting the server |
|---|---|---|
| Skill packs | catalog + installer | signed installer, SHA-256 manifest |
| Plugins | capability + permissions | manifest validator, recorded sha256 |
| **Agent adapters** | agent id, config path, entry shape, Gate A only | manifest validator, compatibility range |
| Scanner engines | engine files + versions | Ed25519 manifest + per-file SHA-256 |

An adapter is a **descriptor**, not a program. It says "I know how to bind
`usb agent` to agent X, here is the config path and the exact entry I write" — the
writer, the reader and the verifier stay in the installed CLI. That is what keeps
"install an adapter" from becoming "run someone's code".

## Security guarantees

The seven boundaries this design must hold, each with the mechanism that enforces it —
not the intention. A stage is not allowed to land if it weakens one of these.

**1. Nothing unverified installs.** An entry without a valid signature over its exact
bytes, or whose artifact hashes do not match, is refused. There is no opt-out in the
marketplace path: the existing `USB_REQUIRE_SIGNATURE` escape hatch belongs to the
pre-existing installer flow and does not apply here. An unsigned marketplace entry is
not "accepted with a warning", it is not installable.

**2. Provenance is recorded, not reconstructed.** Every install writes a provenance
record (`usb.market.json`, project or home scope) holding: entry `id`, `version`,
publisher `key_id`, the index signature that authorized it, every artifact `sha256`,
and the installing CLI version. `usb market verify` and `usb sbom` read that record, so
"what is installed, who signed it, and from which index" is answerable offline and
after the fact.

**3. A registry entry grants nothing.** Presence in the index is a *claim*, not a
permission. Installing a capability, enabling it, and binding an adapter are three
separate acts; the marketplace performs the first only. An adapter entry cannot bind
anything, and a plugin entry cannot enable itself.

**4. Fail-closed on every malformed input.** Broken manifest, unknown `kind`, unknown
capability, unknown agent id, out-of-range `requires`, missing or mismatched hash,
duplicate id, and Gate B fields are all refusals — each with its own error, none
falling back to "install anyway".

**5. Lifecycle verbs stay separate.** `index` (discover), `show` (inspect), `install`
(write), `verify` (re-read), `remove` (delete) are distinct operations with distinct
exit codes: `0` ok, `1` drift/foreign, `2` refused. No command silently performs the
next one, and `install` never enables or binds.

**6. No remediation authority.** The marketplace never grants a remediation right, and
Gate B is not representable in the schema, so no entry can request one. Remediation
remains GUARDIAN's, through its own approval, policy and recovery layer.

**7. Agent binding stays bind-only.** An installed adapter descriptor does not
authorize execution: binding still requires the explicit `usb agent bind`, still
project-scope, still Gate A. The CLI remains the only writer of agent configs; the
marketplace only delivers the descriptor.

## The three questions, answered by verification

Every install answers three questions; each has a verifier, not a promise:

1. **What is available?** — a signed index (the `engines.json` pattern, extended).
2. **May it be installed here?** — capability declaration + operator policy, using
   the vocabulary that already exists (`filesystem` / `network` / `execute` /
   `remediation`, `usb.policy.json`).
3. **Will it work here?** — explicit compatibility ranges against the installed CLI,
   scanner, MCP pin and host protocol; out of range is a refusal, never "best effort".

The server is untrusted by construction: a compromised catalog host or CDN must not
be able to make `usb` install or bind attacker-chosen artifacts. That property comes
from the existing signature + hash + authority-pin chain, not from TLS.

## Manifest: what an entry carries

One schema for every artifact kind, with per-kind required fields:

| Field | Meaning |
|---|---|
| `schema` | `usb-market/v1` |
| `kind` | `skill-pack` \| `plugin` \| `agent-adapter` \| `engine-set` |
| `id`, `version` | stable identity, semver (downgrades refused by the trust state) |
| `artifacts[]` | `path` + `sha256` + `size` for every byte installed |
| `capabilities` | declared, in the four-permission vocabulary |
| `gate` | **`A` only** — see below |
| `requires` | `usb_cli`, `scanner`, `mcp` (1.x pin), `protocol` ranges |
| `provides` | for adapters: `agent_ids[]`; for plugins: `capabilities[]` |
| `signature` | detached Ed25519 over the exact manifest bytes, with `key_id` |

**Gate B is not representable in the schema.** There is no field for execution,
authorization or remediation rights: an entry that wants them cannot express them,
so it fails validation instead of failing policy. "Not planned" is enforced
structurally, not by a reviewer remembering.

For `agent-adapter` entries, `provides.agent_ids` must match the ids the installed
CLI actually knows (`claude-code`, `cursor`, `vscode`, `codex`); an entry claiming an
unknown agent id, writing outside its project scope, or declaring an entry shape the
CLI would not emit is refused. The CLI stays the only writer.

## Distribution integrity

- **Detached signature over the index**, same construction as `engines.json`:
  a client with the authority pin verifies bytes, not a URL.
- **Per-artifact SHA-256**, so an index that is valid but swapped underneath is
  caught at install time.
- **Revocation and channel floors** reuse the trust stack (D2/D3/D4): revoked key,
  rolled-back revocation list, or a catalog below the channel floor are refusals.
- **Reproducible artifacts**: the SBOM already shipped (`usb sbom`) is the audit
  trail for what was installed, by hash.
- **Offline bundles** are first-class: a signed bundle that verifies offline is how
  air-gapped and CI installs stay honest.

## Discovery without execution

Discovery is a signed document, not a service call that decides what you see:

```
usb market index                     # fetch + verify the index, print what verifies
usb market show <id> [--json]        # one entry: capabilities, requires, hashes
usb market install <id>[@version]    # verify, then hand off to the existing installer
usb market verify                    # installed artifacts vs recorded hashes
```

`install` never executes anything from the entry: it verifies and then delegates to
the same installer/plugin/adapter path that already exists. No marketplace code runs
an artifact; the artifact is data.

## Compatibility, not optimism

| Range | Checked against | On mismatch |
|---|---|---|
| `requires.usb_cli` | installed CLI version | refuse, name both versions |
| `requires.scanner` | installed scanner version | refuse |
| `requires.mcp` | the pinned MCP range (`>=1.26.0,<2.0.0`) | refuse |
| `provides.agent_ids` | the CLI's adapter registry | refuse an unknown id |
| `requires.protocol` | marketplace schema version | refuse |

Downgrades reuse the existing high-water mark: a version below what is already
recorded for that id+channel is refused, so a compromised catalog cannot roll a user
back to a vulnerable release.

## Threat model (short)

| Threat | Mitigation |
|---|---|
| compromised catalog host / CDN | detached signature + per-artifact hashes; server is untrusted |
| tampered index between fetch and install | verify bytes after fetch, hash after download |
| malicious adapter descriptor claiming rights | Gate B not representable; unknown agent ids refused; CLI is the only writer |
| downgrade to a vulnerable version | high-water mark per id+channel |
| revoked key still signing | revocation list + channel floor, fail-closed |
| dependency-confusion / name squatting | stable id + authority pin; ids are namespaced by the publisher key |
| "install" turning into "run" | install is verify + delegate; no artifact executes |

## Stages

| Stage | Scope | Gate |
|---|---|---|
| 0 | schema + validator (no network) | rejects Gate B, unknown agent ids, out-of-range requires, missing hashes |
| 1 | signed index + `market index/show/verify` (network, verify-only) | tampered index, wrong key, revoked key, rollback, **unsigned** all refused; provenance record written and re-verified |
| 2 | `market install/remove` delegating to the existing paths | byte-level install/remove parity with direct install; leftover-free remove; provenance survives and `market verify` detects drift |

Stage 2 does not start before stage 0's schema is frozen. GUARDIAN is **not** part of
any stage.

## Frozen fixtures — but only after the decisions

The Codex work proved the value of freezing the adversarial corpus before coding. Here
the schema itself is still open, so the corpus is frozen **after** the decisions below,
not with this document — freezing now would freeze guesses.

## Non-goals

- payments, ratings, catalog UI, or any consumer marketplace surface;
- executing an artifact at install time, or letting an adapter ship its own writer;
- user-scope writes (bindings stay project-scope), and never a trust grant;
- GUARDIAN: remediation stays behind its own approval/policy/recovery layer;
- a second scanner engine, in any artifact kind.

## Decisions requested

1. **Signature placement** — detached `.sig` beside the index (like `engines.json`),
   or embedded per-entry signatures so entries can be mirrored independently?
2. **Adapter packaging** — descriptor JSON inside the marketplace manifest only, or a
   small npm package that ships the descriptor (installable via the existing channel)?
3. **Index format** — one signed index per channel, or a signed root that points at
   signed per-artifact manifests (delegation), given revocation already exists?
4. **Publisher identity** — single authority key (today's model), or per-publisher
   keys delegated by the authority (moves the pin problem to key distribution)?
5. **Offline bundles** — in stage 1 or a later stage? They add real value for CI but
   widen stage 1.
