# Marketplace — design

Status: **stages 0, 1 and 2 shipped** on main. Stage 0 is the data contract
(`packages/market`, 82 assertions); stage 1 is the verification layer
(`usb market index|show|verify`, 26 assertions, offline); stage 2 is the install
layer (`usb market install|verify --installed|remove`, 27 assertions, offline) with
provenance, drift reporting and safe removal. No network fetching exists yet.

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

## Two levels of trust: the authority root, and publishers

Decided: **detached signatures**, an **authority-signed root index**, and
**publisher keys delegated by the authority** that each sign their own entry
manifests. The point is blast radius: one compromised publisher key must not
compromise the whole marketplace, and the authority key itself is never used to sign
entries.

```
authority pin (embedded, hex)          <- the only key the client truly pins
        │ verifies
        ▼
index.json  +  index.json.sig          <- authority-signed root
        │ lists per publisher: key_id, fingerprint, scope, manifests prefix
        ▼
<publisher>/manifest.json + .sig       <- publisher-signed entry manifest
        │ lists artifacts: path, sha256, size
        ▼
artifact bytes                         <- hashes verified after download
```

**Root index** — authority-signed, one per channel:

| Field | Meaning |
|---|---|
| `schema` | `usb-market-root/v1` |
| `channel`, `sequence` | channel name, monotonic sequence (rollback refused) |
| `publishers[]` | `key_id`, `fingerprint` (hex), `scope`, `manifest_prefix`, `not_after` |
| `revoked[]` | publisher key ids revoked by the authority, with reason |

**Entry manifest** — publisher-signed, one per artifact version:

| Field | Meaning |
|---|---|
| `schema` | `usb-market-entry/v1` |
| `kind` | `skill-pack` \| `plugin` \| `agent-adapter` \| `engine-set` |
| `id`, `version` | stable identity, semver (downgrades refused by the trust state) |
| `artifacts[]` | `path` + `sha256` + `size` for every byte installed |
| `capabilities` | declared, in the four-permission vocabulary |
| `gate` | **`A` only** — see below |
| `requires` | `usb_cli`, `scanner`, `mcp` (1.x pin), `protocol` ranges |
| `provides` | for adapters: `agent_ids[]`; for plugins: `capabilities[]` |

**Gate B is not representable in the schema.** There is no field for execution,
authorization or remediation rights: an entry that wants them cannot express them,
so it fails validation instead of failing policy. "Not planned" is enforced
structurally, not by a reviewer remembering.

For `agent-adapter` entries, `provides.agent_ids` must match the ids the installed
CLI actually knows (`claude-code`, `cursor`, `vscode`, `codex`); an entry claiming an
unknown agent id, writing outside its project scope, or declaring an entry shape the
CLI would not emit is refused. The CLI stays the only writer. Adapters are
**descriptors carried in the manifest** — no npm package, no second writer.

### Delegated publisher keys

Because the root delegates signing, the delegation itself is the attack surface:

| Requirement | Enforcement |
|---|---|
| Key id **and** fingerprint pinned | the root names both; a manifest signed by a key whose fingerprint differs from the root's record is refused |
| Authority **scoped** | each publisher entry carries the kinds, agent ids and capability ceiling it may sign; an entry exceeding its publisher's scope is refused |
| Publisher cannot widen its own authority | scope lives in the authority-signed root only; a publisher manifest that claims more is a validation failure, not a negotiation |
| Revocation | the root's `revoked[]` refuses that publisher immediately; the authority key's own revocation reuses the D2/D3/D4 stack |
| Rotation is fail-closed | a new publisher key is accepted only from a root signed by the authority with a higher `sequence`; an old key keeps working only inside its `not_after` window, and never against a newer root that no longer lists it |
| Entry signed by the wrong key | refused; the client takes the key from the root for that publisher, never from the manifest |

## Distribution integrity

- **Detached signatures, never embedded**: `index.json` + `index.json.sig`,
  `manifest.json` + `manifest.json.sig`, and a `.sig` per artifact where one is
  distributed. Artifact and signature travel independently, so mirrors can copy them
  separately — and a missing `.sig` is a refusal, not "trust the server".
- **Two signatures to install anything**: the authority's root, then the publisher's
  entry manifest. The client pins only the authority key; the publisher key comes
  from the root, never from the artifact.
- **Per-artifact SHA-256**, so a manifest that is valid but swapped underneath is
  caught at install time.
- **Revocation and channel floors** reuse the trust stack (D2/D3/D4): revoked
  publisher, rolled-back root `sequence`, or a channel below the floor are refusals.
- **Reproducible artifacts**: the SBOM already shipped (`usb sbom`) is the audit
  trail for what was installed, by hash.
- **Offline bundles are Stage 1, not later.** A bundle carries the signed root, the
  signed publisher manifest, the artifacts, every `.sig`, and the authority trust
  material (the pin plus the revocation snapshot it was verified against). Offline
  verification pulls no new trust from the network: if the bundle cannot be verified
  from what it contains and the pin, it is refused.

## Discovery without execution

Discovery is a signed document, not a service call that decides what you see:

```
usb market index                     # fetch + verify the root, print what verifies
usb market show <id> [--json]        # one entry: capabilities, requires, hashes
usb market verify --bundle <dir|tgz> # verify a bundle offline, no network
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
| compromised catalog host / CDN | detached signatures + per-artifact hashes; server is untrusted |
| tampered index or manifest between fetch and install | verify exact bytes after fetch, hash after download |
| **one compromised publisher key** | delegation: that publisher's manifests only; the authority root and other publishers stay valid |
| **publisher exceeding its delegated scope** | scope lives in the authority-signed root; an entry beyond it is a validation failure |
| **mirror stripping a `.sig`** | a missing signature is a refusal; artifacts without their `.sig` are not installable |
| **root rollback / stale delegation** | root `sequence` is monotonic; a lower sequence is refused |
| malicious adapter descriptor claiming rights | Gate B not representable; unknown agent ids refused; CLI is the only writer |
| downgrade to a vulnerable version | high-water mark per id+channel |
| revoked publisher still signing | root `revoked[]` refuses it; authority-key revocation reuses D2/D3/D4 |
| dependency-confusion / name squatting | stable id + authority pin; ids namespaced by the publisher key |
| "install" turning into "run" | install is verify + delegate; no artifact executes |

## Stages

| Stage | Scope | Gate |
|---|---|---|
| 0 | schema + validator for both levels (no network) | rejects Gate B, unknown agent ids, out-of-range requires, missing hashes, a manifest signed by a key the root does not delegate, out-of-scope claims | **shipped** — `packages/market`, `scripts/check-market-schema.mjs` (82) |
| — | **frozen adversarial corpus** | schema fixed, fixtures byte-exact before any stage-1 code | **built into** `scripts/check-market-cli.mjs`: inline, byte-exact fixtures for every refusal |
| 1 | signed root + publisher manifests + `market index/show/verify`, **offline bundle verification** | tampered root/manifest, wrong key, wrong fingerprint, revoked publisher, root rollback, unsigned file, scope escape, and an unverifiable bundle all refused | **shipped** — `usb market`, `scripts/check-market-cli.mjs` (26) |
| 2 | `market install/remove` delegating to the existing paths | byte-level install/remove parity with direct install; leftover-free remove; provenance written, survives, and `market verify` detects drift | **shipped** — `usb market`, `scripts/check-market-install.mjs` (27) |

Stage 1 does not start before stage 0's schema is frozen (and its corpus with it).
Stage 2 does not start before stage 1 verifies offline. GUARDIAN is **not** part of any
stage.

## Frozen fixtures

The Codex work proved the value of freezing the adversarial corpus before coding. The
schema decisions were settled first, and the corpus then landed **with** stage 1's
gate rather than as a separate file set: `scripts/check-market-cli.mjs` builds every
fixture inline, byte-exact, and asserts the refusal. It covers at least:
detached-signature absent, publisher fingerprint mismatch, entry signed by another
publisher's key, scope escape (an adapter claiming an agent id outside scope),
root sequence rollback, revoked publisher,
and a bundle whose artifact hash disagrees with its manifest.

## Non-goals

- payments, ratings, catalog UI, or any consumer marketplace surface;
- executing an artifact at install time, or letting an adapter ship its own writer;
- user-scope writes (bindings stay project-scope), and never a trust grant;
- GUARDIAN: remediation stays behind its own approval/policy/recovery layer;
- a second scanner engine, in any artifact kind.

## Decisions (accepted)

| Question | Accepted | Why |
|---|---|---|
| Signature placement | **detached `.sig` per file** | artifact and signature are independent, mirror-friendly, and a missing `.sig` is trivially a refusal |
| Adapter packaging | **descriptor inside the manifest** | no npm dependency, no second writer; the CLI keeps applying its own rules |
| Index format | **authority root + per-entry publisher manifests** | one compromised publisher key must not compromise the marketplace |
| Publisher identity | **keys delegated by the authority** | with pinned id + fingerprint, scope, revocation, fail-closed rotation, and no self-widening |
| Offline bundles | **Stage 1** | offline verification of what was signed is the point of provenance, not a late bonus |

Enforced consequences, recorded so a later stage cannot quietly relax them:

- the client pins **only** the authority key; publisher keys come from the root;
- the root is the **only** source of scope, so a publisher cannot widen its own reach;
- rotation is accepted only from a higher `sequence` signed by the authority, and an
  old key is valid only inside its `not_after` window;
- a bundle must verify from its own contents plus the pin, with no network trust. This
  is the strongest architectural boundary in the document: **the marketplace proves
  where an artifact came from; it never grants what that artifact may do.** Execution
  and authorization stay with the mechanisms that already own them, and remediation
  stays with GUARDIAN.
