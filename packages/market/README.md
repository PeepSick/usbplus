# @peepsick/usb-market

The Marketplace **data contract**. Stage 0: two schemas, canonical signing bytes, and
a validator. No network, no install, no execution, no GUARDIAN.

Design: [`docs/marketplace-design.md`](../../docs/marketplace-design.md).

## Two levels, one chain

```
authority pin  ->  root index (authority-signed)
               ->  entry manifest (publisher-signed, key delegated by the root)
               ->  artifacts (sha256 recorded in the manifest)
```

The client pins **only** the authority key. A publisher key is always taken from the
root, never from the manifest — so a manifest cannot nominate its own signer.

## Schemas

`usb-market-root/v1`

| Field | Meaning |
|---|---|
| `channel` | catalog channel name |
| `sequence` | monotonic; a root is accepted only with a strictly higher value (rollback refused) |
| `publishers[]` | `key_id`, `fingerprint`, `scope` (`kinds`, `agent_ids`, `capabilities`), `not_after` |
| `revoked[]` | publisher `key_id` + `reason` |

`usb-market-entry/v1`

| Field | Meaning |
|---|---|
| `kind` | `skill-pack` \| `plugin` \| `agent-adapter` \| `engine-set` |
| `id`, `version` | stable id, semver |
| `artifacts[]` | `path` (relative, no `..`), `sha256`, `size` |
| `capabilities` | the Gate A vocabulary only (see below) |
| `gate` | `"A"` — the only representable value |
| `requires` | `usb_cli` / `scanner` / `mcp` / `protocol`, each `{min?, max?, exact?}` |
| `provides` | `agent_ids[]` (adapters only, must be ids the CLI knows), `capabilities[]` |

## Rules enforced by the validator

- **Gate A only.** `filesystem: "read-only"`, `network: false`, `execute: false`,
  `remediation: false`. A `true` any­where is refused; `gate` must be `"A"`. Execution
  and remediation rights are not representable, so an entry cannot request them.
- **Delegation.** A publisher not named by the root is refused; a key whose
  fingerprint differs from the root's record is refused; a revoked or expired
  publisher is refused.
- **Scope lives in the root.** An entry may not sign a `kind`, declare a capability, or
  bind an `agent_id` outside its publisher's scope. A publisher cannot widen its own
  reach, because the scope is read only from the authority-signed root.
- **Fail-closed on shape.** Unknown fields, kinds, capabilities, agent ids and range
  operators are refusals, not ignored. Missing fields, malformed hashes, absolute or
  traversal paths, floats, duplicates and unknown schema versions are refusals.
- **Compatibility is a refusal.** `requires` is checked against installed versions; a
  mismatch refuses instead of proceeding.

## Canonical bytes (what a signature covers)

JSON with object keys sorted by UTF-16 code unit, no insignificant whitespace, UTF-8,
no BOM, no trailing newline, integers only. One exported `canonicalBytes()` is the
single source of truth for signing and verification — a second implementation anywhere
would be a security bug.

## Offline bundles

A bundle carries the signed root, publisher manifests with their `.sig` files, the
artifacts and their hashes. Verification pulls **no trust from the network and none
from the bundle**: the caller must supply the pinned authority key, and a bundle that
carries its own `trust.authority_pubkey` is still refused without a pin.

## Tests

`node scripts/check-market-schema.mjs` — 47 assertions: both schemas independently,
signature verification, delegation and scope, Gate A claims, unknown shapes, hashes
and paths, compatibility, revocation/expiry/rollback, and offline bundle rules
(including the "a bundle cannot supply its own pin" case).

## Not in stage 0

No `usb market` command, no fetch, no install, no state, no GUARDIAN. Stage 1 adds the
signed root + publisher manifests and verify-only commands (with offline bundles);
stage 2 adds install/remove and provenance.
