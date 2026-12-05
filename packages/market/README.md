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

## Strict parsing: verification takes JSON text, never an object

`JSON.parse()` silently keeps the **last** value of a duplicated key and reports
nothing, so canonicalizing a `JSON.parse` result cannot repair an ambiguous document.
Every verification entry point therefore takes **raw JSON text** (`string` / bytes)
and runs `parseJsonStrict()` first:

- **duplicate keys are refused in any object at any depth** — root, publisher
  manifest, and every nested document inside a bundle;
- numbers that are not non-negative safe integers are refused (floats, `-0`,
  exponents, leading zeros, values above `Number.MAX_SAFE_INTEGER`);
- raw control characters in strings, unpaired surrogates, unknown escapes, a BOM and
  trailing content after the value are refused.

Passing an already-parsed object to `verifyRoot` / `verifyEntry` / `verifyBundle` is
refused on purpose: only text can be checked for duplicates. Nested bundle documents
are JSON **strings** for the same reason.

`validateRoot()` / `validateEntry()` remain available for already-parsed documents
(structural checks only); they are not a verification path.

## Canonical bytes (what a signature covers)

A subset of RFC 8785, stated so another language can reproduce it byte-for-byte:

- object keys sorted by **UTF-16 code unit** (RFC 8785 §3.2.3) — not locale order,
  not code-point order; no `localeCompare`;
- no insignificant whitespace, no BOM, no trailing newline, UTF-8;
- strings escaped exactly as ECMAScript `JSON.stringify` does;
- numbers: **non-negative integers only**, within `Number.MAX_SAFE_INTEGER`;
  floats, `-0`, `NaN` and `Infinity` are not representable and are refused;
- `undefined`, functions, symbols, bigints, `Map`/`Set`/`Date`/class instances are
  refused: the canonicalizer accepts plain JSON data only.

One exported `canonicalBytes()` is the single source of truth for signing and
verification — a second implementation anywhere would be a security bug.

## Offline bundles

A bundle carries the signed root, publisher manifests with their `.sig` files, the
artifacts and their hashes. Verification pulls **no trust from the network and none
from the bundle**: the caller must supply the pinned authority key, and a bundle that
carries its own `trust.authority_pubkey` is still refused without a pin.

## Tests

`node scripts/check-market-schema.mjs` — **82 assertions**: both schemas independently,
the strict-parser boundary (duplicate keys at top level, nested, inside arrays, in an
entry, in a nested bundle manifest, and an escaped duplicate such as
`{"a":1,"\u0061":2}`), canonical-form limits (safe integers, `-0`, floats, `NaN`,
unsupported values, and key ordering proven to be UTF-16 code units rather than code
points), signature verification, delegation and scope, Gate A claims, unknown shapes,
hashes and paths, compatibility, revocation/expiry/rollback, and offline bundle rules
(including "a bundle cannot supply its own pin").

## Not in stage 0

No `usb market` command, no fetch, no install, no state, no GUARDIAN. Stage 1 adds the
signed root + publisher manifests and verify-only commands (with offline bundles);
stage 2 adds install/remove and provenance.
