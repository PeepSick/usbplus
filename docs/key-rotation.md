# Installer signature trust: rotation, revocation, algorithm and rollback

Status: **analysis only — no code changes in this document's PR.**
Every scenario below is either already handled, a known gap, or a decision
that needs explicit sign-off. Numbers are the current state as of 2026-12-03.

## What exists today

| Piece | Where | Behaviour |
|---|---|---|
| Catalog signing key | private key on the catalog host (`USB_CATALOG_SIGNING_KEY*`) | signs each installer body with Ed25519 |
| Catalog pin (CLI) | `USB_CATALOG_PUBKEY_DEFAULT` in `packages/cli/bin/usb.sh` | verifies the `X-USB-Signature` header over the exact body |
| Catalog pin (SDK) | `USB_CATALOG_PUBKEY_DEFAULT` in `packages/sdk/src/index.ts` | same bytes, same key; a test asserts CLI and SDK pins stay equal |
| Engine key | `USB_SIGNING_PUBKEY_DEFAULT` in `usb.sh` | separate Ed25519 key for `public/engines/engines.json`; private key never leaves the maintainer machine |
| Algorithm | hard-coded Ed25519 | no algorithm field is negotiated |
| Revocation | none | no list, no key ids in the trust decision |
| Version floor | none | any validly signed installer is accepted, including an older one |
| Escape hatch | `allowUnsignedInstaller` (SDK), `USB_REQUIRE_SIGNATURE` (CLI) | unsigned installers can be accepted explicitly |

The property the current design *does* give: a compromised CDN, proxy, cache or
web server cannot make a client run attacker-chosen code, because the signing
key is not on that server. What it does not give: protection after the key
itself leaks, and protection against replay of an old signed installer.

## Scenario analysis

### 1. Routine key rotation

*Change the catalog signing key, publish a new client that trusts only the new
key.*

- **Today**: clients pin one key. The moment the server rotates, every client
  that has not updated fails closed — `install()` refuses, which is the correct
  security outcome but an availability cliff.
- **Risk**: operators under pressure do the wrong thing: set
  `allowUnsignedInstaller`, or ship a hotfix that trusts "any key".
- **Proposal**: make the pin a *set* of `(key_id, public_key)` with an
  `active`/`retired` marker, and have the server send `X-USB-Key-Id`. Clients
  accept active keys only; a retired key keeps verifying for a bounded window
  (one release cycle) and then fails closed.
- **Rollout**: server signs with old+new during overlap (two headers, or a
  small JSON envelope), client release trusts both, then drop the old key in
  the *next* client release. No client is ever asked to accept an unverified
  installer.
- **Rollback**: keep the old key in the set and re-extend the retired window;
  no trust decision is loosened, only widened for a named key.

### 2. Revoked / compromised key

*The catalog signing key leaks.*

- **Today**: nothing can be revoked. Every existing client trusts the leaked
  key until a new client version ships, and an attacker with the key can sign
  installers that pass every check.
- **Risk**: high, and it is the main gap this exercise found. Note the engine
  key is separate, so engine bootstrap is unaffected — but catalog installers
  are.
- **Proposal**: embed a short revocation list (`revoked_key_ids`, with the
  release date each was revoked) in the client. Verification fails closed if
  the presented `key_id` is revoked, even when the signature is valid. Keep the
  list in one file the SDK and CLI share, so the two cannot drift.
- **Limitation to state plainly**: revocation reaches only clients that update.
  A leaked key therefore needs an out-of-band advisory *and* a client release;
  the design must not pretend otherwise.
- **Rollback**: removing an id from the revocation list is a security decision,
  not an operational one — it requires the same sign-off as a key rotation.

### 3. Signature algorithm

*Add or replace an algorithm.*

- **Today**: Ed25519 is hard-coded in both the CLI and the SDK; the server
  sends no algorithm identifier.
- **Risk**: if a second algorithm is ever added, a missing identifier invites
  **downgrade** attacks — an attacker strips the strong signature and presents
  a weak one, or the client "tries everything" and accepts the weakest.
- **Proposal**: `X-USB-Sig-Alg: ed25519` (or a signed envelope carrying
  `alg`), with an allowlist in the client. Unknown algorithm → refuse, never
  "try the default". Ed25519 stays the only accepted value until a migration
  is designed; the field exists so that migration is explicit rather than
  heuristic.
- **Rollback**: an algorithm is removed by removing it from the allowlist, which
  is fail-closed for installers signed only with it.

### 4. Catalog rollback (downgrade)

*Serve an older, validly signed installer with a known vulnerable version.*

- **Today**: signatures prove origin, not freshness. `/api/version` reports
  `current`, but nothing binds the installer to a minimum version, and the SDK
  does not consult the version endpoint at all.
- **Risk**: medium today (an attacker must already control the catalog host to
  replay), high once the catalog is multi-tenant. A rollback can re-introduce a
  fixed vulnerability while looking "signed and valid".
- **Proposal**: sign a small manifest (`catalog_version`, `issued_at`,
  `min_supported`) alongside the installer, and have the client refuse an
  installer whose `catalog_version` is below a pinned floor for that channel.
  The floor can move forward with each client release; it must never be
  derived from server-supplied data alone.
- **Rollback**: lowering the floor is a client release, not a server setting.

## Priority and sequencing

1. **Key-id + key set** (unblocks rotation and is a prerequisite for
   revocation) — medium effort, no policy loosening.
2. **Revocation list** (closes the compromised-key gap) — small once key ids
   exist.
3. **Version floor** (closes replay) — needs a signed manifest; do it with the
   catalog envelope rather than as a separate header.
4. **Algorithm field** — cheap, do it with (1) so the envelope changes once.

## What this PR does not do

No client behaviour changes, no header changes, no key handling changes. Each
item above changes the trust model and needs your explicit approval, its own
PR, and its own tests (rotation overlap, revoked-but-valid signature, unknown
algorithm, replayed lower version). Rollback for each is described per item.
