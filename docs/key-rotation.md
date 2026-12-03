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

---

## Design decisions for the three open questions

Still design only - no code. Each answer states its limits, because the limits
are what the implementation must not paper over.

### A. How does a revocation reach an old client?

There is no push channel. Once a client is installed, the only things that can
change its behaviour are (a) a new client release, or (b) data it fetches and
verifies itself. So revocation is designed as **two independent paths**, and
the residual gap is stated rather than hidden.

**A1. Release path (authoritative).** The client ships a pinned set of keys and
a `revoked_key_ids` list. A leaked key is revoked for every client that
updates. This is the path that actually works when the catalog host itself is
compromised, because it does not ask the compromised host for permission.

**A2. Fetched revocation manifest (best effort).** The catalog serves a signed
manifest:

    { "schema": 1, "list_version": 41, "issued_at": "2026-12-03T00:00:00Z",
      "revoked": ["k-2026-11"], "transition": [{"key_id": "k-2026-08",
      "not_after": "2027-03-01T00:00:00Z", "max_catalog_version": 812}] }

- It is signed by a **separate, offline authority key** - not by the online
  installer key. Otherwise a stolen installer key could revoke every other key
  and take installs down (a denial of service dressed as a security control).
- Clients verify it against the pinned authority key, cache it at
  `~/.usb/trust/revocation.json` (0600), and refuse a `list_version` lower than
  the cached one, so the manifest itself cannot be rolled back.
- TTL: 7 days. Within TTL the cache is used even if the host is unreachable.

**Failure modes, explicitly:**
- manifest unreachable but cache fresh -> proceed with the cached list;
- manifest unreachable and cache stale -> **fail closed** for keys that are not
  in the client's pinned active set; pinned active keys still install (this
  keeps a CDN outage from stopping every install);
- client that never updates and never fetches -> **not protected**. This design
  cannot reach it, and no design can. The advisory and the release are still
  the only real remedy; the manifest only shortens the window for clients that
  are online.

### B. How is a persistent version floor protected against catalog rollback?

Three layers, deliberately of different natures so that defeating one does not
defeat the rest:

1. **Compiled floor (primary).** Each client release carries
   `MIN_CATALOG_VERSION` per channel (`stable`, `beta`). It lives in the signed
   binary, so it cannot be lowered by anything the server does, and it survives
   a wiped home directory.
2. **Signed monotonic counter (transport).** The installer manifest carries
   `catalog_version`, a uint that the catalog increments on every publish. The
   manifest is signed, so a replay of an old installer keeps an old counter;
   clients refuse anything below the floor. Counter, not timestamp: clock skew
   and timezone games do not matter.
3. **Local high-water mark (defence in depth).** After a verified install the
   client records `{host, channel} -> catalog_version` in `~/.usb/state.json`
   (0600). A later install of a lower counter is refused. It is deliberately
   *not* the only control: a new machine, a container or a deleted file has no
   mark, which is exactly why layer 1 exists. Resetting it is an explicit
   command that names the host (`usb trust reset --host <host>`), not a flag
   buried in a script.

**Why not TOFU-only (trust on first use)?** Because "first use" is the moment an
attacker benefits most: a fresh CI container has no memory. The compiled floor
is the only control with no memory requirement.

**Edge cases:** channels are separated (a beta build cannot lower a stable
floor); mirrors and CDNs cannot lower anything because the counter is signed;
a rollback of the *floor itself* requires shipping a client release, which is
visible and reviewable.

### C. Transition window, and how far retired keys can still reach

A retired key is not "still valid"; it is **valid for a shrinking subset of
content**:

- **Time bound**: the transition entry carries `not_after` (proposed: 90 days
  from rotation, embedded in the client release as well). After that date a
  signature from the retired key fails closed even if cryptographically valid.
- **Version ceiling**: `max_catalog_version` recorded at rotation. A retired
  key may only verify manifests at or below that counter, so a leaked old key
  cannot sign *new* content forever - it can only re-sign what it already
  could.
- **Purpose separation**: the retired key never signs revocation or rotation
  manifests. Those need the authority key, so a stolen installer key cannot
  rewrite the trust policy.
- **Continuity proof**: a rotation manifest must be signed by **both** the old
  and the new key. A compromised server cannot swap in its own key by editing
  a header; the client checks that the old key it already trusts endorsed the
  new one.

| Key | Signs installers | Signs rotation/revocation | Lifetime |
|---|---|---|---|
| online installer key | yes | no | rotates yearly or on suspicion |
| authority key | no | yes | offline, rotates rarely, its compromise is a full trust reset |
| retired installer key | only `catalog_version <= ceiling` and before `not_after` | no | 90-day sunset window |

### What needs your sign-off before any of this is coded

1. Two keys (online installer + offline authority) instead of one - accepting
   that the authority key is the new crown jewel and must live offline.
2. Fail-closed behaviour when the revocation cache is stale and the key is not
   pinned active (an availability decision, not a security one).
3. The 90-day sunset window and the `max_catalog_version` ceiling as the
   default policy.
4. `usb trust reset --host <host>` as the only way to clear a local high-water
   mark.

Each becomes its own PR with tests written first: rotation overlap (old+new
signatures), revoked-but-valid signature, replayed lower counter, retired key
past `not_after`, retired key above its ceiling, and manifest rollback
(`list_version` decreasing).

