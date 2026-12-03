# Trust operations: authority key, bundle publishing, catalog version

Operational runbook for the trust chain added in #28–#32. It assumes the
authority private key exists offline; the repository only ever contains the
public pin.

## 1. Authority key: backup and restore

### What must be protected

| Material | Where | Loss impact |
|---|---|---|
| authority private key | offline only (`~/.usb-signing/authority-ed25519.pem` on the maintainer machine today) | cannot publish a new bundle, revocation list or rotation manifest until a new key is shipped in a client release |
| authority public key | `USB_TRUST_AUTHORITY_PUBKEY_DEFAULT` in `packages/cli/bin/usb.sh` + `bundle.authority_pubkey` | the pin is what clients trust; if it is wrong, every install fails closed |

### Backup procedure (do this once per key, repeat on every rotation)

1. Generate on an air-gapped machine (or an offline live USB):
   `node scripts/sign-engines.mjs --gen-key /media/offline/authority-ed25519.pem`
2. Record the printed public key in the ceremony log, together with the date.
3. Produce three independent copies:
   - **A**: the keyfile on an encrypted USB stick, stored physically away from
     the signing machine.
   - **B**: a second encrypted USB stick in a different location.
   - **C**: a printed copy of the PEM (or its base64) sealed in an envelope.
4. Never place the key in the repository, in CI secrets, or on the catalog
   server. The server only serves the *signed* bundle.
5. Verify each backup immediately: restore it to a scratch directory, sign a
   throwaway bundle, and check the signature against the public pin (step 2 of
   `scripts/check-authority-restore.sh` does exactly this).

### Restore procedure

1. Take copy A (or any two of B/C if A is damaged).
2. Restore to a scratch path; do **not** overwrite the working copy until the
   signature check passes.
3. Run `bash scripts/check-authority-restore.sh` — it generates a key, backs it
   up, destroys the original, restores, signs a bundle and verifies it against
   the derived public key. A failure means the backup is unusable.
4. If the restore succeeds, re-sign `public/trust/*` with the restored key via
   `node scripts/build-trust-bundle.mjs` and publish (order in §3).
5. If **all** copies are lost, the key is gone: publish a new authority key in
   a client release, then a new bundle signed by it. Existing clients keep
   trusting the old pin until they update, so this is a breaking trust event and
   needs an advisory.

### What restore does not cover

A restored key is byte-identical to the old one. If the key may have leaked,
restoration is the wrong action: rotate the key instead (new bundle signed by
the old and new key is the design in `docs/key-rotation.md`), and revoke the old
key id in the next release.

## 2. Publishing a trust bundle

The bundle is generated offline and committed, exactly like the engine
manifests:

    node scripts/build-trust-bundle.mjs --version <N> --issued-at <ISO>
    git add public/trust
    git commit -m "trust: publish bundle v<N>"

`--version` must be **greater** than the currently published `bundle_version`:
clients refuse a bundle older than their cached copy. `--issued-at` is fixed so
the output is reproducible; use the release timestamp.

`node scripts/build-trust-bundle.mjs --check` verifies the committed artifacts
against the client pin without the private key — CI runs it, and it is the
pre-merge gate for a stale or tampered bundle.

## 3. Publish order (do not reorder)

1. **Bump the catalog version** — set `USB_CATALOG_VERSION=<N+1>` in the server
   environment (the install route emits it as `X-USB-Catalog-Version`). Nothing
   is refused for a missing bump; the bump is what makes replayed older
   installers detectable.
2. **Publish `public/trust/*`** (bundle + revocation list + signatures) to the
   host **before** any client expects it. A client that fetches while the files
   are missing fails closed, which is correct but visible.
3. **Deploy the application** so `/api/install` carries the new
   `X-USB-Catalog-Version`.
4. **Release the CLI/SDK** that consumes the bundle. Clients only start
   enforcing after they update.
5. **Verify**: `curl -fsSL https://<host>/trust/bundle.json | node -e ...` or
   simply run `usb install <slug> --dry-run` on a clean machine and confirm the
   trust bundle line, then `usb trust status`.

If step 2 fails, stop: do not deploy a client whose bundle cannot be fetched.
If a bundle has to be withdrawn, publish a new bundle with a higher
`bundle_version` (never delete the file: clients with a cached higher version
would refuse anyway, and deletion turns into a fail-closed outage).

## 4. Catalog version bumps

- `USB_CATALOG_VERSION` is a **monotonic integer** for the whole catalog, not a
  semver. Increment on every publish that changes installer output.
- Channel floors live in the bundle (`channels.stable.min_catalog_version`,
  `channels.beta.min_catalog_version`). Raising a floor means clients on older
  catalog versions will refuse; raise it only after the new version has been
  serving for at least one release cycle.
- The local high-water mark (`~/.usb/trust-state.json`) records the highest
  version a client accepted per host+channel. Lowering the server's
  `USB_CATALOG_VERSION` is therefore a client-visible downgrade: clients refuse
  it, and the fix is to restore the higher value, not to reset clients.
