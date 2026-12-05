# Marketplace stage 2 — design and acceptance gates

Status: **design settled, not implemented.** No code, no installer call, no network.
The five decisions below are accepted, the install model is split into two paths, and
27 acceptance gates are frozen before implementation — the same discipline as stages 0
and 1.

Stage 0 (contract) and stage 1 (verification) are shipped. Stage 2 is the step where
verified bytes are actually placed on disk — which is why it is designed separately:
it is the first stage that can change a user's machine.

Predecessors: [`docs/marketplace-design.md`](marketplace-design.md) (stages, threat
model, decisions), `packages/plugin/README.md` (plugin contract),
[`docs/coding-agent-binding.md`](coding-agent-binding.md) (Gate A), and the existing
installer/`verify`/`repair` behaviour.

## What stage 2 adds, and what it refuses to add

| Adds | Still not |
|---|---|
| `market install` with **two honest paths**: placed bytes, or delegation to an existing secure installer | a second installer, a catalog fallback, or a second scanner |
| a provenance record that keeps **source** and **output** hashes separate | a trust grant: installing is not enabling, and never binding |
| `market verify --installed`: provenance vs disk | silent repair — drift is reported, never fixed |
| `market remove` that removes only provenance-owned files | deletion of anything the record does not own |

## Boundary 1 — install: two paths, one verification chain

There are **two artifact models**, and stage 2 does not pretend they are one:
a marketplace entry may describe bytes that are *placed as-is*, or it may describe a
*published copy* whose installation goes through an existing installer that can
transform it. Forcing both through one path was the conflict this section resolves.

**Path A — placed bytes** (plugin manifest, adapter descriptor): the verified bytes
are what lands on disk, so source and output hashes are comparable.

**Path B — delegated install** (anything with an existing secure installer): the
installer owns the transformation. Its output is **not** assumed to hash to the
manifest, and is verified as a separate claim.

```
verify chain (stage 1)  ->  intent record  ->  install  ->  record what is on disk
        |                      |                 |                 |
   any refusal here       not authoritative   Path A: place    Path A: must equal
   ends the run: no                          Path B: delegate   manifest hash
   installer is called                                          Path B: recorded as-is,
                                                                with its own evidence
```

Rules:

1. **No install before full verification.** Root, publisher manifest, delegation,
   scope, compatibility, revocation and **source-artifact hashes** are checked first.
   A refusal returns exit 2 and nothing is installed or delegated.
2. **Per kind, the honest path:**
   - `plugin` → after verification, the existing `usb plugin install` is invoked; the
     manifest's artifact hash is compared against the `plugin.json` that command
     installs, and the post-install file hashes are recorded from disk (Path B).
   - `agent-adapter` → **descriptor only** (Path A). Binding is a separate, explicit
     `usb agent bind`; `market install` never binds.
   - `skill-pack` / `engine-set` → delegated only if an existing **secure** local
     install mechanism consumes exactly these bytes. If none exists, the kind is
     **out of scope for stage 2** and `market install` refuses it by name. Stage 2
     does not grow a new installer, and it does not fall back to the catalog.
3. **Two verifications, never one assumption.** The signed manifest authorizes the
   **source** bytes; the installer produces the **output** bytes. They are recorded
   separately and neither is inferred from the other:
   - `source.artifacts[].sha256` must equal the manifest hash — checked before install;
   - `installed.files[].sha256` is the real on-disk hash after install — recorded, and
     only compared to the manifest when the path is *placed bytes*.
4. **Ownership of the installer output is verified, not assumed.** A delegated
   installer decides where it writes; stage 2 records the files it can attribute to
   this install and refuses to claim ownership of anything else. `remove` only ever
   deletes recorded files (Boundary 4).
5. **Provenance is written twice**: an intent record before installing, authoritative
   only after the install succeeds and the output hashes have been captured. On any
   failure the intent record is removed and the install is reported as failed — stage 2
   never claims success it cannot evidence.

## Boundary 2 — provenance: verifiable, not merely recorded

The record lives at **`~/.usb-market/installed.json`** (user scope, one central
ledger; override `USB_MARKET_INSTALLED`), schema `usb-market-provenance/v1`. It
records **two different things** and never conflates them:

| Field | Why it is there |
|---|---|
| `id`, `version`, `kind` | identity of what was installed |
| `install_path` | `placed` (two hashes comparable) or `delegated` (installer transformed the bytes) |
| `publisher_key_id`, `publisher_fingerprint` | who signed it, from the root that authorized it |
| `root_sequence`, `root_channel`, `root_sig_sha256` | which root authorized this install (provenance is per-install, not per-current-index) |
| `manifest_sha256`, `manifest_sig_sha256` | the exact signed bytes that were verified |
| `source.artifacts[]` | `path`, `sha256` **as signed** — the input claim |
| `output.files[]` | `path`, `sha256`, `size` **as they exist on disk after install** — the output claim |
| `installed_at`, `usb_cli_version` | when and by which CLI |
| `delegated_command` | which existing path performed the install (absent for `placed`) |

For a `placed` install `source.artifacts[].sha256 == output.files[].sha256` by
construction and a mismatch is a failure. For a `delegated` install the two are
**not** required to match — the installer is allowed to transform — so the output
claim is recorded as observed and verified only against disk.

`market verify --installed` re-reads this file and recomputes every `output.files[]`
hash from disk. It never trusts the record alone, never infers output from source, and
never rewrites the record: a record that disagrees with disk is a **finding**, not a
repair.

## Boundary 3 — drift: reported, never silently fixed

For every `output.files[]` entry: `ok` (hash matches), `modified` (hash differs),
`missing`, and `unexpected` (a file under the owned directory that the record does not
list). Exit codes: `0` clean, `1` drift, `2` refusal (record missing/corrupt, or the
verification cannot run).

Drift is *never* fixed by `market verify`. Repair stays a separate, explicit act
(`usb repair` for skills, `market install --force` for a marketplace artifact), and
both must re-verify the full chain — a repair that trusts old bytes because "they were
correct once" is exactly the failure this design forbids.

## Boundary 4 — remove: only what the record owns

`market remove` takes the file list from the provenance record and deletes **only**
those paths:

1. a path **not listed** in the record is never touched — not plugins, not skills, not
   neighbouring files;
2. a listed path whose **current hash differs** from the record is refused (the user
   edited it): the command reports which files block removal and exits `1`, deleting
   nothing;
3. a listed path that is missing is not an error (it is already gone), but it is
   reported;
4. directories are removed only when they become empty, and only inside the owned
   root — the same rule the plugin and agent lifecycles already use;
5. `--json` reports exactly what was removed so a caller can audit it.

## The revocation question — decided

> *If the publisher key is revoked later, what is the state of an artifact installed
> earlier?*

Installed-with-a-valid-signature is **not** trusted-today. Stage 2 separates the two
questions the same way stage 1 separates `ok` from `effective`:

| State | Meaning | `market verify --installed` | New install |
|---|---|---|---|
| `valid-now` | provenance intact, hashes match, publisher still delegated, not revoked, `not_after` not passed | exit `0` | allowed |
| `historical` | provenance intact and hashes match, but the publisher is now revoked or expired | exit `1`, state `historical` | refused |
| `drifted` | hashes differ from the record | exit `1`, state `drifted` | refused (would overwrite drift) |
| `unverifiable` | record missing/corrupt, or the root cannot be re-verified | exit `2` | refused |

**Accepted policy:** a `historical` artifact is **reported, not deleted**. Automatic
removal on revocation would let an authority key destroy user machines by revoking a
key; the user sees the state and decides. Updates and re-installs from a revoked
publisher are refused, removal is always allowed, and `drifted` always outranks
`historical` (the local modification is visible regardless of key state).

## Acceptance gates (frozen before code)

These are the adversarial cases the implementation must pass, on ubuntu, windows and
macos. They are listed here so they cannot be weakened after the code exists.

**Install gate**
1. a root/manifest/source-hash refusal means **nothing is installed or delegated** —
   asserted with a sentinel installer script that would create a marker file;
2. a delegated command that fails leaves no authoritative provenance and exits non-zero;
3. `source.artifacts[].sha256` is checked against the signed manifest **before** any
   install, and a mismatch refuses;
4. for a `placed` install, `output.files[].sha256` must equal the manifest hash, and a
   mismatch is a failure;
5. for a `delegated` install the output hash is recorded **as observed** and is *not*
   required to equal the manifest hash — asserted with a fixture installer that
   transforms the bytes (see gate 9);
6. installing a `historical` (revoked publisher) artifact is refused;
7. installing a `drifted` artifact without `--force` is refused;
8. an artifact kind without an existing secure local install path (e.g. `skill-pack`
   when no such mechanism consumes these bytes) is refused **by name**, not silently
   routed to the catalog.

**Provenance**
9. a delegated install records `install_path: "delegated"`, the installer's command,
   and the transformed output hashes, with `source` and `output` kept distinct;
10. the record contains every field above, and `root_sequence` is the sequence that
    authorized *that* install, not the current index;
11. a corrupted or truncated record is `unverifiable` (exit 2), never a reset;
12. recomputation from disk equals the recorded `output.files[]` after a clean install;
13. the ledger at `~/.usb-market/installed.json` holds one entry per installed
    artifact and survives a re-read from a different working directory.

**Drift**
14. modifying one byte → `modified` + exit 1, file untouched;
15. deleting one file → `missing` + exit 1;
16. adding an unexpected file inside the owned root → `unexpected` + exit 1;
17. `market verify --installed` never writes to the installed tree (snapshot
    before/after), including for a `delegated` install.

**Remove**
18. files outside the record are never deleted (sentinel files in the same directory);
19. a user-modified listed file blocks removal (exit 1) and nothing is deleted;
20. a clean removal leaves no provenance entry and no empty owned directory;
21. remove of an artifact whose root can no longer be verified still works (removal
    must not require the catalog), with the provenance record as the sole authority.

**Revocation**
22. revoking the publisher flips `valid-now` → `historical` on the next verify, without
    deleting the artifact;
23. re-installing after revocation is refused; removing it is allowed;
24. `drifted` outranks `historical` in the reported state.

**Scope**
25. the stage 2 code contains no network call and no second installer (asserted, as in
    stage 1);
26. `market install` never runs a bind: an adapter install produces a descriptor only,
    and `usb agent bind` remains a separate, explicit act (Gate A);
27. a kind with no existing secure local install path is refused by name
    (gate 8), never silently routed to the catalog.

## Decisions (accepted)

| Question | Accepted |
|---|---|
| Revocation after install | `historical` reported; new install and update refused; remove allowed; **never auto-deleted** |
| Provenance scope | **user scope**, `~/.usb-market/installed.json` — one central ledger, no metadata scattered into projects |
| Adapter install | **descriptor only**; `usb agent bind` stays a separate, explicit act |
| Exit codes | `0` clean / `1` drift or historical / `2` refusal or unverifiable record |
| Install model | **two paths, one verification chain**: placed bytes (plugin manifest, adapter descriptor) vs delegated install; source and output hashes recorded separately and never inferred from one another |

## Non-goals

- network fetching, catalog UI, payments, ratings;
- a second installer, a second scanner, or writing an agent config directly;
- auto-repair, auto-remove, or any automatic action on revocation;
- GUARDIAN: remediation stays behind its own approval/policy/recovery layer;
- lifting Gate A: install is not enable, and never a bind.
