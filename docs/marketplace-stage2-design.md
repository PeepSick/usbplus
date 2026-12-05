# Marketplace stage 2 — design and acceptance gates

Status: **design only.** No code, no installer call, no network. This document freezes
the contract and the acceptance gates *before* implementation, the same way stage 0
and stage 1 were frozen.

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
| `market install` that **delegates** to the existing installers after verification | a second installer, or a second scanner |
| a provenance record with real artifact hashes | a trust grant: installing is not enabling, and never binding |
| `market verify --installed`: provenance vs disk | silent repair — drift is reported, never fixed |
| `market remove` that removes only provenance-owned files | deletion of anything the record does not own |

## Boundary 1 — install: verification completes before anything is delegated

`market install` is a **gate in front of** the existing paths, not a new path:

```
verify chain (stage 1)  ->  write provenance  ->  delegate  ->  re-hash the result
        |                        |                  |                |
   any refusal here             temp file       existing command   provenance finalised
   ends the run: no             (not yet        (`usb install`,    only after the
   installer is called          authoritative)   `usb plugin        delegated command
                                                 install`, ...)     reports success
```

Rules:

1. **No delegation before full verification.** Root, publisher manifest, delegation,
   scope, compatibility, revocation and artifact hashes are all checked first. A
   refusal returns exit 2 and no installer command is invoked.
2. **One delegated command per artifact kind**, the one that already exists:
   `skill-pack` → the existing skill installer; `plugin` → `usb plugin install`;
   `agent-adapter` → descriptor install only (see decision D3). Stage 2 never
   reimplements any of them.
3. **Provenance is written twice**: an intent record before delegating (so a crash
   leaves a trace), and the authoritative record only after the delegated command
   succeeds, filled with hashes **computed from the files on disk after** installation
   — not from the manifest. A mismatch between manifest and disk is a failure, not a
   record.
4. **Failure is clean**: if the delegated command fails or the post-install hashes
   disagree, the intent record is removed and the install is reported as failed. Stage
   2 does not invent a rollback of the delegated installer; it refuses to claim
   success.

## Boundary 2 — provenance: verifiable, not merely recorded

`usb.market.json`, schema `usb-market-provenance/v1`:

| Field | Why it is there |
|---|---|
| `id`, `version`, `kind` | identity of what was installed |
| `publisher_key_id`, `publisher_fingerprint` | who signed it, from the root that authorized it |
| `root_sequence`, `root_channel`, `root_sig_sha256` | which root authorized this install (provenance is per-install, not per-current-index) |
| `manifest_sha256`, `manifest_sig_sha256` | the exact signed bytes that were verified |
| `artifacts[]` | `path`, `sha256`, `size` **as installed on disk**, one per file stage 2 wrote |
| `installed_at`, `usb_cli_version` | when and by which CLI |
| `delegated_command` | which existing path performed the install |

`market verify --installed` re-reads this file and recomputes every `sha256` from
disk. It never trusts the record alone, and it never rewrites it: a record that
disagrees with disk is a **finding**, not a repair.

## Boundary 3 — drift: reported, never silently fixed

For every recorded artifact: `ok` (hash matches), `modified` (hash differs),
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

## The revocation question — decided, then requested for confirmation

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

Proposed policy (D1): a `historical` artifact is **reported, not deleted**. Automatic
removal on revocation would let an authority key destroy user machines by revoking a
key; the user sees the state and decides. Updates and re-installs from a revoked
publisher are refused, removal is always allowed, and `drifted` always outranks
`historical` (the local modification is visible regardless of key state).

## Acceptance gates (frozen before code)

These are the adversarial cases the implementation must pass, on ubuntu, windows and
macos. They are listed here so they cannot be weakened after the code exists.

**Install gate**
1. a root/manifest/hash refusal means the delegated installer is **never invoked** —
   asserted with a sentinel installer script that would create a marker file;
2. a delegated command that fails leaves no authoritative provenance and exits non-zero;
3. post-install hashes computed from disk must equal the manifest, else failure;
4. installing a `historical` (revoked publisher) artifact is refused;
5. installing a `drifted` artifact without `--force` is refused.

**Provenance**
6. the record contains every field above, and `root_sequence` is the sequence that
   authorized *that* install, not the current index;
7. a corrupted or truncated record is `unverifiable` (exit 2), never a reset;
8. recomputation from disk equals the record after a clean install (byte-level).

**Drift**
9. modifying one byte → `modified` + exit 1, file untouched;
10. deleting one file → `missing` + exit 1;
11. adding an unexpected file inside the owned root → `unexpected` + exit 1;
12. `market verify --installed` never writes to the installed tree (snapshot before/after).

**Remove**
13. files outside the record are never deleted (sentinel files in the same directory);
14. a user-modified listed file blocks removal (exit 1) and nothing is deleted;
15. a clean removal leaves no provenance and no empty owned directory;
16. remove of an artifact whose root can no longer be verified still works (removal
    must not require the catalog), with the provenance record as the sole authority.

**Revocation**
17. revoking the publisher flips `valid-now` → `historical` on the next verify, without
    deleting the artifact;
18. re-installing after revocation is refused; removing it is allowed;
19. `drifted` outranks `historical` in the reported state.

**Scope**
20. the stage 2 code contains no network call and no second installer (asserted, as in
    stage 1);
21. `market install` never runs a bind: an adapter install produces a descriptor only,
    and `usb agent bind` remains a separate, explicit act (Gate A).

## Decisions requested

1. **Revocation after install** — `historical` reported + updates blocked + removal
   allowed (recommended), or refuse everything until the user removes it?
2. **Provenance scope** — project-scoped next to the installed artifact, or
   user-scoped (`~/.usb-market/installed.json`)? Project scope matches the agent
   binding and keeps CI bundles self-contained; user scope is easier for global installs.
3. **Adapter install semantics** — install only the descriptor and leave binding
   explicit (recommended, keeps Gate A honest), or run `usb agent bind --dry-run` and
   print the plan?
4. **Exit code table** — confirm `0` clean / `1` drift-or-historical / `2`
   refusal-or-unverifiable, matching agents and plugins.

## Non-goals

- network fetching, catalog UI, payments, ratings;
- a second installer, a second scanner, or writing an agent config directly;
- auto-repair, auto-remove, or any automatic action on revocation;
- GUARDIAN: remediation stays behind its own approval/policy/recovery layer;
- lifting Gate A: install is not enable, and never a bind.
