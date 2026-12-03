#!/usr/bin/env python3
"""usb integrity engine — verify / lock / diff for installed USB skills.

The Trust Layer's integrity pillar. `usb secscan` answers "does this skill
do what it declares"; this engine answers "is what is on disk still what
was installed". It verifies file integrity, NOT content safety — a
perfectly intact skill can still be malicious, so secscan stays separate.

Subcommands
-----------
    verify [slug] [--all] [--json] [--target T] [--pack-dir D]
        Re-hash installed files against the install-time SHA-256 manifest
        (usb-manifest.json, written by the installer) and report modified,
        missing and unexpected files. Checks the portable pack plus every
        runtime target copy the installer would have written (claude,
        leosis, hermes, cursor, adapter dirs), honoring the same *_DIR env
        overrides as the installer.

    lock [--file F] [--target T] [--pack-dir D]
        Pin the installed skill set into usb.lock.json (pack version,
        target, per-skill SHA-256). With a manifest the pinned hashes are
        the install-time ones; without one the current files are hashed
        (trust-on-first-use) so older installs can still be pinned.

    lock-check --staging D [--file F] [--json]
        Compare a staged pack directory against a lock file. Used by
        `usb install --locked` to refuse drifted catalog content before
        anything is written to the real install locations.

    lock-show [--file F]
        Print a validated lock file as JSON (for scripts).

    diff OLD NEW [--json] [--patch]
        Compare two skill versions (files, or directories containing
        SKILL.md / a single .md): frontmatter fields, declared tools,
        observed/declared capability categories and the secscan verdict.
        Capability analysis is reused from usb-secscan.py so both tools
        always agree on what a capability is.

Exit codes (every subcommand)
-----------------------------
    0   clean / identical / success
    1   drift or differences found
    2   operational error (bad arguments, nothing installed, unreadable)

Determinism: verify/diff reports contain no timestamps and are fully
ordered; lock files record locked_at because they are a record, not a
report. stdout is UTF-8 pinned; colors only on a TTY with NO_COLOR unset.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"
TOOL = "usb-integrity"
MANIFEST_NAME = "usb-manifest.json"
LOCK_NAME = "usb.lock.json"
DEFAULT_BASE_URL = "https://usbplus.peepsicklabs.com"
SLUG_RE = re.compile(r"^[a-z0-9-]{1,64}$")
PATCH_MAX_LINES = 200

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

ADAPTER_JSON_TARGETS = ("openai", "anthropic", "openrouter", "groq",
                        "mistral", "langchain", "mcp")
ADAPTER_MD_TARGETS = ("ollama", "lm-studio", "vllm")

if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
    RED, GRN, YEL, RST = "\033[0;31m", "\033[0;32m", "\033[0;33m", "\033[0m"
else:
    RED = GRN = YEL = RST = ""


def err(msg):
    print(f"{RED}error:{RST} {msg}", file=sys.stderr)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def short_hash(h):
    return (h[:19] + "…") if h and len(h) > 19 else (h or "-")


def read_json(path: Path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f), None
    except OSError as e:
        return None, f"cannot read {path}: {e}"
    except json.JSONDecodeError as e:
        return None, f"invalid JSON in {path}: {e}"


def env_dir(name, default: Path) -> Path:
    raw = os.environ.get(name)
    return Path(raw if raw else str(default)).expanduser()


def ai_root() -> Path:
    return env_dir("AI_SKILL_HOME", Path.home() / ".ai-skills")


def discover_packs(require_manifest):
    root = ai_root()
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.iterdir()):
        if not p.is_dir():
            continue
        if require_manifest:
            if (p / MANIFEST_NAME).is_file():
                out.append(p)
        elif (p / MANIFEST_NAME).is_file() or (p / "skills").is_dir():
            out.append(p)
    return out


def pick_pack(args, require_manifest):
    if getattr(args, "pack_dir", None):
        p = Path(args.pack_dir).expanduser()
        if not p.is_dir():
            err(f"pack dir does not exist: {p}")
            return None, EXIT_ERROR
        if require_manifest and not (p / MANIFEST_NAME).is_file():
            err(f"no {MANIFEST_NAME} in {p} — reinstall with usb install to create one")
            return None, EXIT_ERROR
        return p, EXIT_OK
    packs = discover_packs(require_manifest)
    if not packs:
        err("nothing installed: no USB pack found under "
            f"{ai_root()} — run usb install first")
        return None, EXIT_ERROR
    if len(packs) > 1:
        err("multiple packs installed: " + ", ".join(p.name for p in packs))
        err("pass --pack-dir <dir> to choose one")
        return None, EXIT_ERROR
    return packs[0], EXIT_OK


def load_manifest(pack_dir: Path):
    data, e = read_json(pack_dir / MANIFEST_NAME)
    if e:
        return None, e
    if not isinstance(data, dict) or data.get("schema") != 1 \
            or not isinstance(data.get("files"), dict) \
            or not isinstance(data.get("pack"), str) \
            or not isinstance(data.get("version"), str):
        return None, f"unsupported {MANIFEST_NAME} schema in {pack_dir}"
    for rel, h in data["files"].items():
        if not isinstance(h, str) or not h.startswith("sha256:"):
            return None, f"bad hash for {rel} in {MANIFEST_NAME}"
    return data, None


def skill_entries(manifest):
    """-> sorted [(slug, rel, hash)] for the manifest's skill files."""
    out = []
    for rel, h in manifest["files"].items():
        if rel.startswith("skills/") and rel.endswith(".md"):
            slug = rel[len("skills/"):-len(".md")]
            if SLUG_RE.match(slug):
                out.append((slug, rel, h))
    return sorted(out)


def target_layouts(manifest):
    """Mirror renderInstallScript()'s per-target copies, env overrides
    included. -> [(target, dest, [(path, expected_hash, slug_or_None, rel)])].
    Claude lists BOTH live layouts per skill (small <slug>/SKILL.md dirs and
    the catalog usb/skills/ router); verify checks whichever exists, exactly
    like uninstall. Pack-level hashes are fallbacks: the target ledger
    (usb-targets.txt) carries the per-run hashes when present."""
    home = Path.home()
    root = ai_root()
    pack = manifest["pack"]
    files = manifest["files"]
    skills = skill_entries(manifest)
    layouts = []

    dest = env_dir("LEOSIS_SKILLS_DIR", home / ".leosis" / "skills" / pack)
    entries = [(dest / f"{s}.md", h, s, f"{s}.md") for s, _, h in skills]
    entries += [
        (dest / "skillpack.json", files["skillpack.json"], None, "skillpack.json"),
        (dest / "adapter.bridge.json", files["adapter.bridge.json"], None, "adapter.bridge.json"),
        (dest / f"{pack}.mdc", files["cursor-rule.mdc"], None, f"{pack}.mdc"),
    ]
    layouts.append(("leosis", dest, entries))

    dest = env_dir("CLAUDE_SKILLS_DIR", home / ".claude" / "skills")
    entries = []
    for s, _, h in skills:
        entries.append((dest / s / "SKILL.md", h, s, f"{s}/SKILL.md"))
        entries.append((dest / "usb" / "skills" / f"{s}.md", h, s, f"usb/skills/{s}.md"))
    entries += [
        (dest / "usb" / "skillpack.json", files["skillpack.json"], None, "usb/skillpack.json"),
        (dest / "usb" / "SKILL.md", "", None, "usb/SKILL.md"),
    ]
    layouts.append(("claude", dest, entries))

    dest = env_dir("HERMES_SKILLS_DIR", home / ".hermes" / "skills" / pack)
    entries = [(dest / f"{s}.md", h, s, f"{s}.md") for s, _, h in skills]
    entries += [
        (dest / "hermes.skillpack.json", files["skillpack.json"], None, "hermes.skillpack.json"),
        (dest / "adapter.bridge.json", files["adapter.bridge.json"], None, "adapter.bridge.json"),
    ]
    layouts.append(("hermes", dest, entries))

    # Cursor rules are per-project: only the env override or the current
    # working directory's copy is visible from here.
    dest = env_dir("CURSOR_RULES_DIR", Path.cwd() / ".cursor" / "rules")
    layouts.append(("cursor", dest, [
        (dest / f"{pack}.mdc", files["cursor-rule.mdc"], None, f"{pack}.mdc")]))

    for t in ADAPTER_JSON_TARGETS:
        dest = root / "adapters" / t
        layouts.append((t, dest, [
            (dest / f"{pack}.json", files["adapter.bridge.json"], None, f"{pack}.json"),
            (dest / "skillpack.json", files["skillpack.json"], None, "skillpack.json"),
        ]))
    for t in ADAPTER_MD_TARGETS:
        dest = root / "adapters" / t
        entries = [(dest / f"{s}.md", h, s, f"{s}.md") for s, _, h in skills]
        entries += [
            (dest / f"{pack}.json", files["adapter.bridge.json"], None, f"{pack}.json"),
            (dest / "skillpack.json", files["skillpack.json"], None, "skillpack.json"),
        ]
        layouts.append((t, dest, entries))
    return layouts


def read_ledger(pack_dir: Path):
    """usb-targets.txt: append-only lines 'target:slug' (skill presence) and
    'target:file:rel:sha256:hex' (per-run pack-level hashes). Last line per
    key wins. -> (presence, file_hashes) or None when absent."""
    path = pack_dir / "usb-targets.txt"
    if not path.is_file():
        return None
    presence = {}
    file_hashes = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split(":")
        if len(parts) == 2 and SLUG_RE.match(parts[1]):
            presence.setdefault(parts[0], set()).add(parts[1])
        elif len(parts) >= 4 and parts[1] == "file":
            file_hashes[(parts[0], parts[2])] = ":".join(parts[3:])
    return presence, file_hashes


def unexpected_files(directory: Path, expected):
    """Files under a pack-owned directory that the installer never wrote."""
    if not directory.is_dir():
        return []
    expected = {Path(p).resolve() for p in expected}
    out = []
    for f in sorted(directory.rglob("*")):
        if f.is_file() and f.resolve() not in expected:
            out.append(f)
    return out


def check_file(path: Path, expected, slug, issues, target=None):
    def issue(kind, actual):
        i = {"kind": kind, "path": str(path), "expected": expected,
             "actual": actual, "slug": slug}
        if target is not None:
            i["target"] = target
        issues.append(i)

    if not path.exists():
        issue("missing", None)
        return
    try:
        actual = sha256_file(path)
    except OSError:
        issue("unreadable", None)
        return
    if actual != expected:
        issue("modified", actual)


# --- verify -----------------------------------------------------------------

def cmd_verify(args):
    if getattr(args, "hook", False):
        return run_hook_verify(args)
    if args.slug and not SLUG_RE.match(args.slug):
        err(f"invalid slug: '{args.slug}' (only lowercase letters, digits and dashes)")
        return EXIT_ERROR
    packs = discover_packs(require_manifest=True)
    if args.pack_dir:
        p = Path(args.pack_dir).expanduser()
        packs = [p] if (p / MANIFEST_NAME).is_file() else []
        if not packs:
            err(f"no {MANIFEST_NAME} in {p} — reinstall with usb install to create one")
            return EXIT_ERROR
    if not packs:
        err(f"no integrity manifest found under {ai_root()}")
        err("reinstall with usb install to create one, or pin the current")
        err("state with usb lock (trust-on-first-use)")
        return EXIT_ERROR

    all_packs = []
    for pack_dir in packs:
        manifest, e = load_manifest(pack_dir)
        if e:
            err(e)
            return EXIT_ERROR
        skills = skill_entries(manifest)
        if args.slug:
            skills = [s for s in skills if s[0] == args.slug]
            if not skills:
                err(f"'{args.slug}' is not in the manifest of {pack_dir.name}")
                return EXIT_ERROR
        issues = []

        for rel, h in sorted(manifest["files"].items()):
            slug = None
            if rel.startswith("skills/") and rel.endswith(".md"):
                slug = rel[len("skills/"):-len(".md")]
                if args.slug and slug != args.slug:
                    continue
            check_file(pack_dir / rel, h, slug, issues)

        # Unexpected files: the pack dir and pack-owned target dirs only.
        # Shared dirs (~/.claude/skills root, adapter dirs) hold other
        # people's files and are never walked for extras.
        if not args.slug:
            allowed_top = {"skills", "installed.json", MANIFEST_NAME,
                           "usb-targets.txt"}
            allowed_top |= {rel.split("/")[0] for rel in manifest["files"]}
            for entry in sorted(pack_dir.iterdir()):
                if entry.name not in allowed_top:
                    issues.append({"kind": "unexpected", "path": str(entry),
                                   "expected": None, "actual": None,
                                   "slug": None})
            known = {rel for _, rel, _ in skill_entries(manifest)}
            skills_dir = pack_dir / "skills"
            if skills_dir.is_dir():
                for f in sorted(skills_dir.rglob("*")):
                    if f.is_file() and f.relative_to(pack_dir).as_posix() not in known:
                        slug = f.stem if SLUG_RE.match(f.stem) else None
                        issues.append({"kind": "unexpected", "path": str(f),
                                       "expected": None, "actual": None,
                                       "slug": slug})

        ledger = read_ledger(pack_dir)
        for target, dest, entries in target_layouts(manifest):
            if args.target and target != args.target:
                continue
            if ledger is not None:
                presence, fhashes = ledger
                if target not in presence \
                        and not any(t == target for t, _ in fhashes):
                    continue
                slugs_here = presence.get(target, set())
            else:
                if not any(p.exists() for p, _, _, _ in entries):
                    continue
                slugs_here = {s for _, _, s, _ in entries if s is not None}
                fhashes = {}
            skill_paths = {}
            for p, h, slug, rel in entries:
                if slug is None:
                    if args.slug:
                        continue
                    if ledger is not None:
                        if (target, rel) not in fhashes:
                            continue
                        h = fhashes[(target, rel)]
                    if not h:
                        continue
                    check_file(p, h, None, issues, target)
                else:
                    if slug not in slugs_here:
                        continue
                    if args.slug and slug != args.slug:
                        continue
                    skill_paths.setdefault(slug, []).append((p, h))
            for slug, cand in sorted(skill_paths.items()):
                existing = [(p, h) for p, h in cand if p.exists()]
                if existing:
                    for p, h in existing:
                        check_file(p, h, slug, issues, target)
                else:
                    check_file(cand[0][0], cand[0][1], slug, issues, target)
            if args.slug:
                continue
            if target in ("leosis", "hermes"):
                for f in unexpected_files(dest, [p for p, _, _, _ in entries]):
                    issues.append({"kind": "unexpected", "path": str(f),
                                   "expected": None, "actual": None,
                                   "slug": f.stem if SLUG_RE.match(f.stem) else None})
            elif target == "claude":
                for s, _, _ in skill_entries(manifest):
                    d = dest / s
                    if d.is_dir():
                        for f in unexpected_files(d, [d / "SKILL.md"]):
                            issues.append({"kind": "unexpected", "path": str(f),
                                           "expected": None, "actual": None,
                                           "slug": s})
                usb_dir = dest / "usb"
                for f in unexpected_files(usb_dir, [p for p, _, _, _ in entries]):
                    issues.append({"kind": "unexpected", "path": str(f),
                                   "expected": None, "actual": None,
                                   "slug": f.stem if SLUG_RE.match(f.stem) else None})

        by_slug = {s: {"slug": s, "status": "OK", "issues": []}
                   for s, _, _ in skills}
        pack_issues = []
        for iss in issues:
            slug = iss["slug"]
            if slug is not None and slug in by_slug:
                by_slug[slug]["issues"].append(iss)
            elif slug is not None:
                by_slug[slug] = {"slug": slug, "status": "WARN", "issues": [iss]}
            else:
                pack_issues.append(iss)
        for entry in by_slug.values():
            kinds = {i["kind"] for i in entry["issues"]}
            if kinds & {"missing", "unreadable"}:
                entry["status"] = "ERROR"
            elif kinds:
                entry["status"] = "WARN"

        all_packs.append({
            "pack": manifest["pack"],
            "version": manifest["version"],
            "dir": str(pack_dir),
            "skills": [by_slug[s] for s in sorted(by_slug)],
            "pack_issues": pack_issues,
        })

    summary = summarize(all_packs)
    if args.json:
        print(json.dumps({"tool": TOOL, "version": VERSION,
                          "packs": all_packs, "summary": summary},
                         sort_keys=True, indent=2))
    else:
        human_verify(all_packs, summary)
    return EXIT_DRIFT if summary["drift"] else EXIT_OK


def summarize(all_packs):
    checked = clean = modified = missing = unexpected = 0
    pack_issue_count = 0
    for p in all_packs:
        for s in p["skills"]:
            checked += 1
            kinds = {i["kind"] for i in s["issues"]}
            if not kinds:
                clean += 1
            if "modified" in kinds:
                modified += 1
            if kinds & {"missing", "unreadable"}:
                missing += 1
            unexpected += sum(1 for i in s["issues"] if i["kind"] == "unexpected")
        pack_issue_count += len(p["pack_issues"])
        unexpected += sum(1 for i in p["pack_issues"] if i["kind"] == "unexpected")
    return {
        "skills_checked": checked,
        "clean": clean,
        "modified": modified,
        "missing": missing,
        "unexpected": unexpected,
        "pack_issues": pack_issue_count,
        "drift": bool(modified or missing or unexpected or pack_issue_count),
    }


def print_issue(iss):
    kind = iss["kind"]
    if kind == "modified":
        print(f"         Modified: {iss['path']}")
        print(f"           expected: {short_hash(iss['expected'])}")
        print(f"           actual:   {short_hash(iss['actual'])}")
    elif kind in ("missing", "unreadable"):
        label = "Missing" if kind == "missing" else "Unreadable"
        print(f"         {label}: {iss['path']}")
    else:
        print(f"         Unexpected: {iss['path']}")


def human_verify(all_packs, summary):
    print("USB Integrity Verification")
    for p in all_packs:
        print()
        print(f"pack: {p['pack']} v{p['version']}")
        print(f"dir:  {p['dir']}")
        print()
        for s in p["skills"]:
            label = f"[{s['status']}]".ljust(8)
            if RST:
                color = {"OK": GRN, "WARN": YEL, "ERROR": RED}[s["status"]]
                label = label.replace(f"[{s['status']}]",
                                      f"{color}[{s['status']}]{RST}")
            print(f"{label} {s['slug']}")
            for iss in s["issues"]:
                print_issue(iss)
        if p["pack_issues"]:
            label = "[PACK]".ljust(8)
            if RST:
                label = label.replace("[PACK]", f"{YEL}[PACK]{RST}")
            print(f"{label} pack-level files")
            for iss in p["pack_issues"]:
                print_issue(iss)
    print()
    print("Summary:")
    print(f"  Skills checked: {summary['skills_checked']}")
    print(f"  Clean:          {summary['clean']}")
    print(f"  Modified:       {summary['modified']}")
    print(f"  Missing:        {summary['missing']}")
    print(f"  Unexpected:     {summary['unexpected']}")
    if summary["pack_issues"]:
        print(f"  Pack issues:    {summary['pack_issues']}")


# --- lock -------------------------------------------------------------------

def installed_meta(pack_dir):
    data, _ = read_json(pack_dir / "installed.json")
    return data if isinstance(data, dict) else {}


def cmd_lock(args):
    pack_dir, rc = pick_pack(args, require_manifest=False)
    if rc:
        return rc
    manifest, _ = load_manifest(pack_dir)
    if manifest:
        skills = {s: h for s, _, h in skill_entries(manifest)}
        version = manifest["version"]
        source = "install-time manifest"
    else:
        skills = {}
        skills_dir = pack_dir / "skills"
        if skills_dir.is_dir():
            for f in sorted(skills_dir.glob("*.md")):
                if SLUG_RE.match(f.stem):
                    try:
                        skills[f.stem] = sha256_file(f)
                    except OSError:
                        err(f"cannot read {f}")
                        return EXIT_ERROR
        version = installed_meta(pack_dir).get("version", "unknown")
        source = "current files (trust-on-first-use, no manifest)"
    if not skills:
        err(f"no skills found in {pack_dir}")
        return EXIT_ERROR
    meta = installed_meta(pack_dir)
    target = args.target or meta.get("target") or "generic"
    lock = {
        "schema": 1,
        "pack": manifest["pack"] if manifest else pack_dir.name,
        "version": version,
        "target": target,
        "base_url": os.environ.get("USB_BASE_URL", DEFAULT_BASE_URL),
        "locked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "skills": skills,
    }
    out = Path(args.file).expanduser()
    try:
        out.write_text(json.dumps(lock, sort_keys=True, indent=2) + "\n",
                       encoding="utf-8")
    except OSError as e:
        err(f"cannot write {out}: {e}")
        return EXIT_ERROR
    print(f"{GRN}ok:{RST} locked {len(skills)} skill(s) from {source}")
    print(f"  pack:    {lock['pack']} v{version}")
    print(f"  target:  {target}")
    print(f"  file:    {out}")
    print("  install reproducibly with: usb install --locked")
    return EXIT_OK


def load_lock(path: Path):
    data, e = read_json(path)
    if e:
        return None, e
    if not isinstance(data, dict) or data.get("schema") != 1 \
            or not isinstance(data.get("skills"), dict) \
            or not isinstance(data.get("pack"), str) \
            or not isinstance(data.get("target"), str):
        return None, f"unsupported lock schema in {path}"
    for slug, h in data["skills"].items():
        if not SLUG_RE.match(slug) or not isinstance(h, str) \
                or not h.startswith("sha256:"):
            return None, f"bad lock entry for '{slug}' in {path}"
    return data, None


def cmd_lock_show(args):
    lock, e = load_lock(Path(args.file).expanduser())
    if e:
        err(e)
        return EXIT_ERROR
    print(json.dumps({
        "pack": lock["pack"],
        "version": lock.get("version", "unknown"),
        "target": lock["target"],
        "base_url": lock.get("base_url", DEFAULT_BASE_URL),
        "count": len(lock["skills"]),
        "slugs": sorted(lock["skills"]),
    }, sort_keys=True, indent=2))
    return EXIT_OK


def cmd_lock_check(args):
    lock, e = load_lock(Path(args.file).expanduser())
    if e:
        err(e)
        return EXIT_ERROR
    staging = Path(args.staging).expanduser()
    if not (staging / "skills").is_dir():
        err(f"staging dir has no skills/ directory: {staging}")
        return EXIT_ERROR
    drift = []
    for slug, h in sorted(lock["skills"].items()):
        p = staging / "skills" / f"{slug}.md"
        if not p.exists():
            drift.append({"slug": slug, "kind": "missing", "path": str(p),
                          "expected": h, "actual": None})
            continue
        try:
            actual = sha256_file(p)
        except OSError:
            drift.append({"slug": slug, "kind": "unreadable", "path": str(p),
                          "expected": h, "actual": None})
            continue
        if actual != h:
            drift.append({"slug": slug, "kind": "modified", "path": str(p),
                          "expected": h, "actual": actual})
    staging_slugs = sorted(f.stem for f in (staging / "skills").glob("*.md")
                           if SLUG_RE.match(f.stem))
    full_match = set(lock["skills"]) == set(staging_slugs)
    result = {
        "drift": drift,
        "locked_count": len(lock["skills"]),
        "staging_count": len(staging_slugs),
        "full_match": full_match,
    }
    if args.json:
        print(json.dumps(result, sort_keys=True, indent=2))
    elif drift:
        print(f"{RED}lock drift:{RST} catalog content no longer matches {args.file}")
        for d in drift:
            print(f"  [{d['kind']}] {d['slug']}")
            if d["kind"] == "modified":
                print(f"    expected: {short_hash(d['expected'])}")
                print(f"    actual:   {short_hash(d['actual'])}")
        print("review changes with: usb diff <slug>   re-pin with: usb lock")
    else:
        print(f"{GRN}ok:{RST} staging matches the lock "
              f"({len(lock['skills'])} skill(s))")
    return EXIT_DRIFT if drift else EXIT_OK


# --- diff -------------------------------------------------------------------

def load_secscan():
    path = Path(__file__).resolve().parent / "usb-secscan.py"
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("usb_secscan", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def resolve_skill_path(raw):
    p = Path(raw).expanduser()
    if p.is_dir():
        cand = p / "SKILL.md"
        if cand.is_file():
            return cand
        mds = sorted(p.glob("*.md"))
        if len(mds) == 1:
            return mds[0]
        raise ValueError(f"{p}: directory needs a SKILL.md or exactly one .md")
    if p.is_file():
        return p
    raise ValueError(f"path does not exist: {p}")


def analyze_version(secscan, path: Path):
    unit = secscan.build_unit("local", str(path.parent), path.name, path)
    if unit is None or unit == "binary":
        raise ValueError(f"cannot analyze (unreadable or binary): {path}")
    structural, _ = secscan.analyze_structure(unit, {})
    art = secscan.build_adapter_result(unit)
    observed_counts = {}
    for e in art["observed_capabilities"]:
        observed_counts[e["category"]] = observed_counts.get(e["category"], 0) + 1
    declared = sorted(art["declared"]["categories"])
    art["undeclared_categories"] = sorted(set(observed_counts) - set(declared))
    contract = secscan.p101_findings(art)
    contract.extend(secscan.p102_finding(art))
    verdict = secscan.compute_verdict(structural, contract)
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "verdict": verdict,
        "frontmatter": {k: v["value"] for k, v in sorted(unit.fm["meta"].items())},
        "tools": sorted(t["name"] for t in art["declared"]["tools"]),
        "observed": dict(sorted(observed_counts.items())),
        "declared": declared,
    }


def diff_versions(old, new):
    fm_changes = []
    for key in sorted(set(old["frontmatter"]) | set(new["frontmatter"])):
        a = old["frontmatter"].get(key)
        b = new["frontmatter"].get(key)
        if a != b:
            fm_changes.append({"field": key, "old": a, "new": b})
    old_obs, new_obs = set(old["observed"]), set(new["observed"])
    old_dec, new_dec = set(old["declared"]), set(new["declared"])
    old_tools, new_tools = set(old["tools"]), set(new["tools"])
    return {
        "identical": old["sha256"] == new["sha256"],
        "verdict_changed": old["verdict"] != new["verdict"],
        "frontmatter_changes": fm_changes,
        "capabilities": {
            "observed_added": sorted(new_obs - old_obs),
            "observed_removed": sorted(old_obs - new_obs),
            "declared_added": sorted(new_dec - old_dec),
            "declared_removed": sorted(old_dec - new_dec),
            "tools_added": sorted(new_tools - old_tools),
            "tools_removed": sorted(old_tools - new_tools),
        },
    }


def cmd_diff(args):
    try:
        old_path = resolve_skill_path(args.old)
        new_path = resolve_skill_path(args.new)
    except ValueError as e:
        err(str(e))
        return EXIT_ERROR
    secscan = load_secscan()
    if secscan is None:
        err("usb-secscan.py must sit next to usb-integrity.py for capability analysis")
        return EXIT_ERROR
    try:
        old = analyze_version(secscan, old_path)
        new = analyze_version(secscan, new_path)
    except ValueError as e:
        err(str(e))
        return EXIT_ERROR
    result = diff_versions(old, new)
    patch = None
    if args.patch:
        old_lines = old_path.read_text(encoding="utf-8", errors="replace").splitlines()
        new_lines = new_path.read_text(encoding="utf-8", errors="replace").splitlines()
        patch = list(difflib.unified_diff(
            old_lines, new_lines, fromfile=str(old_path), tofile=str(new_path),
            lineterm=""))[:PATCH_MAX_LINES]
    if args.json:
        payload = {"tool": TOOL, "version": VERSION, "old": old, "new": new,
                   **result}
        if patch is not None:
            payload["patch"] = patch
        print(json.dumps(payload, sort_keys=True, indent=2))
    else:
        human_diff(old, new, result, patch)
    return EXIT_OK if result["identical"] else EXIT_DRIFT


def human_diff(old, new, result, patch):
    print("USB Skill Diff")
    print(f"old: {old['path']}")
    print(f"     {short_hash(old['sha256'])}  verdict: {old['verdict']}")
    print(f"new: {new['path']}")
    print(f"     {short_hash(new['sha256'])}  verdict: {new['verdict']}")
    print()
    if result["identical"]:
        print(f"{GRN}identical{RST} — no changes")
        return
    if result["verdict_changed"]:
        print(f"{YEL}verdict:{RST} {old['verdict']} -> {new['verdict']}")
    if result["frontmatter_changes"]:
        print("Frontmatter changes:")
        for c in result["frontmatter_changes"]:
            if c["old"] is None:
                print(f"  + {c['field']}: {c['new']}")
            elif c["new"] is None:
                print(f"  - {c['field']}: {c['old']}")
            else:
                print(f"  ~ {c['field']}: {c['old']} -> {c['new']}")
    caps = result["capabilities"]
    if any(caps.values()):
        print("Capability changes:")
        for cat in caps["observed_added"]:
            print(f"  {RED}+ observed: {cat}{RST} "
                  f"({new['observed'][cat]} evidence line(s))")
        for cat in caps["observed_removed"]:
            print(f"  {GRN}- observed: {cat}{RST}")
        for cat in caps["declared_added"]:
            print(f"  + declared: {cat}")
        for cat in caps["declared_removed"]:
            print(f"  - declared: {cat}")
        if caps["tools_added"]:
            print(f"  {RED}+ tools: {', '.join(caps['tools_added'])}{RST}")
        if caps["tools_removed"]:
            print(f"  {GRN}- tools: {', '.join(caps['tools_removed'])}{RST}")
    if not result["verdict_changed"] and not result["frontmatter_changes"] \
            and not any(caps.values()):
        print("content changed (hashes differ) but no capability or")
        print("frontmatter changes detected")
    if patch:
        print()
        print("Patch:")
        for line in patch:
            print(f"  {line}")


# --- entry point -------------------------------------------------------------

# --- hook (SessionStart) ----------------------------------------------------
def run_hook_verify(args):
    """Silent unless something drifted. Always exits 0: a hook must never
    break or delay a session. Output is the JSON a Claude Code hook may print;
    systemMessage is shown to the user."""
    import contextlib
    import io
    try:
        ns = argparse.Namespace(slug=None, all=True, json=True, target=None,
                                pack_dir=None, hook=False)
        buf, ebuf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(ebuf):
            rc = cmd_verify(ns)
        if rc != EXIT_DRIFT:
            return EXIT_OK
        summary = json.loads(buf.getvalue())["summary"]
        bad = []
        for key, label in (("modified", "modified"), ("missing", "missing"),
                           ("unexpected", "unexpected"),
                           ("pack_issues", "pack issue(s)")):
            if summary.get(key):
                bad.append(f"{summary[key]} {label}")
        msg = ("usb: installed skills differ from the install manifest ("
               + ", ".join(bad) + ") - run `usb verify`, restore with "
               "`usb repair`")
        print(json.dumps({"systemMessage": msg}))
    except Exception:
        pass
    return EXIT_OK


HOOK_MARK = "verify --hook"


def settings_path(args):
    if args.settings:
        return Path(args.settings).expanduser()
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    root = Path(base).expanduser() if base else Path.home() / ".claude"
    return root / "settings.json"


def load_settings(path: Path):
    if not path.exists():
        return {}, None
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text) if text.strip() else {}
    except (OSError, ValueError) as e:
        return None, f"cannot parse {path}: {e}"
    if not isinstance(data, dict):
        return None, f"{path} is not a JSON object"
    return data, None


def hook_entries(settings):
    hooks = settings.get("hooks")
    groups = hooks.get("SessionStart", []) if isinstance(hooks, dict) else []
    found = []
    for gi, g in enumerate(groups if isinstance(groups, list) else []):
        inner = g.get("hooks", []) if isinstance(g, dict) else []
        for hi, h in enumerate(inner if isinstance(inner, list) else []):
            if isinstance(h, dict) and HOOK_MARK in str(h.get("command", "")):
                found.append((gi, hi))
    return found


def write_settings(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_name(path.name + ".usb-bak")
        if not backup.exists():
            backup.write_bytes(path.read_bytes())
    tmp = path.with_name(path.name + ".usb-tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    os.replace(tmp, path)


def cmd_hook(args):
    path = settings_path(args)
    settings, e = load_settings(path)
    if e:
        err(e)
        return EXIT_ERROR
    found = hook_entries(settings)
    if args.action == "status":
        if found:
            gi, hi = found[0]
            cmd = settings["hooks"]["SessionStart"][gi]["hooks"][hi]["command"]
            print(f"installed: SessionStart hook in {path}\n  {cmd}")
            return EXIT_OK
        print(f"not installed ({path})")
        return EXIT_DRIFT
    if args.action == "install":
        if not args.command:
            err("hook install needs --command")
            return EXIT_ERROR
        if HOOK_MARK not in args.command:
            err(f"hook command must contain '{HOOK_MARK}'")
            return EXIT_ERROR
        if found:
            print(f"already installed in {path} - nothing changed")
            return EXIT_OK
        hooks = settings.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            err(f"{path}: 'hooks' is not an object")
            return EXIT_ERROR
        groups = hooks.setdefault("SessionStart", [])
        if not isinstance(groups, list):
            err(f"{path}: hooks.SessionStart is not a list")
            return EXIT_ERROR
        groups.append({"matcher": "startup|resume", "hooks": [
            {"type": "command", "command": args.command, "timeout": 20}]})
        write_settings(path, settings)
        print(f"installed SessionStart hook in {path}")
        print("  runs `usb verify --hook` when a Claude Code session starts; "
              "silent unless installed skills drifted")
        return EXIT_OK
    if not found:
        print(f"not installed ({path}) - nothing to remove")
        return EXIT_OK
    groups = settings["hooks"]["SessionStart"]
    for gi, hi in sorted(found, reverse=True):
        del groups[gi]["hooks"][hi]
    settings["hooks"]["SessionStart"] = [g for g in groups if g.get("hooks")]
    if not settings["hooks"]["SessionStart"]:
        del settings["hooks"]["SessionStart"]
    if not settings["hooks"]:
        del settings["hooks"]
    write_settings(path, settings)
    print(f"removed the usb SessionStart hook from {path}")
    return EXIT_OK


# --- repair -----------------------------------------------------------------
def collect_verify(slug=None):
    import contextlib
    import io
    ns = argparse.Namespace(slug=slug, all=True, json=True, target=None,
                            pack_dir=None, hook=False)
    buf, ebuf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(ebuf):
        rc = cmd_verify(ns)
    if rc == EXIT_ERROR:
        return None, ebuf.getvalue().strip() or "verify failed"
    return json.loads(buf.getvalue()), None


def repair_plan(slug_filter=None):
    """Which drifted skill files can be restored byte-for-byte?
    -> (plan, error). Only slug-level modified/missing files qualify; pack
    files, router files and unexpected files are reported, never touched."""
    report, e = collect_verify(slug_filter)
    if e:
        return None, e
    plan = {"packs": []}
    for pack in report["packs"]:
        manifest, e = load_manifest(Path(pack["dir"]))
        if e:
            return None, e
        expected = {s: h for s, _, h in skill_entries(manifest)}
        repairs, manual = [], []
        for sk in pack["skills"]:
            files = []
            for iss in sk["issues"]:
                if iss["kind"] in ("modified", "missing", "unreadable") \
                        and iss["expected"] == expected.get(sk["slug"]):
                    files.append({"path": iss["path"], "kind": iss["kind"]})
                else:
                    manual.append(iss)
            if files:
                repairs.append({"slug": sk["slug"],
                                "expected": expected[sk["slug"]],
                                "files": files})
        manual.extend(pack["pack_issues"])
        plan["packs"].append({"pack": pack["pack"], "dir": pack["dir"],
                              "repairs": repairs, "manual": manual})
    return plan, None


def cmd_repair(args):
    if args.slug and not SLUG_RE.match(args.slug):
        err(f"invalid slug: '{args.slug}'")
        return EXIT_ERROR
    plan, e = repair_plan(args.slug)
    if e:
        err(e)
        return EXIT_ERROR
    if not args.staging:
        print(json.dumps(plan, sort_keys=True, indent=2))
        return EXIT_OK
    staging = Path(args.staging)
    repaired, refused = [], []
    for pack in plan["packs"]:
        for r in pack["repairs"]:
            staged = staging / "skills" / f"{r['slug']}.md"
            if not staged.is_file():
                refused.append({"slug": r["slug"],
                                "reason": "not served by the catalog any more"})
                continue
            if sha256_file(staged) != r["expected"]:
                refused.append({"slug": r["slug"],
                                "reason": "catalog content changed since install"})
                continue
            data = staged.read_bytes()
            for f in r["files"]:
                if not args.dry_run:
                    dest = Path(f["path"])
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    tmp = dest.with_name(dest.name + ".usb-tmp")
                    tmp.write_bytes(data)
                    os.replace(tmp, dest)
                repaired.append({"slug": r["slug"], "path": f["path"],
                                 "kind": f["kind"]})
    manual = sum(len(p["manual"]) for p in plan["packs"])
    out = {"dry_run": bool(args.dry_run), "repaired": repaired,
           "refused": refused, "manual": manual}
    verb = "would restore" if args.dry_run else "restored"
    if args.json:
        print(json.dumps(out, sort_keys=True, indent=2))
    else:
        for x in repaired:
            print(f"  [{x['kind']}] {verb}: {x['path']}")
        for x in refused:
            print(f"  [refused] {x['slug']}: {x['reason']} - "
                  f"review with `usb diff {x['slug']}`, update with "
                  f"`usb install {x['slug']}`")
        if manual:
            print(f"  {manual} issue(s) need a manual fix (pack/router files "
                  "or unexpected files): `usb install --target <t>` rewrites them")
        print(f"{verb} {len(repaired)} file(s), refused {len(refused)} skill(s)")
    return EXIT_DRIFT if refused else EXIT_OK


# --- policy -----------------------------------------------------------------
POLICY_NAME = "usb.policy.json"
POLICY_KEYS = {"schema", "deny_capabilities", "block_verdicts",
               "deny_undeclared", "allow", "require_signed_catalog"}
POLICY_CATEGORIES = ("secrets-access", "network-egress",
                     "destructive-commands", "process-execution",
                     "persistence-hooks")
POLICY_VERDICTS = ("matches-declaration", "excessive-authority",
                   "structural-issues", "purpose-mismatch", "unverifiable")
VERDICT_RANK = {"matches-declaration": 0, "excessive-authority": 1,
                "structural-issues": 2, "unverifiable": 2,
                "purpose-mismatch": 3}
POLICY_SAMPLE = {
    "schema": 1,
    "deny_capabilities": ["secrets-access", "destructive-commands",
                          "persistence-hooks"],
    "block_verdicts": ["purpose-mismatch"],
    "deny_undeclared": False,
    "require_signed_catalog": False,
    "allow": {},
}


def load_policy(path: Path):
    """-> (policy, error). Unknown keys/values are errors: a typo must never
    silently weaken a policy."""
    data, e = read_json(path)
    if e:
        return None, e
    if not isinstance(data, dict):
        return None, f"{path}: policy must be a JSON object"
    unknown = sorted(set(data) - POLICY_KEYS)
    if unknown:
        return None, f"{path}: unknown policy key(s): {', '.join(unknown)}"
    if data.get("schema") != 1:
        return None, f"{path}: unsupported policy schema (expected 1)"

    def str_list(key, allowed):
        v = data.get(key, [])
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            return None, f"{path}: '{key}' must be a list of strings"
        bad = sorted(set(v) - set(allowed))
        if bad:
            return None, (f"{path}: unknown value(s) in '{key}': "
                          f"{', '.join(bad)} (valid: {', '.join(allowed)})")
        return v, None

    deny, e = str_list("deny_capabilities", POLICY_CATEGORIES)
    if e:
        return None, e
    verdicts, e = str_list("block_verdicts", POLICY_VERDICTS)
    if e:
        return None, e
    undeclared = data.get("deny_undeclared", False)
    if not isinstance(undeclared, bool):
        return None, f"{path}: 'deny_undeclared' must be true or false"
    signed = data.get("require_signed_catalog", False)
    if not isinstance(signed, bool):
        return None, f"{path}: 'require_signed_catalog' must be true or false"
    allow = data.get("allow", {})
    if not isinstance(allow, dict):
        return None, f"{path}: 'allow' must map skill slugs to category lists"
    for slug, cats in allow.items():
        if not SLUG_RE.match(slug):
            return None, f"{path}: invalid slug in 'allow': {slug}"
        if not isinstance(cats, list) or not all(isinstance(c, str) for c in cats):
            return None, f"{path}: allow[{slug}] must be a list of categories"
        bad = sorted(set(cats) - set(POLICY_CATEGORIES))
        if bad:
            return None, f"{path}: unknown category in allow[{slug}]: {', '.join(bad)}"
    return {"deny": set(deny), "verdicts": set(verdicts),
            "undeclared": undeclared, "signed": signed,
            "allow": {k: set(v) for k, v in allow.items()},
            "path": str(path)}, None


def eval_policy(policy, slug, analysis):
    """-> [violation] for one analyzed skill."""
    allowed = policy["allow"].get(slug, set())
    observed = set(analysis["observed"])
    out = []
    for cat in sorted((observed & policy["deny"]) - allowed):
        out.append({"rule": "deny_capabilities",
                    "detail": f"observed capability '{cat}' is denied by policy"})
    if policy["undeclared"]:
        for cat in sorted(observed - set(analysis["declared"]) - allowed):
            out.append({"rule": "deny_undeclared",
                        "detail": f"observed '{cat}' but the skill does not declare it"})
    if analysis["verdict"] in policy["verdicts"]:
        out.append({"rule": "block_verdicts",
                    "detail": f"secscan verdict '{analysis['verdict']}' is blocked by policy"})
    return out


def cmd_policy_init(args):
    path = Path(args.file or POLICY_NAME)
    if path.exists():
        err(f"{path} already exists - not overwriting")
        return EXIT_ERROR
    path.write_text(json.dumps(POLICY_SAMPLE, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}")
    print("  deny_capabilities: categories skills may not exercise "
          f"({', '.join(POLICY_CATEGORIES)})")
    print("  block_verdicts:    secscan verdicts that block an install/update")
    print("  deny_undeclared:   block observed capabilities a skill does not declare")
    print("  require_signed_catalog: refuse installers the catalog did not sign")
    print("  allow:             per-skill exceptions, e.g. "
          '{"web-research": ["network-egress"]}')
    return EXIT_OK


def cmd_policy_show(args):
    policy, e = load_policy(Path(args.file))
    if e:
        err(e)
        return EXIT_ERROR
    print(json.dumps({
        "path": policy["path"],
        "deny_capabilities": sorted(policy["deny"]),
        "block_verdicts": sorted(policy["verdicts"]),
        "deny_undeclared": policy["undeclared"],
        "require_signed_catalog": policy["signed"],
        "allow": {k: sorted(v) for k, v in sorted(policy["allow"].items())},
    }, indent=2, sort_keys=True))
    return EXIT_OK


def staged_skill_files(staging: Path, slugs):
    skills = staging / "skills"
    if not skills.is_dir():
        return []
    files = sorted(f for f in skills.iterdir()
                   if f.is_file() and f.suffix == ".md" and SLUG_RE.match(f.stem))
    if slugs:
        files = [f for f in files if f.stem in set(slugs)]
    return files


def cmd_policy_check(args):
    policy, e = load_policy(Path(args.policy))
    if e:
        err(e)
        return EXIT_ERROR
    secscan = load_secscan()
    if secscan is None:
        err("usb-secscan.py must sit next to usb-integrity.py for policy checks")
        return EXIT_ERROR
    results, violations = [], []
    for f in staged_skill_files(Path(args.staging), args.slug):
        try:
            analysis = analyze_version(secscan, f)
        except ValueError as ex:
            err(str(ex))
            return EXIT_ERROR
        v = eval_policy(policy, f.stem, analysis)
        results.append({"slug": f.stem, "verdict": analysis["verdict"],
                        "observed": sorted(analysis["observed"]),
                        "violations": v})
        violations.extend({"slug": f.stem, **x} for x in v)
    if args.json:
        print(json.dumps({"policy": policy["path"], "checked": len(results),
                          "violations": violations, "skills": results},
                         sort_keys=True, indent=2))
    else:
        for x in violations:
            print(f"  [policy] {x['slug']}: {x['detail']}")
        print(f"policy {policy['path']}: {len(results)} skill(s) checked, "
              f"{len(violations)} violation(s)")
    return EXIT_DRIFT if violations else EXIT_OK


# --- update -----------------------------------------------------------------
def installed_slug_map(pack_dir: Path, manifest):
    """slug -> {target: [existing paths]} from every per-skill layout."""
    out = {}
    for target, _dest, entries in target_layouts(manifest):
        for p, _h, slug, _rel in entries:
            if slug is not None and Path(p).exists():
                out.setdefault(slug, {}).setdefault(target, []).append(Path(p))
    return out


def update_targets(slug, tmap):
    """-> (targets safe to refresh via the installer, manual notes)."""
    targets, manual = [], []
    for target, paths in sorted(tmap.get(slug, {}).items()):
        if target == "claude":
            small = any(p.name == "SKILL.md" and p.parent.name == slug
                        for p in paths)
            if not small:
                manual.append({"target": "claude",
                               "reason": "catalog (router) layout: re-run "
                                         "`usb install --target claude` to refresh"})
                continue
        targets.append(target)
    return targets, manual


def cmd_update_plan(args):
    packs = discover_packs(require_manifest=True)
    if not packs:
        err(f"no integrity manifest found under {ai_root()}")
        err("install something first (usb install <slug>)")
        return EXIT_ERROR
    secscan = None if args.list else load_secscan()
    if not args.list and secscan is None:
        err("usb-secscan.py must sit next to usb-integrity.py")
        return EXIT_ERROR
    policy = None
    if args.policy:
        policy, e = load_policy(Path(args.policy))
        if e:
            err(e)
            return EXIT_ERROR
    wanted = set(args.slug)
    out = {"packs": [], "summary": {"current": 0, "safe": 0, "review": 0,
                                    "blocked": 0, "unavailable": 0}}
    for pack_dir in packs:
        manifest, e = load_manifest(pack_dir)
        if e:
            err(e)
            return EXIT_ERROR
        tmap = installed_slug_map(pack_dir, manifest)
        skills = []
        for slug, rel, h in skill_entries(manifest):
            if wanted and slug not in wanted:
                continue
            targets, manual = update_targets(slug, tmap)
            # A slug that also lives in a layout the installer cannot refresh
            # in place (claude router copy) is never half-updated: the stale
            # copy would then show up as drift against the new manifest.
            if not targets and not manual:
                targets = ["generic"]
            entry = {"slug": slug, "old_hash": h, "targets": targets,
                     "manual": manual, "applicable": not manual}
            if args.list:
                skills.append(entry)
                continue
            staged = Path(args.staging) / "skills" / f"{slug}.md"
            inst = pack_dir / rel
            if not staged.is_file():
                entry.update(status="unavailable", cls="unavailable",
                             reasons=["not served by the catalog"], violations=[])
                out["summary"]["unavailable"] += 1
                skills.append(entry)
                continue
            new_hash = sha256_file(staged)
            entry["new_hash"] = new_hash
            if new_hash == h:
                entry.update(status="current", cls="current", reasons=[],
                             violations=[])
                out["summary"]["current"] += 1
                skills.append(entry)
                continue
            reasons, violations = [], []
            local_mod = inst.exists() and sha256_file(inst) != h
            if local_mod:
                reasons.append("installed copy has local edits that an update would overwrite")
            try:
                new = analyze_version(secscan, staged)
                old = analyze_version(secscan, inst) if inst.exists() else None
            except ValueError as ex:
                err(str(ex))
                return EXIT_ERROR
            if old is None:
                reasons.append("installed copy is missing - cannot diff")
            else:
                d = diff_versions(old, new)
                cap = d["capabilities"]
                for c in cap["observed_added"]:
                    reasons.append(f"new observed capability: {c}")
                for c in cap["declared_added"]:
                    reasons.append(f"new declared capability: {c}")
                for t in cap["tools_added"]:
                    reasons.append(f"new declared tool: {t}")
                if VERDICT_RANK.get(new["verdict"], 2) > VERDICT_RANK.get(old["verdict"], 2):
                    reasons.append(f"verdict worsened: {old['verdict']} -> {new['verdict']}")
                entry["capabilities"] = cap
            if policy is not None:
                violations = eval_policy(policy, slug, new)
            cls = "blocked" if violations else ("review" if reasons else "safe")
            entry.update(status="changed", cls=cls, reasons=reasons,
                         violations=violations, verdict=new["verdict"])
            out["summary"][cls] += 1
            skills.append(entry)
        out["packs"].append({"pack": manifest["pack"], "dir": str(pack_dir),
                             "skills": skills})
    if args.json or args.list:
        print(json.dumps(out, sort_keys=True, indent=2))
    else:
        human_update_plan(out)
    s = out["summary"]
    return EXIT_DRIFT if (s["safe"] or s["review"] or s["blocked"]) else EXIT_OK


def human_update_plan(out):
    labels = {"safe": "SAFE   ", "review": "REVIEW ", "blocked": "BLOCKED",
              "unavailable": "N/A    "}
    for pack in out["packs"]:
        for sk in pack["skills"]:
            if sk["cls"] == "current":
                continue
            print(f"  [{labels[sk['cls']]}] {sk['slug']}  "
                  f"{short_hash(sk['old_hash'])} -> {short_hash(sk.get('new_hash'))}"
                  f"  ({', '.join(sk['targets'])})")
            for r in sk["reasons"]:
                print(f"             - {r}")
            for v in sk["violations"]:
                print(f"             ! policy: {v['detail']}")
            for m in sk["manual"]:
                print(f"             ~ {m['target']}: {m['reason']}")
    s = out["summary"]
    print(f"update plan: {s['current']} current, {s['safe']} safe, "
          f"{s['review']} need review, {s['blocked']} blocked by policy, "
          f"{s['unavailable']} unavailable")


# --- sbom -------------------------------------------------------------------
def sbom_timestamp():
    """RFC 3339 UTC. SOURCE_DATE_EPOCH makes the document reproducible."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    try:
        dt = datetime.fromtimestamp(int(epoch), tz=timezone.utc) if epoch \
            else datetime.now(timezone.utc)
    except (ValueError, OverflowError, OSError):
        dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_sbom_components(analyze):
    """-> (components, error). One entry per installed skill, from the
    install-time manifest (hashes) plus the layouts that really exist."""
    packs = discover_packs(require_manifest=True)
    if not packs:
        return None, (f"no integrity manifest found under {ai_root()} - "
                      "install something first (usb install <slug>)")
    secscan = load_secscan() if analyze else None
    if analyze and secscan is None:
        return None, "usb-secscan.py must sit next to usb-integrity.py (or use --no-analysis)"
    comps = []
    for pack_dir in packs:
        manifest, e = load_manifest(pack_dir)
        if e:
            return None, e
        tmap = installed_slug_map(pack_dir, manifest)
        for slug, rel, h in skill_entries(manifest):
            c = {"pack": manifest["pack"], "version": manifest["version"],
                 "slug": slug, "sha256": h.split(":", 1)[1],
                 "targets": sorted(tmap.get(slug, {}))}
            path = pack_dir / rel
            if analyze and path.is_file():
                try:
                    a = analyze_version(secscan, path)
                except ValueError as ex:
                    return None, str(ex)
                c.update(verdict=a["verdict"], observed=sorted(a["observed"]),
                         declared=a["declared"], tools=a["tools"])
            comps.append(c)
    comps.sort(key=lambda c: (c["pack"], c["slug"]))
    return comps, None


def sbom_cyclonedx(comps):
    pack = comps[0]["pack"] if comps else "usb"
    version = comps[0]["version"] if comps else "0"
    out = []
    for c in comps:
        purl = f"pkg:generic/{c['pack']}/{c['slug']}@{c['version']}"
        props = [("usb:targets", ",".join(c["targets"]))]
        if "verdict" in c:
            props += [("usb:verdict", c["verdict"]),
                      ("usb:observed-capabilities", ",".join(c["observed"])),
                      ("usb:declared-capabilities", ",".join(c["declared"])),
                      ("usb:declared-tools", ",".join(c["tools"]))]
        out.append({
            "type": "file",
            "bom-ref": purl,
            "name": c["slug"],
            "version": c["version"],
            "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": c["sha256"]}],
            "properties": [{"name": k, "value": v} for k, v in props if v],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": sbom_timestamp(),
            "tools": {"components": [{"type": "application", "name": TOOL,
                                      "version": VERSION}]},
            "component": {"type": "application", "name": pack,
                          "version": version},
        },
        "components": out,
    }


def sbom_spdx(comps):
    import hashlib
    pkgs, rels = [], []
    for c in comps:
        ref = f"SPDXRef-skill-{c['slug']}"
        pkgs.append({
            "SPDXID": ref,
            "name": c["slug"],
            "versionInfo": c["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "checksums": [{"algorithm": "SHA256", "checksumValue": c["sha256"]}],
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                "referenceLocator":
                    f"pkg:generic/{c['pack']}/{c['slug']}@{c['version']}"}],
        })
        rels.append({"spdxElementId": "SPDXRef-DOCUMENT",
                     "relationshipType": "DESCRIBES", "relatedSpdxElement": ref})
    digest = hashlib.sha256(
        "".join(sorted(c["sha256"] for c in comps)).encode()).hexdigest()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "usb-installed-skills",
        "documentNamespace": f"https://usbplus.peepsicklabs.com/sbom/{digest}",
        "creationInfo": {"created": sbom_timestamp(),
                         "creators": [f"Tool: {TOOL}-{VERSION}"]},
        "packages": pkgs,
        "relationships": rels,
    }


def cmd_sbom(args):
    comps, e = collect_sbom_components(not args.no_analysis)
    if e:
        err(e)
        return EXIT_ERROR
    doc = sbom_cyclonedx(comps) if args.format == "cyclonedx" else sbom_spdx(comps)
    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.format} SBOM ({len(comps)} skill(s)): {args.out}")
    else:
        sys.stdout.write(text)
    return EXIT_OK


# --- trust bundle: the installer key registry (D1) ---------------------------
#
# Key-rotation design D1: the client stops treating "the one pinned key" as the
# whole trust model. A bundle names every installer key it will accept, each
# with an id, and the authority key that may sign the bundle itself. Every
# decision here is fail-closed: an unknown id or a malformed bundle is a
# refusal, never a fallback to "the old key still works".
#
# The authority public key is a client pin, passed in explicitly; the
# authoritative copy is never read out of the bundle being verified, because a
# compromised server controls that file.

TRUST_SCHEMA = 1
TRUST_KEY_STATUSES = ("active", "retired")


def _ed25519_verify(pub, msg, sig):
    """Pure-python Ed25519 verify (same construction usb.sh embeds)."""
    p = 2**255 - 19
    d = -121665 * pow(121666, p - 2, p) % p
    q = 2**252 + 27742317777372353535851937790883648493

    def inv(x):
        return pow(x, p - 2, p)

    def recover_x(y, sign_bit):
        if y >= p:
            return None
        x2 = (y * y - 1) * inv(d * y * y + 1) % p
        if x2 == 0:
            return None if sign_bit else 0
        x = pow(x2, (p + 3) // 8, p)
        if (x * x - x2) % p != 0:
            x = x * pow(2, (p - 1) // 4, p) % p
        if (x * x - x2) % p != 0:
            return None
        if (x & 1) != sign_bit:
            x = p - x
        return x

    gy = 4 * inv(5) % p
    gx = recover_x(gy, 0)
    g = (gx, gy, 1, gx * gy % p)

    def padd(p1, p2):
        a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % p
        b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % p
        c = 2 * p1[3] * p2[3] * d % p
        dd = 2 * p1[2] * p2[2] % p
        e, f, g_, h = b - a, dd - c, dd + c, b + a
        return (e * f % p, g_ * h % p, f * g_ % p, e * h % p)

    def pmul(s, pt):
        out = (0, 1, 1, 0)
        while s > 0:
            if s & 1:
                out = padd(out, pt)
            pt = padd(pt, pt)
            s >>= 1
        return out

    def peq(p1, p2):
        return ((p1[0] * p2[2] - p2[0] * p1[2]) % p == 0
                and (p1[1] * p2[2] - p2[1] * p1[2]) % p == 0)

    def decompress(raw):
        y = int.from_bytes(raw, "little")
        sign_bit = y >> 255
        y &= (1 << 255) - 1
        x = recover_x(y, sign_bit)
        return None if x is None else (x, y, 1, x * y % p)

    if len(pub) != 32 or len(sig) != 64:
        return False
    point_a = decompress(pub)
    point_r = decompress(sig[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= q:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(),
                       "little") % q
    return peq(pmul(s, g), padd(point_r, pmul(h, point_a)))


def load_trust_bundle(path):
    """Return (bundle, None) or (None, reason). All-or-nothing."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        return None, f"trust bundle could not be read: {exc}"
    if not isinstance(data, dict) or data.get("schema") != TRUST_SCHEMA:
        return None, "trust bundle has an unsupported schema"
    keys = data.get("keys")
    if not isinstance(keys, list) or not keys:
        return None, "trust bundle carries no keys"
    seen = set()
    for entry in keys:
        if not isinstance(entry, dict):
            return None, "trust bundle has a malformed key entry"
        key_id = entry.get("key_id")
        pubkey = entry.get("pubkey")
        if not isinstance(key_id, str) or not key_id.strip():
            return None, "trust bundle has a key without an id"
        if not isinstance(pubkey, str) or len(pubkey) != 64:
            return None, f"key {key_id} has a malformed public key"
        try:
            bytes.fromhex(pubkey)
        except ValueError:
            return None, f"key {key_id} has a non-hex public key"
        if key_id in seen:
            return None, f"trust bundle lists key id {key_id} twice"
        seen.add(key_id)
        if entry.get("status") not in TRUST_KEY_STATUSES:
            return None, f"key {key_id} has an unknown status"
    authority = data.get("authority_pubkey")
    if authority is not None:
        if not isinstance(authority, str) or len(authority) != 64:
            return None, "trust bundle has a malformed authority_pubkey"
        try:
            bytes.fromhex(authority)
        except ValueError:
            return None, "trust bundle authority_pubkey is not hex"
    return data, None


def find_trust_key(bundle, key_id):
    for entry in bundle["keys"]:
        if entry["key_id"] == key_id:
            return entry
    return None


def _read_signature(path):
    with open(path, "rb") as handle:
        return base64.b64decode(handle.read().strip())



TRUST_REVOCATION_TTL_SECONDS = 7 * 24 * 3600


def _parse_time(value):
    if not value:
        return datetime.now(timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _load_revocation(path, signature_path, authority_hex):
    """Return (revoked_ids, list_version, issued_at, error).

    Anything unreadable, unsigned or malformed is an error rather than "no
    data": a revocation file that cannot be verified must not be silently
    downgraded to the permissive branch.
    """
    try:
        raw = open(path, "rb").read()
        signature = _read_signature(signature_path)
    except (OSError, ValueError) as exc:
        return None, None, None, f"revocation data could not be read: {exc}"
    try:
        authority = bytes.fromhex(authority_hex)
    except ValueError:
        return None, None, None, "revocation authority key is not hex"
    if not _ed25519_verify(authority, raw, signature):
        return None, None, None, \
            "revocation data is not signed by the pinned authority key"
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        return None, None, None, f"revocation data is not JSON: {exc}"
    if not isinstance(data, dict) or not isinstance(data.get("list_version"), int):
        return None, None, None, "revocation data has no integer list_version"
    revoked = data.get("revoked")
    if not isinstance(revoked, list) or not all(isinstance(x, str) for x in revoked):
        return None, None, None, "revocation data has a malformed revoked list"
    issued = _parse_time(data.get("issued_at"))
    if issued is None:
        return None, None, None, "revocation data has a malformed issued_at"
    return set(revoked), data["list_version"], issued, None


def _refuse(reason):
    print(reason, file=sys.stderr)
    return 1


# --- trust state: local high-water mark (D4) ---------------------------------
#
# `catalog_version` seen per (host, channel). It is defence in depth, not the
# security boundary: a caller who can delete the file loses the mark and falls
# back to the version floor compiled into the client. Deletion cannot be
# prevented locally, so it is documented rather than pretended away. What the
# file does guarantee is that a *lower* version cannot be recorded or accepted
# silently, and that one host's reset cannot touch another's.

TRUST_STATE_SCHEMA = 1


def _load_trust_state(path):
    if not os.path.exists(path):
        return {"schema": TRUST_STATE_SCHEMA, "hosts": {}}, None
    if os.path.islink(path):
        return None, "trust state is a symlink; refusing to read it"
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        return None, f"trust state could not be read: {exc}"
    if not isinstance(data, dict) or data.get("schema") != TRUST_STATE_SCHEMA:
        return None, "trust state has an unsupported schema"
    hosts = data.get("hosts")
    if not isinstance(hosts, dict):
        return None, "trust state has a malformed hosts map"
    for host, channels in hosts.items():
        if not isinstance(channels, dict):
            return None, f"trust state entry for {host} is malformed"
        for channel, version in channels.items():
            if not isinstance(version, int) or isinstance(version, bool):
                return None, f"trust state entry {host}/{channel} is not a number"
    return data, None


def _write_trust_state(path, data):
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    tmp = target.with_name(target.name + f".tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def cmd_trust_state_show(args):
    state, reason = _load_trust_state(args.state)
    if state is None:
        print(reason, file=sys.stderr)
        return 2
    print(json.dumps(state, indent=2, sort_keys=True))
    return 0


def cmd_trust_state_check(args):
    state, reason = _load_trust_state(args.state)
    if state is None:
        print(reason, file=sys.stderr)
        return 2
    recorded = state["hosts"].get(args.host, {}).get(args.channel)
    if recorded is not None and args.catalog_version < recorded:
        print(
            f"catalog version {args.catalog_version} is below the recorded "
            f"{recorded} for {args.host}/{args.channel} - refusing to go backwards",
            file=sys.stderr)
        return 1
    return 0


def cmd_trust_state_record(args):
    state, reason = _load_trust_state(args.state)
    if state is None:
        print(reason, file=sys.stderr)
        return 2
    channels = state["hosts"].setdefault(args.host, {})
    recorded = channels.get(args.channel)
    if recorded is not None and args.catalog_version < recorded:
        print(
            f"refusing to record {args.catalog_version}: "
            f"{args.host}/{args.channel} is already at {recorded}",
            file=sys.stderr, )
        return 1
    channels[args.channel] = args.catalog_version
    _write_trust_state(args.state, state)
    return 0


def cmd_trust_state_reset(args):
    state, reason = _load_trust_state(args.state)
    if state is None:
        print(reason, file=sys.stderr)
        return 2
    channels = state["hosts"].get(args.host)
    if channels is None:
        print(f"nothing recorded for {args.host}", file=sys.stderr)
        return 0
    if args.channel:
        if args.channel not in channels:
            print(f"nothing recorded for {args.host}/{args.channel}",
                  file=sys.stderr)
            return 0
        del channels[args.channel]
        if not channels:
            del state["hosts"][args.host]
    else:
        del state["hosts"][args.host]
    _write_trust_state(args.state, state)
    scope = args.host + (f"/{args.channel}" if args.channel else "")
    print(f"reset trust state for {scope}", file=sys.stderr)
    return 0


def cmd_trust_verify(args):
    """Verify an installer against the key named by X-USB-Key-Id, then the
    revocation state. Order is the invariant: compiled revocation, fetched
    revocation, then the key's own status.
    """
    bundle, reason = load_trust_bundle(args.bundle)
    if bundle is None:
        print(reason, file=sys.stderr)
        return 2
    key = find_trust_key(bundle, args.key_id)
    if key is None:
        return _refuse(f"installer key id {args.key_id!r} is not in the trust bundle")

    try:
        message = open(args.file, "rb").read()
        signature = _read_signature(args.signature_file)
    except (OSError, ValueError) as exc:
        print(f"could not read installer or signature: {exc}", file=sys.stderr)
        return 2
    if not _ed25519_verify(bytes.fromhex(key["pubkey"]), message, signature):
        return _refuse(f"signature does not verify against key {args.key_id}")

    compiled = {x for x in (bundle.get("revoked") or []) if isinstance(x, str)}
    if args.key_id in compiled:
        return _refuse(f"key {args.key_id} is revoked by the trust bundle")

    now = _parse_time(args.now)
    if now is None:
        print("--now is not an ISO-8601 timestamp", file=sys.stderr)
        return 2

    state = "absent"
    fresh = None
    list_version = None
    if args.revocation_cache:
        if not args.authority:
            print("--revocation-cache needs --authority", file=sys.stderr)
            return 2
        try:
            exists = os.path.exists(args.revocation_cache)
        except OSError:
            exists = False
        if exists:
            revoked, list_version, issued, error = _load_revocation(
                args.revocation_cache, args.revocation_sig, args.authority)
            if error:
                return _refuse(error)
            floor = bundle.get("revocation_floor", 0)
            if isinstance(floor, int) and list_version < floor:
                return _refuse(
                    f"revocation list_version {list_version} is older than the bundle floor {floor}")
            if args.key_id in revoked:
                return _refuse(f"key {args.key_id} is revoked by the current revocation list")
            fresh = (now - issued).total_seconds() <= TRUST_REVOCATION_TTL_SECONDS
            state = "fresh" if fresh else "stale"

    catalog_version = args.catalog_version
    if args.channel:
        channels = bundle.get("channels")
        channel = channels.get(args.channel) if isinstance(channels, dict) else None
        if not isinstance(channel, dict):
            return _refuse(f"channel {args.channel!r} is not in the trust bundle")
        floor = channel.get("min_catalog_version")
        if not isinstance(floor, int):
            return _refuse(f"channel {args.channel!r} has no minimum catalog version")
        if catalog_version is None:
            return _refuse(
                f"channel {args.channel!r} needs --catalog-version to check its floor")
        if catalog_version < floor:
            return _refuse(
                f"catalog version {catalog_version} is below the {args.channel} floor {floor}")

    if key.get("status") == "retired":
        not_after = _parse_time(key.get("not_after"))
        if not_after is None:
            return _refuse(
                f"retired key {args.key_id} has no usable not_after; refusing")
        if now > not_after:
            return _refuse(
                f"retired key {args.key_id} passed its not_after {key.get('not_after')}")
        ceiling = key.get("max_catalog_version")
        if not isinstance(ceiling, int):
            return _refuse(
                f"retired key {args.key_id} has no max_catalog_version; refusing")
        if catalog_version is None:
            return _refuse(
                f"retired key {args.key_id} needs --catalog-version to check its ceiling")
        if catalog_version > ceiling:
            return _refuse(
                f"catalog version {catalog_version} is above the retired key ceiling {ceiling}")

    active = key.get("status") == "active"
    if state == "absent" and not active:
        return _refuse(
            f"key {args.key_id} is not active and no revocation data is available")
    if state == "stale" and not active:
        return _refuse(
            f"key {args.key_id} is not active and the revocation data is stale")

    if args.json:
        print(json.dumps({
            "verified": True,
            "key_id": args.key_id,
            "status": key["status"],
            "revocation": state,
            "list_version": list_version,
            "offline": bool(args.offline),
        }, sort_keys=True))
    return 0


def cmd_trust_manifest(args):
    """Verify a trust bundle was signed by the pinned authority key."""
    try:
        message = open(args.bundle, "rb").read()
        signature = _read_signature(args.signature_file)
        authority = bytes.fromhex(args.authority)
    except (OSError, ValueError) as exc:
        print(f"could not read manifest inputs: {exc}", file=sys.stderr)
        return 2
    if not _ed25519_verify(authority, message, signature):
        print("trust bundle is not signed by the pinned authority key",
              file=sys.stderr)
        return 1
    bundle, reason = load_trust_bundle(args.bundle)
    if bundle is None:
        print(reason, file=sys.stderr)
        return 2
    declared = bundle.get("authority_pubkey")
    if declared is not None and declared.lower() != args.authority.lower():
        # A validly signed bundle that names a different authority is either a
        # mistaken rotation or an attempt to move the anchor; both refuse.
        print("trust bundle declares a different authority key than the pin",
              file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        prog="usb-integrity",
        description="Integrity verification, version locking and capability "
                    "diffs for installed USB skills.",
        epilog="exit codes: 0 clean/identical, 1 drift/differences, 2 error")
    parser.add_argument("--version", action="version",
                        version=f"{TOOL} {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("verify", help="verify installed files against the install manifest")
    p.add_argument("slug", nargs="?", help="verify one skill instead of all")
    p.add_argument("--all", action="store_true", help="verify everything (default)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--target", help="restrict to one runtime target")
    p.add_argument("--pack-dir", help="verify a specific pack directory")
    p.add_argument("--hook", action="store_true",
                   help="session-hook mode: silent when clean, one JSON "
                        "systemMessage on drift, always exit 0")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("lock", help="pin installed skills into a lock file")
    p.add_argument("--file", default=LOCK_NAME)
    p.add_argument("--target", help="override the recorded target")
    p.add_argument("--pack-dir")
    p.set_defaults(fn=cmd_lock)

    p = sub.add_parser("lock-show", help="print a validated lock file as JSON")
    p.add_argument("--file", default=LOCK_NAME)
    p.set_defaults(fn=cmd_lock_show)

    p = sub.add_parser("lock-check", help="compare a staging pack dir against a lock")
    p.add_argument("--staging", required=True)
    p.add_argument("--file", default=LOCK_NAME)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_lock_check)

    p = sub.add_parser("diff", help="capability/permission diff of two skill versions")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--json", action="store_true")
    p.add_argument("--patch", action="store_true", help="include a unified diff")
    p.set_defaults(fn=cmd_diff)

    p = sub.add_parser("repair", help="restore drifted skill files byte-for-byte")
    p.add_argument("slug", nargs="?")
    p.add_argument("--staging", help="pack dir of a staged catalog install "
                                     "(without it: print the repair plan)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_repair)

    p = sub.add_parser("hook", help="manage the Claude Code SessionStart hook")
    p.add_argument("action", choices=["install", "uninstall", "status"])
    p.add_argument("--command", help="hook command line (install)")
    p.add_argument("--settings", help="settings.json path (default ~/.claude)")
    p.set_defaults(fn=cmd_hook)

    p = sub.add_parser("policy-init", help="write a sample usb.policy.json")
    p.add_argument("--file", help=f"path (default ./{POLICY_NAME})")
    p.set_defaults(fn=cmd_policy_init)

    p = sub.add_parser("policy-show", help="validate and print a policy file")
    p.add_argument("--file", required=True)
    p.set_defaults(fn=cmd_policy_show)

    p = sub.add_parser("policy-check", help="check staged skills against a policy")
    p.add_argument("--policy", required=True)
    p.add_argument("--staging", required=True,
                   help="pack dir of a staged install (contains skills/)")
    p.add_argument("--slug", action="append", default=[],
                   help="only check this skill (repeatable)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_policy_check)

    p = sub.add_parser("update-plan", help="classify catalog updates for installed skills")
    p.add_argument("slug", nargs="*", help="only these skills")
    p.add_argument("--staging", help="pack dir of a staged latest-catalog install")
    p.add_argument("--policy")
    p.add_argument("--list", action="store_true",
                   help="list installed skills and their targets (no staging needed)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_update_plan)

    p = sub.add_parser("sbom", help="emit an SBOM of the installed skills")
    p.add_argument("--format", choices=["cyclonedx", "spdx"], default="cyclonedx")
    p.add_argument("--out", help="write to FILE instead of stdout")
    p.add_argument("--no-analysis", action="store_true",
                   help="skip the secscan capability analysis (hashes only)")
    p.set_defaults(fn=cmd_sbom)

    p = sub.add_parser(
        "trust-verify",
        help="verify an installer against a named key in a trust bundle")
    p.add_argument("--bundle", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--signature-file", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--revocation-cache",
                   help="signed revocation list fetched from the catalog")
    p.add_argument("--revocation-sig",
                   help="detached signature over the revocation list")
    p.add_argument("--authority",
                   help="pinned authority public key (hex) for the revocation list")
    p.add_argument("--offline", action="store_true",
                   help="never expect fetched revocation data (air-gapped mode)")
    p.add_argument("--channel",
                   help="catalog channel whose minimum version applies (stable, beta)")
    p.add_argument("--catalog-version", type=int,
                   help="catalog_version the installer was generated for")
    p.add_argument("--now", help="ISO-8601 timestamp for deterministic checks")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_trust_verify)

    p = sub.add_parser(
        "trust-manifest",
        help="verify a trust bundle against the pinned authority key")
    p.add_argument("--bundle", required=True)
    p.add_argument("--signature-file", required=True)
    p.add_argument("--authority", required=True)
    p.set_defaults(fn=cmd_trust_manifest)

    p = sub.add_parser("trust-state-show", help="print the local trust state")
    p.add_argument("--state", required=True)
    p.set_defaults(fn=cmd_trust_state_show)

    p = sub.add_parser(
        "trust-state-check",
        help="refuse a catalog version below the recorded one")
    p.add_argument("--state", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--channel", required=True)
    p.add_argument("--catalog-version", type=int, required=True)
    p.set_defaults(fn=cmd_trust_state_check)

    p = sub.add_parser(
        "trust-state-record",
        help="record the highest verified catalog version for host/channel")
    p.add_argument("--state", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--channel", required=True)
    p.add_argument("--catalog-version", type=int, required=True)
    p.set_defaults(fn=cmd_trust_state_record)

    p = sub.add_parser(
        "trust-state-reset",
        help="forget one host (and optionally one channel) - no global reset")
    p.add_argument("--state", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--channel")
    p.set_defaults(fn=cmd_trust_state_reset)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())