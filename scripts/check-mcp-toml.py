#!/usr/bin/env python3
"""Codex TOML MCP reader conformance (offline, frozen corpus).

Stage 0 of the Codex adapter (docs/coding-agent-binding-codex.md): the reader
that has to exist before the writer, so `verify` can judge the writer's output
with an independent reader instead of its own parser.

The corpus is frozen in contracts/fixtures/codex-toml/ (EXPECTED.md). This
suite pins:
  - the valid/invalid classification of all 20 fixtures;
  - one `usb` unit, clean, after binding the nine append rows;
  - the snake_case locator `#mcp_servers/<name>`, distinct from the JSON
    adapters' `#mcpServers/<name>`, and both coexisting in one project;
  - no regression: Claude Code, Cursor and VS Code still read `#mcpServers`;
  - fail-closed: invalid TOML, a BOM, a disabled entry and an unrecognized
    option produce S101 and never an invented capability.

Run: python3 scripts/check-mcp-toml.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "packages/cli/bin/usb-secscan.py"
FIXTURES = ROOT / "contracts/fixtures/codex-toml"

failures = []


def check(name, ok, detail=""):
    print(f"-- {name}\n{'OK' if ok else 'FAILED: ' + str(detail)}")
    if not ok:
        failures.append(name)


def scan(project: Path):
    """-> (exit code, contract-artifact doc, scanner report)."""
    contracts = project / ".usb-contracts.json"
    report = project / ".usb-report.json"
    proc = subprocess.run(
        [sys.executable, str(ENGINE), str(project),
         "--emit-contracts", str(contracts), "--json"],
        capture_output=True, text=True)
    doc = json.loads(contracts.read_text(encoding="utf-8"))
    try:
        rep = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        rep = json.loads(proc.stdout or "{}")
    return proc.returncode, doc, rep


def with_project(config_bytes: bytes, rel=".codex/config.toml"):
    """Write one config into a fresh project and scan it."""
    tmp = Path(tempfile.mkdtemp(prefix="usb-toml-"))
    target = tmp / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(config_bytes)
    return tmp


def units_of(doc):
    return doc.get("units", [])


def named(doc, name):
    return [u for u in units_of(doc) if u["identity"]["name"] == name]


def locator_suffix(unit):
    return unit["identity"]["source"].split("#")[-1]


def rules_of(unit):
    return sorted(f["rule"] for f in unit["structural_findings"])


BIND_BLOCK = ['[mcp_servers.usb]', 'command = "usb"', 'args = ["mcp"]']


def bind_like(data: bytes) -> bytes:
    """Append the canonical block the writer will emit: EOL-preserving, and a
    missing final newline is closed before appending rather than joined."""
    text = data.decode("utf-8")
    eol = "\r\n" if "\r\n" in text and "\n" not in text.replace("\r\n", "") else "\n"
    out = text
    if out and not out.endswith("\n"):
        out += eol
    if out and not out.endswith(eol + eol):
        out += eol
    return (out + eol.join(BIND_BLOCK) + eol).encode("utf-8")


# The frozen classification (EXPECTED.md): which fixtures are valid TOML, which
# carry a `usb` server, and what the engine must say about them.
INVALID = {
    "14-duplicate-table": "duplicate declaration",
    "16-invalid": "malformed TOML",
    "17-bom": "BOM rejected by TOML",
}
HAS_USB = {
    "07-conflict-different-command": ("matches-declaration", []),
    "08-conflict-env": ("excessive-authority", []),
    "09-identical": ("matches-declaration", []),
    "10-inline-table": ("matches-declaration", []),
    "11-dotted-keys": ("matches-declaration", []),
    "12-quoted-key": ("matches-declaration", []),
    "13-subtable": ("unverifiable", ["S101"]),
    "18-http-server-usb": ("purpose-mismatch", []),
}
APPEND_ROWS = [
    "01-empty", "02-other-server", "03-full-settings", "04-crlf",
    "05-no-final-newline", "06-spacing", "20-unrelated-mcp-parent",
    "15-string-trap",
]


def main():
    if not FIXTURES.is_dir():
        print(f"missing frozen corpus: {FIXTURES}")
        return 1
    fixtures = sorted(FIXTURES.glob("*.toml"))
    check("the frozen corpus is complete (20 fixtures)", len(fixtures) == 20,
          [p.name for p in fixtures])

    # --- A. classification of every frozen fixture -------------------------
    for path in fixtures:
        stem = path.stem
        tmp = with_project(path.read_bytes())
        try:
            code, doc, _ = scan(tmp)
            usb = named(doc, "usb")
            if stem in INVALID:
                ok = (len(units_of(doc)) == 1 and not usb
                      and "S101" in rules_of(units_of(doc)[0])
                      and units_of(doc)[0]["verdict"] == "unverifiable")
                check(f"frozen: {stem} is invalid TOML and refused (S101)", ok,
                      f"exit={code} units={[u['identity']['name'] for u in units_of(doc)]} "
                      f"verdict={units_of(doc)[0]['verdict'] if units_of(doc) else None}")
            elif stem in HAS_USB:
                verdict, expected_rules = HAS_USB[stem]
                ok = (len(usb) == 1
                      and locator_suffix(usb[0]) == "mcp_servers/usb"
                      and usb[0]["verdict"] == verdict
                      and rules_of(usb[0]) == expected_rules)
                check(f"frozen: {stem} reads as usb/{verdict}", ok,
                      f"units={[u['identity']['name'] for u in units_of(doc)]} "
                      f"locator={locator_suffix(usb[0]) if usb else None} "
                      f"verdict={usb[0]['verdict'] if usb else None} "
                      f"rules={rules_of(usb[0]) if usb else None}")
            else:
                # valid, and must NOT invent a server that is not declared
                ok = not usb
                check(f"frozen: {stem} invents no usb server", ok,
                      f"usb units={len(usb)}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # --- B. specific semantics the writer/verifier will rely on ------------
    tmp = with_project((FIXTURES / "08-conflict-env.toml").read_bytes())
    try:
        _, doc, _ = scan(tmp)
        env_keys = named(doc, "usb")[0]["authority_scope"]["env_keys"]
        check("a credential-shaped env key is observed as authority",
              "OPENAI_API_KEY" in env_keys, env_keys)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    tmp = with_project((FIXTURES / "18-http-server-usb.toml").read_bytes())
    try:
        _, doc, _ = scan(tmp)
        unit = named(doc, "usb")[0]
        categories = [c["category"] for c in unit["observed_capabilities"]]
        check("a remote url is observed as network egress",
              "network-egress" in categories, categories)
        check("the transport is recorded as remote-url",
              "remote-url" in unit["authority_scope"]["transports"],
              unit["authority_scope"]["transports"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # Unrecognized option and disabled entry: fail closed, never guessed.
    tmp = with_project(b'[mcp_servers.usb]\ncommand = "usb"\nargs = ["mcp"]\n'
                       b'surprise_option = true\n')
    try:
        code, doc, _ = scan(tmp)
        unit = named(doc, "usb")[0]
        check("an unrecognized Codex option is S101, not a guessed contract",
              code == 1 and "S101" in rules_of(unit)
              and unit["verdict"] == "unverifiable"
              and ruled_by_title(unit, "unrecognized Codex MCP server option"),
              f"exit={code} rules={rules_of(unit)}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    tmp = with_project(b'[mcp_servers.usb]\ncommand = "usb"\nenabled = false\n')
    try:
        code, doc, _ = scan(tmp)
        unit = named(doc, "usb")[0]
        check("a disabled Codex entry is S101 (no claim in effect)",
              code == 1 and "S101" in rules_of(unit)
              and ruled_by_title(unit, "disabled"),
              f"exit={code} rules={rules_of(unit)}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # --- C. stage 0 gate: after binding, exactly one clean usb unit --------
    for stem in APPEND_ROWS:
        source = FIXTURES / f"{stem}.toml"
        tmp = with_project(bind_like(source.read_bytes()))
        try:
            code, doc, _ = scan(tmp)
            usb = named(doc, "usb")
            ok = (len(usb) == 1 and code == 0
                  and usb[0]["verdict"] == "matches-declaration"
                  and locator_suffix(usb[0]) == "mcp_servers/usb"
                  and not usb[0]["structural_findings"]
                  and not usb[0]["contract_findings"]
                  and not usb[0]["undeclared_categories"]
                  and not usb[0]["observed_capabilities"])
            check(f"stage 0 gate: bound {stem} yields one clean usb unit", ok,
                  f"exit={code} usb={len(usb)} "
                  f"verdict={usb[0]['verdict'] if usb else None} "
                  f"observed={usb[0]['observed_capabilities'] if usb else None}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # An already-bound file stays a single unit (the writer is a no-op there).
    tmp = with_project((FIXTURES / "09-identical.toml").read_bytes())
    try:
        _, doc, _ = scan(tmp)
        check("stage 0 gate: an already-bound config is one unit, no duplicate",
              len(named(doc, "usb")) == 1 and len(units_of(doc)) == 1,
              [u["identity"]["source"] for u in units_of(doc)])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # --- D. the JSON adapters are unchanged -------------------------------
    jsons = {
        "claude-code": (".mcp.json", "mcpServers",
                        {"command": "usb", "args": ["mcp"]}),
        "cursor": (".cursor/mcp.json", "mcpServers",
                   {"command": "usb", "args": ["mcp"]}),
        "vscode": (".vscode/mcp.json", "servers",
                   {"type": "stdio", "command": "usb", "args": ["mcp"]}),
    }
    for agent, (rel, key, entry) in jsons.items():
        payload = json.dumps({key: {"usb": entry}}, indent=2) + "\n"
        tmp = with_project(payload.encode("utf-8"), rel=rel)
        try:
            code, doc, _ = scan(tmp)
            unit = units_of(doc)[0]
            check(f"no regression: {agent} still reads #mcpServers",
                  code == 0 and len(units_of(doc)) == 1
                  and locator_suffix(unit) == "mcpServers/usb"
                  and unit["verdict"] == "matches-declaration",
                  f"exit={code} locator={locator_suffix(unit)} "
                  f"verdict={unit['verdict']}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # --- E. both config families coexist in one project -------------------
    tmp = with_project((FIXTURES / "02-other-server.toml").read_bytes())
    try:
        (tmp / ".mcp.json").write_text(
            json.dumps({"mcpServers": {"usb": {"command": "usb",
                                               "args": ["mcp"]}}}) + "\n",
            encoding="utf-8")
        _, doc, _ = scan(tmp)
        suffixes = sorted(locator_suffix(u) for u in units_of(doc))
        check("JSON and TOML configs coexist with distinct locators",
              suffixes == ["mcpServers/usb", "mcp_servers/other"], suffixes)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if failures:
        print(f"MCP TOML reader checks FAILED ({len(failures)}): "
              + ", ".join(failures))
        return 1
    print("MCP TOML reader checks passed (frozen corpus: 20 fixtures)")
    return 0


def ruled_by_title(unit, needle):
    return any(needle.lower() in (f.get("title") or "").lower()
               for f in unit["structural_findings"])


if __name__ == "__main__":
    sys.exit(main())
