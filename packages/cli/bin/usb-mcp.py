#!/usr/bin/env python3
"""usb mcp - MCP stdio server exposing USB's read-only tools.

Thin transport layer over existing CLI tools. No new scanner logic,
no new probe logic, no new capability taxonomy, and - deliberately - no
mutating commands: nothing here installs, updates, repairs, binds or
writes to a workspace.

Tools:
  usb_scan             - deterministic skill contract scan (wraps usb secscan --json)
  usb_mcprobe          - runtime MCP server observation (wraps usb mcprobe --json)
                         REQUIRES consent=true; MCP transport is NOT a bypass.
  usb_repo_scan*       - read-only repository scanning (four views of one report)
  usb_verify           - installed skills vs the install-time SHA-256 manifest
  usb_diff             - capability/permission diff of two local skill versions
  usb_sbom             - SBOM of installed skills (CycloneDX or SPDX), offline
  usb_findings_export  - usb-findings/v1 evidence for GUARDIAN (temp file only)
  usb_market_show      - verify a signed marketplace root and list what it offers
  usb_market_verify    - verify an offline bundle, or re-hash an installed set

Usage:
  python3 usb-mcp.py                  # stdio MCP server
  python3 usb-mcp.py --help           # show usage

Exit codes: 0 clean, 1 error
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

TOOL = "usb-mcp"
VERSION = "0.2.0"
SECSCAN = Path(__file__).resolve().parent / "usb-secscan.py"
MCPROBE = Path(__file__).resolve().parent / "usb-mcprobe.py"

server = Server(TOOL, version=VERSION)

# This server is built on the low-level Server decorators (`@server.list_tools()`,
# `@server.call_tool()`), exactly as pinned in requirements.txt (`mcp>=1.26.0,<2.0.0`).
# The SDK's 2.x line still exposes a server under `mcp.server` but a different,
# protocol-only one without those decorators — instead of crashing on a bare
# AttributeError mid-decoration, say precisely what to fix:
if not hasattr(server, "list_tools"):
    import importlib.metadata as _metadata

    try:
        _version = _metadata.version("mcp")
    except Exception:  # noqa: BLE001 - never let metadata lookup mask the message
        _version = "unknown"
    sys.stderr.write(
        f"usb mcp: the installed 'mcp' SDK ({_version}) does not match the pinned "
        f"range. Reinstall the supported version:\n"
        '  python3 -m pip install "mcp>=1.26.0,<2.0.0"\n'
        "  (exact pin: requirements.txt next to this script)\n"
    )
    raise SystemExit(1)


# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

USB_SCAN_TOOL = types.Tool(
    name="usb_scan",
    description=(
        "Deterministic skill-contract security scan. Wraps `usb secscan --json`. "
        "Scans a path or repository for agent skill definitions, checks declared "
        "vs observed capabilities, and returns structured findings with verdicts."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Local directory path to scan",
            },
            "baseline": {
                "type": "string",
                "description": "Optional path to baseline file; only new findings gate exit code",
            },
        },
        "required": ["path"],
    },
)

USB_MCPROBE_TOOL = types.Tool(
    name="usb_mcprobe",
    description=(
        "Runtime observation of an MCP server. Wraps `usb mcprobe --json`. "
        "Contacts the target, performs initialize/tools_list handshake, "
        "records exposed tools, disconnects. NON-deterministic by design. "
        "REQUIRES consent=true - MCP transport is NOT a consent bypass."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": (
                    "Path to scan root or MCP config file containing mcpServers. "
                    "Same as the positional arg to `usb mcprobe`."
                ),
            },
            "consent": {
                "type": "boolean",
                "description": (
                    "Must be true to execute. When false, returns a dry-run plan "
                    "without contacting any target."
                ),
            },
            "timeout": {
                "type": "number",
                "description": "Per-phase timeout in seconds (default: 30)",
            },
        },
        "required": ["target", "consent"],
    },
)


REPO_SCAN_TOOL = types.Tool(
    name="usb_repo_scan",
    description=(
        "Repository Security scan through the shared USB Plus scanner engine "
        "(read-only, no code execution). Returns the engine's JSON report and "
        "its exit code: 0 clean, 1 findings, 2 the scan could not run."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Local repository path to scan"},
            "profile": {"type": "string", "description": "Scan profile (default: quick)"},
        },
        "required": ["path"],
    },
)

REPO_SCAN_PROFILES_TOOL = types.Tool(
    name="usb_repo_scan_profiles",
    description=(
        "List the scan profiles the installed scanner engine actually supports. "
        "Reports capabilities, not intentions: a profile appears only when the "
        "engine can run it."
    ),
    inputSchema={"type": "object", "properties": {}},
)

REPO_SCAN_FINDINGS_TOOL = types.Tool(
    name="usb_repo_scan_findings",
    description=(
        "Run a repository scan and return only the findings, optionally filtered "
        "by minimum severity (low, medium, high, critical)."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "profile": {"type": "string"},
            "severity": {
                "type": "string",
                "description": "Minimum severity to include (default: low)",
            },
        },
        "required": ["path"],
    },
)

REPO_SCAN_REPORT_TOOL = types.Tool(
    name="usb_repo_scan_report",
    description=(
        "Run a repository scan and return the full engine report as JSON "
        "(schema usb-scanner-report/v1), unchanged."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "profile": {"type": "string"},
        },
        "required": ["path"],
    },
)


# ---------------------------------------------------------------------------
# Read-only Trust Layer tools (integrity, evidence, marketplace verification)
# ---------------------------------------------------------------------------

VERIFY_TOOL = types.Tool(
    name="usb_verify",
    description=(
        "Verify installed skills against the install-time SHA-256 manifest. "
        "Wraps `usb verify --json`. Reports modified / missing / unexpected "
        "files; it does not repair or reinstall anything. Read-only."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "slug": {"type": "string", "description": "Verify a single installed skill"},
            "target": {"type": "string", "description": "Restrict to one runtime target"},
            "all": {
                "type": "boolean",
                "description": "Verify every pack and target (default: true when slug is omitted)",
            },
        },
    },
)

DIFF_TOOL = types.Tool(
    name="usb_diff",
    description=(
        "Capability and permission diff between two LOCAL skill versions. "
        "Wraps `usb diff OLD NEW --json`. Offline and read-only: it compares "
        "the two paths given and never fetches the catalog (the slug form of "
        "`usb diff` downloads the latest version, so it is not exposed here)."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "old": {"type": "string", "description": "Path to the older skill file or directory"},
            "new": {"type": "string", "description": "Path to the newer skill file or directory"},
        },
        "required": ["old", "new"],
    },
)

SBOM_TOOL = types.Tool(
    name="usb_sbom",
    description=(
        "Emit an SBOM of the installed skills: SHA-256, targets and observed/"
        "declared capabilities. Wraps `usb sbom`. Offline, read-only, and it "
        "prints to stdout instead of writing a file."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "format": {
                "type": "string",
                "enum": ["cyclonedx", "spdx"],
                "description": "SBOM format (default: cyclonedx 1.5)",
            },
            "analysis": {
                "type": "boolean",
                "description": "Include capability analysis (default: true)",
            },
        },
    },
)

FINDINGS_EXPORT_TOOL = types.Tool(
    name="usb_findings_export",
    description=(
        "Export an existing scan report as usb-findings/v1 evidence for "
        "GUARDIAN. Wraps `usb findings export --format guardian`. Offline and "
        "read-only: the document is written to a temporary file, returned "
        "inline, and deleted. Nothing is installed, imported or executed."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "report": {
                "type": "string",
                "description": "A usb-scanner-report/v1 JSON file (exactly one of report/contracts)",
            },
            "contracts": {
                "type": "string",
                "description": "A usb-contract-artifacts/v1 JSON file (exactly one of report/contracts)",
            },
            "root": {
                "type": "string",
                "description": "Scan root used to make paths relative (default: .)",
            },
        },
        "required": [],
    },
)

MARKET_SHOW_TOOL = types.Tool(
    name="usb_market_show",
    description=(
        "Verify a signed marketplace root against a caller-pinned authority "
        "key and show what it offers. Wraps `usb market show --json`. Offline: "
        "no network, no install, nothing is written."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "root": {"type": "string", "description": "Authority-signed root index (JSON)"},
            "sig": {"type": "string", "description": "Detached signature over the root"},
            "pubkey": {
                "type": "string",
                "description": "Pinned authority key (32-byte hex); USB_MARKET_PUBKEY also works",
            },
        },
        "required": ["root", "sig", "pubkey"],
    },
)

MARKET_VERIFY_TOOL = types.Tool(
    name="usb_market_verify",
    description=(
        "Verify an offline marketplace bundle (root, delegations, manifests, "
        "artifacts) or re-hash an installed set and report drift. Wraps "
        "`usb market verify --json`. Offline and read-only: a rolled-back root "
        "is refused and drift is reported, never repaired."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "bundle": {"type": "string", "description": "Path to an offline bundle directory"},
            "installed": {
                "type": "boolean",
                "description": "Re-verify what is installed against root + sig",
            },
            "root": {"type": "string", "description": "Root index (with installed=true)"},
            "sig": {"type": "string", "description": "Root signature (with installed=true)"},
            "pubkey": {"type": "string", "description": "Pinned authority key (32-byte hex)"},
        },
        "required": ["pubkey"],
    },
)


# ---------------------------------------------------------------------------
# Subprocess helpers
# ---------------------------------------------------------------------------

def _scanner_entry() -> str | None:
    """Locate the shared scanner CLI.

    USB_SCANNER_BIN wins (the `usb` wrapper exports it); otherwise the package
    is looked for next to this engine in a source checkout. Returning None is a
    hard failure for the tools below - a scan that cannot run must never look
    like a clean repository.
    """
    override = os.environ.get("USB_SCANNER_BIN")
    if override:
        return override if Path(override).is_file() else None
    candidate = Path(__file__).resolve().parents[2] / "scanner" / "bin" / "usb-scan.mjs"
    return str(candidate) if candidate.is_file() else None


def _run_scanner(path: str, profile: str | None = None) -> dict:
    """Run the scanner engine and return {exitCode, report|error}."""
    entry = _scanner_entry()
    if not entry:
        return {
            "error": "the Repository Scanner package is not installed next to this CLI",
            "hint": "set USB_SCANNER_BIN to packages/scanner/bin/usb-scan.mjs",
            "ok": False,
        }
    node = shutil.which("node")
    if not node:
        return {"error": "node is required to run the scanner engine", "ok": False}
    cmd = [node, entry, "--root", path, "--json"]
    if profile:
        cmd.extend(["--profile", profile])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return {"error": "the scanner timed out", "ok": False}
    except OSError as exc:
        return {"error": f"the scanner could not start: {exc}", "ok": False}
    try:
        report = json.loads(proc.stdout) if proc.stdout.strip() else None
    except ValueError:
        report = None
    if report is None:
        return {
            "error": "the scanner did not return a report",
            "stderr": (proc.stderr or "")[:500],
            "exitCode": proc.returncode,
            "ok": False,
        }
    return {"exitCode": proc.returncode, "ok": True, "report": report}


def _run_secscan(path: str, baseline: str | None = None) -> dict:
    """Run usb secscan --json and return parsed result."""
    cmd = [sys.executable, str(SECSCAN), "--json", path]
    if baseline:
        cmd.extend(["--baseline", baseline])

    # stdin=DEVNULL: tool subprocesses must never inherit the MCP stdio
    # transport - they could consume the agent's JSON-RPC messages, and a
    # no-EOF stdin pipe inherited during interpreter startup stalls the
    # child at random (observed: engine stuck in Py_Initialize imports,
    # server then waits for a stdout EOF that never comes).
    result = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", timeout=120,
        stdin=subprocess.DEVNULL,
    )

    stdout = result.stdout.strip()
    if not stdout:
        return {
            "error": "secscan produced no output",
            "exit_code": result.returncode,
            "stderr": result.stderr[:2000] if result.stderr else None,
        }

    try:
        # secscan may print human lines before JSON; find the JSON object
        json_start = stdout.find("{")
        if json_start < 0:
            return {
                "error": "no JSON in secscan output",
                "exit_code": result.returncode,
                "raw_output": stdout[:2000],
            }
        return json.loads(stdout[json_start:])
    except json.JSONDecodeError as exc:
        return {
            "error": f"invalid JSON from secscan: {exc}",
            "exit_code": result.returncode,
            "raw_output": stdout[:2000],
        }


def _run_mcprobe(target: str, consent: bool, timeout: float | None = None) -> dict:
    """Run usb mcprobe --json --yes and return parsed result."""
    if not consent:
        return {
            "error": "consent required",
            "detail": (
                "usb_mcprobe requires consent=true. MCP transport is not "
                "a consent bypass. Set consent=true to execute."
            ),
        }

    cmd = [sys.executable, str(MCPROBE), "--yes", "--json", target]
    if timeout is not None:
        cmd.extend(["--timeout", str(timeout)])

    # stdin=DEVNULL: same rule as _run_secscan - never inherit the MCP
    # transport into a tool subprocess. `--yes` already bypasses mcprobe's
    # interactive stdin confirmation, so nothing reads stdin here.
    result = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", timeout=180,
        stdin=subprocess.DEVNULL,
    )

    stdout = result.stdout.strip()
    if not stdout:
        return {
            "error": "mcprobe produced no output",
            "exit_code": result.returncode,
            "stderr": result.stderr[:2000] if result.stderr else None,
        }

    try:
        json_start = stdout.find("{")
        if json_start < 0:
            return {
                "error": "no JSON in mcprobe output",
                "exit_code": result.returncode,
                "raw_output": stdout[:2000],
            }
        return json.loads(stdout[json_start:])
    except json.JSONDecodeError as exc:
        return {
            "error": f"invalid JSON from mcprobe: {exc}",
            "exit_code": result.returncode,
            "raw_output": stdout[:2000],
        }


# ---------------------------------------------------------------------------
# Read-only Trust Layer helpers
# ---------------------------------------------------------------------------

def _component(env_name: str, filename: str) -> Path | None:
    """Locate a sibling CLI component, allowing the same env overrides usb.sh uses."""
    override = os.environ.get(env_name)
    if override:
        candidate = Path(override)
        return candidate if candidate.is_file() else None
    candidate = Path(__file__).resolve().parent / filename
    return candidate if candidate.is_file() else None


def _missing_component(what: str, filename: str, env_name: str) -> dict:
    return {
        "ok": False,
        "error": f"{what} ({filename}) is not installed next to this MCP server",
        "hint": f"install the full CLI, or point {env_name} at {filename}",
    }


def _run_json_tool(cmd: list[str], timeout: int = 180) -> dict:
    """Run a component that prints JSON; 0/1 are meaningful, anything else is an error."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "the command timed out"}
    except OSError as exc:
        return {"ok": False, "error": f"the command could not start: {exc}"}

    stdout = (proc.stdout or "").strip()
    payload = None
    if stdout:
        try:
            payload = json.loads(stdout)
        except ValueError:
            start = stdout.find("{")
            if start >= 0:
                try:
                    payload = json.loads(stdout[start:])
                except ValueError:
                    payload = None
    if payload is None:
        return {
            "ok": False,
            "exitCode": proc.returncode,
            "error": "the command produced no JSON",
            "stderr": (proc.stderr or "")[:2000],
            "stdout": stdout[:2000],
        }
    return {
        "ok": proc.returncode in (0, 1),
        "exitCode": proc.returncode,
        "result": payload,
    }


def _run_verify(slug: str | None, target: str | None, verify_all: bool) -> dict:
    engine = _component("USB_INTEGRITY_BIN", "usb-integrity.py")
    if not engine:
        return _missing_component("the integrity engine", "usb-integrity.py", "USB_INTEGRITY_BIN")
    cmd = [sys.executable, str(engine), "verify", "--json"]
    if slug:
        cmd.append(str(slug))
    if verify_all or not slug:
        cmd.append("--all")
    if target:
        cmd.extend(["--target", str(target)])
    return _run_json_tool(cmd, timeout=240)


def _run_diff(old: str, new: str) -> dict:
    engine = _component("USB_INTEGRITY_BIN", "usb-integrity.py")
    if not engine:
        return _missing_component("the integrity engine", "usb-integrity.py", "USB_INTEGRITY_BIN")
    cmd = [sys.executable, str(engine), "diff", str(old), str(new), "--json"]
    return _run_json_tool(cmd)


def _run_sbom(fmt: str, analysis: bool) -> dict:
    engine = _component("USB_INTEGRITY_BIN", "usb-integrity.py")
    if not engine:
        return _missing_component("the integrity engine", "usb-integrity.py", "USB_INTEGRITY_BIN")
    cmd = [sys.executable, str(engine), "sbom", "--format", fmt]
    if not analysis:
        cmd.append("--no-analysis")
    return _run_json_tool(cmd)


def _run_findings_export(report: str | None, contracts: str | None, root: str | None) -> dict:
    entry = _component("USB_FINDINGS_BIN", "usb-findings.mjs")
    if not entry:
        return _missing_component("the findings exporter", "usb-findings.mjs", "USB_FINDINGS_BIN")
    node = shutil.which("node")
    if not node:
        return {"ok": False, "error": "node is required to render usb-findings/v1 evidence"}

    # The exporter writes exactly one file; it is a temp file that never leaves this call.
    with tempfile.TemporaryDirectory(prefix="usb-findings-") as tmp:
        out = Path(tmp) / "findings.json"
        cmd = [node, str(entry), "export", "--format", "guardian",
               "--root", str(root or "."), "--out", str(out)]
        cmd.extend(["--report", str(report)] if report else ["--contracts", str(contracts)])
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "the export timed out"}
        except OSError as exc:
            return {"ok": False, "error": f"the export could not start: {exc}"}
        if proc.returncode != 0 or not out.is_file():
            return {
                "ok": False,
                "exitCode": proc.returncode,
                "error": "the export refused to write a document",
                "stderr": (proc.stderr or "")[:2000],
            }
        try:
            document = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": f"the exported document is unreadable: {exc}"}
        findings = document.get("findings", [])
        return {
            "ok": True,
            "exitCode": proc.returncode,
            "schema": document.get("schema"),
            "findings": len(findings),
            "advisory": sum(1 for f in findings if f.get("kind") == "advisory"),
            "proposals": sum(1 for f in findings if f.get("proposed_operation")),
            "document": document,
        }


def _run_market_show(root: str, sig: str, pubkey: str) -> dict:
    entry = _component("USB_MARKET_BIN", "usb-market.mjs")
    if not entry:
        return _missing_component("the marketplace verifier", "usb-market.mjs", "USB_MARKET_BIN")
    node = shutil.which("node")
    if not node:
        return {"ok": False, "error": "node is required to verify marketplace artifacts"}
    cmd = [node, str(entry), "show", "--root", str(root), "--sig", str(sig),
           "--pubkey", str(pubkey), "--json"]
    return _run_json_tool(cmd)


def _run_market_verify(bundle: str | None, installed: bool, root: str | None,
                       sig: str | None, pubkey: str) -> dict:
    entry = _component("USB_MARKET_BIN", "usb-market.mjs")
    if not entry:
        return _missing_component("the marketplace verifier", "usb-market.mjs", "USB_MARKET_BIN")
    node = shutil.which("node")
    if not node:
        return {"ok": False, "error": "node is required to verify marketplace artifacts"}
    cmd = [node, str(entry), "verify", "--pubkey", str(pubkey), "--json"]
    if bundle:
        cmd.extend(["--bundle", str(bundle)])
    elif installed:
        if not root or not sig:
            return {"ok": False, "error": "installed=true needs root and sig"}
        cmd.extend(["--installed", "--root", str(root), "--sig", str(sig)])
    else:
        return {"ok": False, "error": "pass bundle, or installed=true with root and sig"}
    return _run_json_tool(cmd)


# ---------------------------------------------------------------------------
# MCP handlers
# ---------------------------------------------------------------------------

@server.list_tools()
async def handle_list_tools() -> list[types.Tool]:
    return [USB_SCAN_TOOL, USB_MCPROBE_TOOL, REPO_SCAN_TOOL,
            REPO_SCAN_PROFILES_TOOL, REPO_SCAN_FINDINGS_TOOL,
            REPO_SCAN_REPORT_TOOL, VERIFY_TOOL, DIFF_TOOL, SBOM_TOOL,
            FINDINGS_EXPORT_TOOL, MARKET_SHOW_TOOL, MARKET_VERIFY_TOOL]


@server.call_tool()
async def handle_call_tool(
    name: str, arguments: dict,
) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
    if name == "usb_scan":
        path = arguments.get("path")
        if not path:
            return [types.TextContent(
                type="text",
                text=json.dumps({"error": "path is required"}),
            )]
        baseline = arguments.get("baseline")
        result = _run_secscan(path, baseline)
        return [types.TextContent(
            type="text",
            text=json.dumps(result, ensure_ascii=False, indent=2),
        )]

    if name == "usb_mcprobe":
        target = arguments.get("target")
        consent = arguments.get("consent", False)
        if not target:
            return [types.TextContent(
                type="text",
                text=json.dumps({"error": "target is required"}),
            )]
        timeout = arguments.get("timeout")
        result = _run_mcprobe(target, consent, timeout)
        return [types.TextContent(
            type="text",
            text=json.dumps(result, ensure_ascii=False, indent=2),
        )]

    if name == "usb_repo_scan":
        path = arguments.get("path")
        if not path:
            return [types.TextContent(type="text", text=json.dumps({"error": "path is required"}))]
        result = _run_scanner(path, arguments.get("profile"))
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    if name == "usb_repo_scan_profiles":
        result = {"profiles": [{"name": "quick", "description": "bounded read-only pass"}]}
        return [types.TextContent(type="text", text=json.dumps(result, indent=2))]

    if name == "usb_repo_scan_findings":
        path = arguments.get("path")
        if not path:
            return [types.TextContent(type="text", text=json.dumps({"error": "path is required"}))]
        result = _run_scanner(path, arguments.get("profile"))
        if not result.get("ok"):
            return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]
        order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        minimum = arguments.get("severity", "low")
        if minimum not in order:
            return [types.TextContent(type="text", text=json.dumps({"error": f"unknown severity: {minimum}"}))]
        findings = [f for f in result["report"].get("findings", [])
                    if order.get(f.get("severity"), 0) >= order[minimum]]
        payload = {"exitCode": result["exitCode"], "findings": findings,
                   "count": len(findings), "severity": minimum}
        return [types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False, indent=2))]

    if name == "usb_repo_scan_report":
        path = arguments.get("path")
        if not path:
            return [types.TextContent(type="text", text=json.dumps({"error": "path is required"}))]
        result = _run_scanner(path, arguments.get("profile"))
        if not result.get("ok"):
            return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]
        return [types.TextContent(type="text",
                                  text=json.dumps(result["report"], ensure_ascii=False, indent=2))]

    if name == "usb_verify":
        slug = arguments.get("slug")
        verify_all = arguments.get("all")
        result = _run_verify(
            str(slug) if slug else None,
            str(arguments["target"]) if arguments.get("target") else None,
            True if verify_all is None else bool(verify_all),
        )
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    if name == "usb_diff":
        old, new = arguments.get("old"), arguments.get("new")
        if not old or not new:
            return [types.TextContent(type="text", text=json.dumps({"error": "old and new are required"}))]
        result = _run_diff(str(old), str(new))
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    if name == "usb_sbom":
        fmt = str(arguments.get("format", "cyclonedx"))
        if fmt not in ("cyclonedx", "spdx"):
            return [types.TextContent(type="text", text=json.dumps({"error": f"unknown format: {fmt}"}))]
        analysis = arguments.get("analysis")
        result = _run_sbom(fmt, True if analysis is None else bool(analysis))
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    if name == "usb_findings_export":
        report = arguments.get("report")
        contracts = arguments.get("contracts")
        if bool(report) == bool(contracts):
            return [types.TextContent(type="text", text=json.dumps({
                "error": "pass exactly one of report or contracts",
            }))]
        result = _run_findings_export(
            str(report) if report else None,
            str(contracts) if contracts else None,
            str(arguments["root"]) if arguments.get("root") else None,
        )
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    if name == "usb_market_show":
        root, sig, pubkey = arguments.get("root"), arguments.get("sig"), arguments.get("pubkey")
        if not root or not sig or not pubkey:
            return [types.TextContent(type="text", text=json.dumps({"error": "root, sig and pubkey are required"}))]
        result = _run_market_show(str(root), str(sig), str(pubkey))
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    if name == "usb_market_verify":
        pubkey = arguments.get("pubkey")
        if not pubkey:
            return [types.TextContent(type="text", text=json.dumps({"error": "pubkey is required"}))]
        result = _run_market_verify(
            str(arguments["bundle"]) if arguments.get("bundle") else None,
            bool(arguments.get("installed")),
            str(arguments["root"]) if arguments.get("root") else None,
            str(arguments["sig"]) if arguments.get("sig") else None,
            str(pubkey),
        )
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    return [types.TextContent(
        type="text",
        text=json.dumps({"error": f"unknown tool: {name}"}),
    )]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def _main():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def main():
    parser = argparse.ArgumentParser(
        prog="usb mcp",
        description="USB MCP server - stdio transport for AI agents",
    )
    parser.parse_args()  # no args needed for stdio mode
    asyncio.run(_main())


if __name__ == "__main__":
    main()
