#!/usr/bin/env python3
"""usb mcp - MCP stdio server exposing USB scan and mcprobe as tools.

Thin transport layer over existing CLI tools. No new scanner logic,
no new probe logic, no new capability taxonomy.

Tools:
  usb_scan      - deterministic skill contract scan (wraps usb secscan --json)
  usb_mcprobe   - runtime MCP server observation (wraps usb mcprobe --json)
                  REQUIRES consent=true; MCP transport is NOT a bypass.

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
from pathlib import Path

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

TOOL = "usb-mcp"
VERSION = "0.1.0"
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
# MCP handlers
# ---------------------------------------------------------------------------

@server.list_tools()
async def handle_list_tools() -> list[types.Tool]:
    return [USB_SCAN_TOOL, USB_MCPROBE_TOOL, REPO_SCAN_TOOL,
            REPO_SCAN_PROFILES_TOOL, REPO_SCAN_FINDINGS_TOOL,
            REPO_SCAN_REPORT_TOOL]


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
