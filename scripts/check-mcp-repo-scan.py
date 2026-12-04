#!/usr/bin/env python3
"""MCP repo-scan tools conformance (offline, stdio transport).

Starts the real `usb-mcp.py` over stdio and proves:
  - the existing tools (usb_scan, usb_mcprobe) are still advertised;
  - the four repo-scan tools are advertised;
  - usb_repo_scan returns the engine report and its exit code;
  - usb_repo_scan_findings filters by minimum severity;
  - usb_repo_scan_profiles reports what the engine actually supports;
  - with the scanner missing, a scan reports an error instead of an empty result.

Run: python3 scripts/check-mcp-repo-scan.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MCP = ROOT / "packages/cli/bin/usb-mcp.py"
SCANNER = ROOT / "packages/scanner/bin/usb-scan.mjs"

failures = []


def check(name, ok, detail=""):
    print(f"-- {name}\n{'OK' if ok else 'FAILED: ' + str(detail)}")
    if not ok:
        failures.append(name)


class Client:
    def __init__(self, env):
        # stderr goes to a file, not a pipe: a crashed server must not deadlock
        # the reader, and its message is the only real diagnosis we get.
        self.stderr_file = tempfile.NamedTemporaryFile(
            mode="w+", prefix="usb-mcp-stderr-", suffix=".log", delete=False)
        self.stderr_path = self.stderr_file.name
        self.proc = subprocess.Popen(
            [sys.executable, str(MCP)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.stderr_file, text=True, env=env, bufsize=1)
        self.next_id = 0

    def stderr_tail(self, limit=2000):
        try:
            self.stderr_file.flush()
            with open(self.stderr_path, encoding="utf-8", errors="replace") as handle:
                return handle.read()[-limit:]
        except OSError:
            return ""

    def describe(self):
        return (f"returncode={self.proc.poll()} stderr={self.stderr_tail()!r}")

    def call(self, method, params=None):
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(
                    f"MCP server closed its stdout ({self.describe()})")
            try:
                payload = json.loads(line)
            except ValueError:
                continue
            if payload.get("id") == self.next_id:
                return payload

    def notify(self, method, params=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()
        finally:
            try:
                self.stderr_file.close()
            except Exception:
                pass


def text_of(response):
    return response["result"]["content"][0]["text"]


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="usb-mcp-scan-"))
    (tmp / "app.ts").write_text('const apiKey = "abcdefghijklmnop123456";\n', encoding="utf-8")
    clean = tmp / "clean"
    clean.mkdir()
    (clean / "a.md").write_text("# clean\n", encoding="utf-8")

    # Environment evidence before any protocol call: the CI failure was the
    # server exiting on startup, which is invisible without these facts.
    node = shutil.which("node")
    check("node is on PATH", node is not None, node)
    check("scanner entry exists", SCANNER.is_file(), str(SCANNER))
    import_probe = subprocess.run(
        [sys.executable, "-c", "import mcp"], capture_output=True, text=True)
    check("the MCP python package is importable",
          import_probe.returncode == 0,
          (import_probe.stderr or "exit %d" % import_probe.returncode).strip()[:400])

    env = dict(os.environ)
    if SCANNER.is_file():
        env["USB_SCANNER_BIN"] = str(SCANNER)

    client = Client(env)
    try:
        client.call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                   "clientInfo": {"name": "check", "version": "0"}})
        client.notify("notifications/initialized")

        tools = client.call("tools/list")["result"]["tools"]
        names = {tool["name"] for tool in tools}
        check("existing tools are preserved", {"usb_scan", "usb_mcprobe"} <= names, sorted(names))
        check("repo-scan tools are advertised",
              {"usb_repo_scan", "usb_repo_scan_profiles",
               "usb_repo_scan_findings", "usb_repo_scan_report"} <= names, sorted(names))

        scan = json.loads(text_of(client.call("tools/call", {
            "name": "usb_repo_scan", "arguments": {"path": str(tmp)}})))
        check("usb_repo_scan returns the engine report and exit code",
              scan.get("ok") is True and scan.get("exitCode") == 1
              and scan["report"]["findings"], scan)

        findings = json.loads(text_of(client.call("tools/call", {
            "name": "usb_repo_scan_findings",
            "arguments": {"path": str(tmp), "severity": "high"}})))
        check("usb_repo_scan_findings filters by minimum severity",
              findings.get("count") == 0, findings)

        profiles = json.loads(text_of(client.call("tools/call", {
            "name": "usb_repo_scan_profiles", "arguments": {}})))
        check("usb_repo_scan_profiles reports real capabilities",
              [p["name"] for p in profiles.get("profiles", [])] == ["quick"], profiles)

        report = json.loads(text_of(client.call("tools/call", {
            "name": "usb_repo_scan_report",
            "arguments": {"path": str(clean)}})))
        check("usb_repo_scan_report returns the schema for a clean tree",
              report.get("schema") == "usb-scanner-report/v1" and report.get("ok") is True, report)

        bad_env = dict(env)
        bad_env["USB_SCANNER_BIN"] = str(tmp / "missing.mjs")
        bad_client = Client(bad_env)
        try:
            bad_client.call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                           "clientInfo": {"name": "check", "version": "0"}})
            bad_client.notify("notifications/initialized")
            failed = json.loads(text_of(bad_client.call("tools/call", {
                "name": "usb_repo_scan", "arguments": {"path": str(tmp)}})))
            check("missing scanner is an error, not a clean result",
                  failed.get("ok") is False and "error" in failed, failed)
        finally:
            bad_client.close()
    finally:
        client.close()

    print()
    if failures:
        print(f"MCP repo-scan checks FAILED ({len(failures)}): {', '.join(failures)}")
        return 1
    print("MCP repo-scan checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
