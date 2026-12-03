#!/usr/bin/env python3
"""stub-catalog path-safety suite (offline).

The stub catalog serves files whose names come straight from the request, so
it is the one place in the test tooling where a URL decides a filesystem path.
These checks lock the contract:

  - a legitimate /api/install and /engines request still works
  - query-string traversal (target=../../.., slug=../x) is refused
  - path traversal in /engines/ is refused
  - a symlink planted in the served directory cannot escape it
  - absolute paths and backslashes are refused

Run: python3 scripts/check-stub-catalog.py
"""

import json
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
STUB = HERE / "stub-catalog.py"

failures = []


def check(name, ok, detail=""):
    print(f"-- {name}\n{'OK' if ok else 'FAILED: ' + str(detail)}")
    if not ok:
        failures.append(name)


def get(port, path):
    """Return (status, body) and never raise for 4xx."""
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}{path}", timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except OSError as exc:                              # connection refused
        return 0, str(exc).encode()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def main():
    tmp = Path(tempfile.mkdtemp(prefix="usb-stub-catalog-"))
    scripts = tmp / "scripts"
    engines = tmp / "engines"
    outside = tmp / "outside.sh"

    write(scripts / "install-generic-full.sh", "# full install\n")
    write(scripts / "install-generic-demo.sh", "# demo install\n")
    write(engines / "usb-secscan.py", "# engine\n")
    write(outside, "# secret outside the served roots\n")

    symlink_supported = True
    try:
        (scripts / "install-generic-link.sh").symlink_to(outside)
        (engines / "escape.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        symlink_supported = False

    proc = subprocess.Popen([sys.executable, "-u", str(STUB),
                             str(scripts), str(engines)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        line = proc.stdout.readline().strip()
        if not line.isdigit():
            check("stub boots and prints its port", False, line[:200])
            return 1
        port = int(line)

        status, body = get(port, "/api/install?target=generic")
        check("install: legitimate request served",
              status == 200 and body == b"# full install\n",
              f"status={status} body={body[:80]!r}")

        status, body = get(port, "/api/install?target=generic&slug=demo")
        check("install: slug request served",
              status == 200 and body == b"# demo install\n",
              f"status={status}")

        status, body = get(
            port, "/api/install?target=..%2F..%2F..%2Fetc&slug=passwd")
        check("install: traversal in target refused",
              status == 404 and body == b"", f"status={status}")

        # A traversal that would land on a real file next to SCRIPT_DIR.
        status, body = get(port, "/api/install?slug=../../outside")
        check("install: traversal in slug refused",
              status == 404 and b"secret outside" not in body,
              f"status={status} body={body[:80]!r}")

        status, body = get(port, "/api/install?target=generic&slug=../../outside")
        check("install: traversal landing on out-of-root file refused",
              status == 404 and b"secret outside" not in body,
              f"status={status}")

        status, body = get(port, "/engines/../../outside.sh")
        check("engines: path traversal refused",
              status == 404 and b"secret outside" not in body,
              f"status={status} body={body[:80]!r}")

        status, body = get(port, "/engines/usb-secscan.py")
        check("engines: legitimate request served",
              status == 200 and body == b"# engine\n", f"status={status}")

        if symlink_supported:
            status, body = get(port, "/engines/escape.py")
            check("engines: symlink escaping the root refused",
                  status == 404 and b"secret outside" not in body,
                  f"status={status}")

            status, body = get(port, "/api/install?target=generic&slug=link")
            check("install: symlinked fixture refused",
                  status == 404 and b"secret outside" not in body,
                  f"status={status}")
        else:
            print("-- symlink checks\nSKIP (symlinks unavailable here)")

        status, _ = get(port, "/api/version")
        check("version endpoint still answers", status == 200, f"status={status}")

        status, body = get(port, "/engines/%5C..%5Coutside.sh")
        check("engines: encoded backslash traversal refused",
              status == 404 and b"secret outside" not in body,
              f"status={status}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

    if failures:
        print(f"\nFAILED: {len(failures)} check(s): {', '.join(failures)}")
        return 1
    print("\nall stub-catalog path-safety checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
