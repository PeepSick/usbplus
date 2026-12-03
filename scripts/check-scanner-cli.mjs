#!/usr/bin/env node
// `usb scan` CLI surface conformance (offline).
//
// Proves the command delegates to the shared core instead of re-implementing it:
// the JSON it prints must equal the report the engine returns for the same tree.
// Also pins the exit-code contract (0 clean, 1 high/critical, 2 failure) and
// that a scanner that cannot run is reported as a failure, never as "clean".
//
// Run: node scripts/check-scanner-cli.mjs
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "scanner");
const dist = path.join(pkg, "dist", "index.js");
const cli = path.join(root, "packages", "cli", "bin", "usb.sh");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function build() {
  const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
  const r = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")], { encoding: "utf8" });
  if (r.status !== 0) {
    console.error(r.stdout || "", r.stderr || "");
    throw new Error("could not build packages/scanner");
  }
}

// Git Bash on Windows eats backslashes in argv, and the `bash` on PATH may be
// the WSL stub (which cannot see C:/ paths). Prefer Git Bash explicitly.
export function bashExecutable() {
  if (process.platform !== "win32") return "bash";
  const roots = [process.env.ProgramFiles, process.env.LOCALAPPDATA].filter(Boolean);
  const candidates = roots.flatMap((base) => [
    path.join(base, "Git", "bin", "bash.exe"),
    path.join(base, "Git", "usr", "bin", "bash.exe"),
    path.join(base, "Programs", "Git", "bin", "bash.exe"),
  ]);
  return candidates.find((p) => fs.existsSync(p)) ?? "bash";
}

const bashPath = (p) => (process.platform === "win32" ? p.replace(/\\/g, "/") : p);

function runCli(args, env = {}) {
  const forwarded = args.map((arg) => (path.isAbsolute(arg) ? bashPath(arg) : arg));
  return spawnSync(bashExecutable(), [bashPath(cli), "repo-scan", ...forwarded], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

async function main() {
  build();
  const engine = await import(pathToFileURL(dist).href);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-scan-cli-"));
  fs.writeFileSync(path.join(tmp, "app.ts"), 'const apiKey = "abcdefghijklmnop123456";\n');

  const r = runCli(["--root", tmp, "--json"]);
  let report = null;
  try { report = JSON.parse(r.stdout); } catch { /* asserted below */ }

  check("usb repo-scan prints a JSON report", report !== null && report.schema === "usb-scanner-report/v1");
  check("usb repo-scan exits 1 when any finding is present", r.status === 1,
    `exit=${r.status} stderr=${(r.stderr || "").slice(0, 200)}`);
  check("usb repo-scan reports findings from the shared engine",
    report !== null && report.findings.length >= 1
    && report.findings.some((f) => f.ruleId === "secret/generic-assignment"));

  const direct = await engine.scanRepository({ root: tmp, profile: "quick" });
  check("CLI output equals the engine report (no second implementation)",
    report !== null && JSON.stringify(report) === JSON.stringify(direct));

  const clean = fs.mkdtempSync(path.join(os.tmpdir(), "usb-scan-clean-"));
  fs.writeFileSync(path.join(clean, "a.md"), "# clean\n");
  const rc = runCli(["--root", clean, "--json"]);
  const cleanReport = rc.stdout ? JSON.parse(rc.stdout) : null;
  check("clean tree exits 0 and says ok", rc.status === 0 && cleanReport?.ok === true,
    `exit=${rc.status}`);

  const bad = runCli(["--profile", "nope"]);
  check("unknown profile is a usage error (exit 2)", bad.status === 2 && /unknown profile/.test(bad.stderr));

  const missing = runCli(["--root", tmp], { USB_SCANNER_BIN: bashPath(path.join(tmp, "nope.mjs")) });
  check("missing scanner is a failure, not a clean result",
    missing.status === 2 && /missing file/.test(missing.stderr));

  fs.rmSync(tmp, { recursive: true, force: true });
  fs.rmSync(clean, { recursive: true, force: true });
  return failures.length ? 1 : 0;
}

main().then((code) => {
  console.log();
  console.log(code ? `scanner CLI checks FAILED (${failures.length})` : "scanner CLI checks passed");
  process.exit(code);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
