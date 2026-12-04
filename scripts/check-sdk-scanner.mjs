#!/usr/bin/env node
// SDK scanner re-export conformance (offline).
//
// Proves the SDK exposes the *same* engine rather than a copy:
//   - packages/scanner builds, then the SDK builds against its declarations;
//   - `@peepsick/usb-sdk/scanner` re-exports the engine's function objects
//     (identity check, not just "it works");
//   - a real scan through the SDK surface returns the same report the engine
//     returns;
//   - the emitted declaration file carries the scanner types.
//
// Run: node scripts/check-sdk-scanner.mjs
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const scannerPkg = path.join(root, "packages", "scanner");
const sdkPkg = path.join(root, "packages", "sdk");
const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function build(project, label) {
  const r = spawnSync(process.execPath, [tsc, "-p", project], { encoding: "utf8" });
  if (r.status !== 0) {
    console.error(`build failed: ${label}`);
    console.error(r.stdout || "", r.stderr || "");
    throw new Error(`could not build ${label}`);
  }
}

// The published SDK resolves the scanner as a peer dependency. In this repo the
// package is a sibling, so link it into the SDK's node_modules for the runtime
// import; CI does the same through this script.
function linkScanner() {
  const scope = path.join(sdkPkg, "node_modules", "@peepsick");
  fs.mkdirSync(scope, { recursive: true });
  const target = path.join(scope, "usb-scanner");
  try {
    fs.rmSync(target, { recursive: true, force: true });
  } catch {
    /* nothing to remove */
  }
  fs.symlinkSync(scannerPkg, target, process.platform === "win32" ? "junction" : "dir");
}

async function main() {
  build(path.join(scannerPkg, "tsconfig.json"), "scanner");
  build(path.join(sdkPkg, "tsconfig.json"), "sdk");
  check("SDK emits a scanner entry point", fs.existsSync(path.join(sdkPkg, "dist", "scanner.js")));
  check("SDK emits scanner declarations",
    fs.existsSync(path.join(sdkPkg, "dist", "scanner.d.ts"))
    && fs.readFileSync(path.join(sdkPkg, "dist", "scanner.d.ts"), "utf8").includes("ScanReport"));

  linkScanner();
  const scanner = await import(pathToFileURL(path.join(scannerPkg, "dist", "index.js")).href);
  const sdkScanner = await import(pathToFileURL(path.join(sdkPkg, "dist", "scanner.js")).href);

  check("re-export is the same function object, not a copy",
    sdkScanner.scanRepository === scanner.scanRepository
    && sdkScanner.highestSeverity === scanner.highestSeverity);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-sdk-scanner-"));
  fs.writeFileSync(path.join(tmp, "app.ts"), 'const apiKey = "abcdefghijklmnop123456";\n');
  const viaSdk = await sdkScanner.scanRepository({ root: tmp, profile: "quick" });
  const direct = await scanner.scanRepository({ root: tmp, profile: "quick" });
  check("scan through the SDK equals the engine report",
    JSON.stringify(viaSdk) === JSON.stringify(direct) && viaSdk.findings.length >= 1);
  check("highestSeverity works through the SDK surface",
    sdkScanner.highestSeverity(viaSdk) === "medium");
  fs.rmSync(tmp, { recursive: true, force: true });

  return failures.length ? 1 : 0;
}

main().then((code) => {
  console.log();
  console.log(code ? `SDK scanner checks FAILED (${failures.length})` : "SDK scanner checks passed");
  process.exit(code);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
