#!/usr/bin/env node
// Scanner core conformance suite (offline, adversarial fixtures).
//
// Builds packages/scanner and runs it against a tree that contains the things a
// read-only scanner must get right: a secret in a normal file, a PEM key, a
// minified/large file, a binary, an ignored dependency tree, and a symlink that
// points outside the root. Also snapshots the tree before and after to prove
// nothing was written.
//
// Run: node scripts/check-scanner.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "scanner");
const dist = path.join(pkg, "dist", "index.js");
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

function snapshot(dir) {
  const out = [];
  function walk(current, rel) {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = path.join(current, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) { out.push(`${relPath}:link`); continue; }
      if (entry.isDirectory()) { walk(abs, relPath); continue; }
      const stat = fs.statSync(abs);
      const hash = crypto.createHash("sha256").update(fs.readFileSync(abs)).digest("hex");
      out.push(`${relPath}:${stat.size}:${stat.mtimeMs}:${hash}`);
    }
  }
  walk(dir, "");
  return out;
}

function write(rel, content) {
  const abs = path.join(tmp, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-scanner-check-"));
const outside = fs.mkdtempSync(path.join(os.tmpdir(), "usb-scanner-outside-"));

async function main() {
  build();
  check("scanner package builds", fs.existsSync(dist), dist);
  const scanner = await import(pathToFileURL(dist).href);

  write("src/app.ts", 'const apiKey = "s3cr3t-value-abcdefgh12345678";\n');
  write("keys/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n");
  write("docs/readme.md", "# nothing to see here\n");
  write("node_modules/dep/leak.ts", "const k = 'AKIAABCDEFGHIJKLMNOP';\n");
  write("big/generated.js", "x".repeat(600 * 1024));
  write("bin/blob.dat", Buffer.from([0x00, 0x01, 0x02, 0x41, 0x00]));
  fs.writeFileSync(path.join(outside, "outside.txt"), "const token = 'ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n");

  let symlinkSupported = true;
  try {
    fs.symlinkSync(path.join(outside, "outside.txt"), path.join(tmp, "escape.txt"));
  } catch {
    symlinkSupported = false;
  }

  const before = snapshot(tmp);
  const report = await scanner.scanRepository({ root: tmp, profile: "quick" });
  const after = snapshot(tmp);

  check("report is read-only and claims it", report.readOnly === true
    && report.schema === "usb-scanner-report/v1");

  const rules = new Set(report.findings.map((f) => f.ruleId));
  check("detects a credential-shaped assignment", rules.has("secret/generic-assignment"));
  check("detects PEM private key material", rules.has("secret/private-key"));
  check("ignores files under node_modules", !report.findings.some((f) => f.file.startsWith("node_modules/")));
  check("ignores the oversized generated file", !report.findings.some((f) => f.file.startsWith("big/")));
  check("ignores the binary blob", report.summary.filesSkipped >= 1);

  const rawSecrets = ["s3cr3t-value-abcdefgh12345678", "BEGIN OPENSSH PRIVATE KEY"];
  check("evidence is redacted, never raw", report.findings.every((f) =>
    !rawSecrets.some((secret) => f.evidence.includes(secret))));

  if (symlinkSupported) {
    check("symlink is skipped, its target is not scanned",
      !report.findings.some((f) => f.file === "escape.txt")
      && report.summary.symlinksSkipped >= 1);
  } else {
    console.log("-- symlink case\nSKIP (symlinks unavailable here)");
  }

  check("scanner wrote nothing to the tree", JSON.stringify(before) === JSON.stringify(after));
  check("report is deterministic", JSON.stringify(report) === JSON.stringify(
    await scanner.scanRepository({ root: tmp, profile: "quick" })));

  check("severity summary and ok flag agree", report.ok === false
    && report.summary.bySeverity.critical >= 1
    && report.summary.bySeverity.medium >= 1
    && scanner.highestSeverity(report) === "critical");

  const cleanDir = fs.mkdtempSync(path.join(os.tmpdir(), "usb-scanner-clean-"));
  fs.writeFileSync(path.join(cleanDir, "a.md"), "# clean\n");
  const clean = await scanner.scanRepository({ root: cleanDir, profile: "quick" });
  check("clean tree is ok", clean.ok === true && clean.findings.length === 0);
  fs.rmSync(cleanDir, { recursive: true, force: true });

  fs.rmSync(tmp, { recursive: true, force: true });
  fs.rmSync(outside, { recursive: true, force: true });

  return failures.length ? 1 : 0;
}

main().then((code) => {
  console.log();
  console.log(code ? `scanner checks FAILED (${failures.length})` : "scanner checks passed");
  process.exit(code);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
