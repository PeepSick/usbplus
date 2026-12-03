#!/usr/bin/env node
// Guard rail: `allowUnsignedInstaller` disables the only check that survives a
// compromised catalog host. In the SDK it is a documented, deliberate opt-out
// (and production requires USB_ALLOW_UNSIGNED_INSTALLER=1 on top). What must
// never happen is the flag appearing somewhere else - an app's agent setup, an
// example, a deployment manifest - because that would silence signature
// verification for every install that process makes.
//
// So: the flag may only be mentioned in the files that define, document or
// test it. Anywhere else is a failure with the offending location printed.
//
// Run: node scripts/check-unsigned-installer-usage.mjs
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

const TOKENS = ["allowUnsignedInstaller", "USB_ALLOW_UNSIGNED_INSTALLER"];

// Files allowed to mention the flag: its definition, its docs, its tests, and
// this guard (which necessarily contains the strings it searches for).
const ALLOWED = new Set([
  "packages/sdk/src/index.ts",
  "packages/sdk/README.md",
  "scripts/check-sdk-installer.mjs",
  "scripts/check-sdk-production-guard.mjs",
  "scripts/check-unsigned-installer-usage.mjs",
]);

const SKIP_DIRS = new Set([
  ".git", "node_modules", ".next", "dist", "coverage", "__pycache__", "bench",
]);
const EXTENSIONS = new Set([
  ".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".md", ".yml", ".yaml",
  ".py", ".sh", ".env", ".toml",
]);

const findings = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".") && entry.name !== ".github"
        && entry.name !== ".gitignore") {
      // Hidden dirs other than .github hold caches; skip them.
      if (entry.isDirectory()) continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(full);
      continue;
    }
    if (!EXTENSIONS.has(path.extname(entry.name))) continue;
    const rel = path.relative(root, full).split(path.sep).join("/");
    // Documentation is allowed to discuss the flag: the point of the guard is
    // to catch it in executable configuration, not to censor the analysis that
    // explains why it is dangerous.
    if (ALLOWED.has(rel) || rel.startsWith("docs/")) continue;
    let text;
    try {
      text = fs.readFileSync(full, "utf8");
    } catch {
      continue;
    }
    text.split(/\r?\n/).forEach((line, index) => {
      for (const token of TOKENS) {
        if (line.includes(token)) {
          findings.push(`${rel}:${index + 1}: ${token}`);
        }
      }
    });
  }
}

walk(root);

if (findings.length) {
  console.log("unsigned-installer flag found outside the files that own it:");
  for (const finding of findings) console.log(`  ${finding}`);
  console.log(
    "\nPinning a catalogue key (installerPublicKey) is the supported answer; "
    + "allowing unsigned installers in an application config disables the "
    + "signature check for every install it makes.",
  );
  process.exit(1);
}

console.log(
  `unsigned-installer guard: ${ALLOWED.size} owning files, no stray usage`,
);
