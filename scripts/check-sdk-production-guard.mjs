#!/usr/bin/env node
// Production-artifact verification for the allowUnsignedInstaller guard.
//
// scripts/check-sdk-installer.mjs runs against a registry constructed in the
// test process, from source, with NODE_ENV unset. That proves the guard's logic
// but not the thing operators actually deploy: a **compiled** SDK inside a
// process that says NODE_ENV=production. This suite closes that gap.
//
// It builds packages/sdk/dist, then runs child Node processes against that
// artifact - exactly the code `npm publish` would ship - under a production
// environment, and asserts:
//
//   1. production + allowUnsignedInstaller, no second signal  -> refuses
//   2. production + allowUnsignedInstaller + signal           -> starts, warns
//   3. production, no opt-out at all                          -> starts silently
//   4. the repository's deployment configs do not carry the flag or env var
//
// Run: node scripts/check-sdk-production-guard.mjs
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const dist = path.join(root, "packages", "sdk", "dist", "index.js");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function buildSdk() {
  const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
  const r = spawnSync(process.execPath,
    [tsc, "-p", path.join(root, "packages", "sdk", "tsconfig.json")],
    { encoding: "utf8" });
  if (r.status !== 0) {
    console.error(r.stdout || "", r.stderr || "");
    throw new Error("could not build packages/sdk");
  }
}

// A throwaway program that imports the compiled artifact - not the source.
function childSource() {
  return `
import { SkillRegistry } from ${JSON.stringify(pathToFileURL(dist).href)};
const registry = new SkillRegistry({
  baseUrl: "http://127.0.0.1:9",
  allowUnsignedInstaller: true,
});
console.log("constructed", registry.constructor.name);
`;
}

function runChild(env) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "usb-prod-guard-"));
  const file = path.join(dir, "probe.mjs");
  fs.writeFileSync(file, childSource(), "utf8");
  try {
    return spawnSync(process.execPath, [file], {
      encoding: "utf8",
      env: { ...process.env, ...env },
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function scanDeploymentConfigs() {
  const candidates = [
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "next.config.ts",
    "next.config.js",
    "next.config.mjs",
    "vercel.json",
    ".env.example",
  ].filter((rel) => fs.existsSync(path.join(root, rel)));
  const hits = [];
  for (const rel of candidates) {
    const text = fs.readFileSync(path.join(root, rel), "utf8");
    text.split(/\r?\n/).forEach((line, index) => {
      if (line.includes("allowUnsignedInstaller")
          || line.includes("USB_ALLOW_UNSIGNED_INSTALLER")) {
        hits.push(`${rel}:${index + 1}`);
      }
    });
  }
  return { candidates, hits };
}

function main() {
  buildSdk();
  check("compiled artifact exists", fs.existsSync(dist), dist);

  const prod = { NODE_ENV: "production", USB_ALLOW_UNSIGNED_INSTALLER: undefined };

  const refused = runChild(prod);
  const refusedOut = `${refused.stdout || ""}${refused.stderr || ""}`;
  check("production build refuses the opt-out without the second signal",
    refused.status === 1
      && refusedOut.includes("production")
      && refusedOut.includes("USB_ALLOW_UNSIGNED_INSTALLER")
      && !refusedOut.includes("constructed"),
    `status=${refused.status} out=${refusedOut.slice(0, 300)}`);

  const allowed = runChild({ ...prod, USB_ALLOW_UNSIGNED_INSTALLER: "1" });
  const allowedOut = `${allowed.stdout || ""}${allowed.stderr || ""}`;
  check("production build starts with the explicit signal, and warns",
    allowed.status === 0
      && allowedOut.includes("constructed")
      && /UNSIGNED installer mode/.test(allowedOut),
    `status=${allowed.status} out=${allowedOut.slice(0, 300)}`);

  // A production process that never asks for the opt-out must stay silent: no
  // warning noise for the normal case.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "usb-prod-plain-"));
  const file = path.join(dir, "probe.mjs");
  fs.writeFileSync(file, `
import { SkillRegistry } from ${JSON.stringify(pathToFileURL(dist).href)};
new SkillRegistry({ baseUrl: "http://127.0.0.1:9" });
console.log("constructed");
`, "utf8");
  let plain;
  try {
    plain = spawnSync(process.execPath, [file], { encoding: "utf8", env: { ...process.env, ...prod } });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const plainOut = `${plain.stdout || ""}${plain.stderr || ""}`;
  check("production build without the opt-out starts quietly",
    plain.status === 0 && plainOut.includes("constructed")
      && !/UNSIGNED installer mode/.test(plainOut),
    `status=${plain.status} out=${plainOut.slice(0, 300)}`);

  const scan = scanDeploymentConfigs();
  check("deployment configs do not enable the opt-out",
    scan.hits.length === 0,
    `${scan.hits.join(", ")} (scanned: ${scan.candidates.join(", ") || "none present"})`);

  return failures.length ? 1 : 0;
}

const code = main();
console.log();
console.log(code
  ? `production guard checks FAILED (${failures.length}): ${failures.join(", ")}`
  : "production guard checks passed");
process.exit(code);
