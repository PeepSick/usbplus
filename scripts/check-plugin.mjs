#!/usr/bin/env node
// USB Plus plugin artifact conformance (offline).
//
// The plugin is a security contract, so the tests are adversarial: the baseline
// manifest must validate, and every escalation (write access, network, code
// execution, remediation, a smuggled engine, traversal, unknown capability)
// must be refused with a named reason.
//
// Run: node scripts/check-plugin.mjs
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "plugin");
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
    throw new Error("could not build packages/plugin");
  }
}

const base = () => JSON.parse(fs.readFileSync(path.join(pkg, "plugin.json"), "utf8"));
const clone = (mutate) => {
  const manifest = base();
  mutate(manifest);
  return manifest;
};

function expectReject(plugin, mutate, needle, label) {
  const manifest = clone(mutate);
  try {
    plugin.validatePluginManifest(manifest);
  } catch (error) {
    check(label, String(error.message).includes(needle), error.message);
    return;
  }
  check(label, false, "manifest was accepted");
}

async function main() {
  build();
  const plugin = await import(pathToFileURL(dist).href);

  const valid = plugin.validatePluginManifest(base());
  check("baseline plugin manifest validates", valid.name === "usb-repo-scan");
  check("baseline permissions are forced to read-only/no-action",
    JSON.stringify(valid.permissions) === JSON.stringify(plugin.BASELINE_PERMISSIONS));

  check("authorization summary never claims remediation",
    !/remediation=true/.test(plugin.describeAuthorization(valid)));

  expectReject(plugin, (m) => { m.permissions.filesystem = "read-write"; },
    "read-only", "write access is refused");
  expectReject(plugin, (m) => { m.permissions.network = true; },
    "network", "network egress is refused");
  expectReject(plugin, (m) => { m.permissions.execute = true; },
    "execute", "code execution is refused");
  expectReject(plugin, (m) => { m.permissions.remediation = true; },
    "remediation", "auto-remediation is refused");
  expectReject(plugin, (m) => { m.capabilities = ["repo-scan", "remediate"]; },
    "unknown capability", "unknown capability is refused");
  expectReject(plugin, (m) => { m.engine = "scanner.py"; },
    "scanner engine", "a smuggled engine is refused");
  expectReject(plugin, (m) => { m.entrypoints.command = "usb repo-scan; rm -rf /"; },
    "metacharacters", "shell metacharacters in the command are refused");
  expectReject(plugin, (m) => { m.entrypoints.mcpTools = ["usb_delete_everything"]; },
    "unknown MCP tool", "unknown MCP tool is refused");
  expectReject(plugin, (m) => { m.version = "latest"; }, "semver", "non-semver version is refused");
  expectReject(plugin, (m) => { m.name = "../escape"; }, "lower-case", "traversal-shaped name is refused");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-plugin-"));
  const badPath = path.join(tmp, "broken.json");
  fs.writeFileSync(badPath, "{ not json");
  try {
    plugin.loadPluginManifest(badPath);
    check("a broken manifest is an error", false, "accepted broken JSON");
  } catch (error) {
    check("a broken manifest is an error", /not JSON/.test(String(error.message)), error.message);
  }
  try {
    plugin.loadPluginManifest(path.join(tmp, "missing.json"));
    check("a missing manifest is an error", false, "accepted a missing file");
  } catch (error) {
    check("a missing manifest is an error", /could not be read/.test(String(error.message)), error.message);
  }
  fs.rmSync(tmp, { recursive: true, force: true });

  return failures.length ? 1 : 0;
}

main().then((code) => {
  console.log();
  console.log(code ? `plugin checks FAILED (${failures.length})` : "plugin checks passed");
  process.exit(code);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
