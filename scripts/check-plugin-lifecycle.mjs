#!/usr/bin/env node
// Plugin lifecycle conformance (offline, adversarial).
//
// Six security cases the lifecycle must hold, plus the CLI wiring smoke test:
//   1. invalid manifest            -> nothing written
//   2. duplicate install           -> no silent overwrite
//   3. tampered artifact           -> verify fails
//   4. symlink / traversal         -> refused, nothing outside the root
//   5. remove                      -> other plugins untouched
//   6. partial install             -> never reported as installed
//
// Run: node scripts/check-plugin-lifecycle.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "plugin");
const bin = path.join(pkg, "bin", "usb-plugin.mjs");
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
    throw new Error("could not build packages/plugin");
  }
}

const bashPath = (p) => (process.platform === "win32" ? p.replace(/\\/g, "/") : p);
function bashExecutable() {
  if (process.platform !== "win32") return "bash";
  const roots = [process.env.ProgramFiles, process.env.LOCALAPPDATA].filter(Boolean);
  const candidates = roots.flatMap((base) => [
    path.join(base, "Git", "bin", "bash.exe"),
    path.join(base, "Git", "usr", "bin", "bash.exe"),
    path.join(base, "Programs", "Git", "bin", "bash.exe"),
  ]);
  return candidates.find((p) => fs.existsSync(p)) ?? "bash";
}

function run(args) {
  return spawnSync(process.execPath, [bin, ...args], { encoding: "utf8" });
}

function runCli(args) {
  return spawnSync(bashExecutable(), [bashPath(cli), "plugin", ...args.map(bashPath)],
    { encoding: "utf8" });
}

function manifest(name, overrides = {}) {
  return {
    schema: "usb-plugin/v1",
    name,
    version: "0.1.0",
    kind: "plugin",
    capabilities: ["repo-scan"],
    permissions: { filesystem: "read-only", network: false, execute: false, remediation: false },
    entrypoints: { command: "usb repo-scan", mcpTools: ["usb_repo_scan"] },
    ...overrides,
  };
}

async function main() {
  build();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-plugin-life-"));
  const plugins = path.join(tmp, "plugins");
  fs.mkdirSync(plugins);
  const write = (rel, data) => {
    const file = path.join(tmp, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof data === "string" ? data : JSON.stringify(data, null, 2));
    return file;
  };

  // 1. invalid manifest -> nothing written
  const invalid = write("invalid.json", { ...manifest("bad-one"), permissions: { ...manifest("x").permissions, remediation: true } });
  const invalidRun = run(["install", "--root", plugins, "--manifest", invalid]);
  check("invalid manifest is refused and nothing is written",
    invalidRun.status === 2 && fs.readdirSync(plugins).length === 0,
    `exit=${invalidRun.status} entries=${fs.readdirSync(plugins).join(",")} stderr=${(invalidRun.stderr || "").slice(0, 200)}`);

  // 2. duplicate install -> no silent overwrite
  const first = write("one/plugin.json", manifest("one"));
  const firstRun = run(["install", "--root", plugins, "--manifest", first]);
  if (firstRun.status !== 0) {
    check("install of a valid manifest succeeds", false,
      `exit=${firstRun.status} stderr=${(firstRun.stderr || "").slice(0, 500)}`);
    throw new Error("cannot continue lifecycle tests without a first install");
  }
  const checksumBefore = fs.readFileSync(path.join(plugins, "one", ".usb-plugin.sha256"), "utf8");
  const duplicate = run(["install", "--root", plugins, "--manifest", write("one-again/plugin.json", manifest("one"))]);
  const checksumAfter = fs.readFileSync(path.join(plugins, "one", ".usb-plugin.sha256"), "utf8");
  check("duplicate install does not overwrite",
    firstRun.status === 0 && duplicate.status === 2 && checksumBefore === checksumAfter,
    `first=${firstRun.status} second=${duplicate.status}`);

  // 3. tampered artifact -> verify fails
  fs.appendFileSync(path.join(plugins, "one", "plugin.json"), " ");
  const tampered = run(["verify", "--root", plugins, "one"]);
  check("tampered artifact fails verify", tampered.status === 2, `exit=${tampered.status}`);

  // 4. symlink / traversal -> refused, nothing outside the root
  const outside = path.join(tmp, "outside");
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, "plugin.json"), JSON.stringify(manifest("evil")));
  try {
    fs.symlinkSync(outside, path.join(plugins, "evil"), process.platform === "win32" ? "junction" : "dir");
    const symlinked = run(["verify", "--root", plugins, "evil"]);
    check("symlinked plugin directory is refused",
      symlinked.status === 2 && /symlink/.test(symlinked.stderr || ""), symlinked.stderr);
  } catch {
    console.log("-- symlink case\nSKIP (symlinks unavailable here)");
  }
  const traversal = run(["verify", "--root", plugins, "../outside"]);
  check("traversal-shaped name is refused", traversal.status === 2, traversal.stderr);

  // 5. remove touches only its own directory
  const second = write("two/plugin.json", manifest("two"));
  run(["install", "--root", plugins, "--manifest", second]);
  const removed = run(["remove", "--root", plugins, "one"]);
  const listAfter = JSON.parse(run(["list", "--root", plugins]).stdout);
  const twoOk = run(["verify", "--root", plugins, "two"]);
  check("remove deletes only that plugin",
    removed.status === 0 && twoOk.status === 0 && listAfter.plugins.includes("two")
      && !listAfter.plugins.includes("one"),
    `removed=${removed.status} two=${twoOk.status} list=${JSON.stringify(listAfter)}`);
  check("remove never deletes outside the plugins root",
    fs.existsSync(path.join(outside, "plugin.json")));

  // 6. partial install -> never reported as installed
  const blockedPath = path.join(plugins, "blocked");
  fs.writeFileSync(blockedPath, "not a directory");
  const blocked = run(["install", "--root", plugins, "--manifest", write("blocked/plugin.json", manifest("blocked"))]);
  const leftovers = fs.readdirSync(plugins).filter((name) => name.startsWith(".tmp-"));
  check("a failed install is not reported and leaves no half-installed plugin",
    blocked.status === 2 && !fs.existsSync(path.join(plugins, "blocked", "plugin.json"))
      && leftovers.length === 0,
    `exit=${blocked.status} leftovers=${leftovers.join(",")}`);

  // CLI wiring smoke: usb plugin list goes through usb.sh
  const cliList = runCli(["list", "--root", plugins]);
  check("usb plugin list is wired to the lifecycle",
    cliList.status === 0 && JSON.parse(cliList.stdout).plugins.includes("two"),
    cliList.stderr);

  fs.rmSync(tmp, { recursive: true, force: true });
  return failures.length ? 1 : 0;
}

main().then((code) => {
  console.log();
  console.log(code ? `plugin lifecycle checks FAILED (${failures.length})` : "plugin lifecycle checks passed");
  process.exit(code);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
