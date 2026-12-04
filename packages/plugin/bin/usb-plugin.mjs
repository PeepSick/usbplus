#!/usr/bin/env node
// `usb plugin install|verify|remove|list` — the plugin lifecycle.
//
// This is lifecycle only: it installs, re-verifies and removes a plugin
// artifact. It never runs the plugin, never copies a scanner engine and never
// starts a remediation. The validator from @peepsick/usb-plugin is the gate for
// every command.
//
// Security properties pinned by scripts/check-plugin-lifecycle.mjs:
//   - invalid manifest => nothing is written (validation happens first);
//   - an existing plugin is never overwritten silently;
//   - a tampered artifact fails verify (sha256 recorded at install);
//   - the target is resolved and must stay inside the plugins root; symlinked
//     directories or names are refused;
//   - remove touches only that plugin's directory;
//   - a partial install is never reported as success (install into a temp dir,
//     then a single atomic rename).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginPkg = path.dirname(here);
const dist = path.join(pluginPkg, "dist", "index.js");

const USAGE = `usage: usb plugin <command> [options]

  install --manifest <plugin.json>   validate, then install atomically
  verify <name>                      re-validate an installed plugin
  remove <name>                      remove only that plugin's directory
  list                               installed plugin names

  --root <dir>   plugins root (default: ~/.ai-skills/plugins)
  --json         machine-readable output`;

class LifecycleError extends Error {}

function pluginsRoot(options) {
  return path.resolve(options.root ?? path.join(os.homedir(), ".ai-skills", "plugins"));
}

function parse(argv) {
  const options = { root: null, json: false };
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--root") {
      options.root = argv[++i];
      if (!options.root) throw new LifecycleError("--root needs a value");
      continue;
    }
    if (arg === "--manifest") {
      options.manifest = argv[++i];
      if (!options.manifest) throw new LifecycleError("--manifest needs a value");
      continue;
    }
    if (arg === "--json") { options.json = true; continue; }
    if (arg.startsWith("--")) throw new LifecycleError(`unknown option: ${arg}`);
    positional.push(arg);
  }
  return { options, positional };
}

/** Resolve a plugin directory, refusing symlinks and escapes. */
function pluginDir(root, name, { mustExist = true } = {}) {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(name)) throw new LifecycleError("invalid plugin name");
  const dir = path.join(root, name);
  if (mustExist) {
    let stat;
    try {
      stat = fs.lstatSync(dir);
    } catch {
      throw new LifecycleError(`plugin '${name}' is not installed`);
    }
    if (stat.isSymbolicLink()) throw new LifecycleError("plugin directory may not be a symlink");
    if (!stat.isDirectory()) throw new LifecycleError("plugin path is not a directory");
  }
  // Compare lexical paths, not realpaths: on macOS the temp root lives under
  // /var/folders, which is itself a symlink to /private/var, so a realpath
  // comparison would report a legitimate plugin directory as an escape. The
  // escape guard is the name allowlist above plus the explicit symlink refusal
  // for the plugin directory itself.
  const rootGiven = path.resolve(root);
  const target = path.resolve(dir);
  const rel = path.relative(rootGiven, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new LifecycleError("plugin path escapes the plugins root");
  }
  return dir;
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function writeChecksum(dir) {
  const sums = ["plugin.json"].map((file) => `${sha256(path.join(dir, file))}  ${file}\n`).join("");
  fs.writeFileSync(path.join(dir, ".usb-plugin.sha256"), sums, { mode: 0o600 });
}

function readChecksum(dir) {
  const file = path.join(dir, ".usb-plugin.sha256");
  if (!fs.existsSync(file)) throw new LifecycleError("checksum file is missing");
  return fs.readFileSync(file, "utf8");
}

async function loadValidator() {
  const mod = await import(pathToFileURL(dist).href);
  return mod;
}

function commandInstall(options, validator) {
  if (!options.manifest) throw new LifecycleError("install needs --manifest");
  // Validate first: nothing is written until the manifest passes.
  const manifest = validator.loadPluginManifest(options.manifest);
  const root = pluginsRoot(options);
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const dir = pluginDir(root, manifest.name, { mustExist: false });
  if (fs.existsSync(dir)) {
    throw new LifecycleError(
      `plugin '${manifest.name}' is already installed; run 'usb plugin remove ${manifest.name}' first`);
  }
  const temp = path.join(root, `.tmp-${manifest.name}-${process.pid}-${Date.now()}`);
  fs.mkdirSync(temp, { mode: 0o700 });
  try {
    fs.copyFileSync(options.manifest, path.join(temp, "plugin.json"), fs.constants.COPYFILE_EXCL);
    writeChecksum(temp);
    // Single atomic step: a crash before this leaves only a temp dir, never a
    // directory that looks installed.
    fs.renameSync(temp, dir);
  } catch (error) {
    fs.rmSync(temp, { recursive: true, force: true });
    throw new LifecycleError(`install failed: ${error.message}`);
  }
  return { installed: manifest.name, dir };
}

function commandVerify(options, positional, validator) {
  const name = positional[0];
  if (!name) throw new LifecycleError("verify needs a plugin name");
  const dir = pluginDir(pluginsRoot(options), name);
  let recorded;
  try {
    recorded = readChecksum(dir);
  } catch (error) {
    throw new LifecycleError(error.message);
  }
  const expected = sha256(path.join(dir, "plugin.json"));
  const match = recorded.match(/^([0-9a-f]{64})  plugin\.json$/m);
  if (!match) throw new LifecycleError("checksum file is malformed");
  if (match[1] !== expected) throw new LifecycleError("plugin.json changed since install");
  const manifest = validator.loadPluginManifest(path.join(dir, "plugin.json"));
  return { verified: manifest.name, dir };
}

function commandRemove(options, positional) {
  const name = positional[0];
  if (!name) throw new LifecycleError("remove needs a plugin name");
  const dir = pluginDir(pluginsRoot(options), name);
  fs.rmSync(dir, { recursive: true, force: false });
  return { removed: name, dir };
}

function commandList(options) {
  const root = pluginsRoot(options);
  let entries = [];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
      .map((entry) => entry.name)
      .sort();
  } catch {
    entries = [];
  }
  return { root, plugins: entries };
}

async function main(argv) {
  const command = argv[0];
  let parsed;
  try {
    parsed = parse(argv.slice(1));
  } catch (error) {
    console.error(`usb plugin: ${error.message}`);
    console.error(USAGE);
    return 2;
  }
  const { options, positional } = parsed;
  const validator = await loadValidator();
  try {
    let result;
    if (command === "install") result = commandInstall(options, validator);
    else if (command === "verify") result = commandVerify(options, positional, validator);
    else if (command === "remove") result = commandRemove(options, positional);
    else if (command === "list") result = commandList(options);
    else {
      console.error(USAGE);
      return 2;
    }
    console.log(options.json ? JSON.stringify(result) : JSON.stringify(result, null, 2));
    return 0;
  } catch (error) {
    console.error(`usb plugin ${command ?? ""}: ${error.message}`.trim());
    return 2;
  }
}

main(process.argv.slice(2)).then((code) => process.exit(code)).catch((error) => {
  console.error(`usb plugin: ${error.stack ?? error}`);
  process.exit(2);
});
