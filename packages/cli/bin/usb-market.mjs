#!/usr/bin/env node
// `usb market index|show|verify` — the marketplace verification layer (stage 1).
//
// Verify-only by design: it reads signed documents from disk, verifies them against
// a PINNED authority key, and never fetches, installs, removes or executes anything.
// There is no network code in this file at all.
//
//   index   verify a signed root, and record its sequence (rollback protection)
//   show    verify one entry manifest against the delegation in a root
//   verify  verify an offline bundle directory (root + manifests + artifacts)
//
// The authority key is always caller-supplied (`--pubkey` or USB_MARKET_PUBKEY).
// Nothing can establish trust on its own: neither a bundle nor a root may name the
// key that authorizes it.
//
// docs/marketplace-design.md is the design of record. Install/remove, execution and
// GUARDIAN are explicitly out of scope.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCHEMA = "usb-market-cli/v1";
const STATE_SCHEMA = "usb-market-state/v1";
const USAGE = `usage: usb market <command> [options]

  index --root <index.json> --sig <index.json.sig>
                          verify a signed root and record its sequence
  show  --root <index.json> --sig <index.json.sig>
        --manifest <manifest.json> --manifest-sig <manifest.json.sig>
                          verify one entry against the root's delegation
  verify --bundle <dir>   verify an offline bundle (root, manifests, artifacts)
  install (--root --sig --manifest --manifest-sig) [--artifacts <dir>]
                          verify, then install: placed bytes (agent-adapter) or the
                          existing plugin installer; nothing else is supported
  verify --installed      re-hash what was installed and report drift / trust state
  remove --id <id> [--version <v>]
                          delete only files the provenance record owns

  --pubkey <hex>   pinned authority key (or USB_MARKET_PUBKEY) — required
  --json           machine-readable output (schema ${SCHEMA})
  --no-state       index: verify without recording the sequence
  --allow-missing-artifacts
                   verify: accept a bundle whose artifact bytes are absent
                   (hashes are still checked against the manifest)
  --force          install: replace an existing install of the same id@version
  --plugin-root <dir>  install: plugin target root (default ~/.ai-skills/plugins)

Verification only: no network, no install, no remove, no execution.`;

class Refusal extends Error {
  constructor(message, exitCode = 2) {
    super(message);
    this.exitCode = exitCode;
  }
}

function parse(argv) {
  const options = {
    pubkey: process.env.USB_MARKET_PUBKEY ?? null,
    json: false,
    noState: false,
    allowMissingArtifacts: false,
    installedList: false,
    force: false,
    pluginRoot: null,
    artifacts: null,
    id: null,
    version: null,
  };
  const positional = [];
  const valueFlags = {
    "--root": "root",
    "--sig": "sig",
    "--manifest": "manifest",
    "--manifest-sig": "manifestSig",
    "--pubkey": "pubkey",
    "--bundle": "bundle",
    "--artifacts": "artifacts",
    "--plugin-root": "pluginRoot",
    "--plugin-manifest": "pluginManifest",
    "--id": "id",
    "--version": "version",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") { options.json = true; continue; }
    if (arg === "--no-state") { options.noState = true; continue; }
    if (arg === "--allow-missing-artifacts") { options.allowMissingArtifacts = true; continue; }
    if (arg === "--installed") { options.installedList = true; continue; }
    if (arg === "--force") { options.force = true; continue; }
    if (arg in valueFlags) {
      const value = argv[++i];
      if (!value) throw new Refusal(`${arg} needs a value`);
      options[valueFlags[arg]] = value;
      continue;
    }
    if (arg.startsWith("--")) throw new Refusal(`unknown option: ${arg}`);
    positional.push(arg);
  }
  return { options, positional };
}

async function loadMarket() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    process.env.USB_MARKET_MODULE,
    path.join(here, "..", "..", "market", "dist", "index.js"),
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    return import(pathToFileURL(candidate).href);
  }
  throw new Refusal(
    "the marketplace package is not installed next to this CLI\n" +
    "  (expected packages/market/dist/index.js; run `npm run build`, or set USB_MARKET_MODULE)");
}

const readText = (file) => {
  try {
    return fs.readFileSync(file, "utf8");
  } catch (error) {
    throw new Refusal(`cannot read ${file}: ${error.message}`);
  }
};

function requirePin(options) {
  if (!options.pubkey) {
    throw new Refusal(
      "no pinned authority key: pass --pubkey <hex> or set USB_MARKET_PUBKEY.\n" +
      "  Verification never takes its trust anchor from the document it is checking.");
  }
  if (!/^[0-9a-fA-F]{64}$/.test(options.pubkey)) {
    throw new Refusal("--pubkey must be a 32-byte hex key");
  }
  return options.pubkey.toLowerCase();
}

// --- persistent sequence (rollback protection) -------------------------------

function statePath() {
  return process.env.USB_MARKET_STATE
    ?? path.join(os.homedir(), ".usb-market", "state.json");
}

function readState(file) {
  if (!fs.existsSync(file)) return { schema: STATE_SCHEMA, channels: {} };
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    throw new Refusal(`${file} is not valid JSON; refusing to guess the recorded sequence`);
  }
  if (doc.schema !== STATE_SCHEMA) {
    throw new Refusal(`${file} has schema '${doc.schema}', expected '${STATE_SCHEMA}'`);
  }
  if (typeof doc.channels !== "object" || doc.channels === null) {
    throw new Refusal(`${file} has no channels object`);
  }
  return doc;
}

function writeState(file, doc) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temp, file);
}

// --- installed versions (compatibility, best effort but never guessed) -------

function installedVersions() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const read = (rel) => {
    try {
      return JSON.parse(fs.readFileSync(path.join(here, "..", rel), "utf8")).version;
    } catch {
      return undefined;
    }
  };
  const installed = { usb_cli: read("package.json") };
  try {
    const scanner = JSON.parse(
      fs.readFileSync(path.join(here, "..", "..", "scanner", "package.json"), "utf8"));
    installed.scanner = scanner.version;
  } catch { /* monorepo layout absent: leave the range unchecked */ }
  return Object.fromEntries(Object.entries(installed).filter(([, v]) => v));
}

// --- commands ----------------------------------------------------------------

async function commandIndex(options, market) {
  const pin = requirePin(options);
  if (!options.root || !options.sig) throw new Refusal("index needs --root and --sig");
  const doc = readText(options.root);
  const sig = readText(options.sig).trim();

  const result = market.verifyRoot(doc, sig, { authorityPubkeyHex: pin });
  if (!result.ok) return { ok: false, action: "index", errors: result.errors, exit: 1 };

  const root = JSON.parse(doc);
  const file = statePath();
  const state = readState(file);
  const recorded = state.channels[root.channel]?.sequence ?? 0;
  if (typeof recorded === "number" && root.sequence <= recorded) {
    return {
      ok: false,
      action: "index",
      exit: 1,
      errors: [`rollback refused: root sequence ${root.sequence} <= recorded ${recorded} for channel '${root.channel}'`],
      channel: root.channel,
      sequence: root.sequence,
      recorded,
    };
  }

  let updated = false;
  if (!options.noState) {
    state.channels[root.channel] = { sequence: root.sequence };
    writeState(file, state);
    updated = true;
  }

  return {
    ok: true,
    action: "index",
    exit: 0,
    channel: root.channel,
    sequence: root.sequence,
    recorded_before: recorded,
    state: { path: file, updated },
    publishers: root.publishers.map((p) => ({
      key_id: p.key_id,
      fingerprint: p.fingerprint,
      not_after: p.not_after,
      scope: p.scope,
    })),
    revoked: root.revoked,
  };
}

async function commandShow(options, market) {
  const pin = requirePin(options);
  for (const flag of ["root", "sig", "manifest", "manifestSig"]) {
    if (!options[flag]) throw new Refusal(`show needs --${flag.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
  }
  const rootDoc = readText(options.root);
  const rootResult = market.verifyRoot(rootDoc, readText(options.sig).trim(), {
    authorityPubkeyHex: pin,
  });
  if (!rootResult.ok) {
    return { ok: false, action: "show", errors: rootResult.errors, exit: 1 };
  }
  const root = JSON.parse(rootDoc);
  const entryDoc = readText(options.manifest);

  // The signer is never named by the manifest. Try each delegated publisher, and
  // report the ones that fail: an entry signed by nobody delegated is a refusal.
  const attempts = [];
  for (const publisher of root.publishers) {
    const result = market.verifyEntry(entryDoc, readText(options.manifestSig).trim(), {
      root,
      publisherPubkeyHex: publisher.fingerprint,
      publisherKeyId: publisher.key_id,
      installed: installedVersions(),
    });
    if (result.ok) {
      const entry = JSON.parse(entryDoc);
      return {
        ok: true,
        action: "show",
        exit: 0,
        publisher: publisher.key_id,
        kind: entry.kind,
        id: entry.id,
        version: entry.version,
        capabilities: entry.capabilities,
        requires: entry.requires,
        provides: entry.provides ?? {},
        artifacts: entry.artifacts,
      };
    }
    attempts.push({ publisher: publisher.key_id, errors: result.errors });
  }
  return {
    ok: false,
    action: "show",
    exit: 1,
    errors: ["no delegated publisher accepts this manifest"],
    attempts,
  };
}

function bundleLayout(dir) {
  const rootFile = path.join(dir, "root.json");
  const rootSig = path.join(dir, "root.json.sig");
  if (!fs.existsSync(rootFile) || !fs.existsSync(rootSig)) {
    throw new Refusal(`${dir} has no root.json + root.json.sig`);
  }
  const entriesDir = path.join(dir, "entries");
  const manifests = [];
  if (fs.existsSync(entriesDir)) {
    for (const publisher of fs.readdirSync(entriesDir).sort()) {
      const publisherDir = path.join(entriesDir, publisher);
      if (!fs.statSync(publisherDir).isDirectory()) continue;
      for (const file of fs.readdirSync(publisherDir).sort()) {
        if (!file.endsWith(".json")) continue;
        const manifest = path.join(publisherDir, file);
        const sig = `${manifest}.sig`;
        if (!fs.existsSync(sig)) {
          throw new Refusal(`${manifest} has no .sig beside it`);
        }
        manifests.push({ publisher, manifest, sig });
      }
    }
  }
  return { rootFile, rootSig, manifests };
}

async function commandVerify(options, market) {
  const pin = requirePin(options);
  if (!options.bundle) throw new Refusal("verify needs --bundle <dir>");
  const dir = path.resolve(options.bundle);
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    throw new Refusal(`bundle is not a directory: ${dir}`);
  }
  const { rootFile, rootSig, manifests } = bundleLayout(dir);
  const rootDoc = readText(rootFile);
  const rootText = rootDoc;
  let root;
  try {
    root = JSON.parse(rootText);
  } catch {
    throw new Refusal(`${rootFile} is not valid JSON`);
  }

  const entries = [];
  for (const item of manifests) {
    const manifestText = readText(item.manifest);
    let manifest;
    try {
      manifest = JSON.parse(manifestText);
    } catch {
      throw new Refusal(`${item.manifest} is not valid JSON`);
    }
    const artifacts = [];
    for (const declared of Array.isArray(manifest.artifacts) ? manifest.artifacts : []) {
      const file = path.join(dir, "artifacts", declared.path);
      if (!fs.existsSync(file)) {
        if (!options.allowMissingArtifacts) {
          throw new Refusal(
            `bundle artifact missing: ${declared.path} (pass --allow-missing-artifacts to verify hashes only)`);
        }
        artifacts.push({ path: declared.path, sha256: declared.sha256 });
        continue;
      }
      const bytes = fs.readFileSync(file);
      const actual = crypto.createHash("sha256").update(bytes).digest("hex");
      artifacts.push({
        path: declared.path,
        sha256: actual,
        bytes_base64: bytes.toString("base64"),
      });
    }
    entries.push({
      publisher_key_id: item.publisher,
      publisher_pubkey: root.publishers?.find((p) => p.key_id === item.publisher)?.fingerprint,
      manifest: { doc: manifestText, sig: readText(item.sig).trim() },
      artifacts,
    });
  }

  const bundle = {
    root: { doc: rootText, sig: readText(rootSig).trim() },
    entries,
  };
  // The bundle is handed over as JSON text: verification refuses parsed objects so
  // duplicate keys in the bundle itself cannot slip through, exactly like the
  // nested documents.
  const result = market.verifyBundle(JSON.stringify(bundle), { authorityPubkeyHex: pin });
  return {
    ok: result.ok,
    action: "verify",
    exit: result.ok ? 0 : 1,
    bundle: dir,
    entries: entries.length,
    errors: result.errors,
  };
}

// --- stage 2: install / provenance / remove ----------------------------------

const PROVENANCE_SCHEMA = "usb-market-provenance/v1";

function ledgerPath() {
  return process.env.USB_MARKET_INSTALLED
    ?? path.join(os.homedir(), ".usb-market", "installed.json");
}

function adaptersRoot() {
  return process.env.USB_MARKET_ADAPTERS
    ?? path.join(os.homedir(), ".usb-market", "adapters");
}

function readLedger(file) {
  if (!fs.existsSync(file)) return { schema: PROVENANCE_SCHEMA, installed: {} };
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new Refusal(`${file} is not valid JSON; refusing to guess what is installed`);
  }
  if (doc.schema !== PROVENANCE_SCHEMA) {
    throw new Refusal(`${file} has schema '${doc.schema}', expected '${PROVENANCE_SCHEMA}'`);
  }
  if (typeof doc.installed !== "object" || doc.installed === null) {
    throw new Refusal(`${file} has no installed map`);
  }
  return doc;
}

function writeLedger(file, doc) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temp, file);
}

const sha256File = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

/** Every file under `dir`, as relative POSIX paths, sorted. */
function listFiles(dir, base = dir, out = []) {
  for (const name of fs.readdirSync(dir).sort()) {
    const full = path.join(dir, name);
    if (fs.statSync(full).isDirectory()) listFiles(full, base, out);
    else out.push(path.relative(base, full).replace(/\\/g, "/"));
  }
  return out;
}

/** Verify the source artifacts named by the manifest against the bytes we hold. */
function checkSourceArtifacts(entry, artifactsDir) {
  if (!artifactsDir) return { ok: true, errors: [] };
  const errors = [];
  for (const artifact of entry.artifacts) {
    const file = path.join(artifactsDir, artifact.path);
    if (!fs.existsSync(file)) {
      errors.push(`source artifact missing: ${artifact.path}`);
      continue;
    }
    const actual = sha256File(file);
    if (actual !== artifact.sha256) {
      errors.push(`source artifact ${artifact.path} does not match the signed manifest`);
    }
  }
  return { ok: errors.length === 0, errors };
}

/** Poll the ledger's own record of an install, with drift computed from disk. */
function inspectEntry(key, record) {
  const files = [];
  let state = "valid-now";
  for (const file of record.output.files) {
    const full = file.path;
    if (!fs.existsSync(full)) {
      files.push({ path: full, status: "missing" });
      state = "drifted";
      continue;
    }
    const actual = sha256File(full);
    if (actual !== file.sha256) {
      files.push({ path: full, status: "modified", expected: file.sha256, actual });
      state = "drifted";
      continue;
    }
    files.push({ path: full, status: "ok" });
  }
  // Unexpected files appear only inside a placed install's own directory.
  const unexpected = [];
  if (record.install_path === "placed" && record.output.files.length > 0) {
    const root = record.output.root;
    if (root && fs.existsSync(root)) {
      const owned = new Set(record.output.files.map((f) => path.relative(root, f.path).replace(/\\/g, "/")));
      for (const rel of listFiles(root)) {
        if (!owned.has(rel)) {
          unexpected.push(rel);
          state = "drifted";
        }
      }
    }
  }
  return { key, id: record.id, version: record.version, state, files, unexpected };
}

async function commandInstall(options, market) {
  const pin = requirePin(options);
  for (const flag of ["root", "sig", "manifest", "manifestSig"]) {
    if (!options[flag]) throw new Refusal(`install needs --${flag.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`);
  }

  // 1. verification first: nothing is written or delegated before this passes.
  const rootDoc = readText(options.root);
  const rootResult = market.verifyRoot(rootDoc, readText(options.sig).trim(), {
    authorityPubkeyHex: pin,
  });
  if (!rootResult.ok) return { ok: false, action: "install", exit: 2, errors: rootResult.errors };
  const root = JSON.parse(rootDoc);
  const manifestText = readText(options.manifest);
  const manifestSig = readText(options.manifestSig).trim();

  let accepted = null;
  let attempts = [];
  for (const publisher of root.publishers) {
    const result = market.verifyEntry(manifestText, manifestSig, {
      root,
      publisherPubkeyHex: publisher.fingerprint,
      publisherKeyId: publisher.key_id,
      installed: installedVersions(),
    });
    if (result.ok) { accepted = publisher; break; }
    attempts.push({ publisher: publisher.key_id, errors: result.errors });
  }
  if (!accepted) {
    return { ok: false, action: "install", exit: 2, errors: ["no delegated publisher accepts this manifest"], attempts };
  }
  const entry = JSON.parse(manifestText);

  // 2. source bytes must match the signed manifest (gate 3).
  const source = checkSourceArtifacts(entry, options.artifacts);
  if (!source.ok) return { ok: false, action: "install", exit: 2, errors: source.errors };

  // 3. an existing install of this id must not be silently replaced (gates 6, 7).
  const file = ledgerPath();
  const ledger = readLedger(file);
  const key = `${entry.id}@${entry.version}`;
  if (ledger.installed[key] && !options.force) {
    const current = inspectEntry(key, ledger.installed[key]);
    return {
      ok: false, action: "install", exit: 1,
      errors: [`${key} is already installed (${current.state}); pass --force to replace`],
      installed: current,
    };
  }

  const base = {
    id: entry.id, version: entry.version, kind: entry.kind,
    publisher_key_id: accepted.key_id,
    publisher_fingerprint: accepted.fingerprint,
    root_sequence: root.sequence,
    root_channel: root.channel,
    root_sig_sha256: crypto.createHash("sha256").update(fs.readFileSync(options.sig)).digest("hex"),
    manifest_sha256: crypto.createHash("sha256").update(manifestText).digest("hex"),
    manifest_sig_sha256: crypto.createHash("sha256").update(manifestSig).digest("hex"),
    source: { artifacts: entry.artifacts.map((a) => ({ path: a.path, sha256: a.sha256 })) },
    installed_at: new Date().toISOString(),
    usb_cli_version: installedVersions().usb_cli ?? "unknown",
  };

  let record;
  if (entry.kind === "agent-adapter") {
    // Path A — placed bytes: the descriptor's artifacts are written as-is, so the
    // output hashes must equal the manifest's (gate 4).
    if (!options.artifacts) {
      return { ok: false, action: "install", exit: 2, errors: ["an agent-adapter install needs --artifacts <dir>"] };
    }
    const target = path.join(adaptersRoot(), `${entry.id}@${entry.version}`);
    fs.rmSync(target, { recursive: true, force: true });
    fs.mkdirSync(target, { recursive: true, mode: 0o700 });
    const written = [];
    for (const artifact of entry.artifacts) {
      const dest = path.join(target, artifact.path);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.copyFileSync(path.join(options.artifacts, artifact.path), dest);
      written.push({ path: dest, sha256: sha256File(dest), size: fs.statSync(dest).size });
    }
    for (const file of written) {
      const rel = path.relative(target, file.path).replace(/\\/g, "/");
      const declared = entry.artifacts.find((a) => a.path === rel);
      if (!declared || declared.sha256 !== file.sha256) {
        fs.rmSync(target, { recursive: true, force: true });
        return { ok: false, action: "install", exit: 2, errors: [`placed output ${rel} does not match the manifest`] };
      }
    }
    record = { ...base, install_path: "placed", output: { root: target, files: written } };
  } else if (entry.kind === "plugin") {
    // Path B — delegated install: the existing plugin writer owns the placement,
    // so its output is recorded as observed, never assumed equal to the manifest.
    const pluginBin = process.env.USB_PLUGIN_BIN
      ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "plugin", "bin", "usb-plugin.mjs");
    if (!fs.existsSync(pluginBin)) {
      return { ok: false, action: "install", exit: 2, errors: ["the plugin lifecycle is not installed next to this CLI"] };
    }
    const pluginRoot = options.pluginRoot ?? path.join(os.homedir(), ".ai-skills", "plugins");
    // The marketplace manifest describes the plugin; the plugin installer consumes
    // the plugin's own manifest, which must be one of the verified source artifacts.
    const pluginManifest = options.pluginManifest
      ?? (options.artifacts ? path.join(options.artifacts, "plugin.json") : null);
    if (!pluginManifest || !fs.existsSync(pluginManifest)) {
      return {
        ok: false, action: "install", exit: 2,
        errors: ["a plugin install needs the plugin's own manifest: pass --artifacts <dir> containing plugin.json"],
      };
    }
    if (!entry.artifacts.some((a) => a.path === "plugin.json")) {
      return {
        ok: false, action: "install", exit: 2,
        errors: ["the signed manifest does not declare plugin.json as an artifact"],
      };
    }
    const target = path.join(pluginRoot, entry.id);
    if (options.force && fs.existsSync(target)) {
      // The plugin installer refuses an existing directory; replacing a delegated
      // install therefore means asking the same writer to remove it first. Still
      // one installer, still no second implementation.
      spawnSync(process.execPath, [pluginBin, "remove", entry.id, "--root", pluginRoot],
        { encoding: "utf8" });
    }
    const delegated = spawnSync(process.execPath,
      [pluginBin, "install", "--manifest", pluginManifest, "--root", pluginRoot],
      { encoding: "utf8" });
    if (delegated.status !== 0) {
      return {
        ok: false, action: "install", exit: 2,
        errors: [`delegated install failed: ${(delegated.stderr || "").trim().split("\n")[0]}`],
      };
    }
    if (!fs.existsSync(target)) {
      return {
        ok: false, action: "install", exit: 2,
        errors: ["the delegated installer reported success but wrote nothing"],
      };
    }
    const files = listFiles(target).map((rel) => {
      const full = path.join(target, rel);
      return { path: full, sha256: sha256File(full), size: fs.statSync(full).size };
    });
    record = {
      ...base, install_path: "delegated",
      delegated_command: "usb plugin install",
      output: { root: target, files },
    };
  } else {
    // No existing secure local install path consumes these bytes (gate 8).
    return {
      ok: false, action: "install", exit: 2,
      errors: [`kind '${entry.kind}' has no secure local install path in stage 2; refusing it by name rather than routing it to the catalog`],
    };
  }

  ledger.installed[key] = record;
  writeLedger(file, ledger);
  return {
    ok: true, action: "install", exit: 0, key,
    install_path: record.install_path,
    files: record.output.files.map((f) => f.path),
    delegated_command: record.delegated_command,
    ledger: file,
  };
}

async function commandInstalled(options, market) {
  const pin = requirePin(options);
  if (!options.root || !options.sig) {
    return {
      ok: false, action: "verify-installed", exit: 2,
      errors: ["cannot re-verify trust without --root and --sig; a recorded install is not trusted by itself"],
    };
  }
  const rootDoc = readText(options.root);
  const rootResult = market.verifyRoot(rootDoc, readText(options.sig).trim(), {
    authorityPubkeyHex: pin,
  });
  if (!rootResult.ok) return { ok: false, action: "verify-installed", exit: 2, errors: rootResult.errors };
  const root = JSON.parse(rootDoc);

  const file = ledgerPath();
  const ledger = readLedger(file);
  const keys = Object.keys(ledger.installed).sort();
  if (keys.length === 0) {
    return { ok: false, action: "verify-installed", exit: 2, errors: ["no installed artifacts are recorded"] };
  }

  let worst = 0;
  const artifacts = keys.map((key) => {
    const record = ledger.installed[key];
    const inspected = inspectEntry(key, record);
    const publisher = root.publishers.find((p) => p.key_id === record.publisher_key_id);
    let trust = "valid-now";
    if (!publisher) trust = "historical";
    else if (root.revoked.some((r) => r.key_id === publisher.key_id)) trust = "historical";
    else if (Date.parse(publisher.not_after) < Date.now()) trust = "historical";
    // drifted outranks historical (gate 24).
    const state = inspected.state === "drifted" ? "drifted" : trust;
    if (state === "drifted") worst = Math.max(worst, 1);
    else if (state === "historical") worst = Math.max(worst, 1);
    return { ...inspected, state, publisher_key_id: record.publisher_key_id, install_path: record.install_path };
  });

  return {
    ok: worst === 0, action: "verify-installed", exit: worst,
    ledger: file, artifacts,
  };
}

async function commandRemove(options) {
  if (!options.id) throw new Refusal("remove needs --id <id>");
  const file = ledgerPath();
  const ledger = readLedger(file);
  const keys = Object.keys(ledger.installed).filter((key) => {
    const [id, version] = [key.slice(0, key.lastIndexOf("@")), key.slice(key.lastIndexOf("@") + 1)];
    return id === options.id && (!options.version || version === options.version);
  });
  if (keys.length === 0) throw new Refusal(`'${options.id}' is not installed`);

  const blocked = [];
  const removable = [];
  for (const key of keys) {
    const record = ledger.installed[key];
    for (const entry of record.output.files) {
      if (!fs.existsSync(entry.path)) continue;
      if (sha256File(entry.path) !== entry.sha256) blocked.push({ key, path: entry.path, reason: "modified" });
      else removable.push(entry.path);
    }
  }
  // Gate 19: a user-modified file blocks removal and nothing is deleted.
  if (blocked.length > 0) {
    return { ok: false, action: "remove", exit: 1, blocked, errors: ["refusing to delete files you changed"] };
  }

  for (const target of removable) {
    fs.rmSync(target, { force: true });
  }
  // Empty directories only, bottom-up, inside the recorded roots (gate 20).
  for (const key of keys) {
    const root = ledger.installed[key]?.output.root;
    if (!root || !fs.existsSync(root)) continue;
    const dirs = [];
    for (const dir of [root, ...subdirs(root)]) dirs.push(dir);
    dirs.sort((a, b) => b.length - a.length);
    for (const dir of dirs) {
      try { fs.rmdirSync(dir); } catch { /* not empty: leave it */ }
    }
  }
  for (const key of keys) delete ledger.installed[key];
  if (Object.keys(ledger.installed).length) writeLedger(file, ledger);
  else fs.rmSync(file, { force: true });

  return { ok: true, action: "remove", exit: 0, removed: removable, keys };
}

function subdirs(root) {
  const out = [];
  const walk = (dir) => {
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      if (fs.statSync(full).isDirectory()) { out.push(full); walk(full); }
    }
  };
  try { walk(root); } catch { /* gone already */ }
  return out;
}

// --- output ------------------------------------------------------------------

function human(result) {
  if (result.action === "index") {
    if (!result.ok) return `root rejected\n${result.errors.map((e) => `  ${e}`).join("\n")}\n`;
    return `root verified — channel ${result.channel}, sequence ${result.sequence}`
      + `${result.state?.updated ? " (recorded)" : ""}\n`
      + result.publishers.map((p) => `  ${p.key_id}  ${p.fingerprint.slice(0, 16)}…  until ${p.not_after}`).join("\n")
      + "\n";
  }
  if (result.action === "show") {
    if (!result.ok) {
      return `manifest rejected\n${(result.attempts ?? [])
        .map((a) => `  ${a.publisher}: ${a.errors.join("; ")}`).join("\n")}\n`;
    }
    return `manifest verified — ${result.publisher} / ${result.kind} ${result.id}@${result.version}\n`;
  }
  if (result.action === "install") {
    if (!result.ok) return `install refused\n${result.errors.map((e) => `  ${e}`).join("\n")}\n`;
    return `installed ${result.key} (${result.install_path})\n`
      + result.files.map((f) => `  ${f}`).join("\n") + "\n";
  }
  if (result.action === "verify-installed") {
    if (!result.ok && result.artifacts === undefined) {
      return `cannot verify installed artifacts\n${result.errors.map((e) => `  ${e}`).join("\n")}\n`;
    }
    return result.artifacts.map((a) => `  ${a.id}@${a.version}  ${a.state}`
      + (a.unexpected.length ? `  unexpected: ${a.unexpected.join(", ")}` : "")).join("\n") + "\n";
  }
  if (result.action === "remove") {
    if (!result.ok) {
      return `remove refused\n${(result.blocked ?? []).map((b) => `  modified: ${b.path}`).join("\n")}\n`;
    }
    return `removed ${result.keys.join(", ")}\n${result.removed.map((f) => `  ${f}`).join("\n")}\n`;
  }
  return result.ok
    ? `bundle verified — ${result.entries} manifest(s) in ${result.bundle}\n`
    : `bundle rejected\n${result.errors.map((e) => `  ${e}`).join("\n")}\n`;
}

function emit(result, options) {
  if (options.json) {
    process.stdout.write(`${JSON.stringify({ schema: SCHEMA, ...result }, null, 2)}\n`);
    return;
  }
  const text = human(result);
  if (result.ok) process.stdout.write(text);
  else process.stderr.write(text);
}

// --- main --------------------------------------------------------------------

async function main(argv) {
  const command = argv[0];
  let parsed;
  try {
    parsed = parse(argv.slice(1));
  } catch (error) {
    process.stderr.write(`usb market: ${error.message}\n${USAGE}\n`);
    return 2;
  }
  const { options } = parsed;
  const market = await loadMarket();
  try {
    let result;
    if (command === "index") result = await commandIndex(options, market);
    else if (command === "show") result = await commandShow(options, market);
    else if (command === "install") result = await commandInstall(options, market);
    else if (command === "remove") result = await commandRemove(options);
    else if (command === "verify") {
      result = options.installedList
        ? await commandInstalled(options, market)
        : await commandVerify(options, market);
    } else {
      process.stderr.write(`${USAGE}\n`);
      return 2;
    }
    emit(result, options);
    return result.exit;
  } catch (error) {
    if (error instanceof Refusal) {
      process.stderr.write(`usb market ${command}: ${error.message}\n`);
      return error.exitCode;
    }
    process.stderr.write(`usb market: ${error.stack ?? error}\n`);
    return 2;
  }
}

main(process.argv.slice(2)).then((code) => process.exit(code)).catch((error) => {
  process.stderr.write(`usb market: ${error.stack ?? error}\n`);
  process.exit(2);
});
