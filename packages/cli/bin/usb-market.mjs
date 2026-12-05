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

  --pubkey <hex>   pinned authority key (or USB_MARKET_PUBKEY) — required
  --json           machine-readable output (schema ${SCHEMA})
  --no-state       index: verify without recording the sequence
  --allow-missing-artifacts
                   verify: accept a bundle whose artifact bytes are absent
                   (hashes are still checked against the manifest)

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
  };
  const positional = [];
  const valueFlags = {
    "--root": "root",
    "--sig": "sig",
    "--manifest": "manifest",
    "--manifest-sig": "manifestSig",
    "--pubkey": "pubkey",
    "--bundle": "bundle",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") { options.json = true; continue; }
    if (arg === "--no-state") { options.noState = true; continue; }
    if (arg === "--allow-missing-artifacts") { options.allowMissingArtifacts = true; continue; }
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
    else if (command === "verify") result = await commandVerify(options, market);
    else {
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
