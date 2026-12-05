#!/usr/bin/env node
// Marketplace install/remove conformance (stage 2, offline).
//
// Exercises the contract in docs/marketplace-stage2-design.md against a temp HOME:
// two install paths (placed bytes vs delegated install), the provenance ledger,
// drift reporting, safe removal, and the revocation states.
//
// Nothing here needs a network or a real plugin: the delegated installer is the real
// `usb-plugin.mjs` in one case and a sentinel in the cases that assert "it must not
// have run".
//
// Run: node scripts/check-market-install.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "market");
const bin = path.join(root, "packages", "cli", "bin", "usb-market.mjs");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function build() {
  const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
  const r = spawnSync(process.execPath, [tsc, "-p", path.join(pkg, "tsconfig.json")],
    { encoding: "utf8" });
  if (r.status !== 0) {
    console.error(r.stdout || "", r.stderr || "");
    throw new Error("could not build packages/market");
  }
}

const keypair = () => crypto.generateKeyPairSync("ed25519");
const pubHex = (kp) => kp.publicKey.export({ type: "spki", format: "der" })
  .subarray(-32).toString("hex");
const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

async function main() {
  build();
  const market = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  const { canonicalBytes, ROOT_SCHEMA, ENTRY_SCHEMA } = market;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-market-install-"));
  const ledger = path.join(tmp, "installed.json");
  const adapters = path.join(tmp, "adapters");
  const pluginRoot = path.join(tmp, "plugins");
  const authority = keypair();
  const publisher = keypair();
  const authorityHex = pubHex(authority);
  const publisherHex = pubHex(publisher);

  const sign = (kp, doc) => crypto.sign(null, canonicalBytes(doc), kp.privateKey)
    .toString("base64");
  const write = (rel, contents) => {
    const file = path.join(tmp, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, contents);
    return file;
  };

  const run = (args, extraEnv = {}) => spawnSync(process.execPath, [bin, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      USB_MARKET_INSTALLED: ledger,
      USB_MARKET_ADAPTERS: adapters,
      USB_MARKET_STATE: path.join(tmp, "state.json"),
      ...extraEnv,
    },
  });
  const parse = (r) => {
    try {
      return JSON.parse(r.stdout);
    } catch {
      return null;
    }
  };

  const rootDoc = (sequence, over = {}) => ({
    schema: ROOT_SCHEMA,
    channel: "stable",
    sequence,
    publishers: [{
      key_id: "peepsick",
      fingerprint: publisherHex,
      scope: {
        kinds: ["agent-adapter", "plugin", "skill-pack"],
        agent_ids: ["codex"],
        capabilities: ["filesystem"],
      },
      not_after: "2030-01-01T00:00:00Z",
    }],
    revoked: [],
    ...over,
  });

  const writeRoot = (sequence, over = {}) => {
    const doc = rootDoc(sequence, over);
    return {
      root: write(`roots/root-${sequence}-${Object.keys(over).join("") || "plain"}.json`,
        JSON.stringify(doc)),
      sig: write(`roots/root-${sequence}-${Object.keys(over).join("") || "plain"}.json.sig`,
        sign(authority, doc)),
      doc,
    };
  };

  const CAPABILITIES = {
    filesystem: "read-only", network: false, execute: false, remediation: false,
  };
  const entryDoc = (over = {}) => ({
    schema: ENTRY_SCHEMA,
    kind: "agent-adapter",
    id: "usb-codex-adapter",
    version: "1.0.0",
    artifacts: [],
    capabilities: CAPABILITIES,
    gate: "A",
    requires: { usb_cli: { min: "1.0.0" } },
    provides: { agent_ids: ["codex"] },
    ...over,
  });

  const descriptor = Buffer.from('{"adapter":"codex","entry":{"command":"usb","args":["mcp"]}}\n');
  const descriptorArtifact = path.join(tmp, "artifacts-adapter", "descriptor.json");
  fs.mkdirSync(path.dirname(descriptorArtifact), { recursive: true });
  fs.writeFileSync(descriptorArtifact, descriptor);

  const adapterManifest = entryDoc({
    artifacts: [{ path: "descriptor.json", sha256: sha(descriptor), size: descriptor.length }],
  });
  const adapterManifestFile = write("manifests/adapter.json", JSON.stringify(adapterManifest));
  const adapterManifestSig = write("manifests/adapter.json.sig", sign(publisher, adapterManifest));

  const installAdapter = (rootFiles, extra = [], env = {}) => run([
    "install", "--root", rootFiles.root, "--sig", rootFiles.sig,
    "--manifest", adapterManifestFile, "--manifest-sig", adapterManifestSig,
    "--pubkey", authorityHex, "--artifacts", path.dirname(descriptorArtifact),
    "--json", ...extra,
  ], env);

  // ---------- Path A: placed bytes ----------
  const root1 = writeRoot(1);
  let result = installAdapter(root1);
  let doc = parse(result);
  check("install: adapter is installed as placed bytes",
    result.status === 0 && doc?.ok === true && doc.install_path === "placed"
    && fs.existsSync(ledger),
    `${result.status} ${result.stderr}`);

  let saved = JSON.parse(fs.readFileSync(ledger, "utf8"));
  const adapterKey = "usb-codex-adapter@1.0.0";
  check("provenance: source and output are recorded separately",
    saved.installed[adapterKey].source.artifacts.length === 1
    && saved.installed[adapterKey].output.files.length === 1
    && saved.installed[adapterKey].output.files[0].sha256 === sha(descriptor)
    && saved.installed[adapterKey].root_sequence === 1
    && saved.installed[adapterKey].publisher_key_id === "peepsick",
    JSON.stringify(saved.installed[adapterKey]).slice(0, 300));

  // ---------- refusal happens before anything is installed ----------
  const sentinel = write("sentinel.mjs",
    'import fs from "node:fs";\nfs.writeFileSync(process.env.SENTINEL, "ran");\nprocess.exit(0);\n');
  const marker = path.join(tmp, "sentinel-ran");
  fs.rmSync(ledger, { force: true });
  const tamperedArtifacts = path.join(tmp, "artifacts-tampered");
  fs.mkdirSync(tamperedArtifacts, { recursive: true });
  fs.writeFileSync(path.join(tamperedArtifacts, "descriptor.json"), Buffer.from("swapped"));
  result = run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", adapterManifestFile, "--manifest-sig", adapterManifestSig,
    "--pubkey", authorityHex, "--artifacts", tamperedArtifacts, "--json",
  ]);
  doc = parse(result);
  check("gate 3: a source hash mismatch refuses before installing",
    result.status === 2 && JSON.stringify(doc?.errors).includes("does not match the signed manifest")
    && !fs.existsSync(ledger),
    `${result.status} ${result.stdout}`);

  // ---------- Path B: delegated install (real plugin writer) ----------
  const pluginManifest = {
    schema: "usb-plugin/v1",
    name: "usb-test-plugin",
    version: "0.1.0",
    kind: "plugin",
    capabilities: ["repo-scan"],
    permissions: CAPABILITIES,
    entrypoints: { command: "usb repo-scan", mcpTools: ["usb_repo_scan"] },
  };
  const pluginFile = write("artifacts-plugin/plugin.json", JSON.stringify(pluginManifest, null, 2));
  const pluginDigest = sha(fs.readFileSync(pluginFile));
  const marketplacePlugin = entryDoc({
    kind: "plugin",
    id: "usb-test-plugin",
    version: "0.1.0",
    provides: {},
    artifacts: [{ path: "plugin.json", sha256: pluginDigest, size: fs.statSync(pluginFile).size }],
  });
  const pluginManifestFile = write("manifests/plugin.json", JSON.stringify(marketplacePlugin));
  const pluginManifestSig = write("manifests/plugin.json.sig", sign(publisher, marketplacePlugin));

  result = run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", pluginManifestFile, "--manifest-sig", pluginManifestSig,
    "--pubkey", authorityHex, "--artifacts", path.dirname(pluginFile),
    "--plugin-root", pluginRoot, "--json",
  ]);
  doc = parse(result);
  check("install: plugin delegates to the existing installer",
    result.status === 0, `${result.status} ${result.stdout} ${result.stderr}`);
  saved = JSON.parse(fs.readFileSync(ledger, "utf8"));
  const pluginRecord = saved.installed["usb-test-plugin@0.1.0"];
  check("gate 5: a delegated install records its output as observed, not as the manifest",
    result.status === 0 && doc?.install_path === "delegated"
    && pluginRecord.install_path === "delegated"
    && pluginRecord.delegated_command === "usb plugin install"
    && pluginRecord.output.files.some((f) => f.path.endsWith("plugin.json"))
    && pluginRecord.manifest_sha256 !== pluginRecord.output.files[0].sha256,
    `${result.status} ${result.stdout} ${result.stderr}`);

  // ---------- by-name refusal for kinds without a local path ----------
  const skillEntry = entryDoc({
    kind: "skill-pack", id: "some-skill", version: "1.0.0",
    provides: {},
    artifacts: [{ path: "SKILL.md", sha256: "a".repeat(64), size: 1 }],
  });
  const skillManifest = write("manifests/skill.json", JSON.stringify(skillEntry));
  const skillSig = write("manifests/skill.json.sig", sign(publisher, skillEntry));
  result = run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", skillManifest, "--manifest-sig", skillSig,
    "--pubkey", authorityHex, "--json",
  ]);
  doc = parse(result);
  check("gate 8: a kind with no secure local install path is refused by name",
    result.status === 2 && JSON.stringify(doc?.errors).includes("no secure local install path"),
    `${result.status} ${result.stdout}`);

  // ---------- sentinel assertions: the installer must not run on refusal ----------
  const sentinelEnv = { USB_PLUGIN_BIN: sentinel, SENTINEL: marker };
  fs.rmSync(marker, { force: true });
  fs.rmSync(ledger, { force: true });
  result = run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", pluginManifestFile, "--manifest-sig", pluginManifestSig,
    "--pubkey", hexOf(strangerKey()), "--artifacts", path.dirname(pluginFile),
    "--plugin-root", pluginRoot, "--json",
  ], sentinelEnv);
  check("gate 1: a verification refusal never invokes the installer",
    result.status === 2 && !fs.existsSync(marker) && !fs.existsSync(ledger),
    `${result.status} marker=${fs.existsSync(marker)}`);

  // ---------- a failing delegated installer leaves no provenance ----------
  const failing = write("failing.mjs", "process.exit(2);\n");
  fs.rmSync(marker, { force: true });
  result = run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", pluginManifestFile, "--manifest-sig", pluginManifestSig,
    "--pubkey", authorityHex, "--artifacts", path.dirname(pluginFile),
    "--plugin-root", pluginRoot, "--json",
  ], { USB_PLUGIN_BIN: failing });
  doc = parse(result);
  check("gate 2: a failing delegated install leaves no provenance",
    result.status === 2 && !fs.existsSync(ledger),
    `${result.status} ${result.stdout}`);

  // ---------- revocation: refused for new installs ----------
  fs.rmSync(ledger, { force: true });
  const revokedRoot = writeRoot(2, { revoked: [{ key_id: "peepsick", reason: "key compromise" }] });
  result = installAdapter(revokedRoot);
  check("gate 6: installing from a revoked publisher is refused",
    result.status === 2 && !fs.existsSync(ledger),
    `${result.status} ${result.stdout}`);

  // ---------- re-install over drift needs --force ----------
  fs.rmSync(ledger, { force: true });
  installAdapter(root1);
  const installedFile = path.join(adapters, "usb-codex-adapter@1.0.0", "descriptor.json");
  fs.writeFileSync(installedFile, Buffer.from("locally edited"));
  result = installAdapter(root1);
  doc = parse(result);
  check("gate 7: re-installing over a drifted artifact needs --force",
    result.status === 1 && JSON.stringify(doc?.errors).includes("already installed"),
    `${result.status} ${result.stdout}`);
  result = installAdapter(root1, ["--force"]);
  check("gate 7b: --force replaces a drifted artifact",
    result.status === 0 && fs.readFileSync(installedFile).equals(descriptor),
    `${result.status} ${result.stderr}`);

  // ---------- verify --installed ----------
  const verifyInstalled = (rootFiles, extra = [], env = {}) => run([
    "verify", "--installed", "--root", rootFiles.root, "--sig", rootFiles.sig,
    "--pubkey", authorityHex, "--json", ...extra,
  ], env);

  result = verifyInstalled(root1);
  doc = parse(result);
  check("installed: a clean install verifies with exit 0",
    result.status === 0 && doc?.ok === true
    && doc.artifacts.every((a) => a.state === "valid-now"),
    `${result.status} ${result.stdout}`);

  const secondPlugin = "usb-test-plugin@0.1.0";
  const pluginReinstall = run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", pluginManifestFile, "--manifest-sig", pluginManifestSig,
    "--pubkey", authorityHex, "--artifacts", path.dirname(pluginFile),
    "--plugin-root", pluginRoot, "--force", "--json",
  ]);
  check("install: --force replaces a delegated install through the same writer",
    pluginReinstall.status === 0,
    `${pluginReinstall.status} ${pluginReinstall.stdout} ${pluginReinstall.stderr}`);
  const pluginInstalled = path.join(pluginRoot, "usb-test-plugin", "plugin.json");
  const original = fs.readFileSync(pluginInstalled);
  fs.writeFileSync(pluginInstalled, Buffer.from("edited by hand"));
  const snapshot = fs.readFileSync(ledger);
  result = verifyInstalled(root1);
  doc = parse(result);
  check("gate 14: a modified file is drifted, exit 1, and verify never writes",
    result.status === 1
    && doc.artifacts.some((a) => a.key === secondPlugin && a.state === "drifted"
      && a.files.some((f) => f.status === "modified"))
    && fs.readFileSync(ledger).equals(snapshot)
    && fs.readFileSync(pluginInstalled).toString() === "edited by hand",
    `${result.status} ${result.stdout}`);
  fs.writeFileSync(pluginInstalled, original);

  fs.rmSync(pluginInstalled);
  result = verifyInstalled(root1);
  doc = parse(result);
  check("gate 15: a missing file is reported",
    result.status === 1 && doc.artifacts.some((a) => a.state === "drifted"
      && a.files.some((f) => f.status === "missing")),
    `${result.status} ${result.stdout}`);
  // restore for later cases
  run([
    "install", "--root", root1.root, "--sig", root1.sig,
    "--manifest", pluginManifestFile, "--manifest-sig", pluginManifestSig,
    "--pubkey", authorityHex, "--artifacts", path.dirname(pluginFile),
    "--plugin-root", pluginRoot, "--force", "--json",
  ]);

  write("adapters/usb-codex-adapter@1.0.0/unexpected.txt", "surprise");
  result = verifyInstalled(root1);
  doc = parse(result);
  check("gate 16: an unexpected file in a placed install is reported",
    result.status === 1 && doc.artifacts.some((a) => a.unexpected.includes("unexpected.txt")),
    `${result.status} ${result.stdout}`);
  fs.rmSync(path.join(adapters, "usb-codex-adapter@1.0.0", "unexpected.txt"));

  result = run(["verify", "--installed", "--pubkey", authorityHex, "--json"]);
  check("installed: without a root nothing is trusted (cannot re-verify)",
    result.status === 2, `${result.status} ${result.stderr} ${result.stdout}`);

  result = verifyInstalled(revokedRoot);
  doc = parse(result);
  check("gate 22: a revoked publisher flips the state to historical, artifact kept",
    result.status === 1 && doc.artifacts.every((a) => a.state === "historical")
    && fs.existsSync(installedFile),
    `${result.status} ${result.stdout}`);

  // ---------- drift outranks historical ----------
  fs.writeFileSync(installedFile, Buffer.from("locally edited again"));
  result = verifyInstalled(revokedRoot);
  doc = parse(result);
  check("gate 24: drifted outranks historical",
    result.status === 1 && doc.artifacts.some((a) => a.state === "drifted"),
    `${result.status} ${result.stdout}`);
  result = installAdapter(root1, ["--force"]);
  fs.rmSync(ledger, { force: true });
  installAdapter(root1);

  // ---------- remove ----------
  const sentinelFile = write("adapters/keep-me.txt", "not owned");
  result = run(["remove", "--id", "usb-codex-adapter", "--json"]);
  doc = parse(result);
  check("gate 18: remove deletes only owned files; neighbours survive",
    result.status === 0 && doc?.removed.some((f) => f.endsWith("descriptor.json"))
    && fs.existsSync(sentinelFile), `${result.status} ${result.stdout}`);
  check("gate 20: a clean removal leaves no empty owned directory",
    !fs.existsSync(path.join(adapters, "usb-codex-adapter@1.0.0")));
  const remaining = fs.existsSync(ledger)
    ? JSON.parse(fs.readFileSync(ledger, "utf8")).installed
    : {};
  check("gate 20b: the ledger entry is gone",
    !Object.keys(remaining).some((k) => k.startsWith("usb-codex-adapter@")),
    JSON.stringify(Object.keys(remaining)));

  // user-modified file blocks removal, and nothing is deleted
  fs.rmSync(ledger, { force: true });
  installAdapter(root1);
  const modFile = path.join(adapters, "usb-codex-adapter@1.0.0", "descriptor.json");
  fs.writeFileSync(modFile, Buffer.from("mine now"));
  result = run(["remove", "--id", "usb-codex-adapter", "--json"]);
  doc = parse(result);
  check("gate 19: a user-modified file blocks removal and nothing is deleted",
    result.status === 1 && doc?.blocked?.length === 1
    && fs.existsSync(modFile)
    && JSON.parse(fs.readFileSync(ledger, "utf8")).installed["usb-codex-adapter@1.0.0"],
    `${result.status} ${result.stdout}`);

  // removal does not need the catalog
  fs.writeFileSync(modFile, descriptor);
  result = run(["remove", "--id", "usb-codex-adapter", "--json"]);
  check("gate 21: removal works without the catalog (ledger is the authority)",
    result.status === 0, `${result.status} ${result.stdout}`);

  // ---------- scope ----------
  const source = fs.readFileSync(bin, "utf8");
  check("scope: no network code in the install/remove path",
    !/\bfetch\s*\(|node:https?|require\(["']https?["']\)/.test(source));
  check("scope: every spawned command is the existing plugin installer",
    (source.match(/spawnSync\(/g) ?? []).length === 2
    && (source.match(/\[pluginBin,/g) ?? []).length === 2
    && !/execSync|\bexec\(|shell:\s*true/.test(source),
    `spawnSync=${(source.match(/spawnSync\(/g) ?? []).length} pluginBin=${(source.match(/\[pluginBin,/g) ?? []).length}`);
  check("scope: market install never binds (Gate A)",
    !/usb agent bind|agent-bind|usb-agent-bind/.test(source));

  fs.rmSync(tmp, { recursive: true, force: true });

  console.log();
  if (failures.length) {
    console.log(`market install checks FAILED (${failures.length}): ${failures.join(", ")}`);
    process.exit(1);
  }
  console.log("market install checks passed (stage 2: install/verify --installed/remove)");
}

function strangerKey() {
  return keypair();
}
function hexOf(kp) {
  return pubHex(kp);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
