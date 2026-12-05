#!/usr/bin/env node
// Marketplace verification layer conformance (stage 1, offline).
//
// Runs the real `usb market` entry point against files in a temp directory:
// signed roots, publisher manifests and offline bundles. No network exists in the
// implementation, so nothing here needs a server either.
//
// The two areas the review called out are covered exhaustively: persistent
// sequence/rollback, and the rule that no bundle may establish its own trust.
//
// Run: node scripts/check-market-cli.mjs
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

async function main() {
  build();
  const market = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  const { canonicalBytes, ROOT_SCHEMA, ENTRY_SCHEMA } = market;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-market-cli-"));
  const statePath = path.join(tmp, "state.json");
  const authority = keypair();
  const publisher = keypair();
  const stranger = keypair();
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
    env: { ...process.env, USB_MARKET_STATE: statePath, ...extraEnv },
  });
  const parse = (result) => {
    try {
      return JSON.parse(result.stdout);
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
      scope: { kinds: ["agent-adapter", "plugin"], agent_ids: ["codex"], capabilities: ["filesystem"] },
      not_after: "2030-01-01T00:00:00Z",
    }],
    revoked: [],
    ...over,
  });

  const artifactBytes = Buffer.from('{"adapter":"codex","writer":"cli"}\n', "utf8");
  const artifactSha = crypto.createHash("sha256").update(artifactBytes).digest("hex");

  const entryDoc = (over = {}) => ({
    schema: ENTRY_SCHEMA,
    kind: "agent-adapter",
    id: "usb-codex-adapter",
    version: "1.0.0",
    artifacts: [{ path: "adapter.json", sha256: artifactSha, size: artifactBytes.length }],
    capabilities: { filesystem: "read-only", network: false, execute: false, remediation: false },
    gate: "A",
    requires: { usb_cli: { min: "1.0.0" } },
    provides: { agent_ids: ["codex"] },
    ...over,
  });

  const writeRoot = (sequence, over = {}) => {
    const doc = rootDoc(sequence, over);
    return {
      root: write(`root-${sequence}.json`, JSON.stringify(doc)),
      sig: write(`root-${sequence}.json.sig`, sign(authority, doc)),
      doc,
    };
  };
  const writeManifest = (name, doc, signer = publisher) => ({
    manifest: write(`manifests/${name}.json`, JSON.stringify(doc)),
    sig: write(`manifests/${name}.json.sig`, sign(signer, doc)),
    doc,
  });

  const index = (files, extra = []) =>
    run(["index", "--root", files.root, "--sig", files.sig,
      "--pubkey", authorityHex, "--json", ...extra]);

  // ---------- index: verification + persistent sequence ----------
  const seq7 = writeRoot(7);
  let result = index(seq7);
  let doc = parse(result);
  check("index: a signed root verifies and records its sequence",
    result.status === 0 && doc?.ok === true && doc.channel === "stable"
    && doc.sequence === 7 && doc.state.updated === true
    && fs.existsSync(statePath)
    && JSON.parse(fs.readFileSync(statePath, "utf8")).channels.stable.sequence === 7,
    `${result.status} ${result.stderr}`);

  result = index(seq7);
  doc = parse(result);
  check("rollback: the same sequence is refused on the next run",
    result.status === 1 && doc?.ok === false
    && doc.errors.some((e) => e.includes("rollback refused")),
    `${result.status} ${result.stdout}`);

  const seq6 = writeRoot(6);
  result = index(seq6);
  doc = parse(result);
  check("rollback: a lower sequence is refused",
    result.status === 1 && doc?.ok === false, `${result.status} ${result.stdout}`);

  const seq8 = writeRoot(8);
  result = index(seq8);
  doc = parse(result);
  check("rollback: a higher sequence is accepted and recorded",
    result.status === 0 && doc?.ok === true
    && JSON.parse(fs.readFileSync(statePath, "utf8")).channels.stable.sequence === 8,
    `${result.status} ${result.stdout}`);

  const seq9 = writeRoot(9);
  result = index(seq9, ["--no-state"]);
  check("state: --no-state verifies without recording",
    result.status === 0
    && JSON.parse(fs.readFileSync(statePath, "utf8")).channels.stable.sequence === 8,
    `${result.status} ${result.stdout}`);

  // ---------- index: fail-closed inputs ----------
  // A tampered copy, never the original file: overwriting it would poison the
  // rollback tests that run afterwards.
  const tamperedRoot = write("root-tampered.json",
    fs.readFileSync(seq8.root, "utf8").replace('"sequence":8', '"sequence":108'));
  result = index({ root: tamperedRoot, sig: seq8.sig });
  check("index: a tampered root is refused", result.status === 1, `${result.status} ${result.stdout}`);

  result = run(["index", "--root", seq8.root, "--sig", seq8.sig, "--pubkey", pubHex(stranger), "--json"]);
  check("index: a root signed by another key is refused", result.status === 1);

  result = run(["index", "--root", seq8.root, "--sig", seq8.sig, "--json"]);
  check("index: a missing pinned key is a refusal, not an implied trust anchor",
    result.status === 2 && /no pinned authority key/.test(result.stderr));

  fs.writeFileSync(statePath, "{not json");
  result = index(seq8);
  check("state: a corrupt state file is refused rather than reset",
    result.status === 2 && /not valid JSON/.test(result.stderr));
  fs.rmSync(statePath);

  // ---------- show: delegation + scope ----------
  const rootForShow = writeRoot(20);
  const good = writeManifest("good", entryDoc());

  result = run(["show", "--root", rootForShow.root, "--sig", rootForShow.sig,
    "--manifest", good.manifest, "--manifest-sig", good.sig,
    "--pubkey", authorityHex, "--json"]);
  doc = parse(result);
  check("show: a delegated publisher's manifest verifies",
    result.status === 0 && doc?.ok === true && doc.publisher === "peepsick"
    && doc.id === "usb-codex-adapter",
    `${result.status} ${result.stdout}`);

  const strangerSigned = writeManifest("stranger", entryDoc(), stranger);
  result = run(["show", "--root", rootForShow.root, "--sig", rootForShow.sig,
    "--manifest", strangerSigned.manifest, "--manifest-sig", strangerSigned.sig,
    "--pubkey", authorityHex, "--json"]);
  check("show: a manifest signed by an undelegated key is refused", result.status === 1);

  const revokedRoot = writeRoot(21, { revoked: [{ key_id: "peepsick", reason: "key compromise" }] });
  result = run(["show", "--root", revokedRoot.root, "--sig", revokedRoot.sig,
    "--manifest", good.manifest, "--manifest-sig", good.sig,
    "--pubkey", authorityHex, "--json"]);
  doc = parse(result);
  check("show: a revoked publisher is refused",
    result.status === 1 && JSON.stringify(doc?.attempts).includes("revoked"),
    `${result.status} ${result.stdout}`);

  const escape = writeManifest("escape", entryDoc({
    provides: { agent_ids: ["cursor"] },
  }));
  result = run(["show", "--root", rootForShow.root, "--sig", rootForShow.sig,
    "--manifest", escape.manifest, "--manifest-sig", escape.sig,
    "--pubkey", authorityHex, "--json"]);
  doc = parse(result);
  check("show: scope escape (agent id) is refused",
    result.status === 1 && JSON.stringify(doc?.attempts).includes("may not bind agent"),
    `${result.status} ${result.stdout}`);

  const incompatible = writeManifest("incompatible", entryDoc({
    requires: { usb_cli: { min: "9.0.0" } },
  }));
  result = run(["show", "--root", rootForShow.root, "--sig", rootForShow.sig,
    "--manifest", incompatible.manifest, "--manifest-sig", incompatible.sig,
    "--pubkey", authorityHex, "--json"]);
  doc = parse(result);
  check("show: an unsatisfied compatibility range is refused",
    result.status === 1 && JSON.stringify(doc?.attempts).includes("compatibility"),
    `${result.status} ${result.stdout}`);

  // ---------- verify: offline bundle ----------
  const bundleDir = path.join(tmp, "bundle");
  fs.mkdirSync(path.join(bundleDir, "entries", "peepsick"), { recursive: true });
  fs.mkdirSync(path.join(bundleDir, "artifacts"), { recursive: true });
  const bundleRoot = rootDoc(30);
  fs.writeFileSync(path.join(bundleDir, "root.json"), JSON.stringify(bundleRoot));
  fs.writeFileSync(path.join(bundleDir, "root.json.sig"), sign(authority, bundleRoot));
  fs.writeFileSync(path.join(bundleDir, "entries", "peepsick", "m1.json"), JSON.stringify(entryDoc()));
  fs.writeFileSync(path.join(bundleDir, "entries", "peepsick", "m1.json.sig"), sign(publisher, entryDoc()));
  fs.writeFileSync(path.join(bundleDir, "artifacts", "adapter.json"), artifactBytes);

  result = run(["verify", "--bundle", bundleDir, "--pubkey", authorityHex, "--json"]);
  doc = parse(result);
  check("bundle: verifies offline against the pinned authority key",
    result.status === 0 && doc?.ok === true && doc.entries === 1,
    `${result.status} ${result.stdout} ${result.stderr}`);

  result = run(["verify", "--bundle", bundleDir, "--json"]);
  check("bundle: without a pinned key nothing verifies", result.status === 2
    && /no pinned authority key/.test(result.stderr));

  result = run(["verify", "--bundle", bundleDir, "--pubkey", pubHex(stranger), "--json"]);
  check("bundle: a bundle signed by a key other than the pin is refused", result.status === 1);

  const tamperedArtifact = path.join(tmp, "bundle-tampered");
  fs.cpSync(bundleDir, tamperedArtifact, { recursive: true });
  fs.writeFileSync(path.join(tamperedArtifact, "artifacts", "adapter.json"), Buffer.from("swapped"));
  result = run(["verify", "--bundle", tamperedArtifact, "--pubkey", authorityHex, "--json"]);
  doc = parse(result);
  check("bundle: a tampered artifact is refused",
    result.status === 1 && JSON.stringify(doc?.errors).includes("disagrees"),
    `${result.status} ${result.stdout}`);

  const missingSig = path.join(tmp, "bundle-missing-sig");
  fs.cpSync(bundleDir, missingSig, { recursive: true });
  fs.rmSync(path.join(missingSig, "entries", "peepsick", "m1.json.sig"));
  result = run(["verify", "--bundle", missingSig, "--pubkey", authorityHex, "--json"]);
  check("bundle: a manifest without its .sig is refused",
    result.status === 2 && /has no .sig/.test(result.stderr), `${result.status} ${result.stderr}`);

  const missingArtifact = path.join(tmp, "bundle-missing-artifact");
  fs.cpSync(bundleDir, missingArtifact, { recursive: true });
  fs.rmSync(path.join(missingArtifact, "artifacts", "adapter.json"));
  result = run(["verify", "--bundle", missingArtifact, "--pubkey", authorityHex, "--json"]);
  check("bundle: a missing artifact is refused by default",
    result.status === 2 && /artifact missing/.test(result.stderr), `${result.status} ${result.stderr}`);

  result = run(["verify", "--bundle", missingArtifact, "--pubkey", authorityHex,
    "--allow-missing-artifacts", "--json"]);
  check("bundle: --allow-missing-artifacts verifies hashes without the bytes",
    result.status === 0, `${result.status} ${result.stdout} ${result.stderr}`);

  const undelegatedEntry = path.join(tmp, "bundle-undelegated");
  fs.cpSync(bundleDir, undelegatedEntry, { recursive: true });
  fs.renameSync(path.join(undelegatedEntry, "entries", "peepsick"),
    path.join(undelegatedEntry, "entries", "ghost"));
  result = run(["verify", "--bundle", undelegatedEntry, "--pubkey", authorityHex, "--json"]);
  check("bundle: a publisher the root does not delegate is refused", result.status === 1);

  result = run(["nonsense"], {});
  check("usage: an unknown subcommand exits 2", result.status === 2);

  // CLI wiring: the dispatch in usb.sh must reach the same entry point.
  const cli = path.join(root, "packages", "cli", "bin", "usb.sh");
  const bash = (() => {
    if (process.platform !== "win32") return "bash";
    const roots = [process.env.ProgramFiles, process.env.LOCALAPPDATA].filter(Boolean);
    const candidates = roots.flatMap((base) => [
      path.join(base, "Git", "bin", "bash.exe"),
      path.join(base, "Git", "usr", "bin", "bash.exe"),
      path.join(base, "Programs", "Git", "bin", "bash.exe"),
    ]);
    return candidates.find((p) => fs.existsSync(p)) ?? "bash";
  })();
  const wired = spawnSync(bash, [cli.replace(/\\/g, "/"), "market"], { encoding: "utf8" });
  check("wiring: usb market is dispatched by the CLI",
    wired.status === 2 && /usage: usb market/.test(wired.stderr || ""),
    `${wired.status} ${wired.stderr?.slice(0, 200)}`);

  // ---------- no scope creep ----------
  const source = fs.readFileSync(bin, "utf8");
  check("scope: the verification layer contains no network code",
    !/\bfetch\s*\(|require\(["']https?["']\)|from\s+["']node:https?["']/.test(source));
  // Stage 2 added delegation to the existing plugin installer; what must stay true is
  // that no artifact content is ever executed and no shell is involved.
  check("scope: no artifact content is executed and no shell is used",
    !/execSync|\bexec\(|shell:\s*true/.test(source)
    && (/\[pluginBin,/g.test(source)));

  fs.rmSync(tmp, { recursive: true, force: true });

  console.log();
  if (failures.length) {
    console.log(`market CLI checks FAILED (${failures.length}): ${failures.join(", ")}`);
    process.exit(1);
  }
  console.log("market CLI checks passed (stage 1: index/show/verify, offline)");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
