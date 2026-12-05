#!/usr/bin/env node
// Marketplace schema + validator conformance (stage 0, offline).
//
// Stage 0 is a data contract: two schemas, canonical signing bytes, delegation
// scope, rotation/revocation rules and offline bundle verification. Nothing here
// touches the network, installs anything, or executes an artifact — the suite
// only decides whether documents and signatures are acceptable.
//
// The negative cases are the point: every acceptance criterion in
// docs/marketplace-design.md is asserted to FAIL closed, not merely to pass when
// well-formed.
//
// Run: node scripts/check-market-schema.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "packages", "market");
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

const clone = (value) => JSON.parse(JSON.stringify(value));
const keypair = () => crypto.generateKeyPairSync("ed25519");
const pubHex = (kp) => kp.publicKey.export({ type: "spki", format: "der" })
  .subarray(-32).toString("hex");

async function main() {
  build();
  const market = await import(pathToFileURL(path.join(pkg, "dist", "index.js")).href);
  const {
    canonicalBytes, validateRoot, validateEntry, verifyRoot, verifyEntry,
    checkRootTransition, verifyBundle, ROOT_SCHEMA, ENTRY_SCHEMA,
  } = market;

  const sign = (kp, doc) =>
    crypto.sign(null, canonicalBytes(doc), kp.privateKey).toString("base64");

  const authority = keypair();
  const publisher = keypair();
  const stranger = keypair();
  const authorityHex = pubHex(authority);
  const publisherHex = pubHex(publisher);

  const rootDoc = () => ({
    schema: ROOT_SCHEMA,
    channel: "stable",
    sequence: 7,
    publishers: [{
      key_id: "peepsick",
      fingerprint: publisherHex,
      scope: {
        kinds: ["agent-adapter", "plugin"],
        agent_ids: ["codex"],
        capabilities: ["filesystem"],
      },
      not_after: "2030-01-01T00:00:00Z",
    }],
    revoked: [],
  });

  const entryDoc = () => ({
    schema: ENTRY_SCHEMA,
    kind: "agent-adapter",
    id: "usb-codex-adapter",
    version: "1.0.0",
    artifacts: [{ path: "adapter.json", sha256: "a".repeat(64), size: 12 }],
    capabilities: { filesystem: "read-only", network: false, execute: false, remediation: false },
    gate: "A",
    requires: { usb_cli: { min: "1.0.0" } },
    provides: { agent_ids: ["codex"] },
  });

  const entryCtx = (over = {}) => ({
    root: rootDoc(),
    publisherPubkeyHex: publisherHex,
    publisherKeyId: "peepsick",
    installed: { usb_cli: "1.2.0" },
    ...over,
  });

  const expectOk = (name, result) =>
    check(name, result.ok, result.errors?.join("; "));
  const expectFail = (name, result, needle) => {
    const hit = !result.ok && (!needle || result.errors.some((e) => e.includes(needle)));
    check(name, hit, result.ok ? "accepted, but must be refused"
      : `errors=${JSON.stringify(result.errors)}`);
  };

  // ---------- positive: the two schemas verify independently ----------
  expectOk("schema: a well-formed root validates on its own",
    validateRoot(rootDoc()));
  expectOk("schema: a well-formed entry validates on its own",
    validateEntry(entryDoc()));
  expectOk("signature: an authority-signed root verifies",
    verifyRoot(rootDoc(), sign(authority, rootDoc()), { authorityPubkeyHex: authorityHex }));
  expectOk("signature: a publisher-signed entry verifies against the delegation",
    verifyEntry(entryDoc(), sign(publisher, entryDoc()), entryCtx()));
  expectOk("rollback: a higher sequence is accepted",
    checkRootTransition(6, rootDoc()));

  const reordered = { ...rootDoc() };
  reordered.publishers = [{ ...rootDoc().publishers[0] }];
  const shuffled = {
    revoked: [],
    sequence: 7,
    publishers: [{
      not_after: "2030-01-01T00:00:00Z",
      scope: { capabilities: ["filesystem"], agent_ids: ["codex"], kinds: ["agent-adapter", "plugin"] },
      fingerprint: publisherHex,
      key_id: "peepsick",
    }],
    channel: "stable",
    schema: ROOT_SCHEMA,
  };
  check("canonical bytes: key order does not change the signed bytes",
    canonicalBytes(shuffled).equals(canonicalBytes(rootDoc())));

  // ---------- negative: signatures ----------
  expectFail("signature: a missing root signature is refused",
    verifyRoot(rootDoc(), "", { authorityPubkeyHex: authorityHex }), "signature is missing");
  expectFail("signature: a root signed by another key is refused",
    verifyRoot(rootDoc(), sign(stranger, rootDoc()), { authorityPubkeyHex: authorityHex }),
    "does not verify");
  expectFail("signature: malformed base64 is refused",
    verifyRoot(rootDoc(), "!!!!", { authorityPubkeyHex: authorityHex }));
  expectFail("signature: an entry signed by a stranger is refused",
    verifyEntry(entryDoc(), sign(stranger, entryDoc()), entryCtx()), "does not verify");

  // ---------- negative: delegation and scope ----------
  expectFail("delegation: a publisher the root does not delegate is refused",
    verifyEntry(entryDoc(), sign(publisher, entryDoc()),
      entryCtx({ publisherKeyId: "ghost", publisherPubkeyHex: pubHex(stranger) })),
    "not delegated");
  expectFail("delegation: a key whose fingerprint differs from the root is refused",
    verifyEntry(entryDoc(), sign(stranger, entryDoc()),
      entryCtx({ publisherPubkeyHex: pubHex(stranger) })), "fingerprint");
  expectFail("scope: a kind outside the publisher scope is refused",
    verifyEntry({ ...entryDoc(), kind: "skill-pack", provides: {} },
      sign(publisher, { ...entryDoc(), kind: "skill-pack", provides: {} }), entryCtx()),
    "may not sign kind");
  expectFail("scope: an agent id outside the publisher scope is refused",
    verifyEntry({ ...entryDoc(), provides: { agent_ids: ["cursor"] } },
      sign(publisher, { ...entryDoc(), provides: { agent_ids: ["cursor"] } }), entryCtx()),
    "may not bind agent");
  expectFail("scope: a capability outside the publisher scope is refused",
    verifyEntry(entryDoc(), sign(publisher, entryDoc()),
      entryCtx({
        root: {
          ...rootDoc(),
          publishers: [{ ...rootDoc().publishers[0], scope: {
            kinds: ["agent-adapter", "plugin"], agent_ids: ["codex"], capabilities: [],
          } }],
        },
      })), "may not declare capability");

  // ---------- negative: Gate A is the only representable gate ----------
  expectFail("gate: a remediation claim is refused",
    validateEntry({ ...entryDoc(), capabilities: { ...entryDoc().capabilities, remediation: true } }),
    "Gate A allows only");
  expectFail("gate: an execution claim is refused",
    validateEntry({ ...entryDoc(), capabilities: { ...entryDoc().capabilities, execute: true } }),
    "Gate A allows only");
  expectFail("gate: an unknown capability name is refused",
    validateEntry({ ...entryDoc(), capabilities: { ...entryDoc().capabilities, sudo: true } }),
    "unknown capability");
  expectFail("gate: gate 'B' is not representable",
    validateEntry({ ...entryDoc(), gate: "B" }), "gate must be 'A'");
  expectFail("gate: a missing gate field is refused",
    (() => { const e = entryDoc(); delete e.gate; return validateEntry(e); })(),
    "missing field 'gate'");

  // ---------- negative: unknown shape ----------
  expectFail("shape: an unknown entry field is refused",
    validateEntry({ ...entryDoc(), execute: true }), "unknown field 'execute'");
  expectFail("shape: an unknown root field is refused",
    validateRoot({ ...rootDoc(), pin: authorityHex }), "unknown field 'pin'");
  expectFail("shape: an unknown kind is refused",
    validateEntry({ ...entryDoc(), kind: "daemon" }), "kind must be one of");
  expectFail("shape: an unknown schema version is refused",
    validateEntry({ ...entryDoc(), schema: "usb-market-entry/v2" }), "entry.schema must be");
  expectFail("shape: an unknown agent id is refused",
    validateEntry({ ...entryDoc(), provides: { agent_ids: ["gemini"] } }),
    "unknown agent id");
  expectFail("shape: a non-adapter claiming agent ids is refused",
    validateEntry({ ...entryDoc(), kind: "plugin" }), "only valid for an agent-adapter");
  expectFail("shape: an adapter without agent ids is refused",
    validateEntry({ ...entryDoc(), provides: {} }), "required for an agent-adapter");

  // ---------- negative: hashes, paths, numbers ----------
  expectFail("hash: a missing sha256 is refused",
    (() => { const e = entryDoc(); delete e.artifacts[0].sha256; return validateEntry(e); })(),
    "missing field 'sha256'");
  expectFail("hash: a malformed sha256 is refused",
    validateEntry({ ...entryDoc(), artifacts: [{ path: "a.json", sha256: "abc", size: 1 }] }),
    "invalid value");
  expectFail("path: an absolute artifact path is refused",
    validateEntry({ ...entryDoc(), artifacts: [{ path: "/etc/passwd", sha256: "a".repeat(64), size: 1 }] }),
    "relative POSIX path");
  expectFail("path: a traversal artifact path is refused",
    validateEntry({ ...entryDoc(), artifacts: [{ path: "../x", sha256: "a".repeat(64), size: 1 }] }),
    "relative POSIX path");
  expectFail("numbers: a float size is refused",
    validateEntry({ ...entryDoc(), artifacts: [{ path: "a.json", sha256: "a".repeat(64), size: 1.5 }] }),
    "must be an integer");

  // ---------- negative: compatibility ----------
  expectFail("compat: an unsatisfied requires range is refused",
    verifyEntry(entryDoc(), sign(publisher, entryDoc()),
      entryCtx({ installed: { usb_cli: "0.9.0" } })), "compatibility");
  expectFail("compat: an unknown requires field is refused",
    validateEntry({ ...entryDoc(), requires: { python: { min: "3.11.0" } } }),
    "unknown field 'python'");
  expectFail("compat: an unknown range operator is refused",
    validateEntry({ ...entryDoc(), requires: { usb_cli: { "^1.0.0": true } } }),
    "unknown field");

  // ---------- negative: revocation, expiry, rollback ----------
  expectFail("revocation: a revoked publisher is refused",
    verifyEntry(entryDoc(), sign(publisher, entryDoc()),
      entryCtx({ root: { ...rootDoc(), revoked: [{ key_id: "peepsick", reason: "key compromise" }] } })),
    "revoked");
  expectFail("expiry: a publisher past not_after is refused",
    verifyEntry(entryDoc(), sign(publisher, entryDoc()),
      entryCtx({ now: new Date("2031-01-01T00:00:00Z") })), "not_after");
  expectFail("rollback: an equal sequence is refused",
    checkRootTransition(7, rootDoc()), "rollback refused");
  expectFail("rollback: a lower sequence is refused",
    checkRootTransition(8, rootDoc()), "rollback refused");
  expectFail("delegation: duplicate publisher key ids are refused",
    validateRoot({
      ...rootDoc(),
      publishers: [rootDoc().publishers[0], rootDoc().publishers[0]],
    }), "duplicate key_id");

  // ---------- offline bundle ----------
  const artifactBytes = Buffer.from('{"adapter":"codex","writer":"cli"}\n', "utf8");
  const artifactSha = crypto.createHash("sha256").update(artifactBytes).digest("hex");
  const bundleEntry = () => {
    const doc = entryDoc();
    doc.artifacts = [{ path: "adapter.json", sha256: artifactSha, size: artifactBytes.length }];
    return doc;
  };
  const bundleDoc = () => {
    const doc = bundleEntry();
    return {
      root: { doc: rootDoc(), sig: sign(authority, rootDoc()) },
      entries: [{
        publisher_key_id: "peepsick",
        publisher_pubkey: publisherHex,
        manifest: { doc, sig: sign(publisher, doc) },
        artifacts: [{
          path: "adapter.json",
          sha256: artifactSha,
          bytes_base64: artifactBytes.toString("base64"),
        }],
      }],
    };
  };

  expectOk("bundle: verifies offline against the pinned authority key",
    verifyBundle(bundleDoc(), { authorityPubkeyHex: authorityHex }));

  const bundleNoPin = verifyBundle({
    ...bundleDoc(),
    trust: { authority_pubkey: authorityHex },
  }, {});
  expectFail("bundle: refuses to establish trust without a caller-supplied pin",
    bundleNoPin, "cannot establish trust");

  const wrongPin = verifyBundle(bundleDoc(), { authorityPubkeyHex: pubHex(stranger) });
  expectFail("bundle: a bundle signed by a key other than the pin is refused",
    wrongPin, "does not verify");

  const badHash = bundleDoc();
  badHash.entries[0].artifacts[0].sha256 = "b".repeat(64);
  expectFail("bundle: an artifact hash that disagrees with the manifest is refused",
    verifyBundle(badHash, { authorityPubkeyHex: authorityHex }), "hash disagrees");

  const badBytes = bundleDoc();
  badBytes.entries[0].artifacts[0].bytes_base64 = Buffer.from("not the artifact").toString("base64");
  expectFail("bundle: artifact bytes that do not hash to the manifest are refused",
    verifyBundle(badBytes, { authorityPubkeyHex: authorityHex }), "do not hash");

  const unknownArtifact = bundleDoc();
  unknownArtifact.entries[0].artifacts[0].path = "extra.json";
  expectFail("bundle: an artifact the manifest does not declare is refused",
    verifyBundle(unknownArtifact, { authorityPubkeyHex: authorityHex }), "not declared");

  const notDelegated = bundleDoc();
  notDelegated.entries[0].publisher_key_id = "ghost";
  expectFail("bundle: a publisher the root does not delegate is refused",
    verifyBundle(notDelegated, { authorityPubkeyHex: authorityHex }), "not delegated");

  console.log();
  if (failures.length) {
    console.log(`market schema checks FAILED (${failures.length}): ${failures.join(", ")}`);
    process.exit(1);
  }
  console.log("market schema checks passed (stage 0: schemas + validator, offline)");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
