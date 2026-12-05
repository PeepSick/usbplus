#!/usr/bin/env node
// Marketplace schema + validator conformance (stage 0, offline).
//
// Stage 0 is a data contract: two schemas, canonical signing bytes, delegation
// scope, rotation/revocation rules and offline bundle verification. Nothing here
// touches the network, installs anything, or executes an artifact.
//
// Two classes of check carry the weight:
//   - NEGATIVE: every acceptance criterion must actually refuse;
//   - PARSER BOUNDARY: duplicate keys, unsafe numbers and non-JSON values never
//     reach the validator, because `JSON.parse` keeps the last duplicate silently.
//
// Run: node scripts/check-market-schema.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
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
    canonicalBytes, canonicalJson, parseJsonStrict, validateRoot, validateEntry,
    verifyRoot, verifyEntry, checkRootTransition, verifyBundle, ROOT_SCHEMA, ENTRY_SCHEMA,
  } = market;

  const sign = (kp, doc) =>
    crypto.sign(null, canonicalBytes(doc), kp.privateKey).toString("base64");
  const json = (doc) => JSON.stringify(doc);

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

  const expectOk = (name, result) => check(name, result.ok, result.errors?.join("; "));
  const expectFail = (name, result, needle) => {
    const hit = !result.ok && (!needle || result.errors.some((e) => e.includes(needle)));
    check(name, hit, result.ok ? "accepted, but must be refused"
      : `errors=${JSON.stringify(result.errors)}`);
  };
  const throws = (fn, needle) => {
    try {
      fn();
      return false;
    } catch (error) {
      return !needle || String(error.message).includes(needle);
    }
  };

  // ============ positive: the two schemas verify independently ============
  expectOk("schema: a well-formed root validates on its own", validateRoot(rootDoc()));
  expectOk("schema: a well-formed entry validates on its own", validateEntry(entryDoc()));
  expectOk("signature: an authority-signed root verifies",
    verifyRoot(json(rootDoc()), sign(authority, rootDoc()), { authorityPubkeyHex: authorityHex }));
  expectOk("signature: a publisher-signed entry verifies against the delegation",
    verifyEntry(json(entryDoc()), sign(publisher, entryDoc()), entryCtx()));
  expectOk("rollback: a higher sequence is accepted", checkRootTransition(6, json(rootDoc())));

  // ============ parser boundary: duplicate keys ============
  // JSON.parse() silently keeps the last value, so the check must happen on the
  // raw text — before any tree exists.
  expectFail("duplicate: a duplicate key at the top level is refused",
    parseJsonStrict('{"sequence":4,"sequence":9}'), "duplicate key 'sequence'");
  expectFail("duplicate: a duplicate key in a nested object is refused",
    parseJsonStrict('{"root":{"sequence":1,"sequence":2}}'), "duplicate key 'sequence'");
  expectFail("duplicate: a duplicate key inside an array element is refused",
    parseJsonStrict('{"publishers":[{"key_id":"a","key_id":"b"}]}'), "duplicate key 'key_id'");
  expectFail("duplicate: a duplicate key in a root index is refused before verification",
    verifyRoot(json(rootDoc()).replace('"sequence":7', '"sequence":7,"sequence":9'),
      "AAAA", { authorityPubkeyHex: authorityHex }), "duplicate key 'sequence'");
  expectFail("duplicate: a duplicate key in an entry manifest is refused",
    verifyEntry(json(entryDoc()).replace('"provides":', '"provides":{"agent_ids":["cursor"]},"provides":'),
      "AAAA", entryCtx()), "duplicate key 'provides'");
  // JSON escapes are decoded before keys are compared: '"\u0061"' IS "a".
  expectFail("duplicate: an escaped duplicate key is refused",
    parseJsonStrict('{"a":1,"\\u0061":2}'), "duplicate key 'a'");
  check("duplicate: reordered-but-unique keys are still accepted",
    parseJsonStrict('{"b":1,"a":2}').ok);

  // ============ parser boundary: JSON.parse would have hidden these ============
  check("parser: JSON.parse would keep the last duplicate (the reason for this parser)",
    JSON.parse('{"a":1,"a":2}').a === 2);
  expectFail("parser: a negative number is refused", parseJsonStrict('{"n":-1}'), "negative");
  expectFail("parser: a float is refused", parseJsonStrict('{"n":1.5}'), "non-negative integers");
  expectFail("parser: an exponent is refused", parseJsonStrict('{"n":1e3}'), "non-negative integers");
  expectFail("parser: a leading zero is refused", parseJsonStrict('{"n":01}'), "leading zeros");
  expectFail("parser: an unsafe integer is refused",
    parseJsonStrict('{"n":9007199254740992}'), "outside the safe range");
  expectFail("parser: NaN is not JSON and is refused", parseJsonStrict('{"n":NaN}'));
  expectFail("parser: Infinity is not JSON and is refused", parseJsonStrict('{"n":Infinity}'));
  expectFail("parser: a BOM is refused", parseJsonStrict('\ufeff{"a":1}'), "BOM");
  expectFail("parser: an unpaired surrogate is refused",
    parseJsonStrict('{"s":"\\ud800"}'), "unpaired surrogates");
  expectFail("parser: trailing content is refused", parseJsonStrict('{"a":1} x'), "trailing content");
  check("parser: an object is refused as input (text is required for duplicate safety)",
    !parseJsonStrict({ a: 1 }).ok);

  // ============ canonical form limits ============
  check("canonical: MAX_SAFE_INTEGER is representable",
    canonicalJson(Number.MAX_SAFE_INTEGER) === String(Number.MAX_SAFE_INTEGER));
  check("canonical: an integer beyond MAX_SAFE_INTEGER is refused",
    throws(() => canonicalBytes(Number.MAX_SAFE_INTEGER + 1), "MAX_SAFE_INTEGER"));
  check("canonical: -0 is refused", throws(() => canonicalBytes(-0), "-0"));
  check("canonical: a float is refused", throws(() => canonicalBytes(1.5), "non-integers"));
  check("canonical: NaN is refused", throws(() => canonicalBytes(Number.NaN), "NaN"));
  check("canonical: Infinity is refused", throws(() => canonicalBytes(Number.POSITIVE_INFINITY), "Infinity"));
  check("canonical: a negative integer is refused", throws(() => canonicalBytes(-1), "negative"));
  check("canonical: undefined is refused", throws(() => canonicalBytes(undefined), "undefined"));
  check("canonical: a function value is refused", throws(() => canonicalBytes({ f: () => 1 }), "function"));
  check("canonical: a Date is refused", throws(() => canonicalBytes(new Date()), "plain objects"));
  check("canonical: a Map is refused", throws(() => canonicalBytes(new Map()), "plain objects"));
  check("canonical: a class instance is refused",
    throws(() => canonicalBytes(new (class X { x = 1; })()), "plain objects"));

  // Key ordering is fixed by the contract: UTF-16 code units, not locale.
  const orderA = canonicalJson({ é: 2, z: 1 });
  const orderB = canonicalJson({ z: 1, é: 2 });
  check("canonical: key order is UTF-16 code unit order, not insertion order",
    orderA === orderB && orderA === '{"z":1,"é":2}', `${orderA} / ${orderB}`);

  // UTF-16 code-unit order and Unicode code-point order genuinely disagree here:
  // U+E000 is one code unit (0xE000), U+10000 is the surrogate pair D800 DC00, so
  // by code units D800 < E000 (astral first) while by code point E000 < 10000
  // (BMP first). Only a real UTF-16 comparison produces the expected string.
  const bmp = "\uE000";
  const astral = "\uD800\uDC00";
  const utf16Order = canonicalJson({ [bmp]: 1, [astral]: 2 });
  const expectedUtf16 = `{${JSON.stringify(astral)}:2,${JSON.stringify(bmp)}:1}`;
  const codePointOrder = `{${JSON.stringify(bmp)}:1,${JSON.stringify(astral)}:2}`;
  check("canonical: sorting is UTF-16 code units, not Unicode code points",
    utf16Order === expectedUtf16 && utf16Order !== codePointOrder
    && canonicalJson({ [astral]: 2, [bmp]: 1 }) === utf16Order,
    `utf16=${JSON.stringify(utf16Order)} codePoint=${JSON.stringify(codePointOrder)}`);
  check("canonical: reordered keys produce identical bytes",
    canonicalBytes({ sequence: 7, channel: "stable", schema: ROOT_SCHEMA })
      .equals(canonicalBytes({ schema: ROOT_SCHEMA, channel: "stable", sequence: 7 })));

  // ============ negative: signatures ============
  expectFail("signature: a missing root signature is refused",
    verifyRoot(json(rootDoc()), "", { authorityPubkeyHex: authorityHex }), "signature is missing");
  expectFail("signature: a root signed by another key is refused",
    verifyRoot(json(rootDoc()), sign(stranger, rootDoc()), { authorityPubkeyHex: authorityHex }),
    "does not verify");
  expectFail("signature: malformed base64 is refused",
    verifyRoot(json(rootDoc()), "!!!!", { authorityPubkeyHex: authorityHex }));
  expectFail("signature: an entry signed by a stranger is refused",
    verifyEntry(json(entryDoc()), sign(stranger, entryDoc()), entryCtx()), "does not verify");

  // ============ negative: delegation and scope ============
  expectFail("delegation: a publisher the root does not delegate is refused",
    verifyEntry(json(entryDoc()), sign(publisher, entryDoc()),
      entryCtx({ publisherKeyId: "ghost", publisherPubkeyHex: pubHex(stranger) })), "not delegated");
  expectFail("delegation: a key whose fingerprint differs from the root is refused",
    verifyEntry(json(entryDoc()), sign(stranger, entryDoc()),
      entryCtx({ publisherPubkeyHex: pubHex(stranger) })), "fingerprint");
  expectFail("scope: a kind outside the publisher scope is refused",
    verifyEntry(json({ ...entryDoc(), kind: "skill-pack", provides: {} }),
      sign(publisher, { ...entryDoc(), kind: "skill-pack", provides: {} }), entryCtx()),
    "may not sign kind");
  expectFail("scope: an agent id outside the publisher scope is refused",
    verifyEntry(json({ ...entryDoc(), provides: { agent_ids: ["cursor"] } }),
      sign(publisher, { ...entryDoc(), provides: { agent_ids: ["cursor"] } }), entryCtx()),
    "may not bind agent");
  expectFail("scope: a capability outside the publisher scope is refused",
    verifyEntry(json(entryDoc()), sign(publisher, entryDoc()),
      entryCtx({
        root: {
          ...rootDoc(),
          publishers: [{
            ...rootDoc().publishers[0],
            scope: { kinds: ["agent-adapter", "plugin"], agent_ids: ["codex"], capabilities: [] },
          }],
        },
      })), "may not declare capability");

  // ============ negative: Gate A is the only representable gate ============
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
    (() => { const e = entryDoc(); delete e.gate; return validateEntry(e); })(), "missing field 'gate'");

  // ============ negative: unknown shape ============
  expectFail("shape: an unknown entry field is refused",
    validateEntry({ ...entryDoc(), execute: true }), "unknown field 'execute'");
  expectFail("shape: an unknown root field is refused",
    validateRoot({ ...rootDoc(), pin: authorityHex }), "unknown field 'pin'");
  expectFail("shape: an unknown kind is refused",
    validateEntry({ ...entryDoc(), kind: "daemon" }), "kind must be one of");
  expectFail("shape: an unknown schema version is refused",
    validateEntry({ ...entryDoc(), schema: "usb-market-entry/v2" }), "entry.schema must be");
  expectFail("shape: an unknown agent id is refused",
    validateEntry({ ...entryDoc(), provides: { agent_ids: ["gemini"] } }), "unknown agent id");
  expectFail("shape: a non-adapter claiming agent ids is refused",
    validateEntry({ ...entryDoc(), kind: "plugin" }), "only valid for an agent-adapter");
  expectFail("shape: an adapter without agent ids is refused",
    validateEntry({ ...entryDoc(), provides: {} }), "required for an agent-adapter");

  // ============ negative: hashes, paths, numbers ============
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

  // ============ negative: compatibility ============
  expectFail("compat: an unsatisfied requires range is refused",
    verifyEntry(json(entryDoc()), sign(publisher, entryDoc()),
      entryCtx({ installed: { usb_cli: "0.9.0" } })), "compatibility");
  expectFail("compat: an unknown requires field is refused",
    validateEntry({ ...entryDoc(), requires: { python: { min: "3.11.0" } } }), "unknown field 'python'");
  expectFail("compat: an unknown range operator is refused",
    validateEntry({ ...entryDoc(), requires: { usb_cli: { "^1.0.0": true } } }), "unknown field");

  // ============ negative: revocation, expiry, rollback ============
  expectFail("revocation: a revoked publisher is refused",
    verifyEntry(json(entryDoc()), sign(publisher, entryDoc()),
      entryCtx({ root: { ...rootDoc(), revoked: [{ key_id: "peepsick", reason: "key compromise" }] } })),
    "revoked");
  expectFail("expiry: a publisher past not_after is refused",
    verifyEntry(json(entryDoc()), sign(publisher, entryDoc()),
      entryCtx({ now: new Date("2031-01-01T00:00:00Z") })), "not_after");
  expectFail("rollback: an equal sequence is refused",
    checkRootTransition(7, json(rootDoc())), "rollback refused");
  expectFail("rollback: a lower sequence is refused",
    checkRootTransition(8, json(rootDoc())), "rollback refused");
  expectFail("delegation: duplicate publisher key ids are refused",
    validateRoot({ ...rootDoc(), publishers: [rootDoc().publishers[0], rootDoc().publishers[0]] }),
    "duplicate key_id");

  // ============ offline bundle (nested documents are JSON text) ============
  const artifactBytes = Buffer.from('{"adapter":"codex","writer":"cli"}\n', "utf8");
  const artifactSha = crypto.createHash("sha256").update(artifactBytes).digest("hex");
  const bundleEntryDoc = () => {
    const doc = entryDoc();
    doc.artifacts = [{ path: "adapter.json", sha256: artifactSha, size: artifactBytes.length }];
    return doc;
  };
  const bundleDoc = () => {
    const doc = bundleEntryDoc();
    return {
      root: { doc: json(rootDoc()), sig: sign(authority, rootDoc()) },
      entries: [{
        publisher_key_id: "peepsick",
        publisher_pubkey: publisherHex,
        manifest: { doc: json(doc), sig: sign(publisher, doc) },
        artifacts: [{
          path: "adapter.json",
          sha256: artifactSha,
          bytes_base64: artifactBytes.toString("base64"),
        }],
      }],
    };
  };
  const bundleText = () => json(bundleDoc());

  expectOk("bundle: verifies offline against the pinned authority key",
    verifyBundle(bundleText(), { authorityPubkeyHex: authorityHex }));
  expectFail("bundle: refuses to establish trust without a caller-supplied pin",
    verifyBundle(bundleText(), {}), "cannot establish trust");
  expectFail("bundle: a bundle signed by a key other than the pin is refused",
    verifyBundle(bundleText(), { authorityPubkeyHex: pubHex(stranger) }), "does not verify");

  const nestedDup = bundleDoc();
  nestedDup.entries[0].manifest.doc = nestedDup.entries[0].manifest.doc
    .replace('"version":"1.0.0"', '"version":"1.0.0","version":"2.0.0"');
  expectFail("bundle: a duplicate key inside the nested manifest is refused",
    verifyBundle(json(nestedDup), { authorityPubkeyHex: authorityHex }), "duplicate key 'version'");

  const badHash = bundleDoc();
  badHash.entries[0].artifacts[0].sha256 = "b".repeat(64);
  expectFail("bundle: an artifact hash that disagrees with the manifest is refused",
    verifyBundle(json(badHash), { authorityPubkeyHex: authorityHex }), "hash disagrees");

  const badBytes = bundleDoc();
  badBytes.entries[0].artifacts[0].bytes_base64 = Buffer.from("not the artifact").toString("base64");
  expectFail("bundle: artifact bytes that do not hash to the manifest are refused",
    verifyBundle(json(badBytes), { authorityPubkeyHex: authorityHex }), "do not hash");

  const unknownArtifact = bundleDoc();
  unknownArtifact.entries[0].artifacts[0].path = "extra.json";
  expectFail("bundle: an artifact the manifest does not declare is refused",
    verifyBundle(json(unknownArtifact), { authorityPubkeyHex: authorityHex }), "not declared");

  const notDelegated = bundleDoc();
  notDelegated.entries[0].publisher_key_id = "ghost";
  expectFail("bundle: a publisher the root does not delegate is refused",
    verifyBundle(json(notDelegated), { authorityPubkeyHex: authorityHex }), "not delegated");

  const objectDocs = bundleDoc();
  objectDocs.entries[0].manifest.doc = clone(entryDoc());
  expectFail("bundle: nested manifest supplied as an object is refused",
    verifyBundle(json(objectDocs), { authorityPubkeyHex: authorityHex }),
    "JSON text");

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
