#!/usr/bin/env node
// D1 — trust bundle key registry: offline conformance suite.
//
// Proves the behaviour that the key-rotation design promises for D1:
//   - an installer is verified only against the key its id names;
//   - an unknown id is a refusal, never a fallback to "the pinned key";
//   - a bundle whose authority is not the pinned one is refused;
//   - a malformed bundle is rejected whole, not partially accepted.
//
// Signatures are produced with Node's Ed25519 implementation; the engine under
// test does its own pure-python verification, so the two implementations are
// cross-checked rather than assumed to agree.
//
// Run: node scripts/check-trust.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const engine = path.join(root, "packages", "cli", "bin", "usb-integrity.py");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function rawPubHex(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 32).toString("hex");
}

const k1 = crypto.generateKeyPairSync("ed25519");
const k2 = crypto.generateKeyPairSync("ed25519");
const authority = crypto.generateKeyPairSync("ed25519");
const rogue = crypto.generateKeyPairSync("ed25519");

const installerBody = Buffer.from("#!/usr/bin/env bash\necho installed\n");

function bundle(overrides = {}) {
  return {
    schema: 1,
    authority_pubkey: rawPubHex(authority.publicKey),
    keys: [
      { key_id: "k-2026-01", pubkey: rawPubHex(k1.publicKey), status: "active" },
      { key_id: "k-2025-08", pubkey: rawPubHex(k2.publicKey), status: "retired" },
    ],
    ...overrides,
  };
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-trust-check-"));

function write(rel, data) {
  const file = path.join(tmp, rel);
  fs.writeFileSync(file, data);
  return file;
}

function run(args) {
  const python = process.platform === "win32" ? "python" : "python3";
  return spawnSync(python, [engine, ...args], { encoding: "utf8" });
}

function verifyCase(name, { keyId = "k-2026-01", signer = k1, body = installerBody,
  signedBody = installerBody, b = bundle(), expect, extra = [] } = {}) {
  const bundleFile = write(`bundle-${crypto.randomUUID()}.json`,
    JSON.stringify(b, null, 2));
  const bodyFile = write(`installer-${crypto.randomUUID()}.sh`, body);
  // Signature is always over signedBody while the verifier sees `body`, so a
  // tampered file keeps a signature that was valid for the original bytes.
  const sig = crypto.sign(null, signedBody, signer.privateKey).toString("base64");
  const sigFile = write(`sig-${crypto.randomUUID()}.txt`, sig + "\n");
  const r = run(["trust-verify", "--bundle", bundleFile, "--file", bodyFile,
    "--signature-file", sigFile, "--key-id", keyId, ...extra]);
  check(name, r.status === expect,
    `exit=${r.status} stderr=${(r.stderr || "").trim().slice(0, 200)}`);
  return r;
}

// 1. the happy path still works
verifyCase("active key verifies its own installer", { expect: 0 });

// 2. a retired key still verifies signatures (its window is D3, not D1)
verifyCase("retired key verifies until a window is introduced",
  { keyId: "k-2025-08", signer: k2, expect: 0 });

// 3. an id the bundle does not know is a refusal, not a fallback
verifyCase("unknown key id is refused",
  { keyId: "k-9999-99", expect: 1 });

// 4. tampering with the body is detected
verifyCase("tampered installer is refused",
  { body: Buffer.from("#!/usr/bin/env bash\necho hacked\n"), expect: 1 });

// 5. a signature from another key cannot be presented as the named one
verifyCase("signature from a different key is refused", { signer: k2, expect: 1 });

// 6. duplicate ids make the bundle invalid as a whole
verifyCase("duplicate key ids make the bundle invalid", {
  expect: 2,
  b: bundle({
    keys: [
      { key_id: "k-2026-01", pubkey: rawPubHex(k1.publicKey), status: "active" },
      { key_id: "k-2026-01", pubkey: rawPubHex(k2.publicKey), status: "active" },
    ],
  }),
});

// 7. malformed key material is rejected before any signature work
verifyCase("malformed public key rejects the bundle", {
  expect: 2,
  b: bundle({ keys: [{ key_id: "k-2026-01", pubkey: "zz", status: "active" }] }),
});

// 8. unknown status is not silently accepted
verifyCase("unknown key status rejects the bundle", {
  expect: 2,
  b: bundle({
    keys: [{ key_id: "k-2026-01", pubkey: rawPubHex(k1.publicKey), status: "maybe" }],
  }),
});

// 9. authority manifest: the pinned authority must have signed it
function manifestCase(name, { signer = authority, expect = 0, declare = undefined } = {}) {
  const b = bundle(declare === undefined ? {} : { authority_pubkey: declare });
  const bundleFile = write(`trust-${crypto.randomUUID()}.json`,
    JSON.stringify(b, null, 2));
  const bytes = fs.readFileSync(bundleFile);
  const sigFile = write(`trust-${crypto.randomUUID()}.sig`,
    crypto.sign(null, bytes, signer.privateKey).toString("base64") + "\n");
  const r = run(["trust-manifest", "--bundle", bundleFile,
    "--signature-file", sigFile, "--authority", rawPubHex(authority.publicKey)]);
  check(name, r.status === expect,
    `exit=${r.status} stderr=${(r.stderr || "").trim().slice(0, 200)}`);
}

manifestCase("authority-signed bundle verifies");
manifestCase("bundle signed by another key is refused",
  { signer: rogue, expect: 1 });
manifestCase("bundle declaring a different authority is refused",
  { declare: rawPubHex(rogue.publicKey), expect: 1 });

fs.rmSync(tmp, { recursive: true, force: true });

console.log();
if (failures.length) {
  console.log(`trust D1 checks FAILED (${failures.length}): ${failures.join(", ")}`);
  process.exit(1);
}
console.log("trust D1 checks passed");
