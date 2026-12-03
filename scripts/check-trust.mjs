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
      {
        key_id: "k-2025-08",
        pubkey: rawPubHex(k2.publicKey),
        status: "retired",
        not_after: "2027-06-01T00:00:00Z",
        max_catalog_version: 812,
      },
    ],
    channels: {
      stable: { min_catalog_version: 700 },
      beta: { min_catalog_version: 800 },
    },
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

// 2. a retired key is not trusted on its signature alone: D2 requires
//    revocation data for it. Its time/version window is D3.
verifyCase("retired key without revocation data is refused",
  { keyId: "k-2025-08", signer: k2, expect: 1 });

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

// --- D2: revocation state ---------------------------------------------------
//
// Invariant under test: compiled revocation, then fetched revocation, then the
// key's own status. A stale cache may not resurrect a revoked key, and an
// unverifiable cache is a refusal rather than "no data".
function revocation({ revoked = [], listVersion = 3, issuedAt = new Date(),
  signer = authority, tamper = false } = {}) {
  const body = JSON.stringify({
    schema: 1,
    list_version: listVersion,
    issued_at: issuedAt.toISOString(),
    revoked,
  }, null, 2);
  const file = write(`revocation-${crypto.randomUUID()}.json`, body);
  const signedBytes = tamper ? Buffer.from(body + " ") : Buffer.from(body);
  const sigFile = write(`revocation-${crypto.randomUUID()}.sig`,
    crypto.sign(null, signedBytes, signer.privateKey).toString("base64") + "\n");
  return { file, sigFile };
}

const authorityHex = rawPubHex(authority.publicKey);
const staleDate = new Date(Date.now() - 30 * 24 * 3600 * 1000);

function revocationCase(name, { keyId = "k-2026-01", signer = k1, b = bundle(),
  rev = null, expect } = {}) {
  const extra = [];
  if (rev) {
    extra.push("--revocation-cache", rev.file, "--revocation-sig", rev.sigFile,
      "--authority", authorityHex);
  }
  return verifyCase(name, { keyId, signer, b, expect, extra });
}

revocationCase("compiled revocation refuses an active key", {
  b: bundle({ revoked: ["k-2026-01"] }), expect: 1,
});
revocationCase("fresh revocation list refuses an active key",
  { rev: revocation({ revoked: ["k-2026-01"] }), expect: 1 });
revocationCase("revocation outranks staleness (stale list still refuses)", {
  rev: revocation({ revoked: ["k-2026-01"], issuedAt: staleDate }), expect: 1,
});
revocationCase("a rolled-back revocation list is refused", {
  b: bundle({ revocation_floor: 5 }),
  rev: revocation({ listVersion: 3 }), expect: 1,
});
revocationCase("a revocation list signed by another key is refused", {
  rev: revocation({ signer: rogue }), expect: 1,
});
revocationCase("no revocation data still allows an active key", { expect: 0 });
revocationCase("no revocation data refuses a retired key",
  { keyId: "k-2025-08", signer: k2, expect: 1 });
revocationCase("stale revocation data still allows an active key",
  { rev: revocation({ issuedAt: staleDate }), expect: 0 });
revocationCase("stale revocation data refuses a retired key",
  { keyId: "k-2025-08", signer: k2, rev: revocation({ issuedAt: staleDate }),
    expect: 1 });
revocationCase("a cache whose bytes do not match its signature is refused",
  { rev: revocation({ tamper: true }), expect: 1 });

// --- D3: transition window, version ceiling and channel floor --------------
function windowCase(name, { keyId = "k-2026-01", signer = k1, b = bundle(),
  rev = null, channel = "stable", catalogVersion = 700, now,
  expect } = {}) {
  const extra = [];
  if (rev) {
    extra.push("--revocation-cache", rev.file, "--revocation-sig", rev.sigFile,
      "--authority", authorityHex);
  }
  if (channel !== null) extra.push("--channel", channel);
  if (catalogVersion !== null) extra.push("--catalog-version", String(catalogVersion));
  if (now) extra.push("--now", now);
  return verifyCase(name, { keyId, signer, b, expect, extra });
}

windowCase("retired key inside its window and ceiling verifies", {
  keyId: "k-2025-08", signer: k2, rev: revocation(), catalogVersion: 812,
  expect: 0,
});
windowCase("retired key above its version ceiling is refused", {
  keyId: "k-2025-08", signer: k2, rev: revocation(), catalogVersion: 813,
  expect: 1,
});
windowCase("retired key past not_after is refused", {
  keyId: "k-2025-08", signer: k2, rev: revocation(), catalogVersion: 700,
  now: "2027-07-01T00:00:00Z", expect: 1,
});
windowCase("retired key without a catalog version is refused", {
  keyId: "k-2025-08", signer: k2, rev: revocation(), catalogVersion: null,
  expect: 1,
});
windowCase("catalog below the channel floor is refused", {
  catalogVersion: 699, expect: 1,
});
windowCase("catalog at the channel floor is accepted", {
  catalogVersion: 700, expect: 0,
});
windowCase("unknown channel is refused", { channel: "nightly", expect: 1 });
windowCase("channel floor needs a catalog version", {
  catalogVersion: null, expect: 1,
});

// --- D4: local high-water mark ---------------------------------------------
const stateFile = path.join(tmp, "state", "trust.json");

function stateRun(args) {
  return run(args);
}

const record = (host, channel, version) => stateRun(["trust-state-record",
  "--state", stateFile, "--host", host, "--channel", channel,
  "--catalog-version", String(version)]);
const stateCheck = (host, channel, version) => stateRun(["trust-state-check",
  "--state", stateFile, "--host", host, "--channel", channel,
  "--catalog-version", String(version)]);

check("state: recording a version succeeds", record("a.example", "stable", 700).status === 0);
check("state: an equal version passes", stateCheck("a.example", "stable", 700).status === 0);
check("state: a higher version passes", stateCheck("a.example", "stable", 701).status === 0);
check("state: a lower version is refused", stateCheck("a.example", "stable", 699).status === 1);
check("state: recording a lower version is refused", record("a.example", "stable", 699).status === 1);

record("b.example", "stable", 700);
record("b.example", "beta", 900);
check("state: channels are isolated",
  stateRun(["trust-state-reset", "--state", stateFile, "--host", "b.example",
    "--channel", "stable"]).status === 0
    && stateCheck("b.example", "beta", 850).status === 1
    && stateCheck("b.example", "stable", 700).status === 0,
  "beta mark was lost or the stable reset leaked");

check("state: resetting one host leaves the other intact",
  record("c.example", "stable", 500).status === 0
    && stateRun(["trust-state-reset", "--state", stateFile, "--host", "c.example"]).status === 0
    && stateCheck("a.example", "stable", 700).status === 0
    && stateCheck("c.example", "stable", 400).status === 0,
  "host isolation failed");

check("state: reset needs an explicit host",
  stateRun(["trust-state-reset", "--state", stateFile]).status === 2);

fs.writeFileSync(stateFile, "{not json", "utf8");
check("state: a corrupt file is a refusal, not a reset",
  stateCheck("a.example", "stable", 700).status === 2);

if (process.platform !== "win32") {
  record("d.example", "stable", 600);
  const mode = fs.statSync(stateFile).mode & 0o777;
  check("state: file is 0600", mode === 0o600, `mode=${mode.toString(8)}`);
}

fs.rmSync(tmp, { recursive: true, force: true });

console.log();
if (failures.length) {
  console.log(`trust checks FAILED (${failures.length}): ${failures.join(", ")}`);
  process.exit(1);
}
console.log("trust checks passed");
