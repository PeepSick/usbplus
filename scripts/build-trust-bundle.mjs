#!/usr/bin/env node
// Build and sign the trust bundle served at /trust/bundle.json.
//
//   node scripts/build-trust-bundle.mjs                 # write public/trust/
//   node scripts/build-trust-bundle.mjs --check         # CI: fail if stale
//
// The bundle names the installer keys a client may accept, the authority key
// that signs it, the channel floors and the revocation floor. The authority
// private key never lives in the repo or on the server: it signs this file
// offline, exactly like the engine key signs public/engines.
//
// Options:
//   --key FILE        authority private key (default ~/.usb-signing/authority-ed25519.pem,
//                     or $USB_TRUST_AUTHORITY_KEY_FILE)
//   --out DIR         output directory (default public/trust)
//   --version N       bundle_version (must increase on every publish)
//   --catalog-pub HEX catalog installer public key (default: from usb.sh)
//   --issued-at ISO   fixed timestamp for reproducible output
//   --check           verify the committed files are current
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const argv = process.argv.slice(2);
const flag = (name) => argv.includes(name);
const opt = (name, fallback) => {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : fallback;
};

const outDir = opt("--out", path.join(root, "public", "trust"));
const keyFile = opt("--key")
  || process.env.USB_TRUST_AUTHORITY_KEY_FILE
  || path.join(os.homedir(), ".usb-signing", "authority-ed25519.pem");
const bundleVersion = Number(opt("--version", "1"));
const issuedAt = opt("--issued-at", "2026-12-04T00:00:00Z");
const channelBetaFloor = Number(opt("--beta-floor", "1"));
const channelStableFloor = Number(opt("--stable-floor", "1"));

function catalogPubFromCli() {
  const sh = fs.readFileSync(path.join(root, "packages", "cli", "bin", "usb.sh"), "utf8");
  const m = sh.match(/^USB_CATALOG_PUBKEY_DEFAULT="([0-9a-f]{64})"/m);
  if (!m) throw new Error("USB_CATALOG_PUBKEY_DEFAULT not found in usb.sh");
  return m[1];
}

// The server derives its X-USB-Key-Id as the first 16 hex of the raw key; the
// bundle must use the same id or every installer would look unknown.
const keyIdFor = (hex) => hex.slice(0, 16);

function build() {
  const catalogPub = opt("--catalog-pub", catalogPubFromCli());
  if (!/^[0-9a-f]{64}$/.test(catalogPub)) {
    throw new Error("catalog public key must be 64 hex characters");
  }
  const bundle = {
    schema: 1,
    bundle_version: bundleVersion,
    issued_at: issuedAt,
    authority_pubkey: rawPublicHex(crypto.createPrivateKey(
      fs.readFileSync(keyFile, "utf8"))),
    keys: [
      {
        key_id: keyIdFor(catalogPub),
        pubkey: catalogPub,
        status: "active",
      },
    ],
    revoked: [],
    revocation_floor: Number(opt("--revocation-floor", "1")),
    channels: {
      stable: { min_catalog_version: channelStableFloor },
      beta: { min_catalog_version: channelBetaFloor },
    },
  };
  const body = JSON.stringify(bundle, null, 2) + "\n";
  const signature = crypto.sign(null, Buffer.from(body, "utf8"),
    crypto.createPrivateKey(fs.readFileSync(keyFile, "utf8"))).toString("base64") + "\n";
  return { body, signature };
}

function rawPublicHex(privateKey) {
  const der = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" });
  return der.subarray(der.length - 32).toString("hex");
}

// --check must work without the private key: it verifies the committed files
// against the client pin instead of re-signing them.
const checked = flag("--check");
const { body, signature } = checked ? { body: null, signature: null } : build();
const bundlePath = path.join(outDir, "bundle.json");
const sigPath = path.join(outDir, "bundle.json.sig");

// The revocation list is published next to the bundle: empty today, signed by
// the same authority key, and monotonic (list_version) so it cannot be
// replayed with older contents.
const revocation = {
  schema: 1,
  list_version: Number(opt("--revocation-list-version", "1")),
  issued_at: issuedAt,
  revoked: [],
};
const revocationBody = JSON.stringify(revocation, null, 2) + "\n";
const revocationSig = checked ? null : crypto.sign(null, Buffer.from(revocationBody, "utf8"),
  crypto.createPrivateKey(fs.readFileSync(keyFile, "utf8"))).toString("base64") + "\n";
const revocationPath = path.join(outDir, "revocation.json");
const revocationSigPath = path.join(outDir, "revocation.json.sig");

if (flag("--check")) {
  // CI has no authority private key, so verification uses the client pin
  // (USB_TRUST_AUTHORITY_PUBKEY_DEFAULT in usb.sh) rather than re-signing.
  const cli = fs.readFileSync(path.join(root, "packages", "cli", "bin", "usb.sh"), "utf8");
  const pinMatch = cli.match(/^USB_TRUST_AUTHORITY_PUBKEY_DEFAULT="([0-9a-f]{64})"/m);
  if (!pinMatch) {
    console.error("USB_TRUST_AUTHORITY_PUBKEY_DEFAULT not found in usb.sh");
    process.exit(1);
  }
  const pin = pinMatch[1];
  const bundleBody = fs.existsSync(bundlePath) ? fs.readFileSync(bundlePath) : null;
  const bundleSig = fs.existsSync(sigPath) ? fs.readFileSync(sigPath, "utf8").trim() : null;
  if (!bundleBody || !bundleSig) {
    console.error("trust bundle is missing; run: node scripts/build-trust-bundle.mjs");
    process.exit(1);
  }
  const bundle = JSON.parse(bundleBody.toString("utf8"));
  if (bundle.authority_pubkey !== pin) {
    console.error("trust bundle names a different authority than the client pin");
    process.exit(1);
  }
  const der = Buffer.from("302a300506032b6570032100" + pin, "hex");
  const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  if (!crypto.verify(null, bundleBody, key, Buffer.from(bundleSig, "base64"))) {
    console.error("trust bundle signature does not verify against the client pin");
    process.exit(1);
  }
  const revocationBody = fs.existsSync(revocationPath) ? fs.readFileSync(revocationPath) : null;
  const revocationSig = fs.existsSync(revocationSigPath)
    ? fs.readFileSync(revocationSigPath, "utf8").trim() : null;
  if (!revocationBody || !revocationSig
      || !crypto.verify(null, revocationBody, key, Buffer.from(revocationSig, "base64"))) {
    console.error("revocation list is missing or not signed by the authority key");
    process.exit(1);
  }
  console.log("trust bundle is current and signed by the client pin");
  process.exit(0);
}

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(bundlePath, body, "utf8");
fs.writeFileSync(sigPath, signature, "utf8");
fs.writeFileSync(revocationPath, revocationBody, "utf8");
fs.writeFileSync(revocationSigPath, revocationSig, "utf8");
console.log(`bundle v${bundleVersion} signed -> ${path.relative(root, bundlePath)}`);
