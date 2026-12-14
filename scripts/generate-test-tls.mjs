#!/usr/bin/env node
/**
 * Generate the committed **test-only** TLS fixture for the phase-7.1 federation
 * suite (`packages/mesh/tests/fixtures/tls/`).
 *
 * The task constraint is "no new npm dependencies and no external binaries", so
 * this script builds the X.509 DER by hand with `node:crypto` only: an Ed25519
 * key pair, a self-signed CA/leaf certificate with SANs for `localhost` and
 * `127.0.0.1`, valid 2026-01-01 .. 2120-01-01. The private key is a public
 * fixture — it protects nothing and must never be used outside tests.
 *
 * Run: node scripts/generate-test-tls.mjs [--out DIR]
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const outIndex = process.argv.indexOf("--out");
const outDir = outIndex === -1
  ? path.join(root, "packages", "mesh", "tests", "fixtures", "tls")
  : path.resolve(process.argv[outIndex + 1]);

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  let value = length;
  while (value > 0) {
    bytes.unshift(value & 0xff);
    value = Math.floor(value / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

const sequence = (...items) => tlv(0x30, Buffer.concat(items));
const set = (...items) => tlv(0x31, Buffer.concat(items));
const explicit = (number, content) => tlv(0xa0 | number, content);
const utf8 = (value) => tlv(0x0c, Buffer.from(value, "utf8"));
const ia5 = (value) => tlv(0x16, Buffer.from(value, "ascii"));
const octet = (value) => tlv(0x04, Buffer.isBuffer(value) ? value : Buffer.from(value));
const bitString = (value, unused = 0) => tlv(0x03, Buffer.concat([Buffer.from([unused]), value]));
const boolean = (value) => tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
const integer = (value) => {
  const bytes = [];
  let current = value;
  while (current > 0) {
    bytes.unshift(current & 0xff);
    current = Math.floor(current / 256);
  }
  if (bytes.length === 0) bytes.push(0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
};

function oid(value) {
  const parts = value.split(".").map((part) => Number(part));
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const encoded = [part & 0x7f];
    let rest = Math.floor(part / 128);
    while (rest > 0) {
      encoded.unshift((rest & 0x7f) | 0x80);
      rest = Math.floor(rest / 128);
    }
    bytes.push(...encoded);
  }
  return tlv(0x06, Buffer.from(bytes));
}

function generalizedTime(date) {
  const text = `${date.getUTCFullYear()}${String(date.getUTCMonth() + 1).padStart(2, "0")}`
    + `${String(date.getUTCDate()).padStart(2, "0")}${String(date.getUTCHours()).padStart(2, "0")}`
    + `${String(date.getUTCMinutes()).padStart(2, "0")}${String(date.getUTCSeconds()).padStart(2, "0")}Z`;
  return tlv(0x18, Buffer.from(text, "ascii"));
}

const ED25519_OID = "1.3.101.112";
const CN_OID = "2.5.4.3";
const COMMON_NAME = "USB Mesh Federation TEST-ONLY relay";

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const spki = publicKey.export({ type: "spki", format: "der" });
const notBefore = new Date("2026-01-01T00:00:00.000Z");
const notAfter = new Date("2120-01-01T00:00:00.000Z");

// subjectAltName: DNS:localhost, IP:127.0.0.1, IP:::1
const san = sequence(
  tlv(0x82, Buffer.from("localhost", "ascii")),
  tlv(0x87, Buffer.from([127, 0, 0, 1])),
  tlv(0x87, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])),
);
// keyUsage: digitalSignature(0), keyCertSign(5)
const keyUsage = bitString(Buffer.from([0b10000100]), 2);
// basicConstraints CA:TRUE (critical)
const basicConstraints = sequence(boolean(true));

const extensions = sequence(
  sequence(oid("2.5.29.19"), boolean(true), octet(basicConstraints)),
  sequence(oid("2.5.29.15"), boolean(true), octet(keyUsage)),
  sequence(oid("2.5.29.17"), octet(san)),
);

const name = sequence(set(sequence(oid(CN_OID), utf8(COMMON_NAME))));
const serialBytes = crypto.randomBytes(8);
serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01;

const algorithm = sequence(oid(ED25519_OID));
const tbs = sequence(
  explicit(0, integer(2)),
  // Use the random bytes directly as a positive DER INTEGER; converting them
  // through a division/rounding helper would bias the value (CodeQL).
  tlv(0x02, serialBytes),
  algorithm,
  name,
  sequence(generalizedTime(notBefore), generalizedTime(notAfter)),
  name,
  spki,
  explicit(3, extensions),
);
const signature = crypto.sign(null, tbs, privateKey);
const certificate = sequence(tbs, algorithm, bitString(signature));

function pem(label, der) {
  const body = der.toString("base64").match(/.{1,64}/g).join("\n");
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

fs.mkdirSync(outDir, { recursive: true });
const certFile = path.join(outDir, "relay.test.crt.pem");
const keyFile = path.join(outDir, "relay.test.key.pem");
fs.writeFileSync(certFile, pem("CERTIFICATE", certificate), { mode: 0o644 });
fs.writeFileSync(keyFile, pem("PRIVATE KEY", privateKey.export({ type: "pkcs8", format: "der" })), { mode: 0o644 });

// Prove the certificate parses and the key matches before anyone depends on it.
const parsed = new crypto.X509Certificate(certificate);
if (parsed.publicKey.export({ type: "spki", format: "der" }).compare(spki) !== 0) {
  throw new Error("generated certificate does not match its key");
}
console.log(`test-only TLS fixture written to ${outDir}`);
console.log(`  subject   ${parsed.subject.replace(/\n/g, ", ")}`);
console.log(`  san       ${parsed.subjectAltName}`);
console.log(`  validity  ${parsed.validFrom} .. ${parsed.validTo}`);
