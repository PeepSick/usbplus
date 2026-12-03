#!/usr/bin/env node
// Installer trust-chain suite for @peepsick/usb-sdk (offline).
//
// The SDK is what runs a catalog installer on a developer machine, so the two
// questions that matter are: does it refuse anything it cannot verify, and does
// it refuse *before* bash sees the text? Every case below is answered by a
// local HTTP server and a throwaway Ed25519 key, with no network.
//
// Run: node scripts/check-sdk-installer.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createServer } from "node:http";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

function rawPublicHex(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 32).toString("hex");
}

// The SDK pins the catalog key; the CLI embeds the same one. Two copies of a
// trust anchor drift silently, so assert they agree.
function cliCatalogPubkey() {
  const sh = fs.readFileSync(path.join(root, "packages", "cli", "bin", "usb.sh"), "utf8");
  const m = sh.match(/^USB_CATALOG_PUBKEY_DEFAULT="([0-9a-f]{64})"/m);
  return m ? m[1] : null;
}

function buildSdk() {
  const tsc = path.join(root, "node_modules", "typescript", "bin", "tsc");
  const r = spawnSync(process.execPath, [tsc, "-p", path.join(root, "packages", "sdk", "tsconfig.json")], {
    encoding: "utf8",
  });
  if (r.status !== 0) {
    console.error(r.stdout || "", r.stderr || "");
    throw new Error("could not build packages/sdk");
  }
}

const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "usb-sdk-check-")), "marker.txt");
const signer = crypto.generateKeyPairSync("ed25519");
const stranger = crypto.generateKeyPairSync("ed25519");
const signerHex = rawPublicHex(signer.publicKey);

const scriptBody = `#!/usr/bin/env bash
set -eu
printf '%s\\n' "$0" > "${marker.replace(/\\/g, "/")}"
printf '%s\\n' "$0"
echo "INSTALL_OK"
`;

const state = { mode: "signed" };

function signatureFor(body) {
  if (state.mode === "unsigned") return null;
  // "tampered": a valid signature over different bytes - what a proxy that
  // rewrites the body (or a server serving a stale signature) produces.
  const signed = state.mode === "tampered" ? body + "\n# rewritten\n" : body;
  const key = state.mode === "wrongkey" ? stranger.privateKey : signer.privateKey;
  return crypto.sign(null, Buffer.from(signed, "utf8"), key).toString("base64");
}

function sha256(body) {
  return crypto.createHash("sha256").update(body).digest("hex");
}

function runCase(name, opts, expect) {
  state.mode = opts.mode;
  const registry = new SDK.SkillRegistry({
    baseUrl: opts.baseUrl,
    installerPublicKey: opts.key ?? signerHex,
    ...(opts.allowUnsigned ? { allowUnsignedInstaller: true } : {}),
  });
  return registry.install({ slug: "demo" }).then((result) => {
    const markerExists = fs.existsSync(marker);
    if (markerExists) fs.rmSync(marker, { force: true });
    check(name, expect(result, markerExists), JSON.stringify({ result, markerExists }).slice(0, 500));
    return { result, markerExists };
  });
}

let SDK;
let server;
let baseUrl;
const bodies = {};

async function main() {
  buildSdk();
  SDK = await import(pathToFileURL(path.join(root, "packages", "sdk", "dist", "index.js")).href);

  check("pinned key matches the CLI trust anchor",
    SDK.USB_CATALOG_PUBKEY_DEFAULT === cliCatalogPubkey(),
    `sdk=${SDK.USB_CATALOG_PUBKEY_DEFAULT} cli=${cliCatalogPubkey()}`);

  server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const body = scriptBody;
    const sig = signatureFor(body);
    if (url.pathname === "/api/install") {
      bodies.install = body;
      const headers = { "content-type": "text/x-shellscript" };
      if (sig) headers["x-usb-signature"] = sig;
      res.writeHead(200, headers).end(body);
      return;
    }
    if (url.pathname === "/api/install-sha256") {
      res.writeHead(200, { "content-type": "text/plain" }).end(sha256(body));
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  // 1) signed with the pinned key -> runs, and as a FILE (not `bash -c`).
  const signed = await runCase("signed installer runs", { mode: "signed", baseUrl },
    (r, ran) => r.ok === true && ran && r.output.includes("INSTALL_OK"));
  check("installer executes as a file, never via bash -c",
    signed.markerExists &&
      signed.result.ok &&
      signed.result.output.trim().split("\n")[0].endsWith("install.sh"),
    JSON.stringify(signed.result).slice(0, 300));

  // 2) signature covers different bytes -> refuse, nothing runs.
  await runCase("tampered installer refused before execution", { mode: "tampered", baseUrl },
    (r, ran) => r.ok === false && !ran && /signature/.test(r.error));

  // 3) unsigned + default -> refuse.
  await runCase("unsigned installer refused by default", { mode: "unsigned", baseUrl },
    (r, ran) => r.ok === false && !ran && /not signed/.test(r.error));

  // 4) unsigned + explicit opt-out -> runs (self-hosted catalog escape hatch).
  await runCase("unsigned installer allowed only with the explicit opt-out",
    { mode: "unsigned", baseUrl, allowUnsigned: true },
    (r, ran) => r.ok === true && ran);

  // 5) signed by a key that is not the pin -> refuse.
  await runCase("installer signed by another key refused", { mode: "wrongkey", baseUrl },
    (r, ran) => r.ok === false && !ran && /signature/.test(r.error));

  // 6) a pin that is not a key at all -> refuse, do not throw into the caller.
  await runCase("invalid pinned key refused", { mode: "signed", baseUrl, key: "zz" },
    (r, ran) => r.ok === false && !ran);

  // 7) production + allowUnsignedInstaller, without the second signal -> the
  //    registry refuses to construct at all. Copy-pasting the opt-out into a
  //    production config must not silently disable signature verification.
  const withEnv = (vars, fn) => {
    const saved = {};
    for (const key of Object.keys(vars)) {
      saved[key] = process.env[key];
      if (vars[key] === undefined) delete process.env[key];
      else process.env[key] = vars[key];
    }
    try {
      return fn();
    } finally {
      for (const key of Object.keys(saved)) {
        if (saved[key] === undefined) delete process.env[key];
        else process.env[key] = saved[key];
      }
    }
  };

  const refused = withEnv(
    { NODE_ENV: "production", USB_ALLOW_UNSIGNED_INSTALLER: undefined },
    () => {
      try {
        new SDK.SkillRegistry({ baseUrl, allowUnsignedInstaller: true });
        return null;
      } catch (error) {
        return error;
      }
    },
  );
  check("production refuses allowUnsignedInstaller",
    refused instanceof Error && /production/.test(refused.message),
    refused ? refused.message : "constructor did not throw");

  const escaped = withEnv(
    { NODE_ENV: "production", USB_ALLOW_UNSIGNED_INSTALLER: "1" },
    () => {
      try {
        new SDK.SkillRegistry({ baseUrl, allowUnsignedInstaller: true });
        return "constructed";
      } catch (error) {
        return error.message;
      }
    },
  );
  check("production accepts it only with the explicit second signal",
    escaped === "constructed", escaped);

  server.close();
  return failures.length ? 1 : 0;
}

main()
  .then((code) => {
    console.log();
    if (code) {
      console.log(`sdk installer checks FAILED (${failures.length}): ${failures.join(", ")}`);
    } else {
      console.log("sdk installer checks passed");
    }
    process.exit(code);
  })
  .catch((error) => {
    if (server) server.close();
    console.error(error);
    process.exit(1);
  });
