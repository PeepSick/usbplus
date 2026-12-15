#!/usr/bin/env node
/**
 * Phase 7.4.4 host attestation helper (non-secret).
 *
 * Prints a stable host fingerprint, platform facts, non-loopback addresses and,
 * when --state-root is supplied, the local federation node identity metadata.
 * Never prints private keys, operator tokens, pairing codes or message payloads.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

function arg(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 && process.argv[index + 1] !== undefined ? process.argv[index + 1] : fallback;
}

function hostFingerprint() {
  try {
    if (process.platform === "win32") {
      const output = execFileSync("powershell", [
        "-NoProfile", "-Command",
        "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography').MachineGuid",
      ], { encoding: "utf8" }).trim();
      if (output) return output;
    } else if (process.platform === "darwin") {
      const output = execFileSync("ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"], { encoding: "utf8" });
      const match = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(output);
      if (match) return match[1];
    } else {
      const file = "/etc/machine-id";
      if (fs.existsSync(file)) {
        const output = fs.readFileSync(file, "utf8").trim();
        if (output) return output;
      }
    }
  } catch {
    // fall back to hostname below
  }
  return os.hostname();
}

function addresses() {
  const result = [];
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (!entry.internal && entry.family === "IPv4") result.push(entry.address);
    }
  }
  return [...new Set(result)].sort();
}

const platform = process.platform === "win32" ? "windows" : process.platform;
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const stateRoot = arg("state-root", null);
const body = {
  schema: "usb-mesh-federation-host-attestation/v1",
  host_id: arg("host-id", os.hostname()),
  host_fingerprint: hostFingerprint(),
  hostname: os.hostname(),
  os: platform,
  os_version: typeof os.version === "function" ? os.version() : os.release(),
  arch: os.arch(),
  non_loopback_addresses: addresses(),
  node: null,
};
if (stateRoot) {
  try {
    const mesh = await import(pathToFileURL(path.join(root, "packages", "mesh", "dist", "index.js")).href);
    const identity = mesh.loadNodeIdentity(stateRoot);
    const stateStore = identity ? new mesh.FederationStateStore(stateRoot, identity.node_id) : null;
    const state = stateStore ? stateStore.load() : null;
    body.node = {
      state_root: path.resolve(stateRoot),
      node_id: identity?.node_id ?? null,
      node_key_fingerprint: identity?.fingerprint ?? null,
      key_generation: identity?.key_generation ?? null,
      workspace_id: state?.workspace_id ?? null,
      state: state?.state ?? null,
      relay_url: state?.relay_url ?? null,
      relay_fingerprint: state?.relay_fingerprint ?? null,
    };
  } catch (error) {
    body.node = { state_root: path.resolve(stateRoot), error: "attestation failed to read local federation state" };
  }
}
process.stdout.write(`${JSON.stringify(body, null, 2)}\n`);
