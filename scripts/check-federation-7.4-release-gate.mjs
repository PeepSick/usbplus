#!/usr/bin/env node
/**
 * Phase 7.4 release-gate verification.
 *
 * This script can never approve a release by itself. It reports BLOCKED while
 * physical multi-machine evidence and the documented open blockers are missing;
 * READY_FOR_APPROVAL still requires separate human release approval.
 *
 * Usage:
 *   node scripts/check-federation-7.4-release-gate.mjs [--skip-heavy] [--json]
 *
 * Exit codes: 0 = READY_FOR_APPROVAL, 2 = BLOCKED, 1 = internal error.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = new Set(process.argv.slice(2));
const skipHeavy = args.has("--skip-heavy");
const json = args.has("--json");
const evidenceRoot = path.join(root, "evidence", "federation");
const federationSource = path.join(root, "packages", "mesh", "src", "federation");
const cliPath = path.join(root, "packages", "mesh", "bin", "usb-mesh.mjs");
const meshDist = path.join(root, "packages", "mesh", "dist", "index.js");

const checks = [];
function record(name, status, detail = "") {
  checks.push({ name, status, detail });
  if (!json) console.log(`${status.padEnd(7)} ${name}${detail ? ` - ${detail}` : ""}`);
}

function runHeavy(name, script) {
  if (skipHeavy) {
    record(name, "SKIPPED", "heavy checks skipped by flag");
    return;
  }
  const result = spawnSync(process.execPath, [path.join(root, "scripts", script)], {
    cwd: root, encoding: "utf8", timeout: 1_800_000, maxBuffer: 16 * 1024 * 1024,
  });
  const text = `${result.stdout ?? ""}\n${result.stderr ?? ""}`.trim();
  if (result.status !== 0) {
    const tail = text.split(/\r?\n/).slice(-6).join(" | ");
    record(name, "FAIL", tail || `exit ${result.status}`);
    return;
  }
  const tail = text.split(/\r?\n/).filter((line) => /checks|verdict|tests|suites|failed/.test(line)).slice(-2).join("; ");
  record(name, "PASS", tail);
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function verifyEvidenceIntegrity() {
  const bundles = fs.existsSync(evidenceRoot)
    ? fs.readdirSync(evidenceRoot, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => path.join(evidenceRoot, entry.name))
    : [];
  let verifiedBundles = 0;
  let verifiedFiles = 0;
  for (const dir of bundles) {
    const checksumFile = path.join(dir, "checksums.json");
    if (!fs.existsSync(checksumFile)) continue;
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(checksumFile, "utf8"));
    } catch {
      return { ok: false, detail: `invalid checksum file: ${checksumFile}` };
    }
    if (parsed.algorithm !== "sha256" || typeof parsed.files !== "object" || parsed.files === null) {
      return { ok: false, detail: `invalid checksum metadata: ${checksumFile}` };
    }
    for (const [name, expected] of Object.entries(parsed.files)) {
      const file = path.join(dir, name);
      if (!fs.existsSync(file)) return { ok: false, detail: `missing evidence file: ${file}` };
      const actual = sha256(file);
      if (actual !== expected) return { ok: false, detail: `checksum mismatch: ${file}` };
      verifiedFiles += 1;
    }
    verifiedBundles += 1;
  }
  return { ok: verifiedBundles > 0, detail: `${verifiedBundles} bundle(s), ${verifiedFiles} file(s)` };
}

function soakEvidenceComplete() {
  if (!fs.existsSync(evidenceRoot)) return false;
  const bundles = fs.readdirSync(evidenceRoot, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => path.join(evidenceRoot, entry.name));
  for (const dir of bundles) {
    const statusFile = path.join(dir, "soak-final-status.json");
    if (!fs.existsSync(statusFile)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(statusFile, "utf8"));
      if (parsed.phase === "complete"
        && Array.isArray(parsed.errors)
        && parsed.errors.length === 0
        && parsed.b_check?.completed === true
        && parsed.run_1h?.completed === true
        && parsed.run_24h?.completed === true) {
        // The final candidate soak must carry the instrumented memory/retention
        // samples. This rejects an older RSS-only soak bundle.
        const raw24 = path.join(dir, "soak-final-24h.json");
        if (!fs.existsSync(raw24)) continue;
        try {
          const raw = JSON.parse(fs.readFileSync(raw24, "utf8"));
          if (!Array.isArray(raw.samples)
            || !raw.samples.some((sample) => typeof sample.heap_used_bytes === "number"
              && sample.retention
              && typeof sample.external_bytes === "number")) {
            continue;
          }
          return true;
        } catch {
          continue;
        }
      }
    } catch {
      // A malformed evidence file must not close the blocker.
    }
  }
  return false;
}

function coordinationE2eEvidenceComplete() {
  if (!fs.existsSync(evidenceRoot)) return false;
  const bundles = fs.readdirSync(evidenceRoot, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => path.join(evidenceRoot, entry.name));
  for (const dir of bundles) {
    const evidenceFile = path.join(dir, "evidence.json");
    if (!fs.existsSync(evidenceFile)) continue;
    try {
      const bundle = JSON.parse(fs.readFileSync(evidenceFile, "utf8"));
      const scenario = Array.isArray(bundle.scenarios)
        ? bundle.scenarios.find((entry) => entry.id === "coordination-e2e-relay-confidentiality")
        : null;
      if (!scenario || scenario.status !== "PASS" || scenario.runtime_observed !== true) continue;
      const artifactFile = path.join(dir, "coordination-e2e-relay.json");
      if (!fs.existsSync(artifactFile)) continue;
      const artifact = JSON.parse(fs.readFileSync(artifactFile, "utf8"));
      if (artifact.successful_coordination === true
        && artifact.relay_heap_snapshot_checked === true
        && artifact.relay_log_contains_marker === false
        && artifact.relay_state_contains_marker === false
        && artifact.relay_heap_contains_marker === false
        && typeof artifact.error_path_code === "string") {
        return true;
      }
    } catch {
      // Malformed C evidence remains a blocker.
    }
  }
  return false;
}

function scanEvidenceSecrets() {
  const pattern = /-----BEGIN [A-Z ]*PRIVATE KEY-----|USB_MESH_OPERATOR_TOKEN\s*=|"operator_token"\s*:\s*"[^"]+"|"pairing_code"\s*:\s*"[^"]+"/;
  const hits = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) { walk(file); continue; }
      const text = fs.readFileSync(file, "utf8");
      if (pattern.test(text)) hits.push(path.relative(root, file));
    }
  }
  if (fs.existsSync(evidenceRoot)) walk(evidenceRoot);
  return { ok: hits.length === 0, detail: hits.length === 0 ? "no secret markers in evidence" : hits.join(", ") };
}

async function validateMultiMachine() {
  if (!fs.existsSync(meshDist)) {
    return { gate: "NOT_RUN", detail: "packages/mesh/dist missing; run build first" };
  }
  const mesh = await import(pathToFileURL(meshDist).href);
  const bundles = fs.existsSync(evidenceRoot)
    ? fs.readdirSync(evidenceRoot, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => path.join(evidenceRoot, entry.name))
    : [];
  const candidates = bundles
    .filter((dir) => /multimachine/i.test(path.basename(dir)))
    .map((dir) => path.join(dir, "evidence.json"))
    .filter((file) => fs.existsSync(file));
  if (candidates.length === 0) {
    return { gate: "NOT_RUN", detail: "no multi-machine evidence.json present" };
  }
  const results = [];
  for (const file of candidates) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      const validation = mesh.validateFederationQualification(parsed);
      results.push({ file: path.relative(root, file), gate: validation.gate, reasons: validation.reasons });
    } catch (error) {
      results.push({ file: path.relative(root, file), gate: "INVALID", reasons: [error.message] });
    }
  }
  const pass = results.some((result) => result.gate === "PASS");
  return {
    gate: pass ? "PASS" : "NOT_RUN",
    detail: results.map((result) => `${result.file}=${result.gate}${result.reasons.length ? ` (${result.reasons.join(",")})` : ""}`).join("; "),
    results,
  };
}

function nodeKeyRotationPresent() {
  const files = [cliPath];
  if (fs.existsSync(federationSource)) {
    for (const name of fs.readdirSync(federationSource)) {
      if (name.endsWith(".ts")) files.push(path.join(federationSource, name));
    }
  }
  for (const file of files) {
    const text = fs.readFileSync(file, "utf8");
    if (/rotate-node|key\.rotate|rotateNodeKey/.test(text)) return true;
  }
  return false;
}

async function main() {
  record("artifact: public spec", fs.existsSync(path.join(root, "docs", "agent-mesh", "federation", "spec", "usb-mesh-federation-v1.md")) ? "PASS" : "FAIL");
  const schemaDir = path.join(root, "docs", "agent-mesh", "federation", "spec", "schemas");
  const schemaCount = fs.existsSync(schemaDir) ? fs.readdirSync(schemaDir).filter((name) => name.endsWith(".schema.json")).length : 0;
  record("artifact: wire schemas", schemaCount >= 8 ? "PASS" : "FAIL", `${schemaCount} schemas`);
  record("artifact: vectors", fs.existsSync(path.join(root, "docs", "agent-mesh", "federation", "spec", "vectors", "federation-v1-vectors.json")) ? "PASS" : "FAIL");
  record("artifact: multi-machine runbook/validator", fs.existsSync(path.join(root, "docs", "agent-mesh", "federation", "phase-7.4-multimachine-qualification.md")) && fs.existsSync(path.join(root, "packages", "mesh", "src", "federation", "qualification.ts")) ? "PASS" : "FAIL");

  runHeavy("regression: 7.1 relay/pairing", "check-federation-7.1.mjs");
  runHeavy("regression: 7.1 hardening", "check-federation-7.1-hardening.mjs");
  runHeavy("regression: 7.2 batches/receipts/E2E", "check-federation-7.2.mjs");
  runHeavy("regression: 7.3 authority/locks/tasks", "check-federation-7.3.mjs");
  runHeavy("regression: 19-suite adversarial", "run-mesh-adversarial.mjs");
  runHeavy("regression: vectors/schemas", "check-federation-vectors.mjs");
  runHeavy("regression: check-mesh-6/evidence", "check-mesh-6.mjs");

  const integrity = verifyEvidenceIntegrity();
  record("evidence integrity", integrity.ok ? "PASS" : "FAIL", integrity.detail);
  const secrets = scanEvidenceSecrets();
  record("evidence secret scan", secrets.ok ? "PASS" : "FAIL", secrets.detail);
  const multi = await validateMultiMachine();
  record("physical multi-machine gate", multi.gate, multi.detail);

  const blockers = [];
  if (!nodeKeyRotationPresent()) blockers.push("node-key rotation is not implemented (open audit blocker)");
  if (!coordinationE2eEvidenceComplete()) blockers.push("coordination E2E relay confidentiality evidence is not complete or validated");
  if (!soakEvidenceComplete()) blockers.push("long-duration instrumented soak evidence for the final release candidate is not complete or validated (ENOSPC fault injection exists)");
  if (multi.gate !== "PASS") blockers.push("physical multi-machine evidence is not PASS");
  blockers.push("separate human approval for final federation release is required");

  const heavyFailed = checks.some((entry) => entry.status === "FAIL");
  const heavySkipped = checks.some((entry) => entry.status === "SKIPPED" && entry.name.startsWith("regression:"));
  const verdict = heavyFailed || heavySkipped || blockers.length > 0 ? "BLOCKED" : "READY_FOR_APPROVAL";
  const result = {
    schema: "usb-mesh-federation-release-gate/v1",
    generated_at: new Date().toISOString(),
    protocol_version: "usb-mesh-federation/v1",
    verdict,
    release_approved: false,
    checks,
    evidence_integrity: integrity,
    evidence_secret_scan: secrets,
    physical_multi_machine: multi,
    blockers,
  };
  if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  else {
    console.log("");
    console.log("USB Agent Mesh - phase 7.4 release gate");
    console.log(`  verdict ${verdict}`);
    console.log(`  release approved ${result.release_approved}`);
    for (const blocker of blockers) console.log(`  blocker ${blocker}`);
  }
  process.exitCode = verdict === "READY_FOR_APPROVAL" ? 0 : 2;
}

main().catch((error) => {
  console.error(error.stack ?? error.message);
  process.exitCode = 1;
});
