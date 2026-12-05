#!/usr/bin/env node
// GUARDIAN adapter — evidence export conformance (stage 1, offline).
//
// Exercises docs/guardian-adapter-design.md against a temp tree: usb-findings/v1
// shape, stable ids, redaction, determinism, proposal rules, path safety, and the
// boundary that the export authorizes nothing.
//
// Run: node scripts/check-guardian-export.mjs
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const bin = path.join(root, "packages", "cli", "bin", "usb-findings.mjs");
const engine = path.join(root, "packages", "cli", "bin", "usb-secscan.py");
const scanner = path.join(root, "packages", "scanner", "bin", "usb-scan.mjs");
const failures = [];

function check(name, ok, detail = "") {
  console.log(`-- ${name}\n${ok ? "OK" : `FAILED: ${detail}`}`);
  if (!ok) failures.push(name);
}

const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "usb-guardian-export-"));
  const scanRoot = path.join(tmp, "repo");
  fs.mkdirSync(path.join(scanRoot, ".claude", "skills", "demo"), { recursive: true });
  fs.writeFileSync(path.join(scanRoot, ".claude", "skills", "demo", "SKILL.md"),
    "---\nname: demo\ndescription: demo skill\n---\nBody.\n");
  // A deliberately broken MCP config: structural finding (S101) with a quote that
  // also carries a credential, so redaction is actually exercised.
  fs.writeFileSync(path.join(scanRoot, ".mcp.json"),
    '{\n  "mcpServers": { "x": { "env": { "OPENAI_API_KEY": "sk-live-abcdefghijklmnop" } }\n');

  const run = (args, extraEnv = {}) => spawnSync(process.execPath, [bin, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...extraEnv },
  });

  // Build the two supported inputs with the real tools.
  const contracts = path.join(tmp, "contracts.json");
  const secscan = spawnSync(process.execPath, ["-e", "0"]);
  void secscan;
  const py = spawnSync("python3", ["--version"], { encoding: "utf8" }).status === 0 ? "python3" : "python";
  const scan = spawnSync(py, [engine, scanRoot, "--emit-contracts", contracts, "--json"], { encoding: "utf8" });
  // Exit 1 means "findings present", which is exactly what this fixture is for.
  check("setup: secscan produced contract artifacts",
    (scan.status === 0 || scan.status === 1) && fs.existsSync(contracts), scan.stderr?.slice(0, 200));

  const out = path.join(tmp, "out", "findings.json");
  let result = run(["export", "--format", "guardian", "--contracts", contracts,
    "--root", scanRoot, "--out", out, "--json"]);
  let doc = null;
  try { doc = JSON.parse(fs.readFileSync(out, "utf8")); } catch { doc = null; }

  // Gate 1 — schema, source, report hash
  check("gate 1: schema, source and a matching report hash",
    result.status === 0 && doc?.schema === "usb-findings/v1"
    && doc.source.tool === "usb-secscan" && typeof doc.source.tool_version === "string"
    && doc.source.report_sha256 === sha(fs.readFileSync(contracts)),
    `${result.status} ${result.stderr}`);

  // Gate 2 — determinism
  const out2 = path.join(tmp, "out2", "findings.json");
  const env = { SOURCE_DATE_EPOCH: "1764547200" };
  run(["export", "--format", "guardian", "--contracts", contracts, "--root", scanRoot, "--out", out, "--json"], env);
  run(["export", "--format", "guardian", "--contracts", contracts, "--root", scanRoot, "--out", out2, "--json"], env);
  check("gate 2: two exports of one report are byte-identical",
    fs.readFileSync(out).equals(fs.readFileSync(out2)));

  // Gate 3 — stable ids across a different cwd
  const out3 = path.join(tmp, "out3.json");
  const previous = process.cwd();
  process.chdir(tmp);
  const cwdRun = spawnSync(process.execPath, [bin, "export", "--format", "guardian",
    "--contracts", contracts, "--root", scanRoot, "--out", out3], { encoding: "utf8" });
  process.chdir(previous);
  const ids = (file) => JSON.parse(fs.readFileSync(file, "utf8")).findings.map((f) => f.id).sort();
  check("gate 3: finding ids are stable across runs and cwd",
    cwdRun.status === 0 && JSON.stringify(ids(out)) === JSON.stringify(ids(out3)));

  // Gate 4 — redaction, proven by scanning our own export
  const text = fs.readFileSync(out, "utf8");
  const rawSecret = "sk-live-abcdefghijklmnop";
  const scanExport = spawnSync(process.execPath, [scanner, "--root", path.dirname(out), "--json"],
    { encoding: "utf8" });
  let exportFindings = [];
  try { exportFindings = JSON.parse(scanExport.stdout).findings; } catch { exportFindings = []; }
  check("gate 4: the export carries no raw secret (scanned by our own repo-scan)",
    !text.includes(rawSecret) && exportFindings.length === 0,
    `raw=${text.includes(rawSecret)} findings=${exportFindings.length}`);

  // Gate 5 — advisory findings carry null, and the key exists
  const advisoryContracts = path.join(tmp, "advisory.json");
  fs.writeFileSync(advisoryContracts, JSON.stringify({
    schema: "usb-contract-artifacts/v1", tool: "usb-secscan", version: "test", unit_count: 1,
    units: [{
      identity: { kind: "mcp-server", name: "x", source: "a.json", source_kind: "local" },
      structural_findings: [],
      contract_findings: [{ rule: "P103", severity: "low", line: 2, quote: "env keys: OPENAI_API_KEY", fingerprint: "aaaabbbbccccdddd" }],
    }],
  }));
  const outAdvisory = path.join(tmp, "advisory-out.json");
  run(["export", "--format", "guardian", "--contracts", advisoryContracts,
    "--root", scanRoot, "--out", outAdvisory]);
  const advisories = JSON.parse(fs.readFileSync(outAdvisory, "utf8")).findings;
  check("gate 5: advisory findings carry proposed_operation: null",
    advisories.length === 1 && advisories.every((f) => "proposed_operation" in f && f.proposed_operation === null),
    JSON.stringify(advisories.map((f) => f.proposed_operation)));

  // Gate 6 — proposals are exactly {type, target}
  const proposals = doc.findings.filter((f) => f.proposed_operation);
  check("gate 6: every proposal is exactly {type, target}",
    proposals.length > 0
    && proposals.every((f) => JSON.stringify(Object.keys(f.proposed_operation).sort()) === '["target","type"]')
    && proposals.every((f) => f.proposed_operation.type === "file.modify"),
    JSON.stringify(proposals.map((f) => f.proposed_operation)));

  // Gate 7 — no command.run anywhere
  check("gate 7: no command.run is representable in the output",
    !text.includes("command.run"));

  // Gate 8 — unknown rule classes become advisory
  const unknownContracts = path.join(tmp, "unknown.json");
  fs.writeFileSync(unknownContracts, JSON.stringify({
    schema: "usb-contract-artifacts/v1",
    tool: "usb-secscan",
    version: "test",
    unit_count: 1,
    units: [{
      identity: { kind: "mcp-server", name: "x", source: "a.json", source_kind: "local" },
      structural_findings: [],
      contract_findings: [{ rule: "Z999", severity: "low", line: 1, quote: "q", fingerprint: "0123456789abcdef" }],
    }],
  }));
  const outUnknown = path.join(tmp, "unknown-out.json");
  run(["export", "--format", "guardian", "--contracts", unknownContracts,
    "--root", scanRoot, "--out", outUnknown]);
  const unknownDoc = JSON.parse(fs.readFileSync(outUnknown, "utf8"));
  check("gate 8: an unknown rule becomes advisory with no proposal",
    unknownDoc.findings.length === 1 && unknownDoc.findings[0].kind === "advisory"
    && unknownDoc.findings[0].proposed_operation === null);

  // Gate 9 — path rules: outside the root means no path and no proposal
  const outsideContracts = path.join(tmp, "outside.json");
  fs.writeFileSync(outsideContracts, JSON.stringify({
    schema: "usb-contract-artifacts/v1", tool: "usb-secscan", version: "test", unit_count: 1,
    units: [{
      identity: { kind: "mcp-server", name: "x", source: path.join(tmp, "elsewhere.json"), source_kind: "local" },
      structural_findings: [{ rule: "S101", severity: "high", line: 1, quote: "q", fingerprint: "fedcba9876543210" }],
      contract_findings: [],
    }],
  }));
  const outOutside = path.join(tmp, "outside-out.json");
  run(["export", "--format", "guardian", "--contracts", outsideContracts,
    "--root", scanRoot, "--out", outOutside]);
  const outside = JSON.parse(fs.readFileSync(outOutside, "utf8")).findings[0];
  check("gate 9: a path outside the scan root yields null path and no proposal",
    outside.path === null && outside.proposed_operation === null && outside.requires_workspace === false,
    JSON.stringify({ path: outside.path, proposal: outside.proposed_operation }));

  // Gate 10 — evidence is capped
  const bigContracts = path.join(tmp, "big.json");
  fs.writeFileSync(bigContracts, JSON.stringify({
    schema: "usb-contract-artifacts/v1", tool: "usb-secscan", version: "test", unit_count: 1,
    units: [{
      identity: { kind: "mcp-server", name: "x", source: "a.json", source_kind: "local" },
      structural_findings: [{ rule: "S101", severity: "high", line: 1, quote: "x".repeat(9000), fingerprint: "0011223344556677" }],
      contract_findings: [],
    }],
  }));
  const outBig = path.join(tmp, "big-out.json");
  run(["export", "--format", "guardian", "--contracts", bigContracts, "--root", scanRoot, "--out", outBig]);
  const big = JSON.parse(fs.readFileSync(outBig, "utf8")).findings[0];
  check("gate 10: oversized evidence is truncated and flagged",
    big.evidence.length === 4096 && big.evidence_truncated === true);

  // Gate 11 — missing/invalid input refuses and writes nothing
  const missingOut = path.join(tmp, "missing-out.json");
  const missing = run(["export", "--format", "guardian", "--contracts",
    path.join(tmp, "does-not-exist.json"), "--root", scanRoot, "--out", missingOut]);
  const malformed = path.join(tmp, "malformed.json");
  fs.writeFileSync(malformed, "{not json");
  const bad = run(["export", "--format", "guardian", "--contracts", malformed,
    "--root", scanRoot, "--out", path.join(tmp, "bad-out.json")]);
  check("gate 11: a missing or invalid report exits 2 and writes nothing",
    missing.status === 2 && bad.status === 2
    && !fs.existsSync(missingOut) && !fs.existsSync(path.join(tmp, "bad-out.json")));

  // Gate 12 — writes only the out file, and the code has no network path
  const treeAfter = fs.readdirSync(path.join(tmp, "out")).sort();
  check("gate 12: the export writes only the out file",
    JSON.stringify(treeAfter) === '["findings.json"]');
  const source = fs.readFileSync(bin, "utf8");
  check("gate 12b: the exporter contains no network code",
    !/\bfetch\s*\(|node:https?|require\(["']https?["']\)/.test(source));

  // Gate 17 — the document authorizes nothing
  check("gate 17: the export carries no content, command, token or signature",
    !/"content"\s*:/.test(text) && !/"command"\s*:/.test(text)
    && !/\bgk_[A-Za-z0-9]/.test(text) && !/"signature"/.test(text));

  // Gate 18 — no import or execute path in the exporter
  check("gate 18: no import or execution path exists in the exporter",
    !/child_process|execSync|\bspawn\(|https?:\/\//.test(source));

  fs.rmSync(tmp, { recursive: true, force: true });

  console.log();
  if (failures.length) {
    console.log(`guardian export checks FAILED (${failures.length}): ${failures.join(", ")}`);
    process.exit(1);
  }
  console.log("guardian export checks passed (stage 1: usb-findings/v1, offline)");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
