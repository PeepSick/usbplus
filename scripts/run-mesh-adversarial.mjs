#!/usr/bin/env node
/**
 * USB+ Agent Mesh — adversarial security suite runner (PR B).
 *
 * Steps (all local, loopback only, no vendor model calls):
 *   1. build `packages/mesh` with the repo's TypeScript;
 *   2. run vitest with the JSON reporter into `artifacts/security/vitest-raw.json`;
 *   3. transform that into `artifacts/security/agent-mesh-adversarial-report.json`
 *      with the report schema from `docs/agent-mesh/security-validation-plan.md`;
 *   4. print a short human summary and the artifact path.
 *
 * Verdict rules (never relaxed to make CI green):
 *   - FAIL       any failed test or any critical failure;
 *   - INCOMPLETE no results, any of the nineteen suites missing/empty, or any
 *                skipped test;
 *   - PASS       only when failed = 0, skipped = 0, no critical failures, all
 *                nineteen suites present with at least one test each.
 * Exit code is non-zero for everything except PASS. INCOMPLETE is never printed
 * or recorded as PASS.
 *
 * Run: node scripts/run-mesh-adversarial.mjs
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const artifactsDir = path.join(root, "artifacts", "security");
const rawPath = path.join(artifactsDir, "vitest-raw.json");
const reportPath = path.join(artifactsDir, "agent-mesh-adversarial-report.json");
const configPath = path.join(root, "vitest.mesh.config.ts");
const tscPath = path.join(root, "node_modules", "typescript", "bin", "tsc");
const vitestPath = path.join(root, "node_modules", "vitest", "vitest.mjs");
const meshTscProject = path.join(root, "packages", "mesh", "tsconfig.json");

const REQUIRED_SUITES = [
  "identity",
  "authorization",
  "audit-integrity",
  "event-replay",
  "recovery",
  "mcp-tools",
  "resource-locks",
  "workspace-isolation",
  "task-execution",
  "council",
  // Phase 7.2 federation: signed batch/replay/cursor/receipt attacks and E2E
  // confidentiality/key-substitution attacks. Missing/empty/skipped => INCOMPLETE.
  "federation-batch",
  "federation-e2e",
  // Phase 7.3: distributed lock authority, fencing, task transitions and
  // revocation/partition fail-closed tests.
  "federation-coordination",
  // Phase 7.4.1: operator-signed authority checkpoints, safe bootstrap and
  // checkpoint-chain/epoch rollback.
  "federation-checkpoint",
  // Phase 7.4.2: advisory/enforced grant distinction, operator enforcement
  // registry, signed fence tokens, reference fenced KV adapter and TOCTOU.
  "federation-enforcement",
  // Phase 7.4.3: corrupt/truncated authority/cursor/trust/nonce state must
  // fail closed instead of resetting fences, cursors or trust to genesis.
  "federation-state-integrity",
  // Phase 7.4.4: multi-machine qualification evidence rules; loopback/container/
  // fixture/incomplete evidence can never produce gate PASS.
  "federation-qualification",
  // Phase 7.4 durability: ENOSPC/torn writes must not create false grants or
  // ACKs, and the last durable state must remain recoverable.
  "federation-durability",
  // Phase 7.4 A: stable-node-id rotation chain, pairing, relay, CLI, batch/
  // receipt/coordination/revocation, E2E and authority epoch rotation.
  "federation-rotation",
];

const FALLBACK_PROTOCOL_VERSION = "usb-mesh-protocol/v1";

function tail(text, max = 4000) {
  const value = typeof text === "string" ? text.trim() : "";
  return value.length <= max ? value : `...${value.slice(value.length - max)}`;
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function readPackageVersion(file) {
  const parsed = readJson(file);
  return parsed && typeof parsed.version === "string" ? parsed.version : "unknown";
}

async function protocolVersion() {
  try {
    const mesh = await import(pathToFileURL(path.join(root, "packages", "mesh", "dist", "index.js")).href);
    return typeof mesh.MESH_PROTOCOL_VERSION === "string"
      ? mesh.MESH_PROTOCOL_VERSION
      : FALLBACK_PROTOCOL_VERSION;
  } catch {
    return FALLBACK_PROTOCOL_VERSION;
  }
}

function suiteIdFromFile(name) {
  const base = path.basename(String(name)).replace(/\.test\.ts$/, "");
  return base;
}

function buildSuiteReport(testResults) {
  const bySuite = new Map();
  for (const result of testResults) {
    const id = suiteIdFromFile(result?.name ?? "");
    if (!REQUIRED_SUITES.includes(id)) continue;
    const assertions = Array.isArray(result?.assertionResults) ? result.assertionResults : [];
    const existing = bySuite.get(id) ?? {
      id,
      file: result?.name ?? null,
      assertions: [],
      suiteMessage: "",
      suiteStatus: result?.status ?? "unknown",
    };
    existing.assertions.push(...assertions);
    if (typeof result?.message === "string" && result.message.trim().length > 0) {
      existing.suiteMessage = result.message;
    }
    existing.suiteStatus = result?.status ?? existing.suiteStatus;
    bySuite.set(id, existing);
  }
  return bySuite;
}

function summarize(assertions) {
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  for (const assertion of assertions) {
    const status = assertion?.status;
    if (status === "passed") passed += 1;
    else if (status === "failed") failed += 1;
    else skipped += 1; // pending / skipped / todo / disabled are all not-run
  }
  return { total: assertions.length, passed, failed, skipped };
}

function writeReport(report) {
  fs.mkdirSync(artifactsDir, { recursive: true });
  fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
}

function baseReport(protocol, verdict) {
  return {
    test_suite: "agent-mesh-adversarial",
    test_version: readPackageVersion(path.join(root, "packages", "mesh", "package.json")),
    protocol_version: protocol,
    total_tests: 0,
    passed: 0,
    failed: 0,
    skipped: 0,
    critical_failures: [],
    attack_categories: REQUIRED_SUITES.map((suite) => ({
      category: suite,
      suite,
      total_tests: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      status: "missing",
    })),
    environment: {
      os: os.platform(),
      arch: os.arch(),
      node: process.version,
      ci: process.env.CI === "true" || process.env.CI === "1",
      runner: "vitest",
      config: "vitest.mesh.config.ts",
      network: "loopback-only",
      home: "sandboxed temporary directory",
      simulated_clients: true,
      vendor_models: false,
    },
    timestamp: new Date().toISOString(),
    verdict,
  };
}

function printSummary(report) {
  console.log("");
  console.log("USB+ Agent Mesh — adversarial security suites");
  console.log(`  suites     ${report.attack_categories.filter((entry) => entry.status !== "missing").length}/${REQUIRED_SUITES.length}`);
  console.log(`  tests      ${report.total_tests} total, ${report.passed} passed, ${report.failed} failed, ${report.skipped} skipped`);
  console.log(`  verdict    ${report.verdict}`);
  console.log(`  report     ${path.relative(root, reportPath)}`);
  if (report.critical_failures.length > 0) {
    console.log("  critical   ");
    for (const failure of report.critical_failures.slice(0, 12)) {
      console.log(`    - ${failure.suite}: ${failure.test}`);
    }
  }
}

async function main() {
  fs.mkdirSync(artifactsDir, { recursive: true });

  // 1. Build the package under test. Tests import the built artifacts, so a
  // stale or broken build must stop the run instead of testing old code.
  console.log("building packages/mesh ...");
  const build = spawnSync(process.execPath, [tscPath, "-p", meshTscProject], {
    cwd: root,
    encoding: "utf8",
  });
  if (build.status !== 0) {
    const protocol = await protocolVersion();
    const report = baseReport(protocol, "FAIL");
    report.critical_failures.push({
      suite: "build",
      test: "node node_modules/typescript/bin/tsc -p packages/mesh/tsconfig.json",
      message: tail(`${build.stdout ?? ""}\n${build.stderr ?? ""}`),
    });
    writeReport(report);
    printSummary(report);
    console.log(build.stdout || "", build.stderr || "");
    return 1;
  }

  // 2. Run vitest. Remove the previous raw file so a crash cannot be read as
  // this run's results.
  try {
    fs.rmSync(rawPath, { force: true });
  } catch {
    // Best effort; a stale file is caught by the timestamp-free rewrite below.
  }
  console.log("running vitest adversarial suites ...");
  const vitest = spawnSync(
    process.execPath,
    [
      vitestPath,
      "run",
      "--config",
      configPath,
      "--reporter=json",
      "--outputFile",
      rawPath,
    ],
    { cwd: root, encoding: "utf8" },
  );

  const protocol = await protocolVersion();
  const raw = readJson(rawPath);
  const testResults = Array.isArray(raw?.testResults) ? raw.testResults : null;

  if (testResults === null) {
    const report = baseReport(protocol, "INCOMPLETE");
    report.environment = {
      ...report.environment,
      vitest_exit_code: vitest.status,
    };
    writeReport(report);
    printSummary(report);
    console.log(tail(`${vitest.stdout ?? ""}\n${vitest.stderr ?? ""}`));
    console.log("no vitest JSON results were produced; verdict INCOMPLETE");
    return 1;
  }

  const suites = buildSuiteReport(testResults);
  const criticalFailures = [];
  let total = 0;
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  const categories = [];

  for (const suite of REQUIRED_SUITES) {
    const result = suites.get(suite);
    if (!result) {
      categories.push({
        category: suite,
        suite,
        total_tests: 0,
        passed: 0,
        failed: 0,
        skipped: 0,
        status: "missing",
      });
      continue;
    }
    const counts = summarize(result.assertions);
    total += counts.total;
    passed += counts.passed;
    failed += counts.failed;
    skipped += counts.skipped;

    for (const assertion of result.assertions) {
      if (assertion?.status !== "failed") continue;
      criticalFailures.push({
        suite,
        test: typeof assertion.fullName === "string" ? assertion.fullName : String(assertion.title ?? "unknown test"),
        message: tail(Array.isArray(assertion.failureMessages) ? assertion.failureMessages.join("\n") : ""),
      });
    }
    if (result.assertions.length === 0) {
      if (result.suiteStatus === "failed") {
        criticalFailures.push({
          suite,
          test: "<suite failed to load or run>",
          message: tail(result.suiteMessage || "the suite file failed without reporting a test"),
        });
      }
      // A suite that loaded and reported no tests is treated as missing results
      // below (INCOMPLETE), never as a PASS.
    }
    categories.push({
      category: suite,
      suite,
      total_tests: counts.total,
      passed: counts.passed,
      failed: counts.failed,
      skipped: counts.skipped,
      status: counts.failed > 0 ? "failed" : counts.skipped > 0 ? "incomplete" : counts.total === 0 ? "empty" : "passed",
    });
  }

  const missing = categories.filter((entry) => entry.status === "missing").map((entry) => entry.suite);
  const empty = categories.filter((entry) => entry.status === "empty").map((entry) => entry.suite);

  let verdict;
  if (failed > 0 || criticalFailures.length > 0) {
    verdict = "FAIL";
  } else if (missing.length > 0 || empty.length > 0 || skipped > 0 || total === 0) {
    verdict = "INCOMPLETE";
  } else {
    verdict = "PASS";
  }

  // A non-zero vitest exit with results that look green would mean a runner
  // failure was hidden; never let that read as PASS.
  if (verdict === "PASS" && vitest.status !== 0) {
    criticalFailures.push({
      suite: "runner",
      test: "vitest exited non-zero",
      message: tail(`exit ${String(vitest.status)}\n${vitest.stderr ?? ""}`),
    });
    verdict = "FAIL";
  }

  const report = {
    ...baseReport(protocol, verdict),
    total_tests: total,
    passed,
    failed,
    skipped,
    critical_failures: criticalFailures,
    attack_categories: categories,
  };
  writeReport(report);
  printSummary(report);

  const notes = [];
  if (missing.length > 0) notes.push(`missing suites: ${missing.join(", ")}`);
  if (empty.length > 0) notes.push(`empty suites: ${empty.join(", ")}`);
  if (skipped > 0) notes.push(`${skipped} skipped test(s); no test may be skipped`);
  if (notes.length > 0) console.log(`  incomplete ${notes.join("; ")}`);

  if (verdict !== "PASS") {
    console.log(tail(`${vitest.stdout ?? ""}\n${vitest.stderr ?? ""}`));
  }
  return verdict === "PASS" ? 0 : 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    console.error(error);
    const report = baseReport(FALLBACK_PROTOCOL_VERSION, "INCOMPLETE");
    try {
      writeReport(report);
      printSummary(report);
    } catch {
      // The artifact directory was already created; a write failure is fatal below.
    }
    process.exitCode = 1;
  });
