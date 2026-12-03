#!/usr/bin/env node
// `usb scan` — the CLI surface of the Repository Scanner.
//
// It contains no scanning logic: it parses arguments, calls the shared core in
// ../dist/index.js and renders the report. Every other surface (SDK, MCP,
// plugin) does the same, so a rule added once shows up everywhere.
//
// Exit codes: 0 clean, 1 any security finding, 2 usage or runtime failure.
// A scan that fails is never rendered as "clean".
import { scanRepository, highestSeverity } from "../dist/index.js";

const USAGE = `usage: usb scan [options]

  --root <dir>        directory to scan (default: .)
  --profile <name>    quick (default)
  --json              print the machine-readable report (default when piped)
  --format <kind>     json | terminal
  -h, --help          this help`;

function parse(argv) {
  const options = { root: ".", profile: "quick", format: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") return { help: true };
    if (arg === "--json") { options.format = "json"; continue; }
    if (arg === "--root" || arg === "--profile" || arg === "--format") {
      const value = argv[i + 1];
      if (!value || value.startsWith("--")) throw new Error(`${arg} needs a value`);
      i += 1;
      if (arg === "--root") options.root = value;
      else if (arg === "--profile") options.profile = value;
      else options.format = value;
      continue;
    }
    throw new Error(`unknown argument: ${arg}`);
  }
  if (options.profile !== "quick") throw new Error(`unknown profile: ${options.profile}`);
  if (options.format !== null && options.format !== "json" && options.format !== "terminal") {
    throw new Error(`unknown format: ${options.format}`);
  }
  return options;
}

function renderTerminal(report) {
  const lines = [
    `USB Plus scanner (${report.profile}) - ${report.root}`,
    `files: ${report.summary.filesScanned} scanned, ${report.summary.filesSkipped} skipped`,
    `findings: ${report.summary.findings} ` +
      `(critical ${report.summary.bySeverity.critical}, high ${report.summary.bySeverity.high}, ` +
      `medium ${report.summary.bySeverity.medium}, low ${report.summary.bySeverity.low})`,
  ];
  for (const finding of report.findings) {
    lines.push(`  ${finding.severity.padEnd(8)} ${finding.file}:${finding.line} ${finding.ruleId} (${finding.evidence})`);
  }
  lines.push(report.ok ? "result: clean" : "result: findings require review");
  return lines.join("\n");
}

async function main(argv) {
  let options;
  try {
    options = parse(argv);
  } catch (error) {
    console.error(`usb scan: ${error.message}`);
    console.error(USAGE);
    return 2;
  }
  if (options.help) {
    console.log(USAGE);
    return 0;
  }
  let report;
  try {
    report = await scanRepository({ root: options.root, profile: options.profile });
  } catch (error) {
    // A failed scan is not an empty scan: say so and use the failure code.
    console.error(`usb scan: ${error.message}`);
    return 2;
  }
  const format = options.format ?? (process.stdout.isTTY ? "terminal" : "json");
  console.log(format === "json" ? JSON.stringify(report, null, 2) : renderTerminal(report));
  // Contract: any security finding is exit 1. `ok` (high/critical only) is a
  // report detail, not the CLI exit rule.
  return report.findings.length > 0 ? 1 : 0;
}

main(process.argv.slice(2)).then((code) => process.exit(code)).catch((error) => {
  console.error(`usb scan: ${error.stack ?? error}`);
  process.exit(2);
});
