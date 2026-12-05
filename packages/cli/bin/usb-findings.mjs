#!/usr/bin/env node
// `usb findings export --format guardian` — GUARDIAN adapter, stage 1.
//
// Reads an existing scan report and writes ONE evidence document. It never
// imports, executes, remediates or contacts anything: the contract
// (docs/guardian-adapter-design.md) says evidence in, evidence out.
//
// The document is `usb-findings/v1`: stable finding ids, redacted evidence,
// deterministic bytes, and a proposal of at most {type, target}. Advisory
// findings (contract violations, drift) carry no proposal at all, and
// `command.run` is not representable — the schema refuses it.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SCHEMA = "usb-findings/v1";
const MAX_EVIDENCE = 4096;
const USAGE = `usage: usb findings export --format guardian [options]

  --format guardian    the only format in v1
  --report <file>      a Repository Scanner report (usb-scanner-report/v1)
  --contracts <file>   secscan contract artifacts (usb-contract-artifacts/v1)
  --root <dir>         scan root, used to make paths relative (default: .)
  --out <file>         where to write the document (required)
  --json               report the export summary on stdout

Read-only and offline: nothing is installed, imported or executed.`;

class Refusal extends Error {
  constructor(message, exitCode = 2) {
    super(message);
    this.exitCode = exitCode;
  }
}

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

// Same redaction vocabulary the scanner uses. Evidence is masked middle-out so a
// quote can never carry a raw credential into a ticket or a UI.
const SECRET_PATTERNS = [
  [/\bAKIA[0-9A-Z]{16}\b/g, (m) => `${m.slice(0, 4)}***${m.slice(-2)}`],
  [/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, (m) => `${m.slice(0, 3)}***${m.slice(-2)}`],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, (m) => `${m.slice(0, 4)}***${m.slice(-2)}`],
  [/-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g, "[private key]"],
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, (m) => `${m.slice(0, 3)}***${m.slice(-2)}`],
];

function redact(text) {
  let out = String(text ?? "");
  for (const [re, mask] of SECRET_PATTERNS) out = out.replace(re, mask);
  return out;
}

function capEvidence(text) {
  const value = redact(text);
  if (value.length <= MAX_EVIDENCE) return { evidence: value, truncated: false };
  return { evidence: value.slice(0, MAX_EVIDENCE), truncated: true };
}

function parse(argv) {
  const options = { format: null, report: null, contracts: null, root: ".", out: null, json: false };
  const map = { "--format": "format", "--report": "report", "--contracts": "contracts",
    "--root": "root", "--out": "out" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") { options.json = true; continue; }
    if (arg in map) {
      const value = argv[++i];
      if (!value) throw new Refusal(`${arg} needs a value`);
      options[map[arg]] = value;
      continue;
    }
    if (arg.startsWith("--")) throw new Refusal(`unknown option: ${arg}`);
    throw new Refusal(`unexpected argument: ${arg}`);
  }
  return options;
}

const readJson = (file) => {
  let raw;
  try {
    raw = fs.readFileSync(file);
  } catch (error) {
    throw new Refusal(`cannot read ${file}: ${error.message}`);
  }
  try {
    return { doc: JSON.parse(raw.toString("utf8")), bytes: raw };
  } catch {
    throw new Refusal(`${file} is not valid JSON`);
  }
};

/** Relative POSIX path with no traversal; absolute paths must sit under --root. */
function relativePath(file, root) {
  const raw = String(file ?? "").split("#")[0];
  if (!raw) return null;
  const normalized = raw.replace(/\\/g, "/");
  if (!path.isAbsolute(raw)) {
    if (normalized.split("/").includes("..")) return null;
    return normalized.replace(/^\.\//, "");
  }
  const rootAbs = path.resolve(root).replace(/\\/g, "/");
  const full = path.resolve(raw).replace(/\\/g, "/");
  if (!full.startsWith(`${rootAbs}/`) && full !== rootAbs) return null;
  return full.slice(rootAbs.length + 1);
}

const stableId = (finding, source, fallback) => {
  if (typeof finding.fingerprint === "string" && finding.fingerprint) {
    return `usb-${finding.fingerprint}`;
  }
  return `usb-${sha256(Buffer.from(`${fallback}|${source ?? ""}`)).slice(0, 16)}`;
};

/** Evidence + proposal rules from the contract's mapping table. */
function project(finding, source, root) {
  const rule = String(finding.rule ?? "unknown");
  const relPath = relativePath(source, root);
  const { evidence, truncated } = capEvidence(finding.quote ?? finding.message ?? finding.title ?? "");
  const base = {
    id: stableId(finding, source, `${rule}|${relPath ?? ""}|${finding.line ?? 0}`),
    rule,
    path: relPath,
    line: Number.isInteger(finding.line) ? finding.line : null,
    severity: String(finding.severity ?? "low"),
    evidence,
    evidence_truncated: truncated,
    requires_workspace: relPath !== null,
  };
  // Structural contract rules are fixable in a file; everything else is advice.
  if (rule.startsWith("S")) {
    return { ...base, kind: "contract",
      proposed_operation: relPath ? { type: "file.modify", target: relPath } : null };
  }
  return { ...base, kind: "advisory", verdict: finding.title ? null : (finding.verdict ?? null),
    proposed_operation: null };
}

function fromContracts(doc, root) {
  if (doc.schema !== "usb-contract-artifacts/v1" || !Array.isArray(doc.units)) {
    throw new Refusal("--contracts must be a usb-contract-artifacts/v1 document");
  }
  const findings = [];
  for (const unit of doc.units) {
    const source = unit.identity?.source;
    for (const f of [...(unit.structural_findings ?? []), ...(unit.contract_findings ?? [])]) {
      findings.push(project(f, source, root));
    }
  }
  return {
    tool: doc.tool ?? "usb-secscan",
    tool_version: doc.version ?? "unknown",
    findings,
  };
}

function fromReport(doc, root) {
  if (doc.schema !== "usb-scanner-report/v1" || !Array.isArray(doc.findings)) {
    throw new Refusal("--report must be a usb-scanner-report/v1 document");
  }
  const findings = doc.findings.map((f) => {
    const relPath = relativePath(f.file, root);
    const { evidence, truncated } = capEvidence(f.message ?? "");
    return {
      id: `usb-${sha256(Buffer.from(`${f.ruleId}|${relPath ?? ""}|${f.line ?? 0}`)).slice(0, 16)}`,
      kind: "secret",
      rule: String(f.ruleId),
      path: relPath,
      line: Number.isInteger(f.line) ? f.line : null,
      severity: String(f.severity),
      evidence,
      evidence_truncated: truncated,
      requires_workspace: relPath !== null,
      proposed_operation: relPath ? { type: "file.modify", target: relPath } : null,
    };
  });
  return {
    tool: doc.tool?.name ?? "usb-scanner",
    tool_version: doc.tool?.version ?? "unknown",
    findings,
  };
}

/** The contract's shape rules, asserted on our own output before writing it. */
function validate(document) {
  const errors = [];
  if (document.schema !== SCHEMA) errors.push(`schema must be ${SCHEMA}`);
  for (const f of document.findings) {
    if (!/^usb-[0-9a-f]{16,}$/.test(String(f.id))) errors.push(`bad id: ${f.id}`);
    if (f.proposed_operation !== null) {
      const keys = Object.keys(f.proposed_operation).sort();
      if (keys.join(",") !== "target,type") errors.push(`proposal keys: ${keys.join(",")}`);
      const { type, target } = f.proposed_operation;
      if (type === "command.run") errors.push("command.run is not representable in v1");
      if (!["file.modify"].includes(type)) errors.push(`unsupported proposal type: ${type}`);
      if (typeof target !== "string" || target.startsWith("/") || target.split("/").includes("..")) {
        errors.push(`bad proposal target: ${target}`);
      }
    }
    if (f.path !== null && (f.path.startsWith("/") || f.path.split("/").includes(".."))) {
      errors.push(`bad finding path: ${f.path}`);
    }
  }
  if (errors.length) throw new Refusal(`refusing to write an invalid document:\n  ${errors.join("\n  ")}`);
}

function generatedAt() {
  const epoch = process.env.SOURCE_DATE_EPOCH;
  if (epoch && /^\d+$/.test(epoch)) return new Date(Number(epoch) * 1000).toISOString();
  return new Date().toISOString();
}

function main(argv) {
  // `usb findings export ...` — the subcommand is optional so the file can also be
  // invoked directly with flags.
  let args = argv[0] === "export" ? argv.slice(1) : argv;
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    process.stdout.write(`${USAGE}\n`);
    return args.length === 0 ? 2 : 0;
  }
  let options;
  try {
    options = parse(args);
    if (options.format !== "guardian") throw new Refusal("--format guardian is the only format in v1");
    if (!options.out) throw new Refusal("--out is required");
    if (Boolean(options.report) === Boolean(options.contracts)) {
      throw new Refusal("pass exactly one of --report or --contracts");
    }
    const input = options.report ? readJson(options.report) : readJson(options.contracts);
    const built = options.report ? fromReport(input.doc, options.root) : fromContracts(input.doc, options.root);
    const document = {
      schema: SCHEMA,
      generated_at: generatedAt(),
      source: {
        tool: built.tool,
        tool_version: built.tool_version,
        scan_root: options.root,
        report_sha256: sha256(input.bytes),
      },
      findings: built.findings.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    };
    validate(document);
    const text = `${JSON.stringify(document, null, 2)}\n`;
    const out = path.resolve(options.out);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, text);
    if (options.json) {
      process.stdout.write(`${JSON.stringify({
        schema: SCHEMA, action: "export", out, findings: document.findings.length,
        advisory: document.findings.filter((f) => f.kind === "advisory").length,
        proposals: document.findings.filter((f) => f.proposed_operation).length,
      }, null, 2)}\n`);
    } else {
      process.stdout.write(`exported ${document.findings.length} finding(s) to ${out}\n`);
    }
    return 0;
  } catch (error) {
    if (error instanceof Refusal) {
      process.stderr.write(`usb findings export: ${error.message}\n`);
      return error.exitCode;
    }
    process.stderr.write(`usb findings export: ${error.stack ?? error}\n`);
    return 2;
  }
}

process.exit(main(process.argv.slice(2)));
