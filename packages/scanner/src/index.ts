/**
 * USB Plus Repository Scanner — core engine.
 *
 * One engine, many surfaces: the CLI, the TypeScript SDK, the MCP server and
 * the plugin all call this module. There is deliberately no second scanning
 * implementation.
 *
 * Properties the tests pin:
 *   - read-only: the walker opens files for reading only and never writes,
 *     creates or deletes anything under the scanned root;
 *   - symlinks are never followed and never scanned (a symlink out of the tree
 *     must not become a way to read it);
 *   - every resolved path has to stay inside the resolved root;
 *   - the report is deterministic (sorted findings, stable JSON) and carries
 *     redacted evidence, never the raw secret.
 */
import fsp from "node:fs/promises";
import path from "node:path";

export type Severity = "low" | "medium" | "high" | "critical";

export type Finding = {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  message: string;
  evidence: string;
};

export type ScanProfileName = "quick";

export type ScanOptions = {
  root: string;
  profile?: ScanProfileName;
  maxFiles?: number;
  maxFileBytes?: number;
};

export type ScanReport = {
  schema: "usb-scanner-report/v1";
  tool: { name: string; version: string };
  profile: ScanProfileName;
  root: string;
  readOnly: true;
  summary: {
    filesScanned: number;
    filesSkipped: number;
    symlinksSkipped: number;
    truncated: boolean;
    findings: number;
    bySeverity: Record<Severity, number>;
  };
  findings: Finding[];
  ok: boolean;
};

type Profile = { maxFiles: number; maxFileBytes: number; maxDepth: number };

const PROFILES: Record<ScanProfileName, Profile> = {
  quick: { maxFiles: 2000, maxFileBytes: 512 * 1024, maxDepth: 12 },
};

const SKIP_DIRS = new Set([
  ".git", "node_modules", ".next", "dist", "coverage", "__pycache__", "bench",
  ".venv", "venv", "vendor",
]);

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

type Rule = {
  id: string;
  severity: Severity;
  message: string;
  pattern: RegExp;
};

// First module: secret detection. Deliberately small and high-signal — a rule
// that fires on prose trains people to ignore the scanner.
const RULES: Rule[] = [
  {
    id: "secret/aws-access-key",
    severity: "high",
    message: "AWS access key id in a tracked file",
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    id: "secret/github-token",
    severity: "high",
    message: "GitHub token in a tracked file",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/,
  },
  {
    id: "secret/slack-token",
    severity: "medium",
    message: "Slack token in a tracked file",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    id: "secret/private-key",
    severity: "critical",
    message: "PEM private key material committed to the repository",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
  },
  {
    id: "secret/generic-assignment",
    severity: "medium",
    message: "Credential-shaped assignment in a tracked file",
    pattern:
      /\b(?:api[_-]?key|secret|token|passw(?:or)?d)\b\s*[:=]\s*['"][^'"\s]{16,}['"]/i,
  },
];

function redact(match: string): string {
  const trimmed = match.trim();
  if (trimmed.length <= 8) return "***";
  return `${trimmed.slice(0, 4)}***${trimmed.slice(-2)}`;
}

function isBinary(buffer: Buffer): boolean {
  const limit = Math.min(buffer.length, 8192);
  for (let i = 0; i < limit; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

function isInside(root: string, candidate: string): boolean {
  const rel = path.relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

type State = {
  profile: Profile;
  root: string;
  filesScanned: number;
  filesSkipped: number;
  symlinksSkipped: number;
  truncated: boolean;
  findings: Finding[];
};

async function scanFile(abs: string, rel: string, state: State): Promise<void> {
  const stat = await fsp.lstat(abs);
  if (!stat.isFile()) {
    state.filesSkipped += 1;
    return;
  }
  if (stat.size > state.profile.maxFileBytes) {
    state.filesSkipped += 1;
    return;
  }
  // "r" is the only mode used anywhere in this module: the scanner never opens
  // a file for writing.
  const buffer = await fsp.readFile(abs, { flag: "r" });
  if (isBinary(buffer)) {
    state.filesSkipped += 1;
    return;
  }
  state.filesScanned += 1;
  const lines = buffer.toString("utf8").split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const lineText = lines[index];
    if (lineText.length > 4000) continue; // minified bundle, not a secret
    for (const rule of RULES) {
      const match = lineText.match(rule.pattern);
      if (!match) continue;
      state.findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        file: rel,
        line: index + 1,
        message: rule.message,
        evidence: redact(match[0]),
      });
    }
  }
}

async function walk(dir: string, relDir: string, depth: number, state: State): Promise<void> {
  if (state.truncated || depth > state.profile.maxDepth) return;
  let entries;
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch {
    state.filesSkipped += 1;
    return;
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    if (state.truncated) return;
    const abs = path.join(dir, entry.name);
    const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
    if (entry.isSymbolicLink()) {
      // Never follow: a link can point outside the root, and scanning the
      // target would break both containment and the read-only promise.
      state.symlinksSkipped += 1;
      state.filesSkipped += 1;
      continue;
    }
    if (!isInside(state.root, path.resolve(abs))) {
      state.filesSkipped += 1;
      continue;
    }
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      await walk(abs, rel, depth + 1, state);
    } else if (entry.isFile()) {
      if (state.filesScanned >= state.profile.maxFiles) {
        state.truncated = true;
        return;
      }
      await scanFile(abs, rel, state);
    } else {
      state.filesSkipped += 1;
    }
  }
}

export async function scanRepository(options: ScanOptions): Promise<ScanReport> {
  if (!options || typeof options.root !== "string" || options.root.length === 0) {
    throw new Error("scanRepository needs a root directory");
  }
  const profileName: ScanProfileName = options.profile ?? "quick";
  const profile = PROFILES[profileName];
  if (!profile) throw new Error(`unknown scan profile: ${profileName}`);

  const root = await fsp.realpath(options.root);
  const stat = await fsp.stat(root);
  if (!stat.isDirectory()) throw new Error("scan root is not a directory");

  const state: State = {
    profile: {
      ...profile,
      maxFiles: options.maxFiles ?? profile.maxFiles,
      maxFileBytes: options.maxFileBytes ?? profile.maxFileBytes,
    },
    root,
    filesScanned: 0,
    filesSkipped: 0,
    symlinksSkipped: 0,
    truncated: false,
    findings: [],
  };

  await walk(root, "", 0, state);

  state.findings.sort((a, b) =>
    a.file === b.file ? a.line - b.line || a.ruleId.localeCompare(b.ruleId)
      : a.file.localeCompare(b.file));

  const bySeverity: Record<Severity, number> = {
    critical: 0, high: 0, medium: 0, low: 0,
  };
  for (const finding of state.findings) bySeverity[finding.severity] += 1;

  return {
    schema: "usb-scanner-report/v1",
    tool: { name: "@peepsick/usb-scanner", version: "0.1.0" },
    profile: profileName,
    // Basename only: the report is meant to be shared, and an absolute path
    // leaks the operator's machine layout.
    root: path.basename(root),
    readOnly: true,
    summary: {
      filesScanned: state.filesScanned,
      filesSkipped: state.filesSkipped,
      symlinksSkipped: state.symlinksSkipped,
      truncated: state.truncated,
      findings: state.findings.length,
      bySeverity,
    },
    findings: state.findings,
    ok: bySeverity.critical === 0 && bySeverity.high === 0,
  };
}

/** Highest severity present, for callers that map findings to exit codes. */
export function highestSeverity(report: ScanReport): Severity | null {
  for (const severity of SEVERITY_ORDER) {
    if (report.summary.bySeverity[severity] > 0) return severity;
  }
  return null;
}
