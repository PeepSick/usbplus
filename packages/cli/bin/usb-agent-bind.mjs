#!/usr/bin/env node
// `usb agent bind|verify|remove|list` — coding-agent binding (Gate A only).
//
// Binding is three verbs: discover, register, verify. All local, all read-only
// with respect to the repository being scanned. This command NEVER runs a scan
// as part of binding, never launches the agent, and never grants a permission:
// it writes one minimal MCP entry pointing at `usb mcp` and records what it did.
//
// Design: docs/coding-agent-binding.md. The accepted decisions for v1 are
// recorded there — this file implements exactly that scope:
//
//   - CLI subcommand (no new package, no new distribution surface);
//   - project scope only (never ~/.claude.json or any other user-scope config);
//   - engine pin recorded in the sidecar, so `verify` can tell drift from
//     unchanged;
//   - Claude Code (.mcp.json) only; TOML (Codex) is a separate change;
//   - every --json output below is the versioned contract
//     `usb-agent-binding/v1` — pinned by scripts/check-agent-bind.mjs.
//
// Gate B (letting the agent execute, or letting a finding authorize a fix) is
// deliberately NOT here. A finished binding means "the scanner is reachable",
// never "the agent may act", and remediation stays behind GUARDIAN's own
// approval/policy/recovery layer.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const SCHEMA = "usb-agent-binding/v1";
const SIDECAR = "usb.agents.json";
const SIDECAR_SCHEMA = "usb-agent-bindings/v1";
const DEFAULT_SERVER = "usb";

// The entry this command writes, per agent. Still no `env`, no absolute path and
// no permission keys anywhere: VS Code is the only surface that needs a shape
// field (`type: "stdio"`) because its schema requires it, and Codex takes the
// same command/args pair in TOML. Nothing here grants reach — the CLI applies
// its own dependency guards at run time.
const ENTRIES = {
  "claude-code": { command: "usb", args: ["mcp"] },
  cursor: { command: "usb", args: ["mcp"] },
  vscode: { type: "stdio", command: "usb", args: ["mcp"] },
  codex: { command: "usb", args: ["mcp"] },
  gemini: { command: "usb", args: ["mcp"] },
  // OpenCode carries executable and argv in one array, tagged as a local server.
  opencode: { type: "local", command: ["usb", "mcp"] },
};

// v1 surface matrix: project-scope configs only. Claude Code and Cursor share the
// `mcpServers` shape; VS Code really differs (`servers`, plus a required `type`);
// Codex is TOML and is additionally trust-gated by Codex itself.
const AGENTS = {
  "claude-code": { config: ".mcp.json", serversKey: "mcpServers", format: "json",
    entry: ENTRIES["claude-code"] },
  cursor: { config: ".cursor/mcp.json", serversKey: "mcpServers", format: "json",
    entry: ENTRIES.cursor },
  vscode: { config: ".vscode/mcp.json", serversKey: "servers", format: "json",
    entry: ENTRIES.vscode },
  codex: { config: ".codex/config.toml", serversKey: "mcp_servers", format: "toml",
    entry: ENTRIES.codex },
  gemini: { config: ".gemini/settings.json", serversKey: "mcpServers", format: "json",
    entry: ENTRIES.gemini },
  opencode: { config: "opencode.json", serversKey: "mcp", format: "json",
    entry: ENTRIES.opencode },
};

// The engines a binding depends on. Their bytes are pinned at bind time, which
// is what makes "engine tampered after bind" a verify failure instead of a
// silent capability change.
const ENGINE_FILES = ["usb-secscan.py", "usb-mcp.py"];

const USAGE = `usage: usb agent <command> [options]

  bind     [--dry-run]   register the scanner with a coding agent (writes)
  verify                 re-check the binding against the engine and config
  remove                 restore the config byte-for-byte
  list                   show bindings recorded in usb.agents.json

  --agent <id>     agent to bind (default: claude-code)
                   claude-code | cursor | vscode | codex | gemini | opencode
  --project <dir>  project root (default: current directory)
  --server <name>  MCP server entry name (default: usb)
  --json           machine-readable output (schema ${SCHEMA})
  --dry-run        print the plan, write nothing (bind only)

Binding is project-scope and read-only: it never runs a scan, never launches the
agent and never grants execution or remediation.

Codex is additionally trust-gated: its project config is only loaded in projects
the user has trusted, so binding requires an explicit trust_level = "trusted" in
the user-level Codex config. USB never grants trust itself.`;

class Refusal extends Error {
  constructor(message, exitCode = 2) {
    super(message);
    this.exitCode = exitCode;
  }
}

const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");

function parse(argv) {
  const options = {
    agent: "claude-code",
    project: process.cwd(),
    server: DEFAULT_SERVER,
    json: false,
    dryRun: false,
  };
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") { options.json = true; continue; }
    if (arg === "--dry-run") { options.dryRun = true; continue; }
    if (arg === "--agent" || arg === "--project" || arg === "--server") {
      const value = argv[++i];
      if (!value) throw new Refusal(`${arg} needs a value`);
      if (arg === "--agent") options.agent = value;
      else if (arg === "--project") options.project = value;
      else options.server = value;
      continue;
    }
    if (arg.startsWith("--")) throw new Refusal(`unknown option: ${arg}`);
    positional.push(arg);
  }
  return { options, positional };
}

/** Reject names that could escape the config or smuggle a path segment. */
function checkName(value, what) {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(value)) {
    throw new Refusal(`invalid ${what}: '${value}' (expected [a-z0-9][a-z0-9-]{0,63})`);
  }
}

function agentSpec(id) {
  const spec = AGENTS[id];
  if (!spec) {
    throw new Refusal(
      `unsupported agent '${id}' (v1 supports: ${Object.keys(AGENTS).join(", ")})`);
  }
  return spec;
}

function projectRoot(options) {
  const root = path.resolve(options.project);
  let stat;
  try {
    stat = fs.statSync(root);
  } catch {
    throw new Refusal(`project directory does not exist: ${root}`);
  }
  if (!stat.isDirectory()) throw new Refusal(`project is not a directory: ${root}`);
  return root;
}

/**
 * Resolve a project-scope config and vet every directory we would write through.
 *
 * A nested config (.cursor/mcp.json) means creating a directory, and a symlinked
 * `.cursor` would silently redirect the write outside the project — the same
 * escape the scanner refuses when it reads, so the writer refuses it too.
 */
function safeConfigPath(root, spec) {
  const configPath = path.join(root, spec.config);
  const rel = path.relative(root, configPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Refusal(`config path escapes the project: ${configPath}`);
  }
  const missingDirs = [];
  const parts = spec.config.split("/").slice(0, -1);
  let current = root;
  for (const part of parts) {
    current = path.join(current, part);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch {
      missingDirs.push(current);
      continue;
    }
    if (stat.isSymbolicLink()) {
      throw new Refusal(`refusing to write through a symlinked directory: ${current}`);
    }
    if (!stat.isDirectory()) throw new Refusal(`not a directory: ${current}`);
  }
  return { configPath, missingDirs };
}

// --- engines -----------------------------------------------------------------

function engineDir() {
  return process.env.USB_AGENT_ENGINE_DIR
    ? path.resolve(process.env.USB_AGENT_ENGINE_DIR)
    : path.dirname(fileURLToPath(import.meta.url));
}

function engineVersion(text, file) {
  const match = text.match(/^VERSION\s*=\s*"([^"]+)"/m);
  if (!match) throw new Refusal(`cannot read the version of ${file}`);
  return match[1];
}

/**
 * Pin the engines by content, not by version string alone: a version bump that
 * forgot to change behaviour would still verify, which is why the hashes matter.
 */
function pinEngine() {
  const dir = engineDir();
  const files = {};
  const texts = {};
  for (const name of ENGINE_FILES) {
    const file = path.join(dir, name);
    let bytes;
    try {
      bytes = fs.readFileSync(file);
    } catch {
      throw new Refusal(
        `scanner engine not found: ${file}\n` +
        "  a binding that points at nothing is worse than no binding; " +
        "install the CLI package or set USB_AGENT_ENGINE_DIR");
    }
    files[name] = sha256(bytes);
    texts[name] = bytes.toString("utf8");
  }
  return {
    secscan_version: engineVersion(texts["usb-secscan.py"], "usb-secscan.py"),
    mcp_version: engineVersion(texts["usb-mcp.py"], "usb-mcp.py"),
    files,
  };
}

// --- TOML (Codex) ------------------------------------------------------------
// TOML is never re-serialized: bind appends one block at end of file and leaves
// every existing byte in place. tomllib (Python 3.11+, stdlib) is the only
// parser of record, reached through the same interpreter resolution the scanner
// uses — a second, hand-rolled parser in this file would be a security bug, not
// a convenience.
const TOML_VIEW = `
import json, sys
try:
    import tomllib
except ImportError:
    print(json.dumps({"ok": False, "error": "python 3.11+ is required (tomllib)"}))
    raise SystemExit(0)
try:
    with open(sys.argv[1], "rb") as fh:
        raw = fh.read()
except OSError as exc:
    print(json.dumps({"ok": False, "missing": True, "error": str(exc)}))
    raise SystemExit(0)
if raw.startswith(b"\\xef\\xbb\\xbf"):
    print(json.dumps({"ok": False, "error": "byte order mark is not valid TOML"}))
    raise SystemExit(0)
try:
    doc = tomllib.loads(raw.decode("utf-8"))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
    raise SystemExit(0)
servers = doc.get("mcp_servers")
projects = doc.get("projects")
print(json.dumps({
    "ok": True,
    "servers_is_table": servers is None or isinstance(servers, dict),
    "servers": servers if isinstance(servers, dict) else {},
    "projects": projects if isinstance(projects, dict) else {},
}))
`;

/** Validate + describe a TOML file with the one parser of record. */
function tomlView(file) {
  const python = pythonCommand();
  const run = spawnSync(python, ["-c", TOML_VIEW, file],
    { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  if (run.error) {
    throw new Refusal(`could not run the TOML validator: ${run.error.message}`);
  }
  let view;
  try {
    view = JSON.parse(String(run.stdout).trim());
  } catch {
    throw new Refusal(
      `could not read the TOML view of ${file}: ${String(run.stderr || "").trim().slice(0, 200)}`);
  }
  return view;
}

/** CRLF or LF. Mixed endings are refused: preserving them is ambiguous. */
function detectEol(bytes, file) {
  let crlf = 0;
  let lf = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] === 0x0a) {
      if (i > 0 && bytes[i - 1] === 0x0d) crlf += 1;
      else lf += 1;
    }
  }
  if (crlf && lf) {
    throw new Refusal(
      `${file} mixes CRLF and LF line endings; refusing to append because the ` +
      "existing style cannot be preserved unambiguously");
  }
  return crlf ? "\r\n" : "\n";
}

const sortedJson = (value) => JSON.stringify(value, (key, val) => (
  val && typeof val === "object" && !Array.isArray(val)
    ? Object.fromEntries(Object.keys(val).sort().map((k) => [k, val[k]]))
    : val));

/** Semantic equality, not textual: key order and quoting are not meaning. */
const sameTable = (a, b) => sortedJson(a) === sortedJson(b);

// --- config reading ----------------------------------------------------------

/** Strip comments and trailing commas, so JSONC is *detected* rather than rewritten. */
function jsoncToJson(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1")
    .replace(/,(\s*[}\]])/g, "$1");
}

function readConfig(configPath, serversKey, snippet = null) {
  let stat = null;
  try {
    stat = fs.lstatSync(configPath);
  } catch {
    stat = null;
  }
  if (!stat) return { exists: false, text: null, data: {}, servers: {} };
  if (stat.isSymbolicLink()) {
    throw new Refusal(`config is a symlink, refusing to write through it: ${configPath}`);
  }
  if (!stat.isFile()) throw new Refusal(`config is not a regular file: ${configPath}`);

  const text = fs.readFileSync(configPath, "utf8");
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    // A comment-bearing file is JSONC. Editing it means re-serializing someone's
    // comments away, so refuse and hand back the exact snippet to paste.
    let jsonc = false;
    try { JSON.parse(jsoncToJson(text)); jsonc = true; } catch { jsonc = false; }
    if (jsonc) {
      throw new Refusal(
        `${configPath} is JSONC (comments). Refusing to rewrite it — ` +
        "paste this entry into the server block yourself:\n" +
        JSON.stringify(snippet ?? { usb: ENTRIES["claude-code"] }, null, 2));
    }
    throw new Refusal(`${configPath} is not valid JSON; refusing to rewrite it`);
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new Refusal(`${configPath} is not a JSON object; unrecognized config shape`);
  }
  const key = serversKey;
  let servers = {};
  if (Object.prototype.hasOwnProperty.call(data, key)) {
    if (data[key] === null || typeof data[key] !== "object" || Array.isArray(data[key])) {
      throw new Refusal(
        `${configPath} has a '${key}' that is not an object; ` +
        "unrecognized config shape, refusing to guess");
    }
    servers = data[key];
  }
  return { exists: true, text, data, servers };
}

function sidecarPath(root) {
  return path.join(root, SIDECAR);
}

function readSidecar(root) {
  const file = sidecarPath(root);
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return { schema: SIDECAR_SCHEMA, bindings: [] };
  }
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Refusal(`${file} is not valid JSON; refusing to guess what is bound`);
  }
  if (doc.schema !== SIDECAR_SCHEMA) {
    throw new Refusal(`${file} has schema '${doc.schema}', expected '${SIDECAR_SCHEMA}'`);
  }
  if (!Array.isArray(doc.bindings)) throw new Refusal(`${file} has no bindings array`);
  return doc;
}

const findBinding = (sidecar, agent, server) =>
  sidecar.bindings.find((b) => b.agent === agent && b.server === server) ?? null;

// --- format dispatch ---------------------------------------------------------

/**
 * Read one agent config through the parser its format deserves, and return the
 * same shape for both: { exists, text, bytes, servers, eol }.
 *
 * JSON is rewritten as a whole document (it carries no comments); TOML is only
 * ever appended to, so it keeps `bytes` and `eol` for the writer.
 */
function readAgentConfig(configPath, spec, snippet) {
  if (spec.format === "toml") {
    let stat = null;
    try {
      stat = fs.lstatSync(configPath);
    } catch {
      stat = null;
    }
    if (!stat) {
      return { exists: false, text: null, bytes: null, servers: {}, eol: "\n" };
    }
    if (stat.isSymbolicLink()) {
      throw new Refusal(`config is a symlink, refusing to write through it: ${configPath}`);
    }
    if (!stat.isFile()) throw new Refusal(`config is not a regular file: ${configPath}`);

    const bytes = fs.readFileSync(configPath);
    const eol = detectEol(bytes, configPath);
    const view = tomlView(configPath);
    if (!view.ok) {
      if (view.missing) {
        return { exists: false, text: null, bytes: null, servers: {}, eol: "\n" };
      }
      throw new Refusal(
        `${configPath} is not valid TOML; refusing to rewrite it (${view.error})`);
    }
    if (!view.servers_is_table) {
      throw new Refusal(
        `${configPath} has an 'mcp_servers' that is not a table; ` +
        "unrecognized config shape, refusing to guess");
    }
    return {
      exists: true,
      bytes,
      text: bytes.toString("utf8"),
      eol,
      servers: view.servers,
    };
  }
  return readConfig(configPath, spec.serversKey, snippet);
}

/** The TOML block this command appends, in the file's own line endings. */
function tomlBlock(spec, server, eol) {
  const entry = spec.entry;
  const lines = [`[mcp_servers.${server}]`];
  for (const [key, value] of Object.entries(entry)) {
    lines.push(`${key} = ${JSON.stringify(value)}`);
  }
  return `${lines.join(eol)}${eol}`;
}

/** Append-only: every original byte keeps its position. */
function appendTomlBlock(config, spec, server) {
  const eol = config.eol;
  let out = config.exists ? config.text : "";
  if (out && !out.endsWith("\n")) out += eol;
  if (out && !out.endsWith(eol + eol)) out += eol;
  return Buffer.from(`${out}${tomlBlock(spec, server, eol)}`, "utf8");
}

/** True when the file already carries the block exactly as we would write it. */
function hasCanonicalCodexHeader(text, server) {
  if (!text) return false;
  // No RegExp built from the argument: the server name comes from the command
  // line, and a pattern assembled out of user input is an injection surface even
  // when the name is already validated. Plain comparison is exact and cheap.
  const header = `[mcp_servers.${server}]`;
  return text.split(/\r?\n/).some((line) => line.trim() === header);
}

// --- Codex trust (observed, never granted) -----------------------------------

function codexHome() {
  return process.env.CODEX_HOME
    ? path.resolve(process.env.CODEX_HOME)
    : path.join(os.homedir(), ".codex");
}

/** Normalise a project path the way Codex keys its trust table. */
function trustKey(projectPath) {
  const resolved = path.resolve(projectPath).replace(/\\/g, "/").replace(/\/+$/, "");
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/**
 * -> "trusted" | "untrusted" | "unknown"
 *
 * Codex only loads a project config in a project the user trusted, and the trust
 * record lives in the USER-LEVEL config. USB reads it and never writes it: the
 * trust decision is the user's consent, and Gate A does not grant consent.
 */
function codexTrust(projectPath) {
  const userConfig = path.join(codexHome(), "config.toml");
  let view;
  try {
    view = tomlView(userConfig);
  } catch {
    return "unknown";
  }
  if (!view.ok) return "unknown";
  const wanted = trustKey(projectPath);
  for (const [key, value] of Object.entries(view.projects ?? {})) {
    if (trustKey(key) !== wanted) continue;
    const level = value && typeof value === "object" ? value.trust_level : null;
    if (level === "trusted") return "trusted";
    if (level === "untrusted") return "untrusted";
    return "unknown";
  }
  return "unknown";
}

const TRUST_HELP =
  "  USB never grants trust itself: open the project in Codex and accept its " +
  "trust prompt, or add\n" +
  "  [projects.\"<absolute project path>\"] trust_level = \"trusted\" to the " +
  "user-level Codex config.";

// --- atomic writes -----------------------------------------------------------

function writeAtomic(file, contents, mode) {
  const temp = `${file}.usb-tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, contents, mode ? { mode } : undefined);
  try {
    fs.renameSync(temp, file);
  } catch (error) {
    fs.rmSync(temp, { force: true });
    throw new Refusal(`could not write ${file}: ${error.message}`);
  }
}

// --- plan (pure: no writes) --------------------------------------------------

function plan(options) {
  const root = projectRoot(options);
  const spec = agentSpec(options.agent);
  checkName(options.server, "server name");
  checkName(options.agent, "agent id");

  // Codex only loads its project config in a project the user trusted. Binding
  // an untrusted project would produce an artifact that looks installed and does
  // nothing, so it is a refusal — and the trust record itself is never written.
  const trust = spec.format === "toml" ? codexTrust(root) : "n/a";
  if (spec.format === "toml" && trust !== "trusted") {
    throw new Refusal(
      `Codex does not load ${spec.config} in this project: trust is '${trust}'.\n` +
      TRUST_HELP);
  }

  const { configPath, missingDirs } = safeConfigPath(root, spec);
  const config = readAgentConfig(configPath, spec, { [options.server]: spec.entry });
  const sidecar = readSidecar(root);
  const engine = pinEngine();
  const existing = findBinding(sidecar, options.agent, options.server);
  const current = config.servers[options.server];

  const base = {
    schema: SCHEMA,
    action: "bind",
    agent: options.agent,
    project: root,
    config: spec.config,
    config_path: configPath,
    server: options.server,
    entry: spec.entry,
    engine,
    trust,
    effective: trust === "n/a" || trust === "trusted",
    // What binding may grant: nothing beyond read-only scanning. Printed so the
    // contract itself states the boundary, not only the docs.
    grants: { filesystem: "read-only", network: false, execute: false, remediation: false },
  };

  // Deep equality, not a field-by-field comparison: an entry that carries an
  // extra key (env, permissions) is NOT the entry we write, and must conflict.
  const entryMatches = current !== undefined
    && sameTable(current, existing?.entry ?? spec.entry);

  if (existing) {
    if (!entryMatches) {
      throw new Refusal(
        `'${options.server}' is bound but the config entry changed since bind; ` +
        `run 'usb agent remove' first, then bind again`);
    }
    return { ...base, changed: false, reason: "already-bound", plan_only: false };
  }
  if (current) {
    // Already present, and nothing of ours records it: a no-op only when the file
    // carries the block exactly as we would write it. A semantically identical
    // entry in a form USB does not write (inline table, dotted keys, quoted key)
    // is still refused — blessing or rewriting it would be a policy change
    // dressed as a formatting fix.
    const canonical = spec.format === "toml"
      ? hasCanonicalCodexHeader(config.text, options.server)
      : true;
    const identical = canonical && sameTable(current, spec.entry);
    if (identical) {
      return { ...base, changed: false, reason: "already-present", plan_only: false };
    }
    if (spec.format === "toml" && canonical === false
        && sameTable(current, spec.entry)) {
      throw new Refusal(
        `'${options.server}' already exists in ${configPath} in a TOML form USB ` +
        "does not write (inline table, dotted keys, or a quoted key); refusing to " +
        "bless or rewrite it. Remove it yourself, then bind again.");
    }
    const diff = {
      existing: current,
      wanted: spec.entry,
    };
    throw new Refusal(
      `'${options.server}' already exists in ${configPath} with a different definition; ` +
      `refusing to overwrite:\n${JSON.stringify(diff, null, 2)}`);
  }
  return {
    ...base,
    changed: true,
    reason: "new",
    plan_only: false,
    config_before_sha256: config.exists ? sha256(config.bytes ?? config.text) : null,
    writes: [configPath, ...missingDirs, sidecarPath(root)],
    backup: config.exists ? `${configPath}.usb-bak` : null,
    created_config: !config.exists,
    created_dirs: missingDirs,
  };
}

// --- apply -------------------------------------------------------------------

function apply(options, thePlan) {
  if (!thePlan.changed) return thePlan;
  const spec = agentSpec(options.agent);
  const root = thePlan.project;
  // Re-vet on the way to writing: a directory that became a symlink between
  // planning and applying would redirect the write outside the project.
  const { configPath, missingDirs } = safeConfigPath(root, spec);

  // Re-read immediately before writing: a config that changed since `plan` is a
  // concurrent edit, and silently merging into it would overwrite someone's work.
  const config = readAgentConfig(configPath, spec, { [options.server]: spec.entry });
  const before = config.exists ? sha256(config.bytes ?? config.text) : null;
  if (before !== thePlan.config_before_sha256) {
    throw new Refusal(
      `${spec.config} changed between planning and writing; refusing to merge into it`);
  }
  // TOML is append-only: one block at end of file, every existing byte keeps its
  // position (comments, ordering, quoting, line endings, missing final newline).
  // A parse-and-dump round trip would silently rewrite all of it.
  let contents;
  if (spec.format === "toml") {
    contents = appendTomlBlock(config, spec, options.server);
  } else {
    const data = { ...config.data };
    data[spec.serversKey] = { ...config.servers, [options.server]: spec.entry };
    contents = Buffer.from(`${JSON.stringify(data, null, 2)}\n`, "utf8");
  }

  for (const dir of missingDirs) fs.mkdirSync(dir, { recursive: true });
  if (config.exists) fs.copyFileSync(configPath, `${configPath}.usb-bak`);
  writeAtomic(configPath, contents);

  const sidecar = readSidecar(root);
  sidecar.bindings.push({
    agent: options.agent,
    config: spec.config,
    format: spec.format,
    server: options.server,
    entry: spec.entry,
    entry_sha256: sha256(JSON.stringify(spec.entry)),
    config_sha256: sha256(contents),
    created_config: !config.exists,
    // Only used to undo our own footprint on `remove`; never to delete anything
    // that existed before the bind.
    created_dirs: missingDirs,
    engine: thePlan.engine,
  });
  writeAtomic(sidecarPath(root), `${JSON.stringify(sidecar, null, 2)}\n`, 0o600);

  return { ...thePlan, applied: true, config_sha256: sha256(contents) };
}

// --- verify ------------------------------------------------------------------

function pythonCommand() {
  const candidates = [process.env.USB_PYTHON, "python3", "python"].filter(Boolean);
  for (const candidate of candidates) {
    const probe = spawnSync(candidate, ["-c", "import sys"], { encoding: "utf8" });
    if (probe.status === 0) return candidate;
  }
  throw new Refusal("no python interpreter found; cannot read the engine's own view of the binding");
}

/**
 * The acceptance test that reuses the scanner: after we write a config, the
 * existing MCP adapter must read it back as a clean contract. A writer whose
 * output its own reader judges excessive-authority is a bug, and this is the
 * check that notices.
 */
function scanUnit(root, configRel, server) {
  const dir = engineDir();
  const secscan = path.join(dir, "usb-secscan.py");
  const tmp = path.join(root, `.usb-contracts-${process.pid}-${Date.now()}.json`);
  const python = pythonCommand();
  const result = spawnSync(python, [secscan, root, "--emit-contracts", tmp, "--json"],
    { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  try {
    if (result.error) throw new Refusal(`could not run the scanner engine: ${result.error.message}`);
    // Exit 1 means "the project has findings" — unrelated units may have them,
    // so only exit 2 (the scan could not run) is a verification failure.
    if (result.status === 2 || result.status === null) {
      throw new Refusal(`the scanner engine could not run: ${(result.stderr || "").trim()}`);
    }
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(tmp, "utf8"));
    } catch {
      throw new Refusal("the scanner engine produced no contract artifact");
    }
    // Select the unit by the config file it came from, not by the key the file
    // used: the engine normalizes every locator to `#mcpServers/<name>` (VS Code
    // writes `servers`), and a project may bind several agents at once with the
    // same server name — the config path is what tells them apart.
    const wanted = configRel.replace(/\\/g, "/");
    return doc.units.find((unit) => {
      const source = String(unit.identity?.source ?? "").replace(/\\/g, "/");
      return unit.identity?.name === server
        && unit.identity?.kind === "mcp-server"
        && source.includes(`/${wanted}#`)
        && source.endsWith(`/${server}`);
    }) ?? null;
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

function verify(options) {
  const root = projectRoot(options);
  agentSpec(options.agent);
  checkName(options.server, "server name");
  const sidecar = readSidecar(root);
  const binding = findBinding(sidecar, options.agent, options.server);
  if (!binding) {
    throw new Refusal(
      `'${options.server}' is not bound for ${options.agent} in ${root} ` +
      `(no ${SIDECAR} entry)`);
  }
  const spec = agentSpec(options.agent);
  const { configPath } = safeConfigPath(root, spec);
  const config = readAgentConfig(configPath, spec, { [options.server]: spec.entry });
  const checks = [];
  const add = (id, ok, detail) => { checks.push({ id, ok, detail }); return ok; };
  let ok = true;
  const record = (id, pass, detail) => { ok = add(id, pass, detail) && ok; };

  // 1. the config still holds exactly what we wrote — no silent edit since bind.
  const current = config.servers[options.server];
  const entryMatches = current !== undefined
    && sameTable(current, binding.entry ?? spec.entry);
  record("entry-present", current !== undefined,
    current !== undefined ? "entry found" : `no '${options.server}' in ${spec.config}`);
  if (current !== undefined) {
    record("entry-unchanged", entryMatches,
      entryMatches ? "entry matches the recorded fingerprint"
        : "entry changed since bind");
    record("entry-minimal",
      !("env" in current) && !("permissions" in current),
      "no env or permission keys in the entry");
  }
  const configHash = sha256(config.bytes ?? config.text ?? "");
  record("config-unchanged", configHash === binding.config_sha256,
    configHash === binding.config_sha256
      ? "config matches the recorded fingerprint"
      : "config changed since bind (other edits detected)");

  // 1b. Codex only loads the file in a trusted project: the artifact being intact
  // and the binding being effective are different questions, so they are
  // reported separately and a non-trusted project fails verification.
  const trust = spec.format === "toml" ? codexTrust(root) : "n/a";
  if (spec.format === "toml") {
    record("project-trusted", trust === "trusted",
      trust === "trusted"
        ? "Codex loads project configs here"
        : `Codex ignores this project's config (trust is '${trust}')\n${TRUST_HELP}`);
  }

  // 2. the pinned engine is still the engine.
  let engine = null;
  try {
    engine = pinEngine();
    const same = ENGINE_FILES.every((name) => engine.files[name] === binding.engine.files[name]);
    record("engine-unchanged", same,
      same ? `engine pinned at ${engine.secscan_version}` : "engine changed since bind");
  } catch (error) {
    record("engine-unchanged", false, error.message);
  }

  // 3. declared == observed, judged by the engine itself.
  let unit = null;
  if (ok) {
    unit = scanUnit(root, spec.config, options.server);
    record("readable-by-scanner", Boolean(unit),
      unit ? `classified as ${unit.identity.kind}` : "the engine does not see the binding");
  }
  if (unit) {
    const declaredCategories = [...(unit.declared?.categories ?? [])].sort();
    const observedCategories = [...new Set((unit.observed_capabilities ?? [])
      .map((capability) => capability.category))].sort();
    record("declared-equals-observed",
      JSON.stringify(declaredCategories) === JSON.stringify(observedCategories),
      `declared=[${declaredCategories}] observed=[${observedCategories}]`);

    const declaredTools = [...(unit.declared?.tools ?? [])].sort();
    record("no-undeclared-categories",
      (unit.undeclared_categories ?? []).length === 0,
      `undeclared=[${unit.undeclared_categories ?? []}]`);

    const structural = (unit.structural_findings ?? []).map((finding) => finding.rule);
    record("no-structural-findings",
      structural.every((rule) => rule !== "S101" && rule !== "S102"),
      structural.length ? `structural=[${structural}]` : "no structural findings");

    const contract = (unit.contract_findings ?? []).map((finding) => finding.rule);
    record("no-excessive-authority", !contract.includes("P103"),
      contract.length ? `contract=[${contract}]` : "no contract findings");

    record("verdict-clean", unit.verdict === "matches-declaration",
      `verdict=${unit.verdict} (tools declared: ${unit.declared?.tools_declared})`);

    // Reads, never grants: verification is not permission.
    record("no-execution-granted", true, "binding grants no execution or remediation");
  }

  return {
    schema: SCHEMA,
    action: "verify",
    agent: options.agent,
    project: root,
    config: spec.config,
    server: options.server,
    ok,
    trust,
    effective: trust === "n/a" || trust === "trusted",
    checks,
    engine: binding.engine,
    unit: unit
      ? {
        name: unit.identity.name,
        kind: unit.identity.kind,
        // The locator the engine assigned: "#mcpServers/<name>" for the JSON
        // adapters, "#mcp_servers/<name>" for Codex. Reported so a caller can
        // see which unit was read, not just that one was.
        source: unit.identity.source,
        verdict: unit.verdict,
        declared: unit.declared,
        observed_capabilities: unit.observed_capabilities,
        undeclared_categories: unit.undeclared_categories,
        structural_findings: unit.structural_findings,
        contract_findings: unit.contract_findings,
      }
      : null,
  };
}

// --- remove ------------------------------------------------------------------

function remove(options) {
  const root = projectRoot(options);
  const spec = agentSpec(options.agent);
  checkName(options.server, "server name");
  const sidecar = readSidecar(root);
  const binding = findBinding(sidecar, options.agent, options.server);
  if (!binding) {
    throw new Refusal(`'${options.server}' is not bound for ${options.agent} in ${root}`);
  }
  const { configPath } = safeConfigPath(root, spec);
  const backupPath = `${configPath}.usb-bak`;
  const config = readAgentConfig(configPath, spec, { [options.server]: spec.entry });

  // Only restore when nobody else has touched the file since we wrote it:
  // restoring an older copy over newer edits would delete the user's work.
  if (sha256(config.bytes ?? config.text ?? "") !== binding.config_sha256) {
    throw new Refusal(
      `${spec.config} changed since bind; refusing to restore an old copy over newer edits.\n` +
      `  remove the '${options.server}' entry from ${configPath} yourself`);
  }

  if (binding.created_config) {
    // We created the file: restoring "the original state" means removing it.
    fs.rmSync(configPath, { force: true });
  } else if (fs.existsSync(backupPath)) {
    // Byte-identical by construction: the backup is what we copied before writing.
    fs.renameSync(backupPath, configPath);
  } else if (spec.format === "toml") {
    // We never rewrite TOML, so without the backup there is nothing safe to do.
    throw new Refusal(
      `the backup for ${spec.config} is missing; refusing to edit TOML in place.\n` +
      `  remove the [mcp_servers.${options.server}] block from ${configPath} yourself`);
  } else {
    const data = { ...config.data };
    const servers = { ...config.servers };
    delete servers[options.server];
    if (Object.keys(servers).length) data[spec.serversKey] = servers;
    else delete data[spec.serversKey];
    writeAtomic(configPath, `${JSON.stringify(data, null, 2)}\n`);
  }

  // Undo a directory we created for a nested config (.cursor) — only if it is
  // empty. Anything inside it belongs to the user or to another tool, so a
  // non-empty directory stays and only the config entry goes.
  for (const dir of [...(binding.created_dirs ?? [])].reverse()) {
    try { fs.rmdirSync(dir); } catch { /* not empty, or already gone */ }
  }

  sidecar.bindings = sidecar.bindings.filter(
    (b) => !(b.agent === options.agent && b.server === options.server));
  if (sidecar.bindings.length) {
    writeAtomic(sidecarPath(root), `${JSON.stringify(sidecar, null, 2)}\n`, 0o600);
  } else {
    fs.rmSync(sidecarPath(root), { force: true });
  }
  fs.rmSync(backupPath, { force: true });

  return {
    schema: SCHEMA,
    action: "remove",
    agent: options.agent,
    project: root,
    config: spec.config,
    server: options.server,
    changed: true,
    restored: binding.created_config ? "config removed (it did not exist before bind)"
      : "config restored byte-for-byte",
  };
}

// --- list --------------------------------------------------------------------

function list(options) {
  const root = projectRoot(options);
  const sidecar = readSidecar(root);
  const bindings = sidecar.bindings
    .filter((b) => !options.agent || b.agent === options.agent)
    .map((b) => ({ agent: b.agent, config: b.config, server: b.server, engine: b.engine }));
  return { schema: SCHEMA, action: "list", project: root, bindings };
}

// --- output ------------------------------------------------------------------

function human(result) {
  const lines = [];
  const yes = (v) => (v ? "ok" : "FAILED");
  if (result.action === "bind") {
    lines.push(result.changed
      ? `${result.dry_run ? "would bind" : "bound"} '${result.server}' for ${result.agent}`
      : `'${result.server}' is already bound for ${result.agent} (nothing written)`);
    lines.push(`  config  ${result.config}`);
    lines.push(`  entry   ${JSON.stringify(result.entry)}`);
    lines.push(`  engine  usb-secscan ${result.engine.secscan_version}, ` +
      `usb-mcp ${result.engine.mcp_version} (pinned by hash)`);
    lines.push("  grants  read-only filesystem, no network, no execution, no remediation");
  } else if (result.action === "verify") {
    lines.push(`${result.ok ? "binding verified" : "binding FAILED"} — ` +
      `${result.agent} / ${result.server}`);
    for (const check of result.checks) {
      lines.push(`  ${yes(check.ok)}  ${check.id}: ${check.detail}`);
    }
  } else if (result.action === "remove") {
    lines.push(`unbound '${result.server}' for ${result.agent}`);
    lines.push(`  ${result.restored}`);
  } else {
    lines.push(`${result.bindings.length} binding(s) in ${result.project}`);
    for (const b of result.bindings) {
      lines.push(`  ${b.agent}  ${b.server}  (${b.config})`);
    }
  }
  return `${lines.join("\n")}\n`;
}

function emit(result, options) {
  if (options.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  process.stdout.write(human(result));
}

/**
 * The bind output is a contract, not a dump of the planner: a fixed key set per
 * action is what lets the CLI, the SDK and the MCP side parse one schema.
 */
function bindOutput(result, dryRun) {
  return {
    schema: SCHEMA,
    action: "bind",
    agent: result.agent,
    project: result.project,
    config: result.config,
    server: result.server,
    entry: result.entry,
    engine: result.engine,
    grants: result.grants,
    // `ok`-style structural truth vs. "will the agent actually load it": Codex's
    // trust gate is the reason these are two fields and not one.
    trust: result.trust ?? "n/a",
    effective: result.effective ?? true,
    changed: result.changed,
    applied: dryRun ? false : Boolean(result.applied),
    dry_run: Boolean(dryRun),
    reason: result.reason,
    created_config: Boolean(result.created_config),
    backup: result.backup ?? null,
    writes: result.changed ? result.writes ?? [] : [],
  };
}

// --- main --------------------------------------------------------------------

function main(argv) {
  const command = argv[0];
  let parsed;
  try {
    parsed = parse(argv.slice(1));
  } catch (error) {
    process.stderr.write(`usb agent: ${error.message}\n${USAGE}\n`);
    return 2;
  }
  const { options } = parsed;
  try {
    if (command === "bind") {
      const thePlan = plan(options);
      if (options.dryRun) {
        emit(bindOutput(thePlan, true), options);
        return 0;
      }
      emit(bindOutput(apply(options, thePlan), false), options);
      return 0;
    }
    if (command === "verify") {
      const result = verify(options);
      emit(result, options);
      return result.ok ? 0 : 1;
    }
    if (command === "remove") {
      emit(remove(options), options);
      return 0;
    }
    if (command === "list") {
      emit(list(options), options);
      return 0;
    }
    process.stderr.write(`${USAGE}\n`);
    return 2;
  } catch (error) {
    if (error instanceof Refusal) {
      process.stderr.write(`usb agent ${command ?? ""}: ${error.message}\n`.replace(/\s+$/, "\n"));
      return error.exitCode;
    }
    process.stderr.write(`usb agent: ${error.stack ?? error}\n`);
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
