#!/usr/bin/env node
/**
 * `usb mesh bind` — write the project-scope MCP config that points a coding
 * agent at `usb mesh mcp --agent <agent-id>`.
 *
 * Same shape as `packages/cli/bin/usb-agent-bind.mjs` (project scope only, JSON
 * re-serialized, TOML appended, never rewritten) with two hard rules of its own:
 *
 *  - idempotent: a second bind with the same inputs writes nothing;
 *  - it refuses to overwrite an entry it did not write. A `usb-mesh` server that
 *    already exists with a different definition is a refusal, never a merge.
 *
 * Binding grants nothing: it writes one command/args pair. It does not launch the
 * agent, does not scan, and adds no permissions.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const SCHEMA = "usb-mesh-binding/v1";
export const DEFAULT_SERVER = "usb-mesh";

const AGENTS = {
  "claude-code": { config: ".mcp.json", serversKey: "mcpServers", format: "json" },
  cursor: { config: ".cursor/mcp.json", serversKey: "mcpServers", format: "json" },
  vscode: { config: ".vscode/mcp.json", serversKey: "servers", format: "json", vscode: true },
  codex: { config: ".codex/config.toml", serversKey: "mcp_servers", format: "toml" },
  gemini: { config: ".gemini/settings.json", serversKey: "mcpServers", format: "json" },
  opencode: { config: "opencode.json", serversKey: "mcp", format: "json", opencode: true },
};

export class BindRefusal extends Error {
  constructor(message, exitCode = 2) {
    super(message);
    this.exitCode = exitCode;
  }
}

export function supportedAgents() {
  return Object.keys(AGENTS);
}

/** The entry this command writes for one agent; the only entry it will bless. */
export function meshEntry(agent, meshAgent = agent) {
  if (agent === "opencode") {
    return { type: "local", command: ["usb", "mesh", "mcp", "--agent", meshAgent] };
  }
  if (agent === "vscode") {
    return { type: "stdio", command: "usb", args: ["mesh", "mcp", "--agent", meshAgent] };
  }
  return { command: "usb", args: ["mesh", "mcp", "--agent", meshAgent] };
}

function stableJson(value) {
  return JSON.stringify(value, (key, val) => {
    if (val && typeof val === "object" && !Array.isArray(val)) {
      return Object.fromEntries(Object.keys(val).sort().map((name) => [name, val[name]]));
    }
    return val;
  });
}

function sameEntry(a, b) {
  return stableJson(a) === stableJson(b);
}

function checkAgent(agent) {
  if (!AGENTS[agent]) {
    throw new BindRefusal(
      `unsupported agent '${agent}' (supported: ${Object.keys(AGENTS).join(", ")})`,
    );
  }
}

function checkServer(server) {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(server)) {
    throw new BindRefusal(`invalid server name '${server}' (expected [a-z0-9][a-z0-9-]{0,63})`);
  }
}

/** The mesh identity named in `usb mesh mcp --agent <mesh-agent-id>`. */
function checkMeshAgent(meshAgent) {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(meshAgent)) {
    throw new BindRefusal(
      `invalid mesh agent id '${meshAgent}' (expected [a-z0-9][a-z0-9-]{0,63})`,
    );
  }
}

function projectRoot(project) {
  const root = path.resolve(project);
  let stat;
  try {
    stat = fs.statSync(root);
  } catch {
    throw new BindRefusal(`project directory does not exist: ${root}`);
  }
  if (!stat.isDirectory()) throw new BindRefusal(`project is not a directory: ${root}`);
  return root;
}

/** Resolve a nested config path and refuse to write through a symlink. */
function configTarget(root, spec) {
  const configPath = path.join(root, spec.config);
  const rel = path.relative(root, configPath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new BindRefusal(`config path escapes the project: ${configPath}`);
  }
  const missingDirs = [];
  let current = root;
  for (const part of spec.config.split("/").slice(0, -1)) {
    current = path.join(current, part);
    let stat = null;
    try {
      stat = fs.lstatSync(current);
    } catch {
      missingDirs.push(current);
      continue;
    }
    if (stat.isSymbolicLink()) {
      throw new BindRefusal(`refusing to write through a symlinked directory: ${current}`);
    }
    if (!stat.isDirectory()) throw new BindRefusal(`not a directory: ${current}`);
  }
  return { configPath, missingDirs };
}

function readJsonConfig(configPath, serversKey) {
  let stat = null;
  try {
    stat = fs.lstatSync(configPath);
  } catch {
    stat = null;
  }
  if (!stat) return { exists: false, data: {}, text: null, servers: {} };
  if (stat.isSymbolicLink()) {
    throw new BindRefusal(`config is a symlink, refusing to write through it: ${configPath}`);
  }
  if (!stat.isFile()) throw new BindRefusal(`config is not a regular file: ${configPath}`);
  const text = fs.readFileSync(configPath, "utf8");
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new BindRefusal(`${configPath} is not valid JSON; refusing to rewrite it`);
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new BindRefusal(`${configPath} is not a JSON object; unrecognized config shape`);
  }
  let servers = {};
  if (Object.prototype.hasOwnProperty.call(data, serversKey)) {
    if (data[serversKey] === null || typeof data[serversKey] !== "object" || Array.isArray(data[serversKey])) {
      throw new BindRefusal(
        `${configPath} has a '${serversKey}' that is not an object; refusing to guess`,
      );
    }
    servers = data[serversKey];
  }
  return { exists: true, data, text, servers };
}

function detectEol(bytes, file) {
  let crlf = 0;
  let lf = 0;
  for (let index = 0; index < bytes.length; index += 1) {
    if (bytes[index] !== 0x0a) continue;
    if (index > 0 && bytes[index - 1] === 0x0d) crlf += 1;
    else lf += 1;
  }
  if (crlf && lf) {
    throw new BindRefusal(
      `${file} mixes CRLF and LF line endings; refusing to append because the existing style cannot be preserved`,
    );
  }
  return crlf ? "\r\n" : "\n";
}

function tomlBlock(entry, server, eol) {
  const lines = [`[mcp_servers.${server}]`];
  for (const [key, value] of Object.entries(entry)) {
    lines.push(`${key} = ${JSON.stringify(value)}`);
  }
  return `${lines.join(eol)}${eol}`;
}

/** Read the block this command would write, if the header already exists. */
function readTomlBlock(text, server) {
  if (!text) return null;
  const lines = text.split(/\r?\n/);
  const header = `[mcp_servers.${server}]`;
  const start = lines.findIndex((line) => line.trim() === header);
  if (start === -1) return null;
  const body = [];
  for (let index = start + 1; index < lines.length; index += 1) {
    const line = lines[index];
    if (/^\s*\[/.test(line)) break;
    body.push(line);
  }
  const table = {};
  for (const raw of body) {
    const line = raw.trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    const equals = line.indexOf("=");
    if (equals === -1) return { unparseable: true, table: null };
    const key = line.slice(0, equals).trim().replace(/^"|"$/g, "");
    const value = line.slice(equals + 1).trim();
    table[key] = value;
  }
  return { unparseable: false, table };
}

function canonicalTomlTable(entry) {
  const table = {};
  for (const [key, value] of Object.entries(entry)) table[key] = JSON.stringify(value);
  return table;
}

function readTomlConfig(configPath) {
  let stat = null;
  try {
    stat = fs.lstatSync(configPath);
  } catch {
    stat = null;
  }
  if (!stat) return { exists: false, text: null, bytes: null, eol: "\n" };
  if (stat.isSymbolicLink()) {
    throw new BindRefusal(`config is a symlink, refusing to write through it: ${configPath}`);
  }
  if (!stat.isFile()) throw new BindRefusal(`config is not a regular file: ${configPath}`);
  const bytes = fs.readFileSync(configPath);
  return { exists: true, text: bytes.toString("utf8"), bytes, eol: detectEol(bytes, configPath) };
}

function writeAtomic(file, contents) {
  const temp = `${file}.usb-tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(temp, contents, { mode: 0o600 });
  try {
    fs.renameSync(temp, file);
  } catch (error) {
    try {
      fs.rmSync(temp, { force: true });
    } catch {
      // Ignore.
    }
    throw new BindRefusal(`could not write ${file}: ${error.message}`);
  }
}

/**
 * Plan one bind. Pure with respect to the config: it reads, decides, and only
 * `applyMeshBind` writes.
 */
export function planMeshBind(options) {
  checkAgent(options.agent);
  checkServer(options.server);
  const meshAgent = options.meshAgent ?? options.agent;
  checkMeshAgent(meshAgent);
  const root = projectRoot(options.project);
  const spec = AGENTS[options.agent];
  const entry = meshEntry(options.agent, meshAgent);
  const { configPath, missingDirs } = configTarget(root, spec);

  const base = {
    schema: SCHEMA,
    action: "bind",
    agent: options.agent,
    mesh_agent: meshAgent,
    project: root,
    config: spec.config,
    config_path: configPath,
    server: options.server,
    entry,
    grants: { filesystem: "none", network: false, execute: false, remediation: false },
    writes: [],
  };

  if (spec.format === "toml") {
    const config = readTomlConfig(configPath);
    const existingBlock = readTomlBlock(config.text, options.server);
    if (existingBlock !== null) {
      if (existingBlock.unparseable) {
        throw new BindRefusal(
          `'${options.server}' already exists in ${configPath} but the block cannot be read; `
          + "refusing to overwrite it",
        );
      }
      if (!sameEntry(existingBlock.table, canonicalTomlTable(entry))) {
        throw new BindRefusal(
          `'${options.server}' already exists in ${configPath} with a different definition; `
          + "refusing to overwrite a non-mesh-safe entry",
        );
      }
      return { ...base, changed: false, reason: "already-present", current: existingBlock.table };
    }
    return {
      ...base,
      changed: true,
      reason: "new",
      created_config: !config.exists,
      writes: [configPath, ...missingDirs],
      config_before_sha256: null,
      eol: config.eol,
      existing_text: config.text,
    };
  }

  const config = readJsonConfig(configPath, spec.serversKey);
  const current = config.servers[options.server];
  if (current !== undefined) {
    if (!sameEntry(current, entry)) {
      throw new BindRefusal(
        `'${options.server}' already exists in ${configPath} with a different definition; `
        + "refusing to overwrite it",
      );
    }
    return { ...base, changed: false, reason: "already-present", current };
  }
  return {
    ...base,
    changed: true,
    reason: "new",
    created_config: !config.exists,
    writes: [configPath, ...missingDirs],
    config_before_sha256: hash(config.text ?? ""),
    config_data: config.data,
    config_servers: config.servers,
  };
}

function hash(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

/** Apply a plan. Refuses if the config changed between planning and writing. */
export function applyMeshBind(options, plan) {
  if (!plan.changed) return plan;
  const spec = AGENTS[options.agent];
  const { configPath, missingDirs } = configTarget(plan.project, spec);
  for (const dir of missingDirs) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  if (spec.format === "toml") {
    const config = readTomlConfig(configPath);
    if (config.text !== plan.existing_text) {
      throw new BindRefusal(`${spec.config} changed between planning and writing; refusing to merge`);
    }
    const eol = plan.eol ?? "\n";
    let text = config.exists ? config.text : "";
    if (text && !text.endsWith("\n")) text += eol;
    if (text && !text.endsWith(eol + eol)) text += eol;
    writeAtomic(configPath, Buffer.from(`${text}${tomlBlock(plan.entry, options.server, eol)}`, "utf8"));
    return { ...plan, applied: true };
  }

  const config = readJsonConfig(configPath, spec.serversKey);
  if (hash(config.text ?? "") !== plan.config_before_sha256) {
    throw new BindRefusal(`${spec.config} changed between planning and writing; refusing to merge`);
  }
  const data = { ...config.data };
  data[spec.serversKey] = { ...config.servers, [options.server]: plan.entry };
  writeAtomic(configPath, `${JSON.stringify(data, null, 2)}\n`);
  return { ...plan, applied: true };
}

export function bindResult(plan, dryRun) {
  return {
    schema: SCHEMA,
    action: "bind",
    agent: plan.agent,
    mesh_agent: plan.mesh_agent,
    project: plan.project,
    config: plan.config,
    config_path: plan.config_path,
    server: plan.server,
    entry: plan.entry,
    grants: plan.grants,
    changed: plan.changed,
    applied: dryRun ? false : Boolean(plan.applied),
    dry_run: Boolean(dryRun),
    reason: plan.reason,
    created_config: Boolean(plan.created_config),
    writes: plan.changed ? plan.writes ?? [] : [],
  };
}

export function runMeshBind(options) {
  const plan = planMeshBind(options);
  if (options.dryRun) return bindResult(plan, true);
  return bindResult(applyMeshBind(options, plan), false);
}
