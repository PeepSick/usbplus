/**
 * USB Plus plugin artifact: an installable capability with an explicit,
 * reviewable security contract.
 *
 * A plugin does **not** ship a scanning engine. It names capabilities that the
 * installed USB Plus already provides (`repo-scan`) and the MCP tools behind
 * them, and it declares the permissions it may use. Anything beyond the
 * baseline is rejected at validation time rather than negotiated later:
 *
 *   - filesystem: read-only (never write)
 *   - network: false
 *   - execute: false (no repository code is run)
 *   - remediation: false (findings never authorize a fix; GUARDIAN owns that)
 *
 * The validator is the gate: a manifest that asks for more, or that tries to
 * smuggle in an engine, is an error, not a warning.
 */
import fs from "node:fs";

export type PluginPermissions = {
  filesystem: "read-only";
  network: false;
  execute: false;
  remediation: false;
};

export type PluginManifest = {
  schema: "usb-plugin/v1";
  name: string;
  version: string;
  kind: "plugin";
  description?: string;
  capabilities: string[];
  permissions: PluginPermissions;
  entrypoints: { command: string; mcpTools: string[] };
};

export const BASELINE_PERMISSIONS: PluginPermissions = {
  filesystem: "read-only",
  network: false,
  execute: false,
  remediation: false,
};

/** Capabilities the installed product actually provides today. */
export const KNOWN_CAPABILITIES = new Set(["repo-scan"]);

export const KNOWN_MCP_TOOLS = new Set([
  "usb_repo_scan",
  "usb_repo_scan_profiles",
  "usb_repo_scan_findings",
  "usb_repo_scan_report",
]);

const FORBIDDEN_KEYS = ["engine", "scanner", "scannerEngine", "binary"];

export class PluginManifestError extends Error {}

function fail(message: string): never {
  throw new PluginManifestError(message);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

export function validatePluginManifest(raw: unknown): PluginManifest {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    fail("plugin manifest must be a JSON object");
  }
  const manifest = raw as Record<string, unknown>;
  for (const key of FORBIDDEN_KEYS) {
    if (key in manifest) {
      fail(`plugin may not carry '${key}': the scanner engine is shared, not shipped`);
    }
  }
  if (manifest.schema !== "usb-plugin/v1") fail("unsupported plugin schema");
  if (manifest.kind !== "plugin") fail("kind must be 'plugin'");
  if (typeof manifest.name !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(manifest.name)) {
    fail("name must be lower-case alphanumeric with dashes");
  }
  if (typeof manifest.version !== "string" || !/^\d+\.\d+\.\d+/.test(manifest.version)) {
    fail("version must be semver-like");
  }
  if (!isStringArray(manifest.capabilities) || manifest.capabilities.length === 0) {
    fail("capabilities must be a non-empty array of strings");
  }
  for (const capability of manifest.capabilities) {
    if (!KNOWN_CAPABILITIES.has(capability)) {
      fail(`unknown capability '${capability}': a plugin may only bind to installed capabilities`);
    }
  }
  const permissions = manifest.permissions as Record<string, unknown> | undefined;
  if (!permissions || typeof permissions !== "object") fail("permissions are required");
  if (permissions.filesystem !== "read-only") {
    fail("filesystem permission must be 'read-only'");
  }
  for (const key of ["network", "execute", "remediation"] as const) {
    if (permissions[key] !== false) {
      fail(`${key} permission must be false (plugin findings never authorize action)`);
    }
  }
  const entrypoints = manifest.entrypoints as Record<string, unknown> | undefined;
  if (!entrypoints || typeof entrypoints !== "object") fail("entrypoints are required");
  const command = entrypoints.command;
  if (typeof command !== "string" || !/^usb [a-z][a-z0-9- ]*$/.test(command)) {
    fail("entrypoints.command must be a usb subcommand without shell metacharacters");
  }
  if (command.includes("..") || command.startsWith("/")) {
    fail("entrypoints.command may not contain traversal or absolute paths");
  }
  if (!isStringArray(entrypoints.mcpTools) || entrypoints.mcpTools.length === 0) {
    fail("entrypoints.mcpTools must be a non-empty array of strings");
  }
  for (const tool of entrypoints.mcpTools) {
    if (!KNOWN_MCP_TOOLS.has(tool)) {
      fail(`unknown MCP tool '${tool}'`);
    }
  }
  return {
    schema: "usb-plugin/v1",
    name: manifest.name,
    version: manifest.version,
    kind: "plugin",
    description: typeof manifest.description === "string" ? manifest.description : undefined,
    capabilities: manifest.capabilities,
    permissions: { ...BASELINE_PERMISSIONS },
    entrypoints: { command, mcpTools: entrypoints.mcpTools },
  };
}

export function loadPluginManifest(path: string): PluginManifest {
  let text: string;
  try {
    text = fs.readFileSync(path, "utf8");
  } catch (error) {
    fail(`plugin manifest could not be read: ${(error as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    fail(`plugin manifest is not JSON: ${(error as Error).message}`);
  }
  return validatePluginManifest(parsed);
}

/** Human-readable authorization summary; never a remediation grant. */
export function describeAuthorization(manifest: PluginManifest): string {
  return [
    `plugin ${manifest.name}@${manifest.version}`,
    `capabilities: ${manifest.capabilities.join(", ")}`,
    "permissions: filesystem=read-only, network=false, execute=false, remediation=false",
    `command: ${manifest.entrypoints.command}`,
    `mcp tools: ${manifest.entrypoints.mcpTools.join(", ")}`,
  ].join("\n");
}
