/**
 * Resource identity (phase 3, protocol.md §4.3).
 *
 * A resource is addressed by its canonical id `"<kind>:<value>"`, lowercase
 * kind, for the ten frozen resource types:
 *
 *   file:src/auth.ts            directory:src
 *   port:3000                   process:pid:4242
 *   database:app/public         git-branch:feat/mesh
 *   worktree:wt/phase-3         test-environment:node-20
 *   build-environment:ci-linux  custom:design-doc
 *
 * The parser is fail-closed. FILE, DIRECTORY and WORKTREE values are
 * workspace-relative paths and reuse the workspace confinement rules (no
 * absolute path, no `..`, no NUL); the other kinds use a strict charset so a
 * resource id can never smuggle a path or a control sequence. The physical
 * binding of a FILE/DIRECTORY resource is checked against the requesting
 * agent's own workspace by the resource manager.
 */
import path from "node:path";
import { MeshError } from "../protocol/errors.js";
import type { ResourceType } from "../protocol/enums.js";
import { normalizeRelativePath, WorkspaceConfinementError } from "../workspace/confinement.js";

/** wire resource type → canonical id prefix. */
export const RESOURCE_KIND_BY_TYPE: Record<ResourceType, string> = {
  FILE: "file",
  DIRECTORY: "directory",
  PORT: "port",
  PROCESS: "process",
  DATABASE: "database",
  GIT_BRANCH: "git-branch",
  WORKTREE: "worktree",
  TEST_ENVIRONMENT: "test-environment",
  BUILD_ENVIRONMENT: "build-environment",
  CUSTOM_RESOURCE: "custom",
};

export const RESOURCE_TYPE_BY_KIND: Record<string, ResourceType> = Object.fromEntries(
  Object.entries(RESOURCE_KIND_BY_TYPE).map(([type, kind]) => [kind, type as ResourceType]),
);

export function isResourceType(value: unknown): value is ResourceType {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(RESOURCE_KIND_BY_TYPE, value);
}

export function isResourceKind(value: unknown): value is string {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(RESOURCE_TYPE_BY_KIND, value);
}

export const RESOURCE_KINDS = Object.values(RESOURCE_KIND_BY_TYPE);

export interface ParsedResource {
  /** Canonical id, e.g. `file:src/auth.ts`. */
  resource_id: string;
  resource_type: ResourceType;
  /** Canonical locator (normalized, forward slashes for paths). */
  locator: string;
  /** Normalized lookup key; equal to `resource_id` in v1 but kept separate for the store. */
  canonical_key: string;
}

const PATH_TYPES: ReadonlySet<ResourceType> = new Set(["FILE", "DIRECTORY", "WORKTREE"]);
const TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const PORT_RE = /^[0-9]{1,5}$/;
const PROCESS_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const DATABASE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?:\/[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$/;
const BRANCH_RE = /^(?![.-])[A-Za-z0-9._/-]{1,200}$/;

function invalid(detail: string): never {
  throw new MeshError("invalid_envelope", detail);
}

/** Normalize one type's locator, refusing anything unsafe or malformed. */
export function normalizeLocator(resourceType: ResourceType, locator: unknown): string {
  if (typeof locator !== "string" || locator.length === 0) invalid("resource_locator_required");
  if (/[\u0000-\u001f\u007f]/.test(locator)) invalid("resource_locator_control_chars");
  if (locator.length > 512) invalid("resource_locator_too_long");

  if (PATH_TYPES.has(resourceType)) {
    let normalized: string;
    try {
      normalized = normalizeRelativePath(locator).split(path.sep).join("/");
    } catch (error) {
      if (error instanceof WorkspaceConfinementError) {
        invalid(
          error.code === "absolute_path_refused"
            ? "resource_path_absolute_refused"
            : error.code === "traversal_refused"
              ? "resource_path_traversal_refused"
              : `resource_path_${error.code}`,
        );
      }
      throw error;
    }
    if (normalized.length === 0) invalid("resource_locator_required");
    return normalized;
  }

  if (resourceType === "PORT") {
    if (!PORT_RE.test(locator)) invalid("resource_port_invalid");
    const port = Number(locator);
    if (!Number.isInteger(port) || port < 1 || port > 65_535) invalid("resource_port_out_of_range");
    return String(port);
  }
  if (resourceType === "PROCESS") {
    if (!PROCESS_RE.test(locator)) invalid("resource_process_invalid");
    return locator;
  }
  if (resourceType === "DATABASE") {
    if (!DATABASE_RE.test(locator) || locator.includes("..")) invalid("resource_database_invalid");
    return locator;
  }
  if (resourceType === "GIT_BRANCH") {
    if (
      !BRANCH_RE.test(locator)
      || locator.includes("..")
      || locator.endsWith("/")
      || locator.endsWith(".")
      || locator.endsWith(".lock")
      || locator === "@"
      || /[~^:?*[\\\s]/.test(locator)
    ) {
      invalid("resource_git_branch_invalid");
    }
    return locator;
  }
  // TEST_ENVIRONMENT, BUILD_ENVIRONMENT, CUSTOM_RESOURCE.
  if (!TOKEN_RE.test(locator) || locator.includes("..") || locator.includes("//")) {
    invalid("resource_locator_invalid");
  }
  if (locator.startsWith("/") || locator.endsWith("/")) invalid("resource_locator_invalid");
  return locator;
}

export function canonicalResourceId(resourceType: ResourceType, locator: unknown): string {
  return `${RESOURCE_KIND_BY_TYPE[resourceType]}:${normalizeLocator(resourceType, locator)}`;
}

export function parseResourceId(input: unknown): ParsedResource {
  if (typeof input !== "string" || input.length === 0) invalid("resource_id_required");
  if (input.length > 600) invalid("resource_id_too_long");
  const colon = input.indexOf(":");
  if (colon <= 0 || colon === input.length - 1) invalid("resource_id_invalid");
  const kind = input.slice(0, colon);
  const rawLocator = input.slice(colon + 1);
  if (!isResourceKind(kind)) invalid(`resource_kind_unknown:${kind}`);
  const resourceType = RESOURCE_TYPE_BY_KIND[kind];
  const locator = normalizeLocator(resourceType, rawLocator);
  return {
    resource_id: `${kind}:${locator}`,
    resource_type: resourceType,
    locator,
    canonical_key: `${kind}:${locator}`,
  };
}

export function parseResourceInput(input: unknown): ParsedResource {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    invalid("resource_request_invalid");
  }
  const body = input as Record<string, unknown>;
  if (typeof body.resource_id === "string") return parseResourceId(body.resource_id);
  if (typeof body.resource_type === "string") {
    if (!isResourceType(body.resource_type)) invalid(`resource_kind_unknown:${body.resource_type}`);
    return parseResourceId(canonicalResourceId(body.resource_type, body.locator));
  }
  invalid("resource_id_required");
}
