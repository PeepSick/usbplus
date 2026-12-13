/**
 * Workspace path confinement (phase 3).
 *
 * Every agent gets a private workspace root under
 * `~/.usb-mesh/<workspace-id>/agents/<agent-dir>/` plus one workspace-wide
 * `shared/` directory. This module is the *only* place that turns a caller's
 * relative path into an absolute path, and it refuses:
 *
 *   - absolute paths (`/etc/passwd`, `C:\Windows`, UNC),
 *   - traversal (`..` anywhere, including Windows separators),
 *   - NUL bytes and over-long input,
 *   - a path whose resolved target is outside the root,
 *   - a path that walks through a symlink (so a symlink cannot redirect a read
 *     or a write outside the workspace even when it resolves inside).
 *
 * Fail-closed: the resolver refuses, it never "fixes" a suspicious path.
 */
import fs from "node:fs";
import path from "node:path";
import { ensureDir0700, sha256Hex } from "../store/fsutil.js";

export const MAX_WORKSPACE_PATH_CHARS = 1024;

export type ConfinementCode =
  | "path_required"
  | "path_too_long"
  | "absolute_path_refused"
  | "traversal_refused"
  | "nul_byte_refused"
  | "path_not_found"
  | "not_a_file"
  | "not_a_directory"
  | "symlink_refused"
  | "escape_refused"
  | "cross_workspace_read_refused"
  | "file_too_large"
  | "agent_id_invalid";

export class WorkspaceConfinementError extends Error {
  readonly code: ConfinementCode;

  constructor(code: ConfinementCode, message?: string) {
    super(message ?? code);
    this.name = "WorkspaceConfinementError";
    this.code = code;
  }
}

const AGENT_ID_RE = /^usb-mesh:(?:daemon|operator|[A-Z2-7]{52})$/;

/**
 * Filesystem-safe directory name for an agent id. The wire id contains `:` (and
 * Windows has no `:` in file names), so the colon is replaced with `_`; the
 * mapping is deterministic and collision-free for valid agent ids because every
 * other character of an id is already filesystem-safe.
 */
export function agentDirName(agentId: string): string {
  if (typeof agentId !== "string" || !AGENT_ID_RE.test(agentId)) {
    throw new WorkspaceConfinementError("agent_id_invalid", `invalid agent id ${String(agentId)}`);
  }
  return agentId.replace(/[^A-Za-z0-9._-]/g, "_");
}

/** Normalize a caller-supplied relative path or throw a confinement error. */
export function normalizeRelativePath(input: unknown): string {
  if (typeof input !== "string" || input.length === 0) {
    throw new WorkspaceConfinementError("path_required");
  }
  if (input.length > MAX_WORKSPACE_PATH_CHARS) {
    throw new WorkspaceConfinementError("path_too_long");
  }
  if (input.includes("\0")) throw new WorkspaceConfinementError("nul_byte_refused");
  if (
    path.isAbsolute(input)
    || input.startsWith("/")
    || input.startsWith("\\")
    || /^[A-Za-z]:/.test(input)
    || /^[A-Za-z]:[\\/]/.test(input)
  ) {
    throw new WorkspaceConfinementError("absolute_path_refused");
  }
  const segments: string[] = [];
  for (const segment of input.split(/[\\/]+/)) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") throw new WorkspaceConfinementError("traversal_refused");
    segments.push(segment);
  }
  if (segments.length === 0) throw new WorkspaceConfinementError("path_required");
  return segments.join(path.sep);
}

/** True when `target` is `root` itself or lives below it. */
export function isWithin(root: string, target: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(target));
  if (relative === "") return true;
  if (path.isAbsolute(relative)) return false;
  return relative !== ".." && !relative.startsWith(`..${path.sep}`);
}

/**
 * Refuse a path that traverses a symlink. Every existing component is checked
 * with `lstat`; components that do not exist yet are allowed (a write may create
 * them) because they cannot be symlinks before they exist.
 */
export function assertNoSymlinkComponents(root: string, target: string): void {
  const rootAbs = path.resolve(root);
  const relative = path.relative(rootAbs, path.resolve(target));
  if (relative === "") return;
  let current = rootAbs;
  for (const part of relative.split(path.sep)) {
    current = path.join(current, part);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch {
      return;
    }
    if (stat.isSymbolicLink()) {
      throw new WorkspaceConfinementError(
        "symlink_refused",
        `path component ${current} is a symlink; workspace paths must not traverse symlinks`,
      );
    }
  }
}

/** Resolve `relative` inside `root` and enforce every confinement rule. */
export function resolveWithin(
  root: string,
  relative: unknown,
  options: { mustExist?: boolean; expect?: "file" | "directory" } = {},
): string {
  const rootAbs = path.resolve(root);
  const normalized = normalizeRelativePath(relative);
  const target = path.resolve(rootAbs, normalized);
  if (!isWithin(rootAbs, target)) {
    throw new WorkspaceConfinementError("escape_refused", `${String(relative)} escapes ${rootAbs}`);
  }
  assertNoSymlinkComponents(rootAbs, target);
  if (options.mustExist === true) {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(target);
    } catch {
      throw new WorkspaceConfinementError("path_not_found", `${String(relative)} does not exist`);
    }
    if (stat.isSymbolicLink()) throw new WorkspaceConfinementError("symlink_refused");
    if (options.expect === "file" && !stat.isFile()) {
      throw new WorkspaceConfinementError("not_a_file", `${String(relative)} is not a file`);
    }
    if (options.expect === "directory" && !stat.isDirectory()) {
      throw new WorkspaceConfinementError("not_a_directory", `${String(relative)} is not a directory`);
    }
  }
  return target;
}

export interface WorkspaceFileWrite {
  absolute_path: string;
  relative_path: string;
  bytes: number;
  sha256: string;
}

/** Atomically write one file inside a workspace root (temp file + rename). */
export function writeFileWithin(
  root: string,
  relative: unknown,
  data: string | Buffer,
  options: { maxBytes?: number } = {},
): WorkspaceFileWrite {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  if (options.maxBytes !== undefined && body.length > options.maxBytes) {
    throw new WorkspaceConfinementError("file_too_large", `file is ${body.length} bytes, limit ${options.maxBytes}`);
  }
  const target = resolveWithin(root, relative);
  ensureDir0700(path.dirname(target));
  // Re-check after creating parents: a parent created a moment ago could not be
  // a symlink, but an existing one could have been replaced concurrently.
  assertNoSymlinkComponents(root, target);
  const tmp = `${target}.tmp-${process.pid}-${Date.now().toString(36)}`;
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmp, "w", 0o600);
    fs.writeFileSync(fd, body);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmp, target);
  } catch (error) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore a close failure on the error path.
      }
    }
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // Best effort cleanup; the temp file is inside the workspace.
    }
    throw error;
  }
  try {
    fs.chmodSync(target, 0o600);
  } catch {
    // Windows: the per-user ACL carries the intent.
  }
  return {
    absolute_path: target,
    relative_path: path.relative(path.resolve(root), target).split(path.sep).join("/"),
    bytes: body.length,
    sha256: sha256Hex(body),
  };
}

/** Read one file inside a workspace root with an optional size ceiling. */
export function readFileWithin(
  root: string,
  relative: unknown,
  options: { maxBytes?: number } = {},
): { buffer: Buffer; absolute_path: string; relative_path: string; sha256: string } {
  const target = resolveWithin(root, relative, { mustExist: true, expect: "file" });
  const stat = fs.statSync(target);
  if (options.maxBytes !== undefined && stat.size > options.maxBytes) {
    throw new WorkspaceConfinementError(
      "file_too_large",
      `file is ${stat.size} bytes, limit ${options.maxBytes}`,
    );
  }
  const buffer = fs.readFileSync(target);
  if (options.maxBytes !== undefined && buffer.length > options.maxBytes) {
    throw new WorkspaceConfinementError("file_too_large");
  }
  return {
    buffer,
    absolute_path: target,
    relative_path: path.relative(path.resolve(root), target).split(path.sep).join("/"),
    sha256: sha256Hex(buffer),
  };
}
