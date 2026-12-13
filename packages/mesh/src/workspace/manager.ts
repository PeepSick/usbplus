/**
 * Per-agent workspace roots and the workspace-wide shared directory (phase 3).
 *
 * Layout (schema.md §6, phase-3 appendix):
 *
 *   ~/.usb-mesh/<ws>/
 *     agents/<agent-dir>/       0700  private to that agent
 *       incoming/<msg_id>/...          transfer inbox
 *     shared/                   0700  readable by every agent in the workspace
 *
 * The manager never accepts an agent id from an untrusted path: callers pass the
 * *session's* agent id, and all path resolution stays inside that agent's root
 * (or the shared root for shared reads). There is no API that reads another
 * agent's root — a cross-workspace path throws `cross_workspace_read_refused`.
 */
import fs from "node:fs";
import path from "node:path";
import {
  agentDirName,
  isWithin,
  normalizeRelativePath,
  readFileWithin,
  resolveWithin,
  WorkspaceConfinementError,
  writeFileWithin,
  type WorkspaceFileWrite,
} from "./confinement.js";
import { ensureDir0700 } from "../store/fsutil.js";

export interface AgentWorkspaceInfo {
  agent_id: string;
  /** Absolute path of the agent's private workspace root. */
  path: string;
  /** Absolute path of the workspace-wide shared directory. */
  shared_path: string;
  /** Whether this call created the directory. */
  created: boolean;
}

export interface WorkspaceEntry {
  name: string;
  relative_path: string;
  kind: "file" | "directory";
  size: number;
}

function listTree(root: string, prefix = ""): WorkspaceEntry[] {
  const out: WorkspaceEntry[] = [];
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(path.join(root, prefix), { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    const relative = prefix.length === 0 ? entry.name : `${prefix}/${entry.name}`;
    const absolute = path.join(root, ...relative.split("/"));
    if (entry.isSymbolicLink()) continue; // never list a path we would refuse to read
    if (entry.isDirectory()) {
      out.push({ name: entry.name, relative_path: relative, kind: "directory", size: 0 });
      out.push(...listTree(root, relative));
    } else if (entry.isFile()) {
      let size = 0;
      try {
        size = fs.statSync(absolute).size;
      } catch {
        size = 0;
      }
      out.push({ name: entry.name, relative_path: relative, kind: "file", size });
    }
  }
  return out;
}

export class WorkspaceManager {
  readonly stateDir: string;

  constructor(stateDir: string) {
    this.stateDir = path.resolve(stateDir);
  }

  get agentsRoot(): string {
    return path.join(this.stateDir, "agents");
  }

  get sharedRoot(): string {
    return path.join(this.stateDir, "shared");
  }

  agentRoot(agentId: string): string {
    return path.join(this.agentsRoot, agentDirName(agentId));
  }

  /** Create (0700) the agent's private workspace if it does not exist. */
  ensureAgentWorkspace(agentId: string): AgentWorkspaceInfo {
    const root = this.agentRoot(agentId);
    const existed = fs.existsSync(root);
    ensureDir0700(root);
    ensureDir0700(path.join(root, "incoming"));
    ensureDir0700(this.sharedRoot);
    return {
      agent_id: agentId,
      path: root,
      shared_path: this.sharedRoot,
      created: !existed,
    };
  }

  ensureSharedWorkspace(): string {
    ensureDir0700(this.sharedRoot);
    return this.sharedRoot;
  }

  /** Resolve a path inside one agent's private root (the only write scope). */
  resolveAgentPath(
    agentId: string,
    relative: unknown,
    options: { mustExist?: boolean; expect?: "file" | "directory" } = {},
  ): string {
    const target = resolveWithin(this.agentRoot(agentId), relative, options);
    this.assertAgentScope(agentId, target);
    return target;
  }

  readAgentFile(
    agentId: string,
    relative: unknown,
    options: { maxBytes?: number } = {},
  ): { buffer: Buffer; absolute_path: string; relative_path: string; sha256: string } {
    const result = readFileWithin(this.agentRoot(agentId), relative, options);
    this.assertAgentScope(agentId, result.absolute_path);
    return result;
  }

  writeAgentFile(
    agentId: string,
    relative: unknown,
    data: string | Buffer,
    options: { maxBytes?: number } = {},
  ): WorkspaceFileWrite {
    const write = writeFileWithin(this.agentRoot(agentId), relative, data, options);
    this.assertAgentScope(agentId, write.absolute_path);
    return write;
  }

  listAgentWorkspace(agentId: string): WorkspaceEntry[] {
    return listTree(this.agentRoot(agentId));
  }

  /** Resolve a path inside the workspace-wide shared directory (still confined). */
  resolveSharedPath(
    relative: unknown,
    options: { mustExist?: boolean; expect?: "file" | "directory" } = {},
  ): string {
    return resolveWithin(this.sharedRoot, relative, options);
  }

  readSharedFile(
    relative: unknown,
    options: { maxBytes?: number } = {},
  ): { buffer: Buffer; absolute_path: string; relative_path: string; sha256: string } {
    return readFileWithin(this.sharedRoot, relative, options);
  }

  writeSharedFile(
    relative: unknown,
    data: string | Buffer,
    options: { maxBytes?: number } = {},
  ): WorkspaceFileWrite {
    return writeFileWithin(this.sharedRoot, relative, data, options);
  }

  listSharedWorkspace(): WorkspaceEntry[] {
    return listTree(this.sharedRoot);
  }

  /**
   * The agent may only touch its own root or the shared root. Resolved paths
   * cannot reach another agent's root because `..` and symlinks are refused, but
   * the explicit scope check is what makes "no cross-workspace read" a runtime
   * invariant instead of an inference from the resolver's rules.
   */
  assertAgentScope(agentId: string, absolutePath: string): void {
    const own = this.agentRoot(agentId);
    const shared = this.sharedRoot;
    if (isWithin(own, absolutePath) || isWithin(shared, absolutePath)) return;
    throw new WorkspaceConfinementError(
      "cross_workspace_read_refused",
      `${absolutePath} is outside the workspace of ${agentId}`,
    );
  }

  /** Normalize a relative path (exported shape for callers that only validate). */
  normalize(relative: unknown): string {
    return normalizeRelativePath(relative);
  }
}
