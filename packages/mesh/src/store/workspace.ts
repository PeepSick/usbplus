/**
 * Workspace bootstrap and discovery.
 *
 * `usb mesh init` writes `~/.usb-mesh/<workspace-id>/` (0700), a `store.json`,
 * an operator token (`operator.token`, 0600) whose hash is what the store keeps,
 * the append-only log and the identity directory. The operator token never
 * enters `daemon.json` (that file carries only its hash) and never reaches a
 * browser (D5).
 */
import fs from "node:fs";
import path from "node:path";
import { ID_PATTERNS, newWorkspaceId, nowIso } from "../protocol/ids.js";
import {
  generateIdentity,
  identityFromFile,
  identityToFile,
  type AgentIdentity,
  type AgentIdentityFile,
} from "../identity/keys.js";
import { generateOperatorToken, hashToken } from "../identity/session.js";
import {
  defaultStateRoot,
  ensureDir0700,
  readJsonFile,
  sha256Tag,
  writeFile0600,
} from "./fsutil.js";
import type { StoreFile } from "./filestore.js";

export interface InitWorkspaceOptions {
  stateRoot?: string;
  workspaceId?: string;
  name?: string;
  /** Override the generated operator token (tests, provisioning). */
  operatorToken?: string;
  /** Write `~/.usb-mesh/identity/agent.json` when absent (CLI init does this). */
  createIdentity?: boolean;
}

export interface WorkspaceInitResult {
  workspace_id: string;
  state_dir: string;
  state_root: string;
  operator_token: string;
  created: boolean;
  store: StoreFile;
  identity?: {
    agent_id: string;
    fingerprint: string;
    key_id: string;
    file: string;
  };
}

export const CURRENT_WORKSPACE_FILE = "current";

export function initWorkspace(options: InitWorkspaceOptions = {}): WorkspaceInitResult {
  const stateRoot = path.resolve(options.stateRoot ?? defaultStateRoot());
  ensureDir0700(stateRoot);

  const workspaceId = options.workspaceId ?? newWorkspaceId();
  if (!ID_PATTERNS.ws_.test(workspaceId)) {
    throw new Error(`invalid workspace id ${workspaceId}; expected ws_ + 26 Crockford chars`);
  }
  const stateDir = path.join(stateRoot, workspaceId);
  ensureDir0700(stateDir);
  ensureDir0700(path.join(stateDir, "indexes"));

  const storePath = path.join(stateDir, "store.json");
  const tokenPath = path.join(stateDir, "operator.token");
  let store = readJsonFile<StoreFile>(storePath);
  let operatorToken: string;
  let created = false;

  if (store) {
    if (store.workspace_id !== workspaceId) {
      throw new Error(`store.json in ${stateDir} names ${store.workspace_id}, not ${workspaceId}`);
    }
    const existingToken = readTokenFile(tokenPath);
    if (options.operatorToken !== undefined) {
      operatorToken = options.operatorToken;
      if (hashToken(operatorToken) !== store.operator_token_hash) {
        throw new Error("supplied operator token does not match the stored hash");
      }
    } else if (existingToken !== null) {
      operatorToken = existingToken;
    } else {
      throw new Error(`workspace ${workspaceId} exists but operator.token is missing; cannot recover the operator secret`);
    }
  } else {
    operatorToken = options.operatorToken ?? generateOperatorToken();
    created = true;
    const createdAt = nowIso();
    store = {
      store_schema_version: 1,
      workspace_id: workspaceId,
      name: options.name ?? workspaceId,
      created_at: createdAt,
      operator_token_hash: hashToken(operatorToken),
    };
    writeFile0600(storePath, `${JSON.stringify(store, null, 2)}\n`);
    writeFile0600(tokenPath, `${operatorToken}\n`);
    if (!fs.existsSync(path.join(stateDir, "events.jsonl"))) {
      writeFile0600(path.join(stateDir, "events.jsonl"), "");
    }
  }

  const currentPath = path.join(stateRoot, CURRENT_WORKSPACE_FILE);
  writeFile0600(currentPath, `${workspaceId}\n`);

  let identity: WorkspaceInitResult["identity"];
  if (options.createIdentity === true) {
    identity = ensureIdentity(stateRoot);
  }

  return {
    workspace_id: workspaceId,
    state_dir: stateDir,
    state_root: stateRoot,
    operator_token: operatorToken,
    created,
    store,
    identity,
  };
}

export function identityPath(stateRoot: string): string {
  return path.join(stateRoot, "identity", "agent.json");
}

/** Load the CLI's local agent identity, creating it on first init. */
export function ensureIdentity(stateRoot: string): NonNullable<WorkspaceInitResult["identity"]> {
  const dir = path.join(stateRoot, "identity");
  ensureDir0700(dir);
  const file = identityPath(stateRoot);
  let identity: AgentIdentity;
  const existing = readJsonFile<AgentIdentityFile>(file);
  if (existing) {
    identity = identityFromFile(existing);
  } else {
    identity = generateIdentity();
    writeFile0600(file, `${JSON.stringify(identityToFile(identity), null, 2)}\n`);
  }
  return {
    agent_id: identity.agent_id,
    fingerprint: identity.fingerprint,
    key_id: identity.key_id,
    file,
  };
}

export function loadIdentity(stateRoot: string): AgentIdentity | null {
  const existing = readJsonFile<AgentIdentityFile>(identityPath(stateRoot));
  return existing ? identityFromFile(existing) : null;
}

export function readOperatorToken(stateDir: string): string | null {
  const file = path.join(stateDir, "operator.token");
  assertOwnerOnly(file);
  return readTokenFile(file);
}

/**
 * Refuse to read a secret other local users can read. POSIX modes are the only
 * check available without platform ACL APIs; Windows relies on the default
 * per-user ACL and is documented as a residual risk.
 */
function assertOwnerOnly(file: string): void {
  if (process.platform === "win32") return;
  let stat: fs.Stats;
  try {
    stat = fs.statSync(file);
  } catch {
    return;
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error(
      `${file} must be owner-only (0600), found ${(stat.mode & 0o777).toString(8)}; refusing to read the operator token`,
    );
  }
}

function readTokenFile(file: string): string | null {
  try {
    const value = fs.readFileSync(file, "utf8").trim();
    return value.length > 0 ? value : null;
  } catch {
    return null;
  }
}

/**
 * Resolve the workspace state directory from an explicit id, the `current`
 * pointer, or the single workspace present under the state root.
 */
export function resolveStateDir(options: { stateRoot?: string; workspaceId?: string } = {}): string {
  const stateRoot = path.resolve(options.stateRoot ?? defaultStateRoot());
  if (options.workspaceId !== undefined) {
    if (!ID_PATTERNS.ws_.test(options.workspaceId)) {
      throw new Error(`invalid workspace id ${options.workspaceId}`);
    }
    return path.join(stateRoot, options.workspaceId);
  }
  const current = readTokenFile(path.join(stateRoot, CURRENT_WORKSPACE_FILE));
  if (current !== null) {
    if (!ID_PATTERNS.ws_.test(current)) throw new Error(`invalid workspace pointer in ${stateRoot}/current`);
    return path.join(stateRoot, current);
  }
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(stateRoot, { withFileTypes: true });
  } catch {
    throw new Error(`no USB mesh state at ${stateRoot}; run "usb mesh init" first`);
  }
  const workspaces = entries
    .filter((entry) => entry.isDirectory() && ID_PATTERNS.ws_.test(entry.name))
    .filter((entry) => fs.existsSync(path.join(stateRoot, entry.name, "store.json")))
    .map((entry) => path.join(stateRoot, entry.name));
  if (workspaces.length === 1) return workspaces[0];
  if (workspaces.length === 0) {
    throw new Error(`no USB mesh workspace under ${stateRoot}; run "usb mesh init" first`);
  }
  throw new Error(`multiple USB mesh workspaces under ${stateRoot}; pass --workspace <ws_...>`);
}

export function storeDigest(file: string): string {
  try {
    return sha256Tag(fs.readFileSync(file));
  } catch {
    return `sha256:${"0".repeat(64)}`;
  }
}
