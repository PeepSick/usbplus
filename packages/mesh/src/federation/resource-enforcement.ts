/**
 * Phase 7.4.2 — resource enforcement contract and reference adapter.
 *
 * A coordination grant is `advisory` unless an operator-registered adapter
 * binds a canonical resource to a real mutation path. The reference adapter
 * here is a fenced key/value store for `custom:` resources: its identity is
 * derived from the canonical resource id, its fence high-water is persisted
 * before mutation, and a per-resource lock serializes the fence check and the
 * actual write. It is intentionally NOT a general filesystem adapter.
 *
 * Filesystem resources (files/directories) are assessed separately and remain
 * advisory: symlink/hardlink/case/8.3/mount aliases cannot all be resolved to a
 * trustworthy cross-platform canonical identity, so they must not be labelled
 * enforced. This module never claims to protect arbitrary filesystem writes or
 * process operations.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  FederationError,
  FEDERATION_COORDINATION_GRANT_SCHEMA,
  type CoordinationEnforcementRequest,
  type NodeKeyRotation,
} from "./protocol.js";
import {
  createCoordinationEnforcementRegistry,
  fencingTokenSigningPayload,
  type CoordinationLockRecord,
} from "./coordination.js";
import { nodeIdFromPublicKeyB64, verifyNodePayload } from "./identity.js";
import { verifyNodeKeyRotationChain } from "./key-rotation.js";
import { parseResourceId } from "../resources/resource-id.js";
import { sha256Hex } from "../store/fsutil.js";

export const RESOURCE_ENFORCEMENT_CONTRACT_VERSION = "usb-mesh-resource-adapter/v1";
export const REFERENCE_KV_FENCE_ADAPTER_ID = "usb-mesh-kv-fence/v1";

export interface ResourceEnforcementClassification {
  adapter_id: string;
  contract_version: string;
  canonical_resource_id: string | null;
  canonical_identity: string | null;
  enforcement: "enforced" | "advisory" | "unsupported";
  reasons: string[];
}

export interface ResourceMutationOperation {
  kind: "write";
  value: unknown;
}

export interface ResourceMutationResult {
  ok: true;
  adapter_id: string;
  resource_id: string;
  mutation_id: string;
  fence: number;
  bytes: number;
}

export interface FencedKvAdapterOptions {
  dataDir: string;
  workspaceId: string;
  authorityNodeId: string;
  authorityPublicKey: string;
  authorityGenesisPublicKey?: string;
  authorityKeyGeneration?: number;
  authorityRotationChain?: NodeKeyRotation[];
  adapterId?: string;
  lockTimeoutMs?: number;
  now?: () => number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function atomicWriteJsonSync(file: string, value: unknown): void {
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(8).toString("hex")}`;
  const bytes = Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8");
  const fd = fs.openSync(tmp, "wx", 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  try {
    const dirFd = fs.openSync(path.dirname(file), "r");
    try {
      fs.fsyncSync(dirFd);
    } finally {
      fs.closeSync(dirFd);
    }
  } catch {
    // Directory fsync is not supported on every platform (notably Windows).
  }
}

async function readJsonFileIfExists(file: string): Promise<unknown | null> {
  try {
    return JSON.parse(await fs.promises.readFile(file, "utf8")) as unknown;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    throw error;
  }
}

/**
 * Reference adapter for `custom:` logical resources. The resource identity is
 * the canonical id hashed into a private adapter directory; there is no path
 * alias in this namespace. The adapter enforces a signed authority fence token
 * at mutation time and serializes fence-check + mutation with an exclusive
 * lock file.
 */
export class FencedKvAdapter {
  readonly adapterId: string;
  readonly contractVersion = RESOURCE_ENFORCEMENT_CONTRACT_VERSION;
  readonly workspaceId: string;
  readonly authorityNodeId: string;
  readonly authorityPublicKey: string;
  readonly dataDir: string;
  private readonly lockTimeoutMs: number;
  private readonly now: () => number;

  constructor(options: FencedKvAdapterOptions) {
    this.adapterId = options.adapterId ?? REFERENCE_KV_FENCE_ADAPTER_ID;
    this.workspaceId = options.workspaceId;
    this.authorityNodeId = options.authorityNodeId;
    this.authorityPublicKey = options.authorityPublicKey;
    this.lockTimeoutMs = Math.max(50, options.lockTimeoutMs ?? 2_000);
    this.now = options.now ?? Date.now;
    const hasRotation = options.authorityRotationChain !== undefined
      || options.authorityGenesisPublicKey !== undefined
      || options.authorityKeyGeneration !== undefined;
    if (hasRotation) {
      const generation = options.authorityKeyGeneration;
      const chain = options.authorityRotationChain;
      if (typeof options.authorityGenesisPublicKey !== "string"
        || !Number.isSafeInteger(generation) || (generation as number) < 0
        || !Array.isArray(chain) || chain.length !== generation) {
        throw new FederationError("federation_fence_unenforceable", "adapter authority rotation fields are missing or inconsistent");
      }
      const verified = verifyNodeKeyRotationChain(chain, {
        genesisPublicKey: options.authorityGenesisPublicKey,
        expectedNodeId: options.authorityNodeId,
        expectedWorkspaceId: options.workspaceId,
      });
      if (!verified.ok || verified.current_public_key !== options.authorityPublicKey
        || verified.generation !== generation) {
        throw new FederationError("federation_fence_unenforceable", "adapter authority rotation chain does not verify");
      }
    } else {
      const derived = nodeIdFromPublicKeyB64(options.authorityPublicKey);
      if (derived.node_id !== options.authorityNodeId) {
        throw new FederationError("federation_fence_unenforceable", "adapter authority key does not derive to authorityNodeId");
      }
    }
    fs.mkdirSync(options.dataDir, { recursive: true, mode: 0o700 });
    this.dataDir = fs.realpathSync(options.dataDir);
  }

  classify(resourceId: string): ResourceEnforcementClassification {
    const base = {
      adapter_id: this.adapterId,
      contract_version: this.contractVersion,
    };
    let parsed;
    try {
      parsed = parseResourceId(resourceId);
    } catch {
      return {
        ...base,
        canonical_resource_id: null,
        canonical_identity: null,
        enforcement: "unsupported",
        reasons: ["invalid_resource_identity"],
      };
    }
    if (parsed.resource_type !== "CUSTOM_RESOURCE") {
      return {
        ...base,
        canonical_resource_id: parsed.resource_id,
        canonical_identity: null,
        enforcement: "unsupported",
        reasons: [
          `unsupported_resource_type:${parsed.resource_type}`,
          "reference_kv_adapter_only_supports_custom_resources",
        ],
      };
    }
    const identity = `kv:${sha256Hex(parsed.resource_id)}`;
    return {
      ...base,
      canonical_resource_id: parsed.resource_id,
      canonical_identity: identity,
      enforcement: "enforced",
      reasons: ["logical_kv_identity", "signed_authority_fence_required"],
    };
  }

  createEnforcementRequest(resourceId: string): CoordinationEnforcementRequest | null {
    const classification = this.classify(resourceId);
    if (classification.enforcement !== "enforced" || !classification.canonical_identity) return null;
    return {
      mode: "enforced",
      adapter_id: this.adapterId,
      contract_version: this.contractVersion,
      canonical_identity: classification.canonical_identity,
    };
  }

  private verifyToken(token: CoordinationLockRecord, resourceId: string, identity: string): void {
    if (!isRecord(token) || token.schema !== FEDERATION_COORDINATION_GRANT_SCHEMA) {
      throw new FederationError("federation_fence_unenforceable", "resource mutation needs a signed coordination grant token");
    }
    if (token.workspace_id !== this.workspaceId
      || token.authority_node_id !== this.authorityNodeId
      || token.canonical_resource_id !== resourceId
      || token.enforcement !== "enforced"
      || token.enforcement_adapter_id !== this.adapterId
      || token.enforcement_contract_version !== this.contractVersion
      || token.enforcement_identity !== identity) {
      throw new FederationError("federation_fence_unenforceable", "fence token is not bound to this adapter/resource/workspace");
    }
    if (!Number.isSafeInteger(token.fence) || token.fence < 1 || typeof token.token_signature !== "string") {
      throw new FederationError("federation_fence_unenforceable", "fence token is missing a valid fence/signature");
    }
    if (!verifyNodePayload(fencingTokenSigningPayload(token), token.token_signature, this.authorityPublicKey)) {
      throw new FederationError("federation_fence_unenforceable", "fence token is not signed by the configured authority key");
    }
  }

  private resourceDir(resourceId: string): { dir: string; identity: string } {
    const classification = this.classify(resourceId);
    if (classification.enforcement !== "enforced" || !classification.canonical_identity) {
      throw new FederationError("federation_fence_unenforceable", "resource cannot be enforced by this adapter");
    }
    const identity = classification.canonical_identity;
    return { dir: path.join(this.dataDir, sha256Hex(identity)), identity };
  }

  private async acquireLock(lockPath: string): Promise<fs.promises.FileHandle> {
    const deadline = this.now() + this.lockTimeoutMs;
    for (;;) {
      try {
        const handle = await fs.promises.open(lockPath, "wx", 0o600);
        await handle.writeFile(JSON.stringify({ pid: process.pid, acquired_at: new Date(this.now()).toISOString() }));
        await handle.sync().catch(() => undefined);
        return handle;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code !== "EEXIST") throw error;
        if (this.now() >= deadline) {
          throw new FederationError("federation_enforcement_unavailable", "resource adapter lock is busy or stale; fail closed");
        }
        await sleep(10);
      }
    }
  }

  private async releaseLock(lockPath: string, handle: fs.promises.FileHandle): Promise<void> {
    await handle.close().catch(() => undefined);
    await fs.promises.unlink(lockPath).catch((error) => {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    });
  }

  async mutate(input: {
    token: CoordinationLockRecord;
    operation: ResourceMutationOperation;
  }): Promise<ResourceMutationResult> {
    const resourceId = input.operation && typeof input.token === "object"
      ? input.token.canonical_resource_id
      : "";
    const { dir, identity } = this.resourceDir(resourceId);
    this.verifyToken(input.token, resourceId, identity);
    if (input.operation.kind !== "write") {
      throw new FederationError("federation_fence_unenforceable", "reference adapter supports only write mutations");
    }
    const serialized = Buffer.from(`${JSON.stringify(input.operation.value)}\n`, "utf8");
    await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
    const lockPath = path.join(dir, "mutation.lock");
    const fencePath = path.join(dir, "fence.json");
    const valuePath = path.join(dir, "value.json");
    const handle = await this.acquireLock(lockPath);
    try {
      let currentRaw: unknown | null;
      try {
        currentRaw = await readJsonFileIfExists(fencePath);
      } catch {
        throw new FederationError("federation_fence_unenforceable", "adapter fence state is corrupt; fail closed");
      }
      let current = 0;
      if (currentRaw !== null) {
        if (!isRecord(currentRaw) || !Number.isSafeInteger(currentRaw.fence) || (currentRaw.fence as number) < 0) {
          throw new FederationError("federation_fence_unenforceable", "adapter fence state is corrupt; fail closed");
        }
        current = currentRaw.fence as number;
      }
      if (input.token.fence < current) {
        throw new FederationError(
          "federation_fence_stale",
          `fence ${input.token.fence} is below the persisted adapter fence ${current}`,
        );
      }
      if (input.token.fence > current) {
        // Persist the fence before the mutation: a crash after this point can
        // never make an older token look current again.
        atomicWriteJsonSync(fencePath, {
          schema: "usb-mesh-resource-adapter-fence/v1",
          resource_id: resourceId,
          fence: input.token.fence,
          lock_id: input.token.lock_id,
          updated_at: new Date(this.now()).toISOString(),
        });
      }
      atomicWriteJsonSync(valuePath, {
        schema: "usb-mesh-resource-adapter-value/v1",
        resource_id: resourceId,
        fence: input.token.fence,
        value: input.operation.value,
        written_at: new Date(this.now()).toISOString(),
      });
      return {
        ok: true,
        adapter_id: this.adapterId,
        resource_id: resourceId,
        mutation_id: `mut_${crypto.randomBytes(12).toString("hex")}`,
        fence: input.token.fence,
        bytes: serialized.length,
      };
    } finally {
      await this.releaseLock(lockPath, handle);
    }
  }

  async readValue(resourceId: string): Promise<{ fence: number; value: unknown } | null> {
    const { dir } = this.resourceDir(resourceId);
    const raw = await readJsonFileIfExists(path.join(dir, "value.json"));
    if (raw === null) return null;
    if (!isRecord(raw) || !Number.isSafeInteger(raw.fence)) {
      throw new FederationError("federation_fence_unenforceable", "adapter value state is corrupt");
    }
    return { fence: raw.fence as number, value: raw.value };
  }
}

/** Convenience helper: build the operator-signed registry from adapter classifications. */
export function createEnforcementRegistryForAdapter(options: {
  adapter: FencedKvAdapter;
  operator: Parameters<typeof createCoordinationEnforcementRegistry>[0]["operator"];
  workspaceId: string;
  authorityNodeId: string;
  resources: string[];
  now?: number;
  nonce?: string;
}) {
  const entries = options.resources.map((resourceId) => {
    const classification = options.adapter.classify(resourceId);
    if (classification.enforcement !== "enforced" || !classification.canonical_identity) {
      throw new FederationError("federation_fence_unenforceable", `${resourceId} is not enforceable by this adapter`);
    }
    return {
      canonical_resource_id: classification.canonical_resource_id!,
      adapter_id: options.adapter.adapterId,
      contract_version: options.adapter.contractVersion,
      canonical_identity: classification.canonical_identity,
    };
  });
  return createCoordinationEnforcementRegistry({
    operator: options.operator,
    workspaceId: options.workspaceId,
    authorityNodeId: options.authorityNodeId,
    entries,
    now: options.now,
    nonce: options.nonce,
  });
}

export interface FilesystemEnforcementAssessment {
  resource_id: string | null;
  enforcement: "advisory";
  trustworthy_identity: false;
  reasons: string[];
}

/**
 * Conservative filesystem alias assessment. The result is always advisory:
 * the reference KV adapter does not claim filesystem enforcement, and neither
 * symlinks/hardlinks nor case/8.3/mount aliases are trusted as identity.
 */
export function assessFilesystemEnforcement(root: string, resourceId: string): FilesystemEnforcementAssessment {
  const reasons: string[] = [];
  let parsed;
  try {
    parsed = parseResourceId(resourceId);
  } catch {
    return {
      resource_id: resourceId,
      enforcement: "advisory",
      trustworthy_identity: false,
      reasons: ["invalid_resource_identity_or_path_traversal_refused"],
    };
  }
  if (parsed.resource_type !== "FILE" && parsed.resource_type !== "DIRECTORY" && parsed.resource_type !== "WORKTREE") {
    return {
      resource_id: parsed.resource_id,
      enforcement: "advisory",
      trustworthy_identity: false,
      reasons: [`unsupported_resource_type:${parsed.resource_type}`],
    };
  }
  let realRoot: string;
  try {
    realRoot = fs.realpathSync(root);
  } catch {
    return {
      resource_id: parsed.resource_id,
      enforcement: "advisory",
      trustworthy_identity: false,
      reasons: ["root_not_resolvable"],
    };
  }
  const candidate = path.resolve(realRoot, parsed.locator);
  const relative = path.relative(realRoot, candidate);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    reasons.push("path_traversal_refused");
  }
  // Walk every component below the trusted root: a symlink/reparse point
  // anywhere in the path makes the canonical identity untrustworthy.
  const parts = relative.split(path.sep).filter(Boolean);
  let cursor = realRoot;
  for (let index = 0; index < parts.length; index += 1) {
    const parentDir = cursor;
    cursor = path.join(cursor, parts[index]);
    try {
      try {
        const entries = fs.readdirSync(parentDir);
        if (!entries.includes(parts[index])) reasons.push("case_or_short_name_alias");
      } catch {
        // The parent may be missing; the lstat below decides.
      }
      const stat = fs.lstatSync(cursor);
      if (stat.isSymbolicLink()) {
        reasons.push(index === parts.length - 1 ? "symlink_target" : `symlink_component:${parts.slice(0, index + 1).join("/")}`);
        break;
      }
      if (index === parts.length - 1 && stat.isFile() && stat.nlink > 1) {
        reasons.push(`hardlink_count:${stat.nlink}`);
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") break;
      reasons.push("lstat_failed");
      break;
    }
  }
  try {
    if (fs.existsSync(candidate)) {
      const realTarget = fs.realpathSync(candidate);
      const realRelative = path.relative(realRoot, realTarget).split(path.sep).join("/");
      if (realRelative !== parsed.locator) {
        reasons.push("case_or_short_name_alias");
      }
      const rootStat = fs.statSync(realRoot);
      const targetStat = fs.statSync(realTarget);
      if (typeof rootStat.dev === "number" && typeof targetStat.dev === "number" && rootStat.dev !== targetStat.dev) {
        reasons.push("different_mount_device");
      }
    }
  } catch {
    reasons.push("realpath_failed");
  }
  // Bind/mount aliases with the same device and different lexical paths are
  // not reliably detectable through portable Node APIs.
  reasons.push("mount_or_bind_alias_not_verifiable");
  return {
    resource_id: parsed.resource_id,
    enforcement: "advisory",
    trustworthy_identity: false,
    reasons: [...new Set(reasons)],
  };
}
