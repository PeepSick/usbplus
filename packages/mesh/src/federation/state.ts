/**
 * Node federation state (phase 7.1): lifecycle state, peer records, pairing
 * token hashes and the local revocation set.
 *
 * Persistence is atomic (`state.json.tmp` + rename) and 0600 under
 * `<state>/federation/`. The file never contains a node private key, a pairing
 * token or a relay token: pairing codes are stored only as SHA-256 hashes and
 * the key lives in `node.key`.
 *
 * `FederationStateStore.update()` takes a cross-process lock, re-reads, mutates
 * and writes, so the daemon and one-shot operator commands cannot lose updates
 * (revocation generation in particular must be monotonic).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  FederationError,
  FEDERATION_FRESHNESS_MAX_AGE_MS,
  FEDERATION_STATE_SCHEMA,
  type FederationErrorCode,
  type NodeKeyRotation,
  type OperatorScope,
  type OperatorSignature,
} from "./protocol.js";
import { atomicWriteFile0600, readJsonFile } from "../store/fsutil.js";
import { ensureFederationDir, federationDir, federationStatePath } from "./paths.js";

export type FederationNodeState = "UNPAIRED" | "PAIRING" | "PAIRED" | "DEGRADED" | "REVOKED";

export interface FederationPeerRecord {
  node_id: string;
  public_key: string;
  workspace_id: string;
  relay_url: string | null;
  state: "PAIRED" | "REVOKED";
  paired_at: string;
  updated_at: string;
  pairing_token_hash: string;
  last_seen_at: string | null;
  /** Stable-id signing-key rotation state learned from the relay/peer chain. */
  /** X25519 key announced in the signed pairing exchange for coordination E2E. */
  e2e_public_key?: string;
  e2e_key_id?: string;
  genesis_public_key?: string;
  key_generation?: number;
  key_id?: string;
  rotation_chain?: NodeKeyRotation[];
}

export interface FederationRevocationRecord {
  node_id: string;
  workspace_id: string;
  by_node_id: string;
  by_public_key: string;
  reason: string;
  revoked_at: string;
  generation: number;
  /** Operator authorization carried in the frame (7.1 hardening). */
  operator_scope: OperatorScope;
  operator_signature: OperatorSignature;
  signature: { alg: "Ed25519"; key_id: string; value: string };
}

/** Local-only distrust: never broadcast, never changes the peer's membership. */
export interface FederationDistrustRecord {
  node_id: string;
  workspace_id: string;
  reason: string;
  created_at: string;
  by_operator_id: string;
  operator_public_key: string;
  signature: string;
}

/** A peer operator key pinned from a signed pairing record. */
export interface FederationOperatorKeyRecord {
  operator_id: string;
  public_key: string;
  workspace_id: string;
  source_node_id: string;
  pinned_at: string;
}

export interface FederationPairingTokenRecord {
  token_hash: string;
  workspace_id: string;
  requester_node_id: string;
  target_node_id: string;
  direction: "INBOUND" | "OUTBOUND";
  status: "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";
  created_at: string;
  expires_at: string;
  used_at: string | null;
  request_nonce: string | null;
  relay_url: string | null;
  /** Present for INBOUND requests so approval can bind the requester key. */
  requester_public_key: string | null;
  /** Present for INBOUND requests: requester's announced coordination E2E key. */
  requester_e2e_public_key?: string | null;
  requester_e2e_key_id?: string | null;
  /** Present for INBOUND requests: the requester operator that authorized it. */
  operator_id: string | null;
  operator_public_key: string | null;
  /** Present for INBOUND requests from a rotated node. */
  requester_genesis_public_key?: string | null;
  requester_key_generation?: number | null;
  requester_rotation_chain?: NodeKeyRotation[];
}

export interface StoredRelayRevocation {
  relay_id: string;
  generation: number;
  digest: string;
  issued_at: string;
  signature: string;
}

export interface FederationStateFile {
  schema: typeof FEDERATION_STATE_SCHEMA;
  node_id: string;
  state: FederationNodeState;
  workspace_id: string | null;
  relay_url: string | null;
  relay_fingerprint: string | null;
  relay_public_key: string | null;
  peers: FederationPeerRecord[];
  pairing_tokens: FederationPairingTokenRecord[];
  revocations: FederationRevocationRecord[];
  revocation_generation: number;
  /** Highest revocation generation accepted/created locally; persists across restart. */
  revocation_high_water: number;
  /** Local-only distrust set (authorization/receive refusal, no broadcast). */
  distrusts: FederationDistrustRecord[];
  /** Operator public keys pinned per workspace from signed pairing records. */
  operator_keys: FederationOperatorKeyRecord[];
  relay_revocation: StoredRelayRevocation | null;
  last_refusal: { code: string; detail: string; at: string; message_type: string } | null;
  created_at: string;
  updated_at: string;
}

export interface InitialStateOptions {
  nodeId: string;
  workspaceId: string | null;
  relayUrl: string | null;
  relayFingerprint: string | null;
  now?: number;
}

export function isoNow(now: number = Date.now()): string {
  return new Date(now).toISOString();
}

export function createInitialFederationState(options: InitialStateOptions): FederationStateFile {
  const now = isoNow(options.now ?? Date.now());
  return {
    schema: FEDERATION_STATE_SCHEMA,
    node_id: options.nodeId,
    state: "UNPAIRED",
    workspace_id: options.workspaceId,
    relay_url: options.relayUrl,
    relay_fingerprint: options.relayFingerprint,
    relay_public_key: null,
    peers: [],
    pairing_tokens: [],
    revocations: [],
    revocation_generation: 0,
    revocation_high_water: 0,
    distrusts: [],
    operator_keys: [],
    relay_revocation: null,
    last_refusal: null,
    created_at: now,
    updated_at: now,
  };
}

export function validateFederationState(state: FederationStateFile, expectedNodeId?: string): void {
  if (!state || typeof state !== "object") throw new FederationError("federation_node_key_invalid", "state is not an object");
  if (state.schema !== FEDERATION_STATE_SCHEMA) {
    throw new FederationError("federation_node_key_invalid", "state schema mismatch");
  }
  if (typeof state.node_id !== "string" || state.node_id.length === 0) {
    throw new FederationError("federation_node_key_invalid", "state has no node_id");
  }
  if (expectedNodeId && state.node_id !== expectedNodeId) {
    throw new FederationError("federation_node_key_invalid", "state node_id does not match the node key");
  }
  // Additive 7.1-hardening fields: an older state file stays readable instead of
  // being refused. Refusing would brick an existing local node on upgrade.
  if (!Array.isArray(state.distrusts)) state.distrusts = [];
  if (!Array.isArray(state.operator_keys)) state.operator_keys = [];
  if (!Number.isInteger(state.revocation_high_water) || state.revocation_high_water < 0) {
    state.revocation_high_water = 0;
  }
  const states = new Set(["UNPAIRED", "PAIRING", "PAIRED", "DEGRADED", "REVOKED"]);
  if (!states.has(state.state)) throw new FederationError("federation_node_key_invalid", "state lifecycle value is invalid");
  if (!Array.isArray(state.peers) || !Array.isArray(state.pairing_tokens) || !Array.isArray(state.revocations)) {
    throw new FederationError("federation_node_key_invalid", "state arrays are missing");
  }
  if (!Number.isInteger(state.revocation_generation) || state.revocation_generation < 0) {
    throw new FederationError("federation_node_key_invalid", "state revocation_generation is invalid");
  }
  for (const revocation of state.revocations) {
    if (!Number.isInteger(revocation.generation) || revocation.generation <= 0) {
      throw new FederationError("federation_node_key_invalid", "revocation generation is invalid");
    }
  }
}

/**
 * State files hold public keys, token hashes and revocation metadata — never a
 * private key. POSIX mode 0600 is enforced; on Windows the owner-only ACL
 * applies to `node.key` / `operator.key` (see keyfile.ts), and the state file
 * keeps the directory-level 0700 intent documented in paths.ts.
 */
function assertOwnerOnly(file: string): void {
  if (process.platform === "win32") return;
  const stat = fs.statSync(file);
  if ((stat.mode & 0o077) !== 0) {
    throw new FederationError(
      "federation_node_key_permissions",
      `federation state ${file} is group/world accessible; run: chmod 600 <file>`,
    );
  }
}

function sleepSync(ms: number): void {
  const view = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(view, 0, 0, ms);
}

const LOCK_STALE_MS = 10_000;
const LOCK_TIMEOUT_MS = 10_000;

function withStateLock<T>(dir: string, fn: () => T): T {
  ensureFederationDir(path.dirname(dir));
  const lockPath = path.join(dir, "state.lock");
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd: number | null = null;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeSync(fd, String(process.pid));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > LOCK_STALE_MS) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() > deadline) {
        throw new FederationError("federation_not_initialized", "federation state lock is held by another process");
      }
      sleepSync(20);
    }
  }
  try {
    return fn();
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      /* already closed */
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      /* lock already reclaimed */
    }
  }
}

export class FederationStateStore {
  readonly stateRoot: string;
  readonly expectedNodeId: string | undefined;

  constructor(stateRoot: string, expectedNodeId?: string) {
    this.stateRoot = path.resolve(stateRoot);
    this.expectedNodeId = expectedNodeId;
  }

  get dir(): string {
    return federationDir(this.stateRoot);
  }

  get file(): string {
    return federationStatePath(this.stateRoot);
  }

  load(): FederationStateFile | null {
    const file = this.file;
    if (!fs.existsSync(file)) return null;
    assertOwnerOnly(file);
    const parsed = readJsonFile<FederationStateFile>(file);
    if (!parsed) throw new FederationError("federation_node_key_invalid", "federation state is not valid JSON");
    validateFederationState(parsed, this.expectedNodeId);
    return parsed;
  }

  require(): FederationStateFile {
    const state = this.load();
    if (!state) {
      throw new FederationError("federation_not_initialized", "run: usb mesh federation init");
    }
    return state;
  }

  save(state: FederationStateFile): void {
    validateFederationState(state, this.expectedNodeId);
    ensureFederationDir(this.stateRoot);
    state.updated_at = new Date().toISOString();
    atomicWriteFile0600(this.file, `${JSON.stringify(state, null, 2)}\n`);
    assertOwnerOnly(this.file);
  }

  /** Locked read-modify-write. The mutator may mutate `state` in place. */
  update<T>(mutator: (state: FederationStateFile) => T): { state: FederationStateFile; value: T } {
    const dir = this.dir;
    ensureFederationDir(this.stateRoot);
    return withStateLock(dir, () => {
      const state = this.require();
      const value = mutator(state);
      this.save(state);
      return { state, value };
    });
  }
}

/* ------------------------------------------------------------------ */
/* Pure state transitions                                              */
/* ------------------------------------------------------------------ */

export function isRevoked(state: FederationStateFile, nodeId: string): boolean {
  return state.revocations.some((entry) => entry.node_id === nodeId);
}

export function isDistrusted(state: FederationStateFile, nodeId: string): boolean {
  return state.distrusts.some((entry) => entry.node_id === nodeId);
}

/** Pin a peer operator public key for a workspace. Idempotent; never overwrites. */
export function pinOperatorKey(state: FederationStateFile, record: FederationOperatorKeyRecord): boolean {
  const existing = state.operator_keys.find(
    (entry) => entry.public_key === record.public_key && entry.workspace_id === record.workspace_id,
  );
  if (existing) return false;
  state.operator_keys.push(record);
  return true;
}

export function isOperatorPinned(
  state: FederationStateFile,
  publicKey: string,
  workspaceId: string,
): boolean {
  return state.operator_keys.some(
    (entry) => entry.public_key === publicKey && entry.workspace_id === workspaceId,
  );
}

/** Highest generation accepted locally; used to reject rollback across restarts. */
export function localHighWater(state: FederationStateFile): number {
  let highWater = state.revocation_high_water;
  for (const entry of state.revocations) highWater = Math.max(highWater, entry.generation);
  if (state.relay_revocation) highWater = Math.max(highWater, state.relay_revocation.generation);
  return highWater;
}

export function findPeer(state: FederationStateFile, nodeId: string): FederationPeerRecord | undefined {
  return state.peers.find((peer) => peer.node_id === nodeId);
}

export function activePeers(state: FederationStateFile): FederationPeerRecord[] {
  return state.peers.filter((peer) => peer.state === "PAIRED");
}

export function deriveNodeState(state: FederationStateFile, connected: boolean): FederationNodeState {
  if (isRevoked(state, state.node_id)) return "REVOKED";
  const peers = activePeers(state);
  if (peers.length === 0) {
    return state.pairing_tokens.some((token) => token.status === "PENDING") ? "PAIRING" : "UNPAIRED";
  }
  return connected ? "PAIRED" : "DEGRADED";
}

export function upsertPeer(state: FederationStateFile, peer: FederationPeerRecord): void {
  const revoked = state.revocations.some((entry) => entry.node_id === peer.node_id);
  if (revoked) {
    throw new FederationError("federation_revoked", `node ${peer.node_id} is revoked; a revoked node cannot be re-paired in 7.1`);
  }
  const existing = findPeer(state, peer.node_id);
  if (existing) {
    if (existing.state === "REVOKED") {
      throw new FederationError("federation_revoked", `peer ${peer.node_id} is marked REVOKED`);
    }
    existing.public_key = peer.public_key;
    existing.workspace_id = peer.workspace_id;
    existing.relay_url = peer.relay_url;
    existing.updated_at = peer.updated_at;
    existing.last_seen_at = peer.last_seen_at ?? existing.last_seen_at;
    existing.state = "PAIRED";
    if (peer.genesis_public_key !== undefined) existing.genesis_public_key = peer.genesis_public_key;
    if (peer.key_generation !== undefined) existing.key_generation = peer.key_generation;
    if (peer.key_id !== undefined) existing.key_id = peer.key_id;
    if (peer.rotation_chain !== undefined) existing.rotation_chain = peer.rotation_chain;
  } else {
    state.peers.push(peer);
  }
  state.state = deriveNodeState(state, true);
}

export function removePeer(state: FederationStateFile, nodeId: string, now: number = Date.now()): boolean {
  const before = state.peers.length;
  state.peers = state.peers.filter((peer) => peer.node_id !== nodeId);
  const removed = state.peers.length !== before;
  if (removed) state.state = deriveNodeState(state, true);
  else state.updated_at = isoNow(now);
  return removed;
}

export function markPeerRevoked(state: FederationStateFile, nodeId: string, now: number = Date.now()): void {
  const peer = findPeer(state, nodeId);
  if (peer) {
    peer.state = "REVOKED";
    peer.updated_at = isoNow(now);
  }
  state.state = deriveNodeState(state, true);
}

export function addPairingToken(state: FederationStateFile, token: FederationPairingTokenRecord): boolean {
  const existing = state.pairing_tokens.find((entry) => entry.token_hash === token.token_hash);
  if (existing) return false;
  state.pairing_tokens.push(token);
  if (state.state === "UNPAIRED") state.state = "PAIRING";
  return true;
}

export function findPendingToken(
  state: FederationStateFile,
  options: { direction?: "INBOUND" | "OUTBOUND"; tokenHash?: string; expiresAfter?: number; now?: number },
): FederationPairingTokenRecord | undefined {
  const now = options.now ?? Date.now();
  return state.pairing_tokens.find((token) => {
    if (token.status !== "PENDING") return false;
    if (options.direction && token.direction !== options.direction) return false;
    if (options.tokenHash && token.token_hash !== options.tokenHash) return false;
    if (options.expiresAfter !== undefined && Date.parse(token.expires_at) > options.expiresAfter) return false;
    return Date.parse(token.expires_at) > now;
  });
}

export function expireStaleTokens(state: FederationStateFile, now: number = Date.now()): number {
  let expired = 0;
  for (const token of state.pairing_tokens) {
    if (token.status === "PENDING" && Date.parse(token.expires_at) <= now) {
      token.status = "EXPIRED";
      expired += 1;
    }
  }
  if (expired > 0) state.state = deriveNodeState(state, true);
  return expired;
}

/** Trim old terminal pairing tokens so the state file stays bounded. */
export function prunePairingTokens(state: FederationStateFile, keep = 32): void {
  const terminal = state.pairing_tokens.filter((token) => token.status !== "PENDING");
  if (terminal.length <= keep) return;
  const keepHashes = new Set(terminal.slice(terminal.length - keep).map((token) => token.token_hash));
  state.pairing_tokens = state.pairing_tokens.filter(
    (token) => token.status === "PENDING" || keepHashes.has(token.token_hash),
  );
}

/* ------------------------------------------------------------------ */
/* Revocation freshness (fail-closed)                                  */
/* ------------------------------------------------------------------ */

export interface FreshnessEvaluation {
  verified: boolean;
  code: FederationErrorCode | null;
  generation: number | null;
  issued_at: string | null;
  digest: string | null;
}

export function evaluateRevocationFreshness(
  snapshot: StoredRelayRevocation | null,
  options: {
    expectedRelayId: string | null;
    verifySignature: ((snapshot: StoredRelayRevocation) => boolean) | null;
    now?: number;
    maxAgeMs?: number;
    lastGeneration?: number;
    /** Reject a snapshot below this persisted high-water mark (rollback/stale). */
    minGeneration?: number;
  },
): FreshnessEvaluation {
  const now = options.now ?? Date.now();
  const maxAgeMs = options.maxAgeMs ?? FEDERATION_FRESHNESS_MAX_AGE_MS;
  const fail = (code: FederationErrorCode): FreshnessEvaluation => ({
    verified: false,
    code,
    generation: snapshot?.generation ?? null,
    issued_at: snapshot?.issued_at ?? null,
    digest: snapshot?.digest ?? null,
  });
  if (!snapshot) return fail("federation_revocation_unverified");
  if (!options.expectedRelayId) return fail("federation_relay_unpinned");
  if (snapshot.relay_id !== options.expectedRelayId) return fail("federation_relay_key_mismatch");
  if (!Number.isInteger(snapshot.generation) || snapshot.generation < 0) return fail("federation_revocation_unverified");
  if (typeof snapshot.digest !== "string" || !/^[a-f0-9]{64}$/.test(snapshot.digest)) {
    return fail("federation_revocation_unverified");
  }
  const issuedAt = Date.parse(snapshot.issued_at);
  if (!Number.isFinite(issuedAt)) return fail("federation_revocation_unverified");
  if (issuedAt - now > 120_000) return fail("federation_revocation_unverified");
  if (now - issuedAt > maxAgeMs) return fail("federation_revocation_unverified");
  const floor = Math.max(options.lastGeneration ?? 0, options.minGeneration ?? 0);
  if (snapshot.generation < floor) {
    return fail("federation_revocation_stale");
  }
  if (!options.verifySignature) return fail("federation_revocation_unverified");
  let verified = false;
  try {
    verified = options.verifySignature(snapshot);
  } catch {
    verified = false;
  }
  if (!verified) return fail("federation_relay_signature_invalid");
  return {
    verified: true,
    code: null,
    generation: snapshot.generation,
    issued_at: snapshot.issued_at,
    digest: snapshot.digest,
  };
}

export function revocationDigest(nodeIds: string[]): string {
  const sorted = [...new Set(nodeIds)].sort();
  return crypto.createHash("sha256").update(sorted.join("\n"), "utf8").digest("hex");
}
