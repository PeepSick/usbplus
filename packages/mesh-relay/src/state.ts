/**
 * Durable relay state (phase 7.1 hardening): the revoked-node set, a
 * monotonic generation, a **per-workspace revocation high-water mark** and the
 * authorized operator public keys learned from signed pairing records.
 *
 * The relay persists this so a revoked node stays refused and the operator
 * registry/high-water survives a restart. It stores only node ids, workspace
 * ids, public operator keys and generations — no node private keys, no tokens,
 * no operator private keys and no batch content (7.1 has no store-and-forward).
 */
import fs from "node:fs";
import path from "node:path";
import { RELAY_STATE_SCHEMA, revocationDigest } from "./protocol.js";
import type { RelayNodeKeyRotation } from "./rotation.js";

export interface RelayOperatorKeyRecord {
  operator_id: string;
  public_key: string;
  pinned_at: string;
}

export interface RelayRefusalRecord {
  at: string;
  code: string;
  workspace_id: string | null;
  target_node_id: string | null;
  by_node_id: string | null;
}

/** Pairing membership learned from a complete, matching operator-signed pair. */
export interface RelayPairingRecord {
  workspace_id: string;
  node_a: string;
  node_b: string;
  created_at: string;
}

/**
 * One store-and-forward batch for an offline recipient. The batch is the
 * node-signed envelope, opaque ciphertext/metadata to the relay; the relay only
 * routes it and never rewrites it. Bounded by TTL, per-origin and total caps.
 */
export interface RelayQueuedBatch {
  recipient_node_id: string;
  workspace_id: string;
  origin_node_id: string;
  batch_id: string;
  origin_seq: number;
  batch: Record<string, unknown>;
  bytes: number;
  queued_at: string;
  expires_at: string;
}

/** Per-node stable-id signing-key high-water and chain for delivery to peers. */
export interface RelayNodeKeyRecord {
  workspace_id: string;
  node_id: string;
  genesis_public_key: string;
  generation: number;
  key_id: string;
  public_key: string;
  chain_head_hash: string | null;
  rotation_chain: RelayNodeKeyRotation[];
  updated_at: string;
}

export interface RelayState {
  schema: typeof RELAY_STATE_SCHEMA;
  relay_id: string;
  revoked_nodes: string[];
  revocation_generation: number;
  /** Highest operator-signed generation accepted per workspace (rollback gate). */
  revocation_high_water: Record<string, number>;
  /** Pinned operator public keys per workspace (from signed pairing records). */
  operator_keys: Record<string, RelayOperatorKeyRecord[]>;
  /** Bounded audit of refused membership actions (no key material). */
  refusals: RelayRefusalRecord[];
  /** Phase 7.2: completed pairings and durable store-and-forward queue. */
  pairings: RelayPairingRecord[];
  queue: RelayQueuedBatch[];
  /** Phase 7.4 A: per-node key generation/chain registry (rollback/fork gate). */
  node_keys: Record<string, RelayNodeKeyRecord>;
  created_at: string;
  updated_at: string;
}

const MAX_OPERATOR_KEYS_PER_WORKSPACE = 16;
const MAX_REFUSALS = 32;

export class RelayStateStore {
  readonly dir: string;
  readonly file: string;
  private state: RelayState;

  constructor(dir: string, relayId: string) {
    this.dir = path.resolve(dir);
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    this.file = path.join(this.dir, "relay.json");
    this.state = this.load(relayId);
  }

  private load(relayId: string): RelayState {
    if (fs.existsSync(this.file)) {
      const parsed = JSON.parse(fs.readFileSync(this.file, "utf8")) as Partial<RelayState>;
      if (parsed.schema !== RELAY_STATE_SCHEMA) throw new Error("relay state schema mismatch");
      if (parsed.relay_id !== relayId) throw new Error("relay state belongs to a different relay key");
      // Additive fields: an older relay.json keeps working after upgrade.
      return {
        schema: RELAY_STATE_SCHEMA,
        relay_id: relayId,
        revoked_nodes: [...new Set(parsed.revoked_nodes ?? [])].sort(),
        revocation_generation: Number.isInteger(parsed.revocation_generation) ? parsed.revocation_generation! : 0,
        revocation_high_water: parsed.revocation_high_water ?? {},
        operator_keys: parsed.operator_keys ?? {},
        refusals: Array.isArray(parsed.refusals) ? parsed.refusals.slice(-MAX_REFUSALS) : [],
        pairings: Array.isArray(parsed.pairings) ? parsed.pairings : [],
        queue: Array.isArray(parsed.queue) ? parsed.queue : [],
        node_keys: parsed.node_keys ?? {},
        created_at: parsed.created_at ?? new Date().toISOString(),
        updated_at: parsed.updated_at ?? new Date().toISOString(),
      };
    }
    const now = new Date().toISOString();
    const created: RelayState = {
      schema: RELAY_STATE_SCHEMA,
      relay_id: relayId,
      revoked_nodes: [],
      revocation_generation: 0,
      revocation_high_water: {},
      operator_keys: {},
      refusals: [],
      pairings: [],
      queue: [],
      node_keys: {},
      created_at: now,
      updated_at: now,
    };
    this.persist(created);
    return created;
  }

  private persist(state: RelayState): void {
    state.updated_at = new Date().toISOString();
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    try {
      fs.chmodSync(this.file, 0o600);
    } catch {
      /* Windows ACL intent documented in the relay README */
    }
  }

  get snapshot(): RelayState {
    return this.state;
  }

  isRevoked(nodeId: string): boolean {
    return this.state.revoked_nodes.includes(nodeId);
  }

  get generation(): number {
    return this.state.revocation_generation;
  }

  get digest(): string {
    return revocationDigest(this.state.revoked_nodes);
  }

  highWaterFor(workspaceId: string): number {
    return this.state.revocation_high_water[workspaceId] ?? 0;
  }

  isOperatorAuthorized(workspaceId: string, operatorPublicKey: string): boolean {
    return (this.state.operator_keys[workspaceId] ?? []).some((entry) => entry.public_key === operatorPublicKey);
  }

  hasAnyOperatorKey(workspaceId: string): boolean {
    return (this.state.operator_keys[workspaceId] ?? []).length > 0;
  }

  private nodeKeyId(workspaceId: string, nodeId: string): string {
    return `${workspaceId}|${nodeId}`;
  }

  getNodeKey(workspaceId: string, nodeId: string): RelayNodeKeyRecord | null {
    return this.state.node_keys[this.nodeKeyId(workspaceId, nodeId)] ?? null;
  }

  recordNodeKey(record: RelayNodeKeyRecord): void {
    this.state.node_keys[this.nodeKeyId(record.workspace_id, record.node_id)] = record;
    this.persist(this.state);
  }

  /**
   * Pin an operator public key learned from a fully verified pairing record.
   * First-use pinning, idempotent, bounded per workspace.
   */
  recordOperatorKey(workspaceId: string, operatorId: string, operatorPublicKey: string): { recorded: boolean; conflict: boolean } {
    const list = this.state.operator_keys[workspaceId] ?? [];
    if (list.some((entry) => entry.public_key === operatorPublicKey)) {
      return { recorded: false, conflict: false };
    }
    if (list.length >= MAX_OPERATOR_KEYS_PER_WORKSPACE) {
      return { recorded: false, conflict: true };
    }
    list.push({ operator_id: operatorId, public_key: operatorPublicKey, pinned_at: new Date().toISOString() });
    this.state.operator_keys[workspaceId] = list;
    this.persist(this.state);
    return { recorded: true, conflict: false };
  }

  recordRefusal(refusal: RelayRefusalRecord): void {
    this.state.refusals.push(refusal);
    if (this.state.refusals.length > MAX_REFUSALS) {
      this.state.refusals = this.state.refusals.slice(-MAX_REFUSALS);
    }
    this.persist(this.state);
  }

  /**
   * Apply an operator-authorized revocation.
   *
   * Rejects a generation that is not strictly greater than the durable
   * per-workspace high-water mark (equal/lower/rolled-back). On success the
   * high-water mark is raised to the submitted generation and the global
   * snapshot generation is bumped monotonically.
   */
  applyRevocation(options: {
    workspaceId: string;
    nodeId: string;
    generation: number;
  }): { ok: true; changed: boolean; generation: number } | { ok: false; code: string } {
    if (!Number.isInteger(options.generation) || options.generation <= 0) {
      return { ok: false, code: "relay.revocation_generation_invalid" };
    }
    if (options.generation <= this.highWaterFor(options.workspaceId)) {
      return { ok: false, code: "relay.revocation_stale" };
    }
    const changed = !this.state.revoked_nodes.includes(options.nodeId);
    if (changed) {
      this.state.revoked_nodes = [...this.state.revoked_nodes, options.nodeId].sort();
    }
    this.state.revocation_high_water[options.workspaceId] = options.generation;
    this.state.revocation_generation = Math.max(
      this.state.revocation_generation + 1,
      options.generation,
    );
    this.persist(this.state);
    return { ok: true, changed, generation: this.state.revocation_generation };
  }

  /** Bump the generation without changing membership (used when re-signing). */
  bumpGeneration(): number {
    this.state.revocation_generation += 1;
    this.persist(this.state);
    return this.state.revocation_generation;
  }

  /* ------------------------------------------------------------------ */
  /* Phase 7.2: pairings + durable store-and-forward queue               */
  /* ------------------------------------------------------------------ */

  recordPairing(workspaceId: string, nodeA: string, nodeB: string): boolean {
    const [a, b] = [nodeA, nodeB].sort();
    if (this.state.pairings.some((entry) => entry.workspace_id === workspaceId && entry.node_a === a && entry.node_b === b)) {
      return false;
    }
    this.state.pairings.push({ workspace_id: workspaceId, node_a: a, node_b: b, created_at: new Date().toISOString() });
    this.persist(this.state);
    return true;
  }

  isPaired(workspaceId: string, nodeA: string, nodeB: string): boolean {
    const [a, b] = [nodeA, nodeB].sort();
    return this.state.pairings.some((entry) => entry.workspace_id === workspaceId && entry.node_a === a && entry.node_b === b)
      && !this.isRevoked(a)
      && !this.isRevoked(b);
  }

  pairingsFor(nodeId: string): RelayPairingRecord[] {
    return this.state.pairings.filter((entry) => entry.node_a === nodeId || entry.node_b === nodeId);
  }

  get queue(): RelayQueuedBatch[] {
    return this.state.queue;
  }

  saveQueue(queue: RelayQueuedBatch[]): void {
    this.state.queue = queue;
    this.persist(this.state);
  }
}
