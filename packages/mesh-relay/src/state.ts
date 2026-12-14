/**
 * Durable relay state (phase 7.1): the local revoked-node set and its
 * monotonically increasing generation.
 *
 * The relay persists this so a revoked node stays refused after a relay restart.
 * It stores only node ids and a generation — no node keys, no tokens, no batch
 * content (7.1 has no store-and-forward).
 */
import fs from "node:fs";
import path from "node:path";
import { RELAY_STATE_SCHEMA, revocationDigest } from "./protocol.js";

export interface RelayState {
  schema: typeof RELAY_STATE_SCHEMA;
  relay_id: string;
  revoked_nodes: string[];
  revocation_generation: number;
  created_at: string;
  updated_at: string;
}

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
      const parsed = JSON.parse(fs.readFileSync(this.file, "utf8")) as RelayState;
      if (parsed.schema !== RELAY_STATE_SCHEMA) throw new Error("relay state schema mismatch");
      if (parsed.relay_id !== relayId) throw new Error("relay state belongs to a different relay key");
      return {
        ...parsed,
        revoked_nodes: [...new Set(parsed.revoked_nodes)].sort(),
      };
    }
    const now = new Date().toISOString();
    const created: RelayState = {
      schema: RELAY_STATE_SCHEMA,
      relay_id: relayId,
      revoked_nodes: [],
      revocation_generation: 0,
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
      /* Windows ACL intent documented */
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

  /** Add a node to the revoked set. Returns true when the set changed. */
  revoke(nodeId: string): boolean {
    if (this.state.revoked_nodes.includes(nodeId)) return false;
    this.state.revoked_nodes = [...this.state.revoked_nodes, nodeId].sort();
    this.state.revocation_generation += 1;
    this.persist(this.state);
    return true;
  }

  /** Bump the generation without changing membership (used when re-signing). */
  bumpGeneration(): number {
    this.state.revocation_generation += 1;
    this.persist(this.state);
    return this.state.revocation_generation;
  }
}
