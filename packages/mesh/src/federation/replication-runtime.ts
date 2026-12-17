/**
 * Phase 7.2 — the node daemon's replication runtime.
 *
 * Connects three things without touching local-only mode:
 *   - the paired node's relay session (`FederationNode`), used only for framed
 *     batch / receipt / resync traffic;
 *   - a local FileStore (`sourceStateDir`) whose local events are eligible for
 *     replication once a peer is paired;
 *   - a dedicated append-only replica FileStore (`replicaStateDir`) where
 *     verified inbound events are applied idempotently by event id.
 *
 * The local mesh daemon is never blocked: outbound batches are built and
 * persisted before any socket write, inbound application is synchronous and
 * crash-safe, and the relay being down just leaves batches queued (bounded).
 */
import fs from "node:fs";
import path from "node:path";
import {
  FEDERATION_PROTOCOL_VERSION,
  type FederationBatchEvent,
  type FederationBatchMessage,
  type FederationDestinationReceipt,
  type FederationDestinationReceiptMessage,
  type FederationRelayReceipt,
  type FederationRelayReceiptMessage,
  type RelayToNodeMessage,
} from "./protocol.js";
import {
  createDestinationReceipt,
  isDestinationReceipt,
  isRelayReceipt,
  verifyDestinationReceipt,
  verifyRelayReceipt,
} from "./batch.js";
import {
  FederationReplicationEngine,
  type ReplicationHooks,
} from "./replication.js";
import type { FederationNode } from "./node.js";
import { FileStore } from "../store/filestore.js";
import { atomicWriteFile0600, ensureDir0700, readJsonFile } from "../store/fsutil.js";
import { ensureFederationDir } from "./paths.js";

const REPLICA_STORE_SCHEMA = "usb-mesh-replica-store/v1";

export interface FederationReplicationRuntimeOptions {
  node: FederationNode;
  stateRoot: string;
  workspaceId: string;
  sourceStateDir?: string | null;
  replicaStateDir?: string | null;
  pollMs?: number;
  hooks?: ReplicationHooks;
  decryptContent?: (content: Record<string, unknown>, item: FederationBatchEvent) => unknown;
  now?: () => number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function ensureReplicaStore(stateDir: string, workspaceId: string): void {
  ensureDir0700(stateDir);
  const storeFile = path.join(stateDir, "store.json");
  if (!fs.existsSync(storeFile)) {
    atomicWriteFile0600(storeFile, `${JSON.stringify({
      store_schema_version: 1,
      workspace_id: workspaceId,
      name: "federation-replication-replica",
      created_at: new Date().toISOString(),
      operator_token_hash: "0".repeat(64),
    }, null, 2)}\n`);
  }
  const parsed = readJsonFile<{ workspace_id?: string }>(storeFile);
  if (parsed?.workspace_id !== workspaceId) {
    throw new Error(`replica store ${stateDir} belongs to workspace ${String(parsed?.workspace_id)}`);
  }
  const eventsFile = path.join(stateDir, "events.jsonl");
  if (!fs.existsSync(eventsFile)) atomicWriteFile0600(eventsFile, "");
}

export class FederationReplicationRuntime {
  readonly node: FederationNode;
  readonly engine: FederationReplicationEngine;
  readonly sourceStateDir: string | null;
  readonly replicaStateDir: string;
  readonly pollMs: number;
  private readonly replicaStore: FileStore;
  private closed = false;

  constructor(options: FederationReplicationRuntimeOptions) {
    this.node = options.node;
    this.pollMs = options.pollMs ?? 150;
    const workspaceId = options.workspaceId;
    this.sourceStateDir = options.sourceStateDir
      ?? (fs.existsSync(path.join(options.stateRoot, workspaceId, "store.json")) ? path.join(options.stateRoot, workspaceId) : null);
    this.replicaStateDir = options.replicaStateDir ?? path.join(ensureFederationDir(options.stateRoot), "replica");
    ensureReplicaStore(this.replicaStateDir, workspaceId);
    this.replicaStore = new FileStore({ stateDir: this.replicaStateDir, workspaceId });
    this.engine = new FederationReplicationEngine({
      stateRoot: options.stateRoot,
      workspaceId,
      identity: options.node.identity,
      sink: (item) => {
        const event = item.event;
        this.replicaStore.append({
          type: typeof event.type === "string" ? event.type : "federation.event",
          actor: typeof event.actor === "string" ? event.actor : "federation:remote",
          entity_id: typeof event.entity_id === "string" ? event.entity_id : null,
          scope: isRecord(event.scope)
            ? {
              channel_id: typeof event.scope.channel_id === "string" ? event.scope.channel_id : null,
              task_id: typeof event.scope.task_id === "string" ? event.scope.task_id : null,
            }
            : {},
          payload: isRecord(event.payload) ? event.payload : {},
          id: item.event_id,
          ts: typeof event.ts === "string" ? event.ts : undefined,
        });
      },
      decryptContent: options.decryptContent,
      hooks: options.hooks,
      now: options.now,
    });
    this.engine.recoverPending();
    this.node.setReplicationHandler((message) => this.handleMessage(message));
  }

  /** One non-blocking tick: pull local events, send queued batches. */
  tick(): void {
    if (this.closed) return;
    const recipients = this.node.replicationRecipients();
    if (this.sourceStateDir && recipients.length > 0) {
      this.engine.pullFromLocalStore(
        this.sourceStateDir,
        recipients.map((peer) => peer.node_id),
        { maxBatches: 4 },
      );
    }
    if (!this.node.connected) return;
    for (const batch of this.engine.queuedBatches()) {
      this.node.sendFrame({
        type: "batch",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        batch,
      });
    }
  }

  private handleMessage(message: RelayToNodeMessage): void {
    if (this.closed) return;
    if (message.type === "batch") {
      this.handleBatch(message as FederationBatchMessage);
      return;
    }
    if (message.type === "relay.receipt") {
      this.handleRelayReceipt(message as FederationRelayReceiptMessage);
      return;
    }
    if (message.type === "federation.receipt") {
      this.handleDestinationReceipt(message as FederationDestinationReceiptMessage);
      return;
    }
    // federation.resync is a gap signal. 7.2 holds the gap and an operator (or
    // the origin replaying retained batches) closes it; no automatic jump.
    if (message.type === "federation.resync") {
      this.engine.recordRefusal("federation_resync_required", "peer requested resync from an earlier cursor", null);
    }
  }

  private handleBatch(message: FederationBatchMessage): void {
    const batch = message.batch;
    if (!batch || typeof batch !== "object") return;
    const origin = batch.origin_node_id;
    const auth = this.node.authorizePeer(origin);
    const result = this.engine.receiveBatch(batch, {
      originPublicKey: this.node.peerPublicKey(origin),
      originKeyring: this.node.peerKeyring(origin) ?? undefined,
      authorized: auth.ok
        ? { ok: true }
        : { ok: false, code: auth.code, detail: auth.detail },
      expectedWorkspaceId: batch.workspace_id,
      expectedRecipientNodeId: this.node.identity.node_id,
    });
    if (!result.ok || result.accepted.length === 0) return;
    for (const accepted of result.accepted) {
      const receipt = createDestinationReceipt({
        identity: this.node.identity,
        batch: accepted.batch,
        appliedSeq: accepted.applied_seq,
      });
      this.node.sendFrame({
        type: "federation.receipt",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        target_node_id: origin,
        receipt,
      });
    }
  }

  private handleRelayReceipt(message: FederationRelayReceiptMessage): void {
    const receipt = message.receipt as FederationRelayReceipt;
    if (!receipt) return;
    const relayPublicKey = this.node.relayPublicKey;
    const state = this.node.store.load();
    if (!relayPublicKey || !state?.relay_fingerprint) {
      this.engine.recordRefusal("federation_receipt_invalid", "relay receipt cannot be verified without the pinned relay key", null);
      return;
    }
    const verified = verifyRelayReceipt(receipt, {
      relayPublicKey,
      expectedRelayId: state.relay_fingerprint,
    });
    if (!verified.ok) {
      this.engine.recordRefusal("federation_receipt_invalid", verified.detail, null);
      return;
    }
    const recorded = this.engine.recordRelayReceipt(receipt);
    if (!recorded.ok) this.engine.recordRefusal(recorded.code ?? "federation_receipt_invalid", recorded.detail, null);
  }

  private handleDestinationReceipt(message: FederationDestinationReceiptMessage): void {
    const receipt = message.receipt;
    if (!isDestinationReceipt(receipt)) {
      this.engine.recordRefusal("federation_receipt_invalid", "relay receipt or malformed frame is not a destination receipt", null);
      return;
    }
    const peer = this.node.replicationRecipients().find((entry) => entry.node_id === receipt.recipient_node_id);
    const auth = this.node.authorizePeer(receipt.recipient_node_id);
    if (!peer || !auth.ok) {
      this.engine.recordRefusal("federation_receipt_invalid", "destination receipt signer is not an authorized paired peer", receipt.recipient_node_id);
      return;
    }
    const state = this.node.store.load();
    const verified = verifyDestinationReceipt(receipt, {
      recipientPublicKey: peer.public_key,
      recipientKeyring: this.node.peerKeyring(receipt.recipient_node_id) ?? undefined,
      expected: {
        originNodeId: this.node.identity.node_id,
        workspaceId: state?.workspace_id ?? undefined,
        recipientNodeId: receipt.recipient_node_id,
      },
    });
    if (!verified.ok) {
      this.engine.recordRefusal("federation_receipt_invalid", verified.detail, receipt.recipient_node_id);
      return;
    }
    const recorded = this.engine.recordDestinationReceipt(receipt as FederationDestinationReceipt);
    if (!recorded.ok) this.engine.recordRefusal(recorded.code ?? "federation_receipt_invalid", recorded.detail, receipt.recipient_node_id);
  }

  /**
   * Read-only retention diagnostics for soak/memory measurement. These counters
   * expose intended bounded state; they do not force GC or restart anything.
   */
  diagnostics(): {
    replica_events: number;
    replica_event_index: number;
    outbound_queued: number;
    outbound_sent: number;
    outbound_destination_receipts: number;
    outbound_relay_receipts: number;
  } {
    const outbound = this.engine.outboundState();
    return {
      replica_events: this.replicaStore.eventCount,
      replica_event_index: this.replicaStore.eventByIdCount,
      outbound_queued: outbound.queued.length,
      outbound_sent: outbound.sent.length,
      outbound_destination_receipts: outbound.destination_receipts,
      outbound_relay_receipts: outbound.relay_receipts,
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.node.setReplicationHandler(null);
    try {
      this.replicaStore.close();
    } catch {
      // Derived indexes may fail; the event log is already durable.
    }
  }
}

export type { ReplicationHooks };
