/**
 * Phase 7.2 — federation replication engine (node side).
 *
 * Two durable halves, both local-first:
 *
 *   OUTBOUND (`replication/outbound.json`): local events are batched, signed and
 *   queued *before* any network I/O. `origin_seq` and `prev_batch_hash` are
 *   persisted in the same atomic file as the queued signed batch, so a crash can
 *   neither skip a sequence number nor reuse one. The queue is bounded; when the
 *   relay is down, local work continues and the queue simply stops accepting
 *   more batches until the relay recovers. Batches are retried with the same
 *   batch id/seq (at-least-once; the receiver is idempotent).
 *
 *   INBOUND (`replication/origins/<hash>.json`): per-origin cursor
 *   `{last_seq, last_batch_hash, seen_event_ids, accepted_batches}` plus held
 *   gap batches and `pending_events`. A batch is verified (signature, workspace,
 *   protocol, chain, replay window, rate) and decrypted before anything is
 *   committed. The cursor/chain and the pending application set are written in
 *   ONE atomic rename; then events are materialized into the local store
 *   (idempotent by event_id) and pending is cleared. A crash after the commit
 *   but before/during materialization leaves pending events on disk; the next
 *   start re-applies them idempotently — no lost event and no duplicate apply.
 *
 * Ordering is only per origin. There is no global order and no exactly-once
 * claim. A gap is held, never jumped, and surfaces `federation_sequence_gap`
 * until the missing batch is replayed or an operator resyncs.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  FederationError,
  FEDERATION_BATCH_MAX_EVENTS,
  FEDERATION_BATCH_MAX_GAP,
  FEDERATION_BATCH_MAX_HELD,
  FEDERATION_BATCH_MAX_SEEN_BATCHES,
  FEDERATION_BATCH_MAX_SEEN_EVENTS,
  FEDERATION_BATCH_RATE_PER_MINUTE,
  FEDERATION_BATCH_REPLAY_WINDOW_MS,
  FEDERATION_OUTBOUND_MAX_BATCHES,
  FEDERATION_PROTOCOL_VERSION,
  type FederationBatch,
  type FederationBatchEvent,
  type FederationDestinationReceipt,
  type FederationErrorCode,
  type FederationKeyring,
  type FederationRelayReceipt,
} from "./protocol.js";
import type { NodeIdentity } from "./identity.js";
import {
  FEDERATION_BATCH_GENESIS_HASH,
  createFederationBatch,
  federationBatchHash,
  isDestinationReceipt,
  isRelayReceipt,
  validateBatchShape,
  verifyFederationBatch,
} from "./batch.js";
import { canonicalJson } from "../protocol/canonical.js";
import { atomicWriteFile0600, ensureDir0700, readJsonFile, sha256Hex } from "../store/fsutil.js";
import { federationDir } from "./paths.js";

export const REPLICATION_OUTBOUND_SCHEMA = "usb-mesh-federation-outbound/v1";
export const REPLICATION_ORIGIN_SCHEMA = "usb-mesh-federation-origin/v1";

export interface ReplicatedEvent {
  event_id: string;
  event: Record<string, unknown>;
  content: Record<string, unknown> | null;
  /** Decrypted plaintext when `content` was an E2E envelope. */
  plaintext: string | null;
}

export interface ReplicationHooks {
  afterCommitBeforeApply?: (origin: string, batch: FederationBatch) => void;
  afterApplyBeforeClear?: (origin: string, batch: FederationBatch) => void;
}

export interface InboundOptions {
  /** Public key of the paired origin; the batch signature is verified against it. */
  originPublicKey?: string | null;
  /** Authorized origin keys from the verified stable-id rotation chain. */
  originKeyring?: FederationKeyring | null;
  /** Result of node-level pairing/revocation/distrust/freshness authorization. */
  authorized?: { ok: boolean; code?: FederationErrorCode | null; detail?: string };
  expectedWorkspaceId?: string;
  expectedRecipientNodeId?: string;
  /** Decrypt an E2E `content` envelope; a throw/hard failure refuses the batch. */
  decryptContent?: (content: Record<string, unknown>, item: FederationBatchEvent) => unknown;
  now?: number;
}

export interface InboundAcceptedBatch {
  batch: FederationBatch;
  applied_seq: number;
  duplicate: boolean;
}

export interface InboundResult {
  ok: boolean;
  code: FederationErrorCode | null;
  detail: string;
  batch?: FederationBatch;
  accepted: InboundAcceptedBatch[];
  gap?: { expected_seq: number; received_seq: number; resync_required: boolean };
  /** Duplicate/replayed batch that matched an already-accepted batch id. */
  duplicate?: boolean;
  applied_seq?: number;
}

export interface ReplicationEngineOptions {
  stateRoot: string;
  workspaceId: string;
  identity: NodeIdentity;
  sink?: (item: ReplicatedEvent) => void;
  decryptContent?: (content: Record<string, unknown>, item: FederationBatchEvent) => unknown;
  maxEventsPerBatch?: number;
  maxBatchBytes?: number;
  maxGap?: number;
  maxHeld?: number;
  maxSeenEvents?: number;
  maxAcceptedBatches?: number;
  maxOrigins?: number;
  maxRatePerMinute?: number;
  replayWindowMs?: number;
  maxOutboundBatches?: number;
  hooks?: ReplicationHooks;
  now?: () => number;
}

interface OriginFile {
  schema: typeof REPLICATION_ORIGIN_SCHEMA;
  workspace_id: string;
  origin_node_id: string;
  last_seq: number;
  last_batch_hash: string;
  seen_event_ids: string[];
  accepted_batches: Array<{ batch_id: string; seq: number; hash: string; accepted_at: string }>;
  held: FederationBatch[];
  pending_events: ReplicatedEvent[];
  pending_batch_ids: string[];
  gap: { expected_seq: number; received_seq: number; detected_at: string } | null;
  rate_window_start: number;
  rate_count: number;
  updated_at: string;
}

interface OutboundQueued {
  batch: FederationBatch;
  queued_at: string;
  relay_receipt: FederationRelayReceipt | null;
}

interface OutboundSent {
  batch_id: string;
  origin_seq: number;
  workspace_id: string;
  recipients: string[];
  sent_at: string;
  relay_status: FederationRelayReceipt["status"];
  destination_receipt: FederationDestinationReceipt | null;
}

interface OutboundFile {
  schema: typeof REPLICATION_OUTBOUND_SCHEMA;
  workspace_id: string;
  origin_node_id: string;
  next_seq: number;
  last_batch_hash: string;
  queued: OutboundQueued[];
  sent: OutboundSent[];
  destination_receipts: FederationDestinationReceipt[];
  relay_receipts: FederationRelayReceipt[];
  source_cursor: number;
  updated_at: string;
}

export type OutboundResult =
  | { ok: true; batch: FederationBatch; queued: number }
  | { ok: false; code: FederationErrorCode; detail: string };

/**
 * Read local FileStore events after a sequence without opening the store for
 * writing (safe alongside a running local daemon). A trailing torn line is
 * ignored here; the local store's own recovery owns the log.
 */
export function readLocalStoreEventsAfter(
  workspaceStateDir: string,
  afterSeq: number,
  limit = FEDERATION_BATCH_MAX_EVENTS,
): Array<{ seq: number; event: Record<string, unknown> }> {
  const file = path.join(workspaceStateDir, "events.jsonl");
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return [];
  }
  const out: Array<{ seq: number; event: Record<string, unknown> }> = [];
  for (const line of text.split("\n")) {
    if (line.trim().length === 0) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      break; // torn tail; local store will heal it
    }
    if (typeof parsed !== "object" || parsed === null) continue;
    const event = parsed as Record<string, unknown>;
    if (typeof event.seq !== "number" || event.seq <= afterSeq) continue;
    out.push({ seq: event.seq, event });
    if (out.length >= limit) break;
  }
  return out;
}

export function defaultReplicationDir(stateRoot: string): string {
  return path.join(federationDir(stateRoot), "replication");
}

function originsDir(dir: string): string {
  return path.join(dir, "origins");
}

function originFile(dir: string, originNodeId: string): string {
  return path.join(originsDir(dir), `${sha256Hex(originNodeId)}.json`);
}

function originIdFromFile(file: string): string | null {
  const parsed = readJsonFile<OriginFile>(file);
  return parsed?.origin_node_id ?? null;
}

/** Existing but corrupt replication state must fail closed, never reset to genesis. */
function readReplicationState<T>(file: string, label: string): T | null {
  if (!fs.existsSync(file)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new FederationError("federation_state_corrupt", `${label} exists but is not valid JSON`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new FederationError("federation_state_corrupt", `${label} is not a JSON object`);
  }
  return parsed as T;
}

export class FederationReplicationEngine {
  readonly stateRoot: string;
  readonly workspaceId: string;
  readonly identity: NodeIdentity;
  readonly dir: string;
  private readonly options: ReplicationEngineOptions;
  private readonly sink: ((item: ReplicatedEvent) => void) | null;
  private readonly hooks: ReplicationHooks;

  constructor(options: ReplicationEngineOptions) {
    this.options = options;
    this.stateRoot = options.stateRoot;
    this.workspaceId = options.workspaceId;
    this.identity = options.identity;
    this.dir = defaultReplicationDir(options.stateRoot);
    this.sink = options.sink ?? null;
    this.hooks = options.hooks ?? {};
    ensureDir0700(this.dir);
    ensureDir0700(originsDir(this.dir));
  }

  private now(): number {
    return (this.options.now ?? Date.now)();
  }

  /* ------------------------------------------------------------------ */
  /* Outbound                                                            */
  /* ------------------------------------------------------------------ */

  private outboundPath(): string {
    return path.join(this.dir, "outbound.json");
  }

  private loadOutbound(): OutboundFile {
    const parsed = readReplicationState<OutboundFile>(this.outboundPath(), "outbound replication state");
    if (parsed) {
      if (parsed.schema !== REPLICATION_OUTBOUND_SCHEMA) {
        throw new FederationError("federation_state_corrupt", "outbound replication state schema is invalid");
      }
      if (parsed.workspace_id !== this.workspaceId || parsed.origin_node_id !== this.identity.node_id) {
        throw new FederationError("federation_workspace_mismatch", "outbound replication state belongs to another node/workspace");
      }
      return parsed;
    }
    return {
      schema: REPLICATION_OUTBOUND_SCHEMA,
      workspace_id: this.workspaceId,
      origin_node_id: this.identity.node_id,
      next_seq: 1,
      last_batch_hash: FEDERATION_BATCH_GENESIS_HASH,
      queued: [],
      sent: [],
      destination_receipts: [],
      relay_receipts: [],
      source_cursor: 0,
      updated_at: new Date(this.now()).toISOString(),
    };
  }

  private saveOutbound(state: OutboundFile): void {
    state.updated_at = new Date(this.now()).toISOString();
    atomicWriteFile0600(this.outboundPath(), `${JSON.stringify(state, null, 2)}\n`);
  }

  outboundState(): {
    next_seq: number;
    last_batch_hash: string;
    queued: Array<{ batch_id: string; origin_seq: number; recipients: string[] }>;
    sent: Array<{ batch_id: string; origin_seq: number; relay_status: string; destination_receipt: boolean }>;
    destination_receipts: number;
    relay_receipts: number;
    source_cursor: number;
  } {
    const state = this.loadOutbound();
    return {
      next_seq: state.next_seq,
      last_batch_hash: state.last_batch_hash,
      queued: state.queued.map((entry) => ({
        batch_id: entry.batch.batch_id,
        origin_seq: entry.batch.origin_seq,
        recipients: entry.batch.recipients,
      })),
      sent: state.sent.map((entry) => ({
        batch_id: entry.batch_id,
        origin_seq: entry.origin_seq,
        relay_status: entry.relay_status,
        destination_receipt: entry.destination_receipt !== null,
      })),
      destination_receipts: state.destination_receipts.length,
      relay_receipts: state.relay_receipts.length,
      source_cursor: state.source_cursor,
    };
  }

  /** Queue already-built local events (bounded; returns the signed batch). */
  enqueueEvents(
    events: FederationBatchEvent[],
    recipients: string[],
    options: { receiptFor?: string | null; now?: number } = {},
  ): OutboundResult {
    if (events.length === 0) return { ok: false, code: "federation_invalid_message", detail: "no events to replicate" };
    if (events.length > this.maxEvents()) {
      return { ok: false, code: "federation_batch_too_large", detail: "event chunk exceeds the batch event limit" };
    }
    const state = this.loadOutbound();
    if (state.queued.length >= this.maxOutbound()) {
      return { ok: false, code: "federation_queue_full", detail: "outbound replication queue is full (local-first backpressure)" };
    }
    try {
      const batch = createFederationBatch({
        identity: this.identity as never,
        workspaceId: this.workspaceId,
        originSeq: state.next_seq,
        prevBatchHash: state.last_batch_hash,
        recipients,
        events,
        receiptFor: options.receiptFor ?? null,
        now: options.now ?? this.now(),
      });
      state.queued.push({ batch, queued_at: new Date(options.now ?? this.now()).toISOString(), relay_receipt: null });
      state.next_seq += 1;
      state.last_batch_hash = federationBatchHash(batch);
      this.saveOutbound(state);
      return { ok: true, batch, queued: state.queued.length };
    } catch (error) {
      if (error instanceof FederationError) return { ok: false, code: error.code, detail: error.message };
      return { ok: false, code: "federation_invalid_message", detail: error instanceof Error ? error.message : String(error) };
    }
  }

  /**
   * Local-first pull: read new local FileStore events after `source_cursor`,
   * split into bounded signed batches and persist them + the cursor atomically.
   */
  pullFromLocalStore(
    workspaceStateDir: string,
    recipients: string[],
    options: { maxBatches?: number; now?: number } = {},
  ): { ok: boolean; code: FederationErrorCode | null; batches: FederationBatch[]; detail: string } {
    const state = this.loadOutbound();
    const batches: FederationBatch[] = [];
    const maxBatches = Math.max(1, options.maxBatches ?? 8);
    let cursor = state.source_cursor;
    while (batches.length < maxBatches) {
      if (state.queued.length >= this.maxOutbound()) {
        return { ok: batches.length > 0, code: "federation_queue_full", batches, detail: "outbound queue is full; source cursor held" };
      }
      const pendingEvents = readLocalStoreEventsAfter(workspaceStateDir, cursor, this.maxEvents());
      if (pendingEvents.length === 0) break;
      const batchEvents: FederationBatchEvent[] = pendingEvents.map((entry) => ({
        event_id: typeof entry.event.id === "string" ? entry.event.id : `evt_local_${entry.seq}`,
        event: entry.event,
      }));
      let batch: FederationBatch;
      try {
        batch = createFederationBatch({
          identity: this.identity as never,
          workspaceId: this.workspaceId,
          originSeq: state.next_seq,
          prevBatchHash: state.last_batch_hash,
          recipients,
          events: batchEvents,
          now: options.now ?? this.now(),
        });
      } catch (error) {
        if (error instanceof FederationError && error.code === "federation_batch_too_large" && batchEvents.length > 1) {
          // Split the chunk and retry on the next tick with a smaller read.
          const half = Math.floor(batchEvents.length / 2);
          const smaller = pendingEvents.slice(0, half);
          const smallerBatch = createFederationBatch({
            identity: this.identity as never,
            workspaceId: this.workspaceId,
            originSeq: state.next_seq,
            prevBatchHash: state.last_batch_hash,
            recipients,
            events: smaller.map((entry) => ({
              event_id: typeof entry.event.id === "string" ? entry.event.id : `evt_local_${entry.seq}`,
              event: entry.event,
            })),
            now: options.now ?? this.now(),
          });
          state.queued.push({ batch: smallerBatch, queued_at: new Date(options.now ?? this.now()).toISOString(), relay_receipt: null });
          state.next_seq += 1;
          state.last_batch_hash = federationBatchHash(smallerBatch);
          cursor = smaller[smaller.length - 1].seq;
          state.source_cursor = cursor;
          this.saveOutbound(state);
          batches.push(smallerBatch);
          continue;
        }
        const code = error instanceof FederationError ? error.code : "federation_invalid_message";
        return { ok: batches.length > 0, code, batches, detail: error instanceof Error ? error.message : String(error) };
      }
      state.queued.push({ batch, queued_at: new Date(options.now ?? this.now()).toISOString(), relay_receipt: null });
      state.next_seq += 1;
      state.last_batch_hash = federationBatchHash(batch);
      cursor = pendingEvents[pendingEvents.length - 1].seq;
      state.source_cursor = cursor;
      this.saveOutbound(state);
      batches.push(batch);
    }
    return { ok: true, code: null, batches, detail: "pulled" };
  }

  queuedBatches(): FederationBatch[] {
    return this.loadOutbound().queued.map((entry) => entry.batch);
  }

  /** Process a relay-signed receipt: acceptance only, never delivery. */
  recordRelayReceipt(receipt: FederationRelayReceipt): { ok: boolean; code: FederationErrorCode | null; detail: string } {
    if (!isRelayReceipt(receipt)) {
      return { ok: false, code: "federation_receipt_invalid", detail: "not a relay receipt (a destination receipt must not be recorded as relay acceptance)" };
    }
    const state = this.loadOutbound();
    if (receipt.origin_node_id !== this.identity.node_id || receipt.workspace_id !== this.workspaceId) {
      return { ok: false, code: "federation_receipt_invalid", detail: "relay receipt belongs to another origin/workspace" };
    }
    const index = state.queued.findIndex((entry) => entry.batch.batch_id === receipt.batch_id);
    if (index === -1) {
      const already = state.sent.find((entry) => entry.batch_id === receipt.batch_id);
      if (!already) return { ok: false, code: "federation_receipt_invalid", detail: "relay receipt does not match a queued batch" };
      return { ok: true, code: null, detail: "relay receipt already recorded" };
    }
    const queued = state.queued[index];
    if (queued.batch.origin_seq !== receipt.origin_seq) {
      return { ok: false, code: "federation_receipt_invalid", detail: "relay receipt origin_seq does not match the batch" };
    }
    state.queued.splice(index, 1);
    state.sent.push({
      batch_id: queued.batch.batch_id,
      origin_seq: queued.batch.origin_seq,
      workspace_id: queued.batch.workspace_id,
      recipients: queued.batch.recipients,
      sent_at: new Date(this.now()).toISOString(),
      relay_status: receipt.status,
      destination_receipt: null,
    });
    state.sent = state.sent.slice(-this.maxSeenBatches() * 4);
    state.relay_receipts.push(receipt);
    state.relay_receipts = state.relay_receipts.slice(-this.maxSeenBatches());
    this.saveOutbound(state);
    return { ok: true, code: null, detail: "relay receipt recorded (acceptance/storage only)" };
  }

  /** Process a destination-signed receipt: the destination durably applied it. */
  recordDestinationReceipt(receipt: FederationDestinationReceipt): { ok: boolean; code: FederationErrorCode | null; detail: string } {
    if (!isDestinationReceipt(receipt)) {
      return { ok: false, code: "federation_receipt_invalid", detail: "not a destination receipt; a relay receipt is never delivery" };
    }
    const state = this.loadOutbound();
    if (receipt.origin_node_id !== this.identity.node_id || receipt.workspace_id !== this.workspaceId) {
      return { ok: false, code: "federation_receipt_invalid", detail: "destination receipt belongs to another origin/workspace" };
    }
    const sent = state.sent.find((entry) => entry.batch_id === receipt.batch_id);
    if (!sent) {
      return { ok: false, code: "federation_receipt_invalid", detail: "destination receipt does not match a sent batch" };
    }
    if (receipt.origin_seq !== sent.origin_seq || receipt.applied_seq !== sent.origin_seq) {
      return { ok: false, code: "federation_receipt_invalid", detail: "destination receipt sequence does not match the batch" };
    }
    if (!sent.recipients.includes(receipt.recipient_node_id)) {
      return { ok: false, code: "federation_receipt_invalid", detail: "destination receipt recipient was not a batch recipient" };
    }
    sent.destination_receipt = receipt;
    state.destination_receipts.push(receipt);
    state.destination_receipts = state.destination_receipts.slice(-this.maxSeenBatches());
    this.saveOutbound(state);
    return { ok: true, code: null, detail: "destination receipt recorded (durably applied)" };
  }

  destinationReceipts(): FederationDestinationReceipt[] {
    return [...this.loadOutbound().destination_receipts];
  }

  relayReceipts(): FederationRelayReceipt[] {
    return [...this.loadOutbound().relay_receipts];
  }

  /* ------------------------------------------------------------------ */
  /* Inbound                                                             */
  /* ------------------------------------------------------------------ */

  private originPath(originNodeId: string): string {
    return originFile(this.dir, originNodeId);
  }

  private loadOrigin(originNodeId: string): OriginFile {
    const parsed = readReplicationState<OriginFile>(this.originPath(originNodeId), "origin replication state");
    if (parsed) {
      if (parsed.schema !== REPLICATION_ORIGIN_SCHEMA) {
        throw new FederationError("federation_state_corrupt", "origin replication state schema is invalid");
      }
      if (parsed.workspace_id !== this.workspaceId || parsed.origin_node_id !== originNodeId) {
        throw new FederationError("federation_workspace_mismatch", "origin replication state belongs to another workspace");
      }
      return parsed;
    }
    return {
      schema: REPLICATION_ORIGIN_SCHEMA,
      workspace_id: this.workspaceId,
      origin_node_id: originNodeId,
      last_seq: 0,
      last_batch_hash: FEDERATION_BATCH_GENESIS_HASH,
      seen_event_ids: [],
      accepted_batches: [],
      held: [],
      pending_events: [],
      pending_batch_ids: [],
      gap: null,
      rate_window_start: 0,
      rate_count: 0,
      updated_at: new Date(this.now()).toISOString(),
    };
  }

  private saveOrigin(state: OriginFile): void {
    state.updated_at = new Date(this.now()).toISOString();
    atomicWriteFile0600(this.originPath(state.origin_node_id), `${JSON.stringify(state, null, 2)}\n`);
  }

  private maxEvents(): number {
    return Math.max(1, this.options.maxEventsPerBatch ?? FEDERATION_BATCH_MAX_EVENTS);
  }

  private maxOutbound(): number {
    return Math.max(1, this.options.maxOutboundBatches ?? FEDERATION_OUTBOUND_MAX_BATCHES);
  }

  private maxGap(): number {
    return Math.max(0, this.options.maxGap ?? FEDERATION_BATCH_MAX_GAP);
  }

  private maxHeld(): number {
    return Math.max(0, this.options.maxHeld ?? FEDERATION_BATCH_MAX_HELD);
  }

  private maxSeenEvents(): number {
    return Math.max(1, this.options.maxSeenEvents ?? FEDERATION_BATCH_MAX_SEEN_EVENTS);
  }

  private maxSeenBatches(): number {
    return Math.max(1, this.options.maxAcceptedBatches ?? FEDERATION_BATCH_MAX_SEEN_BATCHES);
  }

  private maxOrigins(): number {
    return Math.max(1, this.options.maxOrigins ?? 64);
  }

  private maxRate(): number {
    return Math.max(1, this.options.maxRatePerMinute ?? FEDERATION_BATCH_RATE_PER_MINUTE);
  }

  cursorOf(originNodeId: string): { last_seq: number; last_batch_hash: string; gap: OriginFile["gap"]; held: number } {
    const state = this.loadOrigin(originNodeId);
    return { last_seq: state.last_seq, last_batch_hash: state.last_batch_hash, gap: state.gap, held: state.held.length };
  }

  listOriginCursors(): Array<{ origin_node_id: string; last_seq: number; gap: boolean; held: number }> {
    const dir = originsDir(this.dir);
    let files: string[] = [];
    try {
      files = fs.readdirSync(dir).filter((name) => name.endsWith(".json"));
    } catch {
      return [];
    }
    const out: Array<{ origin_node_id: string; last_seq: number; gap: boolean; held: number }> = [];
    for (const file of files) {
      const parsed = readReplicationState<OriginFile>(path.join(dir, file), "origin cursor state");
      if (!parsed) continue;
      if (parsed.schema !== REPLICATION_ORIGIN_SCHEMA) {
        throw new FederationError("federation_state_corrupt", "origin cursor schema is invalid");
      }
      out.push({ origin_node_id: parsed.origin_node_id, last_seq: parsed.last_seq, gap: parsed.gap !== null, held: parsed.held.length });
    }
    return out;
  }

  /**
   * Verify and apply (or hold for a gap) one inbound batch. Returns the
   * destination receipt data for every batch that became durably applied.
   */
  receiveBatch(batch: FederationBatch, options: InboundOptions = {}): InboundResult {
    const refuse = (
      code: FederationErrorCode,
      detail: string,
      extra: Partial<InboundResult> = {},
    ): InboundResult => {
      this.recordRefusal(code, detail, batch?.origin_node_id ?? null);
      return { ok: false, code, detail, accepted: [], ...extra };
    };

    if (options.authorized && !options.authorized.ok) {
      return refuse(
        (options.authorized.code ?? "federation_not_paired") as FederationErrorCode,
        options.authorized.detail ?? "origin is not authorized for replication",
      );
    }

    const shape = validateBatchShape(batch, {
      maxEvents: this.maxEvents(),
      maxBytes: this.options.maxBatchBytes,
      replayWindowMs: this.options.replayWindowMs ?? FEDERATION_BATCH_REPLAY_WINDOW_MS,
      now: options.now ?? this.now(),
    });
    if (!shape.ok) return refuse(shape.code, shape.detail);
    if (batch.workspace_id !== (options.expectedWorkspaceId ?? this.workspaceId)) {
      return refuse("federation_workspace_mismatch", "batch workspace differs from this node");
    }
    const recipient = options.expectedRecipientNodeId ?? this.identity.node_id;
    if (!batch.recipients.includes(recipient)) {
      return refuse("federation_workspace_mismatch", "this node is not a recipient of the batch");
    }
    if (!options.originPublicKey && !options.originKeyring) {
      return refuse("federation_not_paired", "no pinned public key for the batch origin");
    }
    const verified = verifyFederationBatch(batch, {
      originPublicKey: options.originPublicKey ?? undefined,
      originKeyring: options.originKeyring ?? undefined,
      expectedWorkspaceId: options.expectedWorkspaceId ?? this.workspaceId,
      expectedRecipientNodeId: recipient,
      maxEvents: this.maxEvents(),
      maxBytes: this.options.maxBatchBytes,
      replayWindowMs: this.options.replayWindowMs ?? FEDERATION_BATCH_REPLAY_WINDOW_MS,
      now: options.now ?? this.now(),
    });
    if (!verified.ok) return refuse(verified.code ?? "federation_signature_invalid", verified.detail);

    const now = options.now ?? this.now();
    const originNodeId = batch.origin_node_id;
    if (!fs.existsSync(this.originPath(originNodeId))) {
      const dir = originsDir(this.dir);
      const count = fs.readdirSync(dir).filter((name) => name.endsWith(".json")).length;
      if (count >= this.maxOrigins()) {
        return refuse("federation_storage_limit", "origin storage limit reached");
      }
    }
    const origin = this.loadOrigin(originNodeId);
    const batchHash = federationBatchHash(batch);

    // Rate limit per origin (fixed one-minute window, persisted).
    if (now - origin.rate_window_start >= 60_000) {
      origin.rate_window_start = now;
      origin.rate_count = 0;
    }
    origin.rate_count += 1;
    if (origin.rate_count > this.maxRate()) {
      this.saveOrigin(origin);
      return refuse("federation_rate_limited", "per-origin batch rate limit exceeded");
    }

    // Exact duplicate of an already-accepted batch: idempotent, never re-applied.
    const acceptedRecord = origin.accepted_batches.find((entry) => entry.batch_id === batch.batch_id);
    if (acceptedRecord) {
      if (acceptedRecord.seq !== batch.origin_seq || acceptedRecord.hash !== batchHash) {
        this.saveOrigin(origin);
        return refuse("federation_replay", "batch id was already accepted with different content");
      }
      this.saveOrigin(origin);
      return {
        ok: true,
        code: null,
        detail: "duplicate batch already applied (idempotent)",
        batch,
        accepted: [{ batch, applied_seq: batch.origin_seq, duplicate: true }],
        duplicate: true,
        applied_seq: batch.origin_seq,
      };
    }

    // Replay/rollback: origin_seq must be strictly greater than the cursor.
    if (batch.origin_seq <= origin.last_seq) {
      this.saveOrigin(origin);
      return refuse("federation_replay", `origin_seq ${batch.origin_seq} is not above the cursor ${origin.last_seq}`);
    }

    // Missing sequence: hold, never jump.
    if (batch.origin_seq > origin.last_seq + 1) {
      const missing = batch.origin_seq - origin.last_seq - 1;
      const resyncRequired = missing > this.maxGap();
      if (!origin.held.some((entry) => entry.batch_id === batch.batch_id)) {
        if (origin.held.length >= this.maxHeld()) {
          this.saveOrigin(origin);
          return refuse("federation_storage_limit", "held gap batch limit reached");
        }
        origin.held.push(batch);
        origin.held.sort((a, b) => a.origin_seq - b.origin_seq);
      }
      origin.gap = { expected_seq: origin.last_seq + 1, received_seq: batch.origin_seq, detected_at: new Date(now).toISOString() };
      this.saveOrigin(origin);
      return {
        ok: false,
        code: "federation_sequence_gap",
        detail: resyncRequired
          ? `origin_seq ${batch.origin_seq} exceeds the bounded gap window; operator resync required`
          : `missing batches ${origin.last_seq + 1}..${batch.origin_seq - 1}; batch held for replay`,
        batch,
        accepted: [],
        gap: { expected_seq: origin.last_seq + 1, received_seq: batch.origin_seq, resync_required: resyncRequired },
      };
    }

    // seq == last + 1: chain check, pre-decrypt, then atomic commit.
    if (batch.prev_batch_hash !== origin.last_batch_hash) {
      this.saveOrigin(origin);
      return refuse("federation_chain_mismatch", "prev_batch_hash does not match the origin chain");
    }
    const prepared = this.prepareEvents(batch, options);
    if (!prepared.ok) {
      this.saveOrigin(origin);
      return refuse(prepared.code, prepared.detail);
    }
    const chain = this.commitBatch(origin, batch, batchHash, prepared.events, now);
    this.hooks.afterCommitBeforeApply?.(originNodeId, batch);
    this.applyPending(origin);
    this.hooks.afterApplyBeforeClear?.(originNodeId, batch);
    const accepted: InboundAcceptedBatch[] = chain.map((entry) => ({
      batch: entry.batch,
      applied_seq: entry.batch.origin_seq,
      duplicate: false,
    }));

    return {
      ok: true,
      code: null,
      detail: "batch applied",
      batch,
      accepted,
      applied_seq: origin.last_seq,
    };
  }

  private prepareEvents(
    batch: FederationBatch,
    options: InboundOptions,
  ): { ok: true; events: ReplicatedEvent[] } | { ok: false; code: FederationErrorCode; detail: string } {
    const events: ReplicatedEvent[] = [];
    for (const item of batch.events) {
      let content: Record<string, unknown> | null = null;
      let plaintext: string | null = null;
      if (item.content !== undefined && item.content !== null) {
        content = item.content;
        const decrypt = options.decryptContent ?? this.options.decryptContent;
        if (!decrypt) {
          return { ok: false, code: "federation_decrypt_failed", detail: "batch carries encrypted content but this node has no decryption context" };
        }
        try {
          const decrypted = decrypt(item.content, item);
          plaintext = typeof decrypted === "string"
            ? decrypted
            : Buffer.isBuffer(decrypted)
              ? decrypted.toString("utf8")
              : canonicalJson(decrypted);
        } catch (error) {
          const code = error instanceof FederationError ? error.code : "federation_decrypt_failed";
          return { ok: false, code, detail: error instanceof Error ? error.message : "E2E decryption failed" };
        }
      }
      events.push({ event_id: item.event_id, event: item.event, content, plaintext });
    }
    return { ok: true, events };
  }

  /** Atomically advance the cursor and append pending events (single rename). */
  private commitBatch(
    origin: OriginFile,
    batch: FederationBatch,
    batchHash: string,
    events: ReplicatedEvent[],
    now: number,
  ): Array<{ batch: FederationBatch }> {
    const applied: Array<{ batch: FederationBatch }> = [this.commitOne(origin, batch, batchHash, events, now)];
    // Drain any held batches that are now contiguous. They were verified when
    // held, but their chain link is re-checked against the current cursor.
    let progressed = true;
    while (progressed) {
      progressed = false;
      const next = origin.held.find((entry) => entry.origin_seq === origin.last_seq + 1);
      if (!next) break;
      if (next.prev_batch_hash !== origin.last_batch_hash) break;
      const nextHash = federationBatchHash(next);
      const nextPrepared = this.prepareEvents(next, {});
      if (!nextPrepared.ok) break;
      origin.held = origin.held.filter((entry) => entry.batch_id !== next.batch_id);
      applied.push(this.commitOne(origin, next, nextHash, nextPrepared.events, now));
      progressed = true;
    }
    if (!origin.held.some((entry) => entry.origin_seq === origin.last_seq + 1)) {
      origin.gap = origin.held.length === 0 ? null : { expected_seq: origin.last_seq + 1, received_seq: origin.held[0].origin_seq, detected_at: new Date(now).toISOString() };
    }
    this.saveOrigin(origin);
    return applied;
  }

  private commitOne(
    origin: OriginFile,
    batch: FederationBatch,
    batchHash: string,
    events: ReplicatedEvent[],
    now: number,
  ): { batch: FederationBatch } {
    const seen = new Set(origin.seen_event_ids);
    for (const item of events) {
      if (seen.has(item.event_id)) continue;
      seen.add(item.event_id);
      origin.seen_event_ids.push(item.event_id);
      origin.pending_events.push(item);
      if (!origin.pending_batch_ids.includes(batch.batch_id)) origin.pending_batch_ids.push(batch.batch_id);
    }
    // Fully duplicate batch events still advance the cursor (the batch itself
    // is new); no event is applied twice.
    origin.last_seq = batch.origin_seq;
    origin.last_batch_hash = batchHash;
    origin.accepted_batches.push({
      batch_id: batch.batch_id,
      seq: batch.origin_seq,
      hash: batchHash,
      accepted_at: new Date(now).toISOString(),
    });
    origin.accepted_batches = origin.accepted_batches.slice(-this.maxSeenBatches());
    if (origin.seen_event_ids.length > this.maxSeenEvents()) {
      origin.seen_event_ids = origin.seen_event_ids.slice(-this.maxSeenEvents());
    }
    origin.held = origin.held.filter((entry) => entry.batch_id !== batch.batch_id);
    this.saveOrigin(origin);
    return { batch };
  }

  /** Materialize committed pending events idempotently; clear pending after. */
  private applyPending(origin: OriginFile): void {
    if (origin.pending_events.length === 0) {
      if (origin.pending_batch_ids.length > 0) {
        origin.pending_batch_ids = [];
        this.saveOrigin(origin);
      }
      return;
    }
    let index = 0;
    try {
      for (; index < origin.pending_events.length; index += 1) {
        const item = origin.pending_events[index];
        if (this.sink) this.sink(item);
        else this.defaultSink(item);
      }
    } catch (error) {
      // Keep the not-yet-applied suffix in pending; applied events were
      // idempotent at the sink (dedupe by event id), so replay is safe.
      origin.pending_events = origin.pending_events.slice(index);
      this.saveOrigin(origin);
      throw error;
    }
    origin.pending_events = [];
    origin.pending_batch_ids = [];
    this.saveOrigin(origin);
  }

  private defaultSink(item: ReplicatedEvent): void {
    // Used only when no caller sink is supplied. The daemon runtime passes a
    // FileStore sink, which owns idempotent append. This fallback is append-only
    // and can be read back by tooling.
    const file = path.join(this.dir, "applied.jsonl");
    const fd = fs.openSync(file, "a", 0o600);
    try {
      fs.writeSync(fd, `${JSON.stringify(item)}\n`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  /**
   * Crash recovery: re-apply committed-but-not-materialized pending events for
   * every origin. Safe to call repeatedly (sink dedupes by event_id).
   */
  recoverPending(): { origins: number; events: number } {
    const dir = originsDir(this.dir);
    let files: string[] = [];
    try {
      files = fs.readdirSync(dir).filter((name) => name.endsWith(".json"));
    } catch {
      return { origins: 0, events: 0 };
    }
    let origins = 0;
    let events = 0;
    for (const file of files) {
      const origin = readReplicationState<OriginFile>(path.join(dir, file), "origin pending state");
      if (!origin) continue;
      if (origin.schema !== REPLICATION_ORIGIN_SCHEMA) {
        throw new FederationError("federation_state_corrupt", "origin pending state schema is invalid");
      }
      if (origin.pending_events.length === 0) continue;
      origins += 1;
      events += origin.pending_events.length;
      this.applyPending(origin);
    }
    return { origins, events };
  }

  /* ------------------------------------------------------------------ */
  /* Audit/refusals and resync                                           */
  /* ------------------------------------------------------------------ */

  private refusalPath(): string {
    return path.join(this.dir, "refusals.json");
  }

  recordRefusal(code: string, detail: string, originNodeId: string | null): void {
    const file = this.refusalPath();
    let list: Array<Record<string, unknown>> = [];
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as { refusals?: Array<Record<string, unknown>> };
      list = Array.isArray(parsed.refusals) ? parsed.refusals : [];
    } catch {
      list = [];
    }
    list.push({ code, detail: detail.slice(0, 500), origin_node_id: originNodeId, at: new Date(this.now()).toISOString() });
    list = list.slice(-64);
    atomicWriteFile0600(file, `${JSON.stringify({ schema: "usb-mesh-federation-replication-refusals/v1", refusals: list }, null, 2)}\n`);
  }

  refusals(): Array<Record<string, unknown>> {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.refusalPath(), "utf8")) as { refusals?: Array<Record<string, unknown>> };
      return parsed.refusals ?? [];
    } catch {
      return [];
    }
  }

  /**
   * Explicit resync request for an origin gap: asks the origin to replay from
   * `expected_seq` (bounded by the origin's own retained outbox/replay log). No
   * automatic jump is ever performed.
   */
  buildResyncRequest(originNodeId: string, now: number = this.now()): {
    origin_node_id: string;
    target_node_id: string;
    from_node_id: string;
    workspace_id: string;
    last_seq: number;
    last_batch_hash: string;
    requested_from_seq: number;
    issued_at: string;
  } {
    const origin = this.loadOrigin(originNodeId);
    return {
      origin_node_id: originNodeId,
      target_node_id: originNodeId,
      from_node_id: this.identity.node_id,
      workspace_id: this.workspaceId,
      last_seq: origin.last_seq,
      last_batch_hash: origin.last_batch_hash,
      requested_from_seq: origin.last_seq + 1,
      issued_at: new Date(now).toISOString(),
    };
  }
}

/** Shared constant used by tests/tools; also exported through federation index. */
export const REPLICATION_GENESIS_HASH = FEDERATION_BATCH_GENESIS_HASH;

/** Build an inbound batch event wrapper from a raw local mesh event. */
export function batchEventFromLocal(event: Record<string, unknown>): FederationBatchEvent {
  if (typeof event.id !== "string" || event.id.length === 0) {
    throw new FederationError("federation_invalid_message", "local event has no id");
  }
  return { event_id: event.id, event };
}

/** Canonical JSON helper for callers that need stable receipt/batch bytes. */
export function canonicalReplicationContext(value: unknown): string {
  return canonicalJson(value);
}

// Local re-export guard: the batch schema is part of the signed envelope and
// the relay protocol version is bound to it.
export const REPLICATION_PROTOCOL_VERSION = FEDERATION_PROTOCOL_VERSION;
