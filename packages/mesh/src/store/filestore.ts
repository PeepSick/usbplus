/**
 * `FileStore` — the reference `MeshStore` backend (design-brief D2,
 * schema.md §6).
 *
 * Append-only JSONL event log, fsync on every append, periodic materialized
 * snapshot, per-entity index files, a `daemon.lock` created with O_EXCL, and
 * torn-tail recovery. Replay is a first-class operation: the log is the source
 * of truth and the snapshot is derived.
 *
 * Permissions: directories 0700, files 0600. The private key material never
 * enters this directory (it live under `~/.usb-mesh/identity/`).
 */
import fs from "node:fs";
import path from "node:path";
import { canonicalJson } from "../protocol/canonical.js";
import { decodeCursor, encodeCursor } from "../protocol/cursor.js";
import { MeshError } from "../protocol/errors.js";
import { newEventId, nowIso } from "../protocol/ids.js";
import {
  atomicWriteFile0600,
  ensureDir0700,
  readJsonFile,
  sha256Tag,
  writeFile0600,
} from "./fsutil.js";
import {
  acquireDaemonLock as acquireLockFile,
  daemonLockPath,
  releaseDaemonLock as releaseLockFile,
  refreshDaemonLock as refreshLockFile,
} from "./lock.js";
import { reduceEvents, snapshotEntities } from "./reducer.js";
import type {
  AppendEventInput,
  ChainVerification,
  DeadLetterRecord,
  FileSnapshot,
  MeshEvent,
  MeshState,
  MeshStore,
  ReplayPage,
  SnapshotEntities,
} from "./types.js";

export const EVENTS_GENESIS_HASH = `sha256:${"0".repeat(64)}`;
export { DAEMON_LOCK_STALE_MS, DaemonLockedError } from "./lock.js";

export interface StoreFile {
  store_schema_version: 1;
  workspace_id: string;
  name: string;
  created_at: string;
  operator_token_hash: string;
}

export interface FileStoreOptions {
  stateDir: string;
  workspaceId?: string;
}

export class StoreCorruptError extends Error {
  readonly brokenAt: number;
  constructor(stateDir: string, brokenAt: number, reason: string) {
    super(`event log at ${stateDir} is corrupt at seq ${brokenAt}: ${reason}; refusing to start (fail closed)`);
    this.name = "StoreCorruptError";
    this.brokenAt = brokenAt;
  }
}

export interface TailTruncation {
  truncated_bytes: number;
  at_seq: number;
}

function eventHash(unsigned: Omit<MeshEvent, "hash">): string {
  return sha256Tag(canonicalJson(unsigned));
}

export function snapshotChecksum(snapshot: Omit<FileSnapshot, "checksum_sha256"> | FileSnapshot): string {
  const { checksum_sha256: _ignored, ...rest } = snapshot as FileSnapshot;
  return sha256Tag(
    canonicalJson({
      store_schema_version: rest.store_schema_version,
      workspace_id: rest.workspace_id,
      snapshot_seq: rest.snapshot_seq,
      entities: rest.entities,
    }),
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export class FileStore implements MeshStore {
  readonly stateDir: string;
  readonly workspaceId: string;
  readonly eventsPath: string;
  readonly indexesDir: string;
  readonly storeFile: StoreFile;
  readonly tailTruncated: TailTruncation | null;

  private events: MeshEvent[] = [];
  private eventById = new Map<string, MeshEvent>();
  private lastHash = EVENTS_GENESIS_HASH;
  private fd: number | null = null;
  private closed = false;
  private snapshotCache: FileSnapshot | null = null;
  private lockPathOwned: string | null = null;

  constructor(options: FileStoreOptions) {
    this.stateDir = path.resolve(options.stateDir);
    ensureDir0700(this.stateDir);
    this.indexesDir = path.join(this.stateDir, "indexes");
    ensureDir0700(this.indexesDir);
    this.eventsPath = path.join(this.stateDir, "events.jsonl");

    const storeFile = readJsonFile<StoreFile>(path.join(this.stateDir, "store.json"));
    if (!storeFile) {
      throw new Error(`no USB mesh store at ${this.stateDir}; run "usb mesh init" first`);
    }
    if (options.workspaceId !== undefined && storeFile.workspace_id !== options.workspaceId) {
      throw new Error(`store workspace ${storeFile.workspace_id} does not match ${options.workspaceId}`);
    }
    this.workspaceId = storeFile.workspace_id;
    this.storeFile = storeFile;

    this.tailTruncated = this.recover();
    if (!fs.existsSync(this.eventsPath)) writeFile0600(this.eventsPath, "");
    this.fd = fs.openSync(this.eventsPath, "a", 0o600);
    this.snapshotCache = this.loadLatestSnapshot();
  }

  // --- recovery -------------------------------------------------------------

  private recover(): TailTruncation | null {
    if (!fs.existsSync(this.eventsPath)) return null;
    const buffer = fs.readFileSync(this.eventsPath);
    const parsed: MeshEvent[] = [];
    let previousHash = EVENTS_GENESIS_HASH;
    let start = 0;
    let committedEnd = 0;
    let truncation: TailTruncation | null = null;

    while (start < buffer.length) {
      const newline = buffer.indexOf(0x0a, start);
      if (newline === -1) {
        // A trailing fragment without a newline is a torn append: discard it,
        // never interpret it (schema.md §6).
        truncation = {
          truncated_bytes: buffer.length - start,
          at_seq: parsed.length + 1,
        };
        break;
      }
      const line = buffer.subarray(start, newline).toString("utf8");
      const next = newline + 1;
      start = next;
      if (line.trim().length === 0) {
        committedEnd = next;
        continue;
      }
      let event: MeshEvent;
      try {
        const value: unknown = JSON.parse(line);
        if (!isRecord(value)) throw new Error("not an object");
        event = value as unknown as MeshEvent;
      } catch {
        throw new StoreCorruptError(this.stateDir, parsed.length + 1, "unparseable_record");
      }
      const expectedSeq = parsed.length + 1;
      if (event.v !== 1) throw new StoreCorruptError(this.stateDir, expectedSeq, "version_unsupported");
      if (event.seq !== expectedSeq) {
        throw new StoreCorruptError(this.stateDir, expectedSeq, `seq_gap:found_${String(event.seq)}`);
      }
      if (event.workspace_id !== this.storeFile.workspace_id) {
        throw new StoreCorruptError(this.stateDir, expectedSeq, "workspace_mismatch");
      }
      if (event.prev_hash !== previousHash) {
        throw new StoreCorruptError(this.stateDir, expectedSeq, "prev_hash_mismatch");
      }
      const { hash, ...unsigned } = event;
      if (eventHash(unsigned) !== hash) {
        throw new StoreCorruptError(this.stateDir, expectedSeq, "hash_mismatch");
      }
      parsed.push(event);
      previousHash = hash;
      committedEnd = next;
    }

    if (truncation) {
      const fd = fs.openSync(this.eventsPath, "r+");
      try {
        fs.ftruncateSync(fd, committedEnd);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    }

    this.events = parsed;
    this.eventById = new Map(parsed.map((event) => [event.id, event]));
    this.lastHash = previousHash;
    return truncation;
  }

  // --- appends --------------------------------------------------------------

  append(input: AppendEventInput): MeshEvent {
    if (this.closed || this.fd === null) throw new Error("store is closed");
    const id = input.id ?? newEventId();
    const existing = this.eventById.get(id);
    if (existing) return existing; // dedupe by event id

    const seq = this.lastSeq() + 1;
    const unsigned: Omit<MeshEvent, "hash"> = {
      v: 1,
      seq,
      id,
      ts: input.ts ?? nowIso(),
      workspace_id: this.workspaceId,
      type: input.type,
      actor: input.actor,
      entity_id: input.entity_id ?? null,
      scope: input.scope ?? {},
      payload: input.payload ?? {},
      prev_hash: this.lastHash,
    };
    const event: MeshEvent = { ...unsigned, hash: eventHash(unsigned) };
    fs.writeSync(this.fd, `${JSON.stringify(event)}\n`);
    fs.fsyncSync(this.fd);
    this.events.push(event);
    this.eventById.set(event.id, event);
    this.lastHash = event.hash;
    return event;
  }

  lastSeq(): number {
    return this.events.length === 0 ? 0 : this.events[this.events.length - 1].seq;
  }

  get lastHashValue(): string {
    return this.lastHash;
  }

  get eventCount(): number {
    return this.events.length;
  }

  /** Read-only diagnostics: retained idempotency map size (not a leak proof). */
  get eventByIdCount(): number {
    return this.eventById.size;
  }

  // --- reads and replay -----------------------------------------------------

  readAfter(seq: number, limit = 500): MeshEvent[] {
    const out: MeshEvent[] = [];
    for (const event of this.events) {
      if (event.seq <= seq) continue;
      out.push(event);
      if (out.length >= limit) break;
    }
    return out;
  }

  replay(cursor: string, limit = 500): ReplayPage {
    const after = decodeCursor(cursor);
    if (after > this.lastSeq()) {
      // A cursor from a different (or truncated) store. Version 1 has no
      // segments, so an old cursor is always replayable; a future cursor means
      // the caller must re-snapshot.
      return { items: [], cursor: encodeCursor(this.lastSeq()), has_more: false };
    }
    const items = this.readAfter(after, limit);
    const cursorSeq = items.length > 0 ? items[items.length - 1].seq : after;
    return {
      items,
      cursor: encodeCursor(cursorSeq),
      has_more: this.lastSeq() > cursorSeq,
    };
  }

  state(upToSeq?: number): MeshState {
    return reduceEvents(this.workspaceId, this.events, upToSeq);
  }

  verifyChain(): ChainVerification {
    if (!fs.existsSync(this.eventsPath)) return { ok: true, events: 0 };
    let buffer: Buffer;
    try {
      buffer = fs.readFileSync(this.eventsPath);
    } catch {
      return { ok: false, events: 0, broken_at: 1, reason: "unreadable" };
    }
    let start = 0;
    let count = 0;
    let previousHash = EVENTS_GENESIS_HASH;
    while (start < buffer.length) {
      const newline = buffer.indexOf(0x0a, start);
      if (newline === -1) {
        return {
          ok: false,
          events: count,
          broken_at: count + 1,
          reason: "torn_tail",
        };
      }
      const line = buffer.subarray(start, newline).toString("utf8");
      start = newline + 1;
      if (line.trim().length === 0) continue;
      let event: MeshEvent;
      try {
        event = JSON.parse(line) as MeshEvent;
      } catch {
        return { ok: false, events: count, broken_at: count + 1, reason: "unparseable_record" };
      }
      const expectedSeq = count + 1;
      if (event.seq !== expectedSeq) {
        return { ok: false, events: count, broken_at: expectedSeq, reason: `seq_gap:found_${String(event.seq)}` };
      }
      if (event.prev_hash !== previousHash) {
        return { ok: false, events: count, broken_at: event.seq, reason: "prev_hash_mismatch" };
      }
      const { hash, ...unsigned } = event;
      if (eventHash(unsigned) !== hash) {
        return { ok: false, events: count, broken_at: event.seq, reason: "hash_mismatch" };
      }
      previousHash = hash;
      count += 1;
    }
    return { ok: true, events: count };
  }

  // --- snapshots and indexes ------------------------------------------------

  writeSnapshot(): FileSnapshot {
    const state = this.state();
    const base: Omit<FileSnapshot, "checksum_sha256"> = {
      store_schema_version: 1,
      workspace_id: this.workspaceId,
      snapshot_seq: state.seq,
      cursor: state.cursor,
      created_at: nowIso(),
      entities: snapshotEntities(state),
    };
    const snapshot: FileSnapshot = { ...base, checksum_sha256: snapshotChecksum(base) };
    atomicWriteFile0600(
      path.join(this.stateDir, `snapshot-${state.seq}.json`),
      `${JSON.stringify(snapshot, null, 2)}\n`,
    );
    this.snapshotCache = snapshot;
    this.writeIndexes(state);
    this.pruneSnapshots();
    return snapshot;
  }

  latestSnapshot(): FileSnapshot | null {
    return this.snapshotCache;
  }

  snapshotFiles(): Array<{ seq: number; file: string }> {
    let names: string[];
    try {
      names = fs.readdirSync(this.stateDir);
    } catch {
      return [];
    }
    const out: Array<{ seq: number; file: string }> = [];
    for (const name of names) {
      const match = /^snapshot-(\d+)\.json$/.exec(name);
      if (!match) continue;
      out.push({ seq: Number(match[1]), file: path.join(this.stateDir, name) });
    }
    return out.sort((a, b) => b.seq - a.seq);
  }

  private loadLatestSnapshot(): FileSnapshot | null {
    for (const { file } of this.snapshotFiles()) {
      const snapshot = readJsonFile<FileSnapshot>(file);
      if (!snapshot) continue;
      if (snapshot.store_schema_version !== 1) continue;
      if (snapshot.workspace_id !== this.workspaceId) continue;
      if (snapshotChecksum(snapshot) !== snapshot.checksum_sha256) continue; // derived: discard
      return snapshot;
    }
    return null;
  }

  private pruneSnapshots(): void {
    const files = this.snapshotFiles();
    for (let index = 2; index < files.length; index += 1) {
      try {
        fs.unlinkSync(files[index].file);
      } catch {
        // Retention cleanup is best-effort; the newest verified snapshot stands.
      }
    }
  }

  private writeIndexes(state: MeshState): void {
    ensureDir0700(this.indexesDir);
    const indexes: Record<string, unknown> = {
      agents: state.agents,
      presence: state.presence,
      sessions: state.sessions,
      messages: state.messages,
      resources: {},
      locks: {},
      tasks: {},
      decisions: {},
    };
    for (const [name, value] of Object.entries(indexes)) {
      atomicWriteFile0600(path.join(this.indexesDir, `${name}.json`), `${JSON.stringify(value, null, 2)}\n`);
    }
  }

  // --- dead letters ---------------------------------------------------------

  get deadLettersPath(): string {
    return path.join(this.stateDir, "deadletters.jsonl");
  }

  /**
   * Append one dead-letter row and fsync it. Dead letters are a durable index
   * over the event log (schema.md §6), kept even though the log already carries
   * `message.dead_lettered`; replay from it is an explicit operator action.
   */
  appendDeadLetter(record: DeadLetterRecord): void {
    const file = this.deadLettersPath;
    const fd = fs.openSync(file, "a", 0o600);
    try {
      fs.writeSync(fd, `${JSON.stringify(record)}\n`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  readDeadLetters(): DeadLetterRecord[] {
    let text: string;
    try {
      text = fs.readFileSync(this.deadLettersPath, "utf8");
    } catch {
      return [];
    }
    const out: DeadLetterRecord[] = [];
    for (const line of text.split("\n")) {
      if (line.trim().length === 0) continue;
      try {
        out.push(JSON.parse(line) as DeadLetterRecord);
      } catch {
        // A torn dead-letter tail is not authoritative; the event log is.
      }
    }
    return out;
  }

  // --- daemon lock ----------------------------------------------------------

  get daemonLockPath(): string {
    return daemonLockPath(this.stateDir);
  }

  acquireDaemonLock(metadata: { daemon_version: string }): { reclaimed: boolean } {
    const acquired = acquireLockFile(this.stateDir, {
      daemon_version: metadata.daemon_version,
      workspace_id: this.workspaceId,
    });
    this.lockPathOwned = acquired.lockPath;
    return { reclaimed: acquired.reclaimed };
  }

  /** Adopt a lock the daemon acquired before opening the store. */
  adoptDaemonLock(lockPath: string): void {
    this.lockPathOwned = lockPath;
  }

  refreshDaemonLock(): void {
    if (!this.lockPathOwned) return;
    refreshLockFile(this.lockPathOwned);
  }

  releaseDaemonLock(): void {
    if (!this.lockPathOwned) return;
    releaseLockFile(this.lockPathOwned);
    this.lockPathOwned = null;
  }

  // --- shutdown -------------------------------------------------------------

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.fd !== null) {
      try {
        fs.fsyncSync(this.fd);
      } finally {
        fs.closeSync(this.fd);
        this.fd = null;
      }
    }
    try {
      this.writeIndexes(this.state());
    } catch {
      // Indexes are derived; the log is already durable.
    }
  }
}

export function openFileStore(options: FileStoreOptions): FileStore {
  return new FileStore(options);
}
