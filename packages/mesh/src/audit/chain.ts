/**
 * SHA-256 hash-chained audit trail (schema.md §3.16, design-brief D4/D9).
 *
 * Append-only: each record carries `prev_hash` and `hash`, where
 * `hash = sha256(canonical(record without hash))`. Verification recomputes the
 * chain from disk. A broken chain blocks daemon start (fail closed), and a
 * deleted or edited line is reported with the sequence number where the break
 * was detected.
 */
import fs from "node:fs";
import path from "node:path";
import { canonicalJson } from "../protocol/canonical.js";
import { nowIso } from "../protocol/ids.js";
import { ensureDir0700, sha256Tag, writeFile0600 } from "../store/fsutil.js";

export const AUDIT_GENESIS_HASH = `sha256:${"0".repeat(64)}`;

export interface AuditRecord {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  entity_type: string;
  entity_id: string | null;
  before_hash: string | null;
  after_hash: string | null;
  detail: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

export interface AuditAppendInput {
  actor: string;
  action: string;
  entity_type: string;
  entity_id?: string | null;
  before_hash?: string | null;
  after_hash?: string | null;
  detail?: Record<string, unknown>;
  ts?: string;
}

export interface AuditVerification {
  ok: boolean;
  entries: number;
  last_hash: string;
  broken_at?: number;
  reason?: string;
}

export class AuditChainBrokenError extends Error {
  readonly brokenAt: number;
  constructor(file: string, brokenAt: number, reason: string) {
    super(`audit chain at ${file} is broken at seq ${brokenAt}: ${reason}`);
    this.name = "AuditChainBrokenError";
    this.brokenAt = brokenAt;
  }
}

function recordHash(record: Omit<AuditRecord, "hash">): string {
  return sha256Tag(canonicalJson(record));
}

function parseAuditLines(buffer: Buffer): { records: AuditRecord[]; trailing: number } {
  const records: AuditRecord[] = [];
  let start = 0;
  let trailing = 0;
  while (start < buffer.length) {
    const newline = buffer.indexOf(0x0a, start);
    if (newline === -1) {
      trailing = buffer.length - start;
      break;
    }
    const line = buffer.subarray(start, newline).toString("utf8").trim();
    start = newline + 1;
    if (line.length === 0) continue;
    records.push(JSON.parse(line) as AuditRecord);
  }
  return { records, trailing };
}

/** Verify an audit file on disk without opening a writable chain. */
export function verifyAuditFile(file: string): AuditVerification {
  if (!fs.existsSync(file)) {
    return { ok: true, entries: 0, last_hash: AUDIT_GENESIS_HASH };
  }
  let parsed: ReturnType<typeof parseAuditLines>;
  try {
    parsed = parseAuditLines(fs.readFileSync(file));
  } catch {
    return { ok: false, entries: 0, last_hash: AUDIT_GENESIS_HASH, broken_at: 1, reason: "unparseable_record" };
  }
  if (parsed.trailing > 0) {
    return {
      ok: false,
      entries: parsed.records.length,
      last_hash: parsed.records.at(-1)?.hash ?? AUDIT_GENESIS_HASH,
      broken_at: parsed.records.length + 1,
      reason: "torn_tail",
    };
  }
  let prev = AUDIT_GENESIS_HASH;
  for (let index = 0; index < parsed.records.length; index += 1) {
    const record = parsed.records[index];
    const expectedSeq = index + 1;
    if (record.seq !== expectedSeq) {
      return {
        ok: false,
        entries: index,
        last_hash: prev,
        broken_at: expectedSeq,
        reason: `seq_gap:found_${record.seq}`,
      };
    }
    if (record.prev_hash !== prev) {
      return { ok: false, entries: index, last_hash: prev, broken_at: record.seq, reason: "prev_hash_mismatch" };
    }
    const { hash, ...rest } = record;
    if (recordHash(rest) !== hash) {
      return { ok: false, entries: index, last_hash: prev, broken_at: record.seq, reason: "hash_mismatch" };
    }
    prev = hash;
  }
  return { ok: true, entries: parsed.records.length, last_hash: prev };
}

export class AuditChain {
  readonly file: string;
  private fd: number;
  private nextSeq = 1;
  private lastHash = AUDIT_GENESIS_HASH;

  constructor(options: { file: string; verifyOnOpen?: boolean }) {
    this.file = options.file;
    ensureDir0700(path.dirname(options.file));
    if (options.verifyOnOpen !== false) {
      const verification = verifyAuditFile(this.file);
      if (!verification.ok) {
        throw new AuditChainBrokenError(this.file, verification.broken_at ?? 0, verification.reason ?? "unknown");
      }
      this.nextSeq = verification.entries + 1;
      this.lastHash = verification.last_hash;
    } else if (fs.existsSync(this.file)) {
      const verification = verifyAuditFile(this.file);
      this.nextSeq = verification.entries + 1;
      this.lastHash = verification.last_hash;
    }
    if (!fs.existsSync(this.file)) writeFile0600(this.file, "");
    this.fd = fs.openSync(this.file, "a", 0o600);
  }

  get length(): number {
    return this.nextSeq - 1;
  }

  get hash(): string {
    return this.lastHash;
  }

  append(input: AuditAppendInput): AuditRecord {
    const unsigned: Omit<AuditRecord, "hash"> = {
      seq: this.nextSeq,
      ts: input.ts ?? nowIso(),
      actor: input.actor,
      action: input.action,
      entity_type: input.entity_type,
      entity_id: input.entity_id ?? null,
      before_hash: input.before_hash ?? null,
      after_hash: input.after_hash ?? null,
      detail: input.detail ?? {},
      prev_hash: this.lastHash,
    };
    const record: AuditRecord = { ...unsigned, hash: recordHash(unsigned) };
    fs.writeSync(this.fd, `${JSON.stringify(record)}\n`);
    fs.fsyncSync(this.fd);
    this.nextSeq += 1;
    this.lastHash = record.hash;
    return record;
  }

  verify(): AuditVerification {
    return verifyAuditFile(this.file);
  }

  readAll(): AuditRecord[] {
    if (!fs.existsSync(this.file)) return [];
    const { records } = parseAuditLines(fs.readFileSync(this.file));
    return records;
  }

  /**
   * Test hook: rewrite one stored record so tamper detection can be proven.
   * Production code never calls this; the suite names it explicitly.
   */
  tamperForTest(seq: number, mutate: (record: AuditRecord) => AuditRecord): void {
    const records = this.readAll();
    const index = records.findIndex((record) => record.seq === seq);
    if (index === -1) throw new Error(`audit seq ${seq} not found`);
    records[index] = mutate({ ...records[index] });
    fs.closeSync(this.fd);
    writeFile0600(this.file, records.map((record) => JSON.stringify(record)).join("\n") + "\n");
    this.fd = fs.openSync(this.file, "a", 0o600);
  }

  /** Test hook: delete one stored line, the tamper the suite calls out. */
  deleteLineForTest(seq: number): void {
    const records = this.readAll().filter((record) => record.seq !== seq);
    fs.closeSync(this.fd);
    writeFile0600(this.file, records.map((record) => JSON.stringify(record)).join("\n") + "\n");
    this.fd = fs.openSync(this.file, "a", 0o600);
  }

  close(): void {
    try {
      fs.fsyncSync(this.fd);
    } finally {
      fs.closeSync(this.fd);
    }
  }
}
