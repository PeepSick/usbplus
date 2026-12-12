/** Opaque replay cursors (protocol.md §7, schema.md §6). */
import { MeshError } from "./errors.js";

export function encodeCursor(logSeq: number): string {
  if (!Number.isSafeInteger(logSeq) || logSeq < 0) {
    throw new RangeError(`cannot encode cursor for log_seq ${String(logSeq)}`);
  }
  return Buffer.from(`v1:${logSeq}`, "utf8").toString("base64url");
}

/** Decode a cursor; a malformed cursor is a `conflict` per the protocol. */
export function decodeCursor(cursor: string): number {
  let decoded: string;
  try {
    decoded = Buffer.from(cursor, "base64url").toString("utf8");
  } catch {
    throw new MeshError("conflict", "cursor_invalid");
  }
  const match = /^v1:(\d+)$/.exec(decoded);
  if (!match) throw new MeshError("conflict", "cursor_invalid");
  const seq = Number(match[1]);
  if (!Number.isSafeInteger(seq) || seq < 0) throw new MeshError("conflict", "cursor_invalid");
  return seq;
}
