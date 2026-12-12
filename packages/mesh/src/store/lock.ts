/**
 * `daemon.lock` — one live daemon per workspace, enforced with O_EXCL.
 *
 * Acquired *before* the store is opened: a second daemon must not even read a log
 * that another process is actively appending to (torn-tail recovery could
 * otherwise truncate a live write). A stale lock (dead pid, or older than 30 s)
 * may be reclaimed once, and the reclaim is audited by the caller.
 */
import fs from "node:fs";
import path from "node:path";
import { nowIso } from "../protocol/ids.js";
import { isProcessAlive, readJsonFile } from "./fsutil.js";

export const DAEMON_LOCK_STALE_MS = 30_000;

export interface DaemonLockMetadata {
  daemon_version: string;
  workspace_id?: string;
}

export interface DaemonLockAcquisition {
  lockPath: string;
  reclaimed: boolean;
}

export class DaemonLockedError extends Error {
  readonly pid: number | null;
  readonly lockPath: string;
  constructor(lockPath: string, pid: number | null) {
    super(`another USB mesh daemon holds ${lockPath}${pid ? ` (pid ${pid})` : ""}`);
    this.name = "DaemonLockedError";
    this.pid = pid;
    this.lockPath = lockPath;
  }
}

export function daemonLockPath(stateDir: string): string {
  return path.join(stateDir, "daemon.lock");
}

export function acquireDaemonLock(stateDir: string, metadata: DaemonLockMetadata): DaemonLockAcquisition {
  const lockPath = daemonLockPath(stateDir);
  let reclaimed = false;
  let fd: number;
  try {
    fd = fs.openSync(lockPath, "wx", 0o600);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "EEXIST") throw error;
    const existing = readJsonFile<{ pid?: number }>(lockPath);
    let stale = !existing || !isProcessAlive(existing.pid ?? -1);
    if (!stale) {
      try {
        stale = Date.now() - fs.statSync(lockPath).mtimeMs > DAEMON_LOCK_STALE_MS;
      } catch {
        stale = true;
      }
    }
    if (!stale) throw new DaemonLockedError(lockPath, existing?.pid ?? null);
    fs.unlinkSync(lockPath);
    reclaimed = true;
    fd = fs.openSync(lockPath, "wx", 0o600);
  }
  try {
    fs.writeSync(
      fd,
      JSON.stringify({
        pid: process.pid,
        started_at: nowIso(),
        daemon_version: metadata.daemon_version,
        workspace_id: metadata.workspace_id,
      }),
    );
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.chmodSync(lockPath, 0o600);
  } catch {
    // Windows: best effort.
  }
  return { lockPath, reclaimed };
}

export function refreshDaemonLock(lockPath: string): void {
  const now = new Date();
  try {
    fs.utimesSync(lockPath, now, now);
  } catch {
    // The lock disappearing is not fatal here; stop() reports it.
  }
}

export function releaseDaemonLock(lockPath: string, pid: number = process.pid): void {
  try {
    const existing = readJsonFile<{ pid?: number }>(lockPath);
    if (existing?.pid === pid) fs.unlinkSync(lockPath);
  } catch {
    // Already gone.
  }
}
