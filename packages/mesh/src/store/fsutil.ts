/**
 * Filesystem primitives for the FileStore and audit chain.
 *
 * Every directory is created 0700 and every file 0600 (owner-only). On Windows
 * the POSIX mode is best-effort; the intent (current user only) is documented in
 * schema.md §6. Nothing here assumes a database or a native module.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function sha256Tag(data: string | Buffer | unknown): string {
  const payload = typeof data === "string" || Buffer.isBuffer(data) ? data : JSON.stringify(data);
  return `sha256:${sha256Hex(payload)}`;
}

export function ensureDir0700(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodBestEffort(dir, 0o700);
}

function chmodBestEffort(target: string, mode: number): void {
  try {
    fs.chmodSync(target, mode);
  } catch {
    // Windows and some filesystems do not expose POSIX modes; the ACL intent is
    // documented in schema.md and tested on the three-OS matrix.
  }
}

export function writeFile0600(file: string, data: string | Buffer): void {
  fs.writeFileSync(file, data, { mode: 0o600 });
  chmodBestEffort(file, 0o600);
}

export function atomicWriteFile0600(file: string, data: string | Buffer): void {
  const dir = path.dirname(file);
  ensureDir0700(dir);
  const tmp = `${file}.tmp`;
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  chmodBestEffort(tmp, 0o600);
  fs.renameSync(tmp, file);
  chmodBestEffort(file, 0o600);
}

export function fsyncFile(fd: number): void {
  fs.fsyncSync(fd);
}

export function readJsonFile<T>(file: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as T;
  } catch {
    return null;
  }
}

export function defaultStateRoot(): string {
  const explicit = process.env.USB_MESH_HOME;
  if (explicit && explicit.length > 0) return path.resolve(explicit);
  const home = process.env.HOME ?? process.env.USERPROFILE ?? os.homedir();
  return path.join(home, ".usb-mesh");
}

export function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    // EPERM means the process exists but belongs to another user.
    return code === "EPERM";
  }
}

export function fileBytes(file: string): number {
  try {
    return fs.statSync(file).size;
  } catch {
    return 0;
  }
}
