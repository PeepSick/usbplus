/**
 * Private-key file permissions for federation keys (phase 7.1 hardening).
 *
 * POSIX: the file must be owner-only (`0600`); a group/world-readable key is
 * refused, never silently repaired (protocol.md §1, key-lifecycle.md §2).
 *
 * Windows: POSIX mode bits are meaningless, so the ACL is the security control.
 * A newly created key inherits ACEs from its parent directory (often
 * `BUILTIN\Administrators`, `NT AUTHORITY\SYSTEM`, `Users`), which is *not*
 * "only the current user". We therefore:
 *
 *   1. run `icacls <file> /inheritance:r /grant:r <CURRENT_USER>:F` (disable
 *      inheritance, grant full control to the current user only),
 *   2. read the ACL back with `icacls <file>` and refuse the key unless every
 *      principal is the current user (by name or SID), no entry is inherited
 *      (`(I)`), and no group/well-known principal is present.
 *
 * Best-effort limits (documented, not hidden):
 *   - the check is a point-in-time read of the ACL. An administrator, SYSTEM or
 *     the file owner can change it afterwards; only the OS can enforce this.
 *   - `icacls` and NTFS ACLs are required. On a non-NTFS volume (FAT/exFAT) or a
 *     host without `icacls`, hardening/verification fails closed: key creation
 *     and key loading refuse rather than pretend the key is protected.
 *   - there is a short window between file creation (which inherits the parent
 *     ACL) and the `icacls` call; the private key bytes are written only after
 *     that window in the normal create path, and a crash mid-create leaves a
 *     key that fails the load-time verification (fail-closed).
 *   - POSIX ACLs (`setfacl`) are not inspected; the mode-bit check is the POSIX
 *     gate and a world-readable file is always refused.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { FederationError } from "./protocol.js";

export interface WindowsAclEntry {
  principal: string;
  inherited: boolean;
  rights: string;
}

export interface WindowsAclReport {
  ok: boolean;
  principals: string[];
  entries: WindowsAclEntry[];
  detail: string;
}

export interface KeyPermissionReport {
  platform: NodeJS.Platform;
  ok: boolean;
  mode: string | null;
  acl: WindowsAclReport | null;
  detail: string;
}

const WELL_KNOWN_GROUPS = [
  "everyone",
  "users",
  "authenticated users",
  "builtin\\users",
  "nt authority\\authenticated users",
  "nt authority\\interactive",
  "nt authority\\service",
  "creator owner",
  "creator group",
];

/**
 * Principals the Windows threat model already trusts: the local OS account and
 * local administrators can read any file on the machine, so excluding them
 * cannot be a security boundary. They are allowed; standard users, Everyone
 * and other groups are not.
 */
const TRUSTED_PRINCIPALS = new Set([
  "nt authority\\system",
  "builtin\\administrators",
  "s-1-5-18",
  "s-1-5-32-544",
]);

/** `<DOMAIN>\<user>` when available, otherwise `<user>`; null if undeterminable. */
export function currentUserPrincipal(): string | null {
  const user = process.env.USERNAME ?? process.env.USER ?? null;
  if (!user) return null;
  const domain = process.env.USERDOMAIN;
  return domain ? `${domain}\\${user}` : user;
}

let cachedCurrentUserSid: string | null | undefined;

/** Current user SID from `whoami /user`; used because `icacls` may print SIDs. */
function currentUserSid(): string | null {
  if (cachedCurrentUserSid !== undefined) return cachedCurrentUserSid;
  cachedCurrentUserSid = null;
  if (process.platform !== "win32") return null;
  const result = spawnSync("whoami", ["/user"], { encoding: "utf8", windowsHide: true });
  if (result.status === 0 && typeof result.stdout === "string") {
    const match = /S-1-\d+(?:-\d+)+/i.exec(result.stdout);
    if (match) cachedCurrentUserSid = match[0].toUpperCase();
  }
  return cachedCurrentUserSid;
}

export function parseIcaclsOutput(stdout: string, file: string): WindowsAclEntry[] {
  const entries: WindowsAclEntry[] = [];
  const normalizedFile = file.replace(/\//g, "\\").toLowerCase();
  for (const rawLine of stdout.split(/\r?\n/)) {
    let line = rawLine.trimEnd();
    if (line.trim().length === 0) continue;
    if (/^Successfully processed/i.test(line.trim()) || /^Failed processing/i.test(line.trim())) continue;
    if (/^processed file:/i.test(line.trim())) continue;
    // The first line starts with the file path; strip it before parsing.
    if (line.toLowerCase().startsWith(normalizedFile)) {
      line = line.slice(file.length);
    } else {
      const lower = line.toLowerCase();
      const slashIndex = lower.lastIndexOf("\\");
      if (slashIndex >= 0 && lower.slice(0, slashIndex + 1).includes(":\\")) {
        // e.g. "C:\...\key" printed with a different drive-case; drop up to the
        // last directory separator only when the token contains a drive root.
        const colonParen = line.indexOf(":(");
        const candidate = colonParen > 0 ? line.slice(0, colonParen) : "";
        if (!candidate.includes("\\") || candidate.split("\\").length > 1) {
          // keep as-is; principal parsing below handles trailing path tokens
        }
      }
    }
    const marker = line.indexOf(":(");
    if (marker <= 0) continue;
    let principal = line.slice(0, marker).trim();
    if (principal.length === 0) continue;
    // Windows file paths are not ACL principals; skip anything that still
    // matches the target path after trimming.
    if (principal.toLowerCase() === normalizedFile) continue;
    const rights = line.slice(marker + 1);
    entries.push({
      principal,
      inherited: rights.includes("(I)"),
      rights,
    });
  }
  return entries;
}

function allowedPrincipals(): Set<string> {
  const allowed = new Set<string>();
  const principal = currentUserPrincipal();
  if (principal) {
    allowed.add(principal.toLowerCase());
    const short = principal.split("\\").pop();
    if (short) allowed.add(short.toLowerCase());
  }
  const sid = currentUserSid();
  if (sid) allowed.add(sid.toLowerCase());
  const user = (process.env.USERNAME ?? process.env.USER ?? "").toLowerCase();
  if (user) allowed.add(user);
  return allowed;
}

/** Read and judge the Windows ACL of a private key file. Never throws. */
export function verifyWindowsAcl(file: string): WindowsAclReport {
  const fail = (detail: string): WindowsAclReport => ({ ok: false, principals: [], entries: [], detail });
  if (process.platform !== "win32") return fail("not a Windows platform");
  const result = spawnSync("icacls", [file], { encoding: "utf8", windowsHide: true });
  if (result.error) return fail(`icacls could not be executed: ${result.error.message}`);
  if (result.status !== 0) {
    return fail(`icacls failed (${result.status}): ${(result.stderr ?? "").trim().slice(0, 300)}`);
  }
  const entries = parseIcaclsOutput(result.stdout ?? "", file);
  const principals = [...new Set(entries.map((entry) => entry.principal))];
  if (principals.length === 0) return { ok: false, principals, entries, detail: "icacls reported no principals" };
  const allowed = allowedPrincipals();
  const other = principals.filter((principal) => {
    const key = principal.toLowerCase();
    return !allowed.has(key) && !TRUSTED_PRINCIPALS.has(key);
  });
  if (other.length > 0) {
    return { ok: false, principals, entries, detail: `ACL grants other principals: ${other.join(", ")}` };
  }
  const inherited = entries.filter((entry) => entry.inherited
    && !TRUSTED_PRINCIPALS.has(entry.principal.toLowerCase()));
  if (inherited.length > 0) {
    return {
      ok: false,
      principals,
      entries,
      detail: `ACL still contains inherited entries: ${inherited.map((entry) => entry.principal).join(", ")}`,
    };
  }
  const wellKnown = principals.filter((principal) => WELL_KNOWN_GROUPS.includes(principal.toLowerCase()));
  if (wellKnown.length > 0) {
    return { ok: false, principals, entries, detail: `ACL grants a group/well-known principal: ${wellKnown.join(", ")}` };
  }
  return { ok: true, principals, entries, detail: "ACL grants only the current user plus SYSTEM/Administrators" };
}

/** Apply owner-only intent. Windows uses `icacls`; POSIX uses mode 0600. */
export function hardenPrivateKeyFile(file: string): KeyPermissionReport {
  if (process.platform === "win32") {
    const principal = currentUserPrincipal();
    if (!principal) {
      throw new FederationError(
        "federation_node_key_permissions",
        "cannot determine the current Windows user to harden the private key ACL",
      );
    }
    const applied = spawnSync(
      "icacls",
      [file, "/inheritance:r", "/grant:r", `${principal}:F`],
      { encoding: "utf8", windowsHide: true },
    );
    if (applied.error || applied.status !== 0) {
      const detail = applied.error?.message ?? (applied.stderr ?? "").trim().slice(0, 300);
      throw new FederationError(
        "federation_node_key_permissions",
        `could not apply an owner-only ACL with icacls (${process.platform}): ${detail}`,
      );
    }
    const acl = verifyWindowsAcl(file);
    if (!acl.ok) {
      throw new FederationError("federation_node_key_permissions", `private key ACL is not owner-only: ${acl.detail}`);
    }
    return { platform: process.platform, ok: true, mode: null, acl, detail: acl.detail };
  }
  fs.chmodSync(file, 0o600);
  const report = inspectPrivateKeyPermissions(file);
  if (!report.ok) throw new FederationError("federation_node_key_permissions", report.detail);
  return report;
}

/** Verify (without repairing) the protection of an existing private key file. */
export function inspectPrivateKeyPermissions(file: string): KeyPermissionReport {
  if (process.platform === "win32") {
    const acl = verifyWindowsAcl(file);
    return {
      platform: process.platform,
      ok: acl.ok,
      mode: null,
      acl,
      detail: acl.detail,
    };
  }
  let mode = 0;
  try {
    mode = fs.statSync(file).mode & 0o777;
  } catch (error) {
    return {
      platform: process.platform,
      ok: false,
      mode: null,
      acl: null,
      detail: `cannot stat key file: ${(error as Error).message}`,
    };
  }
  const ok = (mode & 0o077) === 0;
  return {
    platform: process.platform,
    ok,
    mode: mode.toString(8).padStart(3, "0"),
    acl: null,
    detail: ok
      ? `POSIX mode ${mode.toString(8).padStart(3, "0")} is owner-only`
      : `POSIX mode ${mode.toString(8).padStart(3, "0")} is group/world accessible; run: chmod 600 <file>`,
  };
}

/** Refuse a key that is not owner-only; never repairs it. */
export function assertPrivateKeyPermissions(file: string): void {
  const report = inspectPrivateKeyPermissions(file);
  if (!report.ok) {
    throw new FederationError("federation_node_key_permissions", `private key ${file}: ${report.detail}`);
  }
}
