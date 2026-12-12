/**
 * Short-lived scoped session tokens (design-brief D4, schema.md §3.4).
 *
 * A session token is random, bound to workspace + agent + transport, stored only
 * as a SHA-256 hash, and never accepted on an operator route. An operator token
 * is a separate secret: agent keys and agent session tokens never gain operator
 * authority (D5).
 */
import crypto from "node:crypto";

export interface SessionScopes {
  workspace_id: string;
  project_id: string | null;
  agent_id: string;
  transport: "WS" | "HTTP" | "MCP";
}

export interface IssuedSession {
  session_id: string;
  token: string;
  token_hash: string;
  scopes: SessionScopes;
  issued_at: string;
  expires_at: string;
}

export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString("base64url");
}

export function generateOperatorToken(): string {
  return crypto.randomBytes(32).toString("base64url");
}

export function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export function tokenMatches(token: string, expectedHashHex: string): boolean {
  const actual = Buffer.from(hashToken(token), "hex");
  const expected = Buffer.from(expectedHashHex, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function tokenFromAuthorizationHeader(header: string | string[] | undefined): string | null {
  if (typeof header !== "string") return null;
  // Linear scan instead of /^Bearer\s+(.+)$/i: the regex backtracks on many
  // spaces (CodeQL js/polynomial-redos), and the header is untrusted input.
  const value = header.trim();
  const space = value.indexOf(" ");
  if (space <= 0) return null;
  if (value.slice(0, space).toLowerCase() !== "bearer") return null;
  const token = value.slice(space + 1).trim();
  return token.length > 0 ? token : null;
}
