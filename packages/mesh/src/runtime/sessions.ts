/** In-memory scoped session registry; tokens are stored only as hashes. */
import { newSessionId, nowIso } from "../protocol/ids.js";
import type { SessionScopes } from "../identity/session.js";
import { generateSessionToken, hashToken } from "../identity/session.js";

export interface Session {
  session_id: string;
  agent_id: string;
  workspace_id: string;
  project_id: string | null;
  transport: "WS" | "HTTP" | "MCP";
  token_hash: string;
  scopes: SessionScopes;
  issued_at: string;
  expires_at: string;
  expiresAtMs: number;
  closed_at: string | null;
  close_reason: string | null;
}

export interface IssuedMeshSession {
  session: Session;
  token: string;
}

export class SessionManager {
  private readonly byId = new Map<string, Session>();
  private readonly byTokenHash = new Map<string, Session>();

  issue(input: {
    agentId: string;
    workspaceId: string;
    projectId?: string | null;
    transport: "WS" | "HTTP" | "MCP";
    ttlMs: number;
    nowMs: number;
  }): IssuedMeshSession {
    const token = generateSessionToken();
    const tokenHash = hashToken(token);
    const expiresAtMs = input.nowMs + input.ttlMs;
    const session: Session = {
      session_id: newSessionId(),
      agent_id: input.agentId,
      workspace_id: input.workspaceId,
      project_id: input.projectId ?? null,
      transport: input.transport,
      token_hash: tokenHash,
      scopes: {
        workspace_id: input.workspaceId,
        project_id: input.projectId ?? null,
        agent_id: input.agentId,
        transport: input.transport,
      },
      issued_at: nowIso(input.nowMs),
      expires_at: nowIso(expiresAtMs),
      expiresAtMs,
      closed_at: null,
      close_reason: null,
    };
    this.byId.set(session.session_id, session);
    this.byTokenHash.set(tokenHash, session);
    return { session, token };
  }

  authenticate(token: string | null): Session | null {
    if (!token) return null;
    const session = this.byTokenHash.get(hashToken(token));
    if (!session) return null;
    if (session.closed_at !== null) return null;
    if (Date.now() >= session.expiresAtMs) return null;
    return session;
  }

  get(sessionId: string): Session | null {
    return this.byId.get(sessionId) ?? null;
  }

  close(sessionId: string, reason: string, nowMs: number): Session | null {
    const session = this.byId.get(sessionId);
    if (!session || session.closed_at !== null) return null;
    session.closed_at = nowIso(nowMs);
    session.close_reason = reason;
    this.byTokenHash.delete(session.token_hash);
    return session;
  }

  /** Close every session for an agent (used on STOPPED/operator stop). */
  closeAgentSessions(agentId: string, reason: string, nowMs: number): Session[] {
    const closed: Session[] = [];
    for (const session of this.byId.values()) {
      if (session.agent_id !== agentId || session.closed_at !== null) continue;
      session.closed_at = nowIso(nowMs);
      session.close_reason = reason;
      this.byTokenHash.delete(session.token_hash);
      closed.push(session);
    }
    return closed;
  }

  sweepExpired(nowMs: number): Session[] {
    const closed: Session[] = [];
    for (const session of this.byId.values()) {
      if (session.closed_at !== null) continue;
      if (nowMs < session.expiresAtMs) continue;
      session.closed_at = nowIso(nowMs);
      session.close_reason = "expired";
      this.byTokenHash.delete(session.token_hash);
      closed.push(session);
    }
    return closed;
  }

  activeCount(): number {
    let count = 0;
    for (const session of this.byId.values()) {
      if (session.closed_at === null) count += 1;
    }
    return count;
  }

  all(): Session[] {
    return [...this.byId.values()];
  }
}
