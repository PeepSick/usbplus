/**
 * Deterministic event reducer.
 *
 * The event log is the source of truth (D7); everything the daemon reports is
 * this projection. The reducer is pure: replaying the same events in the same
 * order always yields the same state, which is what makes restart-to-identical-
 * snapshot a testable property rather than a claim.
 */
import { STORE_SCHEMA_VERSION } from "../protocol/constants.js";
import type { PresenceState, TrustLevel } from "../protocol/enums.js";
import { encodeCursor } from "../protocol/cursor.js";
import type {
  AgentRecord,
  MessageRecord,
  MeshEvent,
  MeshState,
  SessionRecord,
  SnapshotEntities,
} from "./types.js";

export function emptyState(workspaceId: string): MeshState {
  return {
    store_schema_version: STORE_SCHEMA_VERSION,
    workspace_id: workspaceId,
    seq: 0,
    cursor: encodeCursor(0),
    agents: {},
    sessions: {},
    presence: {},
    messages: {},
    counts: { events: 0, agents: 0, sessions_active: 0, messages: 0 },
  };
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asStringOrNull(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

export function applyEvent(state: MeshState, event: MeshEvent): void {
  const payload = event.payload;
  switch (event.type) {
    case "agent.registered": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      if (!agentId) break;
      const presence = (asString(payload.presence_state, "DISCONNECTED") as PresenceState);
      const record: AgentRecord = {
        agent_id: agentId,
        display_name: asString(payload.display_name, agentId),
        fingerprint: asString(payload.fingerprint),
        key_id: asString(payload.key_id),
        public_key: asString(payload.public_key),
        trust_level: (asString(payload.trust_level, "UNTRUSTED") as TrustLevel),
        adapter_id: asStringOrNull(payload.adapter_id),
        adapter_manifest_hash: asStringOrNull(payload.adapter_manifest_hash),
        presence_state: presence,
        last_heartbeat_at: asStringOrNull(payload.last_heartbeat_at),
        capabilities: Array.isArray(payload.capabilities) ? payload.capabilities : [],
        created_at: asString(payload.created_at, event.ts),
        updated_at: event.ts,
      };
      state.agents[agentId] = record;
      state.presence[agentId] = presence;
      break;
    }
    case "agent.updated": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const agent = state.agents[agentId];
      if (!agent) break;
      if (typeof payload.adapter_id === "string" || payload.adapter_id === null) {
        agent.adapter_id = payload.adapter_id;
      }
      if (typeof payload.adapter_manifest_hash === "string" || payload.adapter_manifest_hash === null) {
        agent.adapter_manifest_hash = payload.adapter_manifest_hash;
      }
      agent.updated_at = event.ts;
      break;
    }
    case "session.opened": {
      const sessionId = asString(payload.session_id, event.entity_id ?? "");
      if (!sessionId) break;
      const record: SessionRecord = {
        session_id: sessionId,
        agent_id: asString(payload.agent_id),
        transport: (asString(payload.transport, "HTTP") as SessionRecord["transport"]),
        issued_at: asString(payload.issued_at, event.ts),
        expires_at: asString(payload.expires_at, event.ts),
        closed_at: null,
        close_reason: null,
      };
      state.sessions[sessionId] = record;
      break;
    }
    case "session.closed": {
      const sessionId = asString(payload.session_id, event.entity_id ?? "");
      const session = state.sessions[sessionId];
      if (!session) break;
      session.closed_at = asString(payload.closed_at, event.ts);
      session.close_reason = asStringOrNull(payload.close_reason);
      break;
    }
    case "presence.changed": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const to = asString(payload.to) as PresenceState;
      if (!agentId || !to) break;
      state.presence[agentId] = to;
      const agent = state.agents[agentId];
      if (agent) {
        agent.presence_state = to;
        agent.updated_at = event.ts;
      }
      break;
    }
    case "heartbeat.recorded": {
      const agentId = asString(payload.agent_id, event.entity_id ?? "");
      const agent = state.agents[agentId];
      if (!agent) break;
      agent.last_heartbeat_at = asString(payload.at, event.ts);
      agent.updated_at = event.ts;
      break;
    }
    case "message.stored": {
      const messageId = asString(payload.message_id, event.entity_id ?? "");
      if (!messageId) break;
      const record: MessageRecord = {
        message_id: messageId,
        message_type: asString(payload.message_type),
        sender_agent_id: asString(payload.sender_agent_id),
        recipient_agent_id: asString(payload.recipient_agent_id),
        timestamp: asString(payload.timestamp, event.ts),
        received_at: asString(payload.received_at, event.ts),
        delivery_status: "PENDING",
        log_seq: event.seq,
      };
      state.messages[messageId] = record;
      break;
    }
    default:
      // Unknown event types are additive: the reducer ignores what it does not
      // understand but the log remains authoritative. Unknown *wire* types are
      // refused by the protocol validator, which is a different surface.
      break;
  }
  state.seq = event.seq;
  state.cursor = encodeCursor(event.seq);
}

export function reduceEvents(workspaceId: string, events: readonly MeshEvent[], upToSeq?: number): MeshState {
  const state = emptyState(workspaceId);
  for (const event of events) {
    if (upToSeq !== undefined && event.seq > upToSeq) break;
    applyEvent(state, event);
  }
  state.counts = {
    events: state.seq,
    agents: Object.keys(state.agents).length,
    sessions_active: Object.values(state.sessions).filter((session) => session.closed_at === null).length,
    messages: Object.keys(state.messages).length,
  };
  return state;
}

export function snapshotEntities(state: MeshState): SnapshotEntities {
  return {
    agents: state.agents,
    sessions: state.sessions,
    presence: state.presence,
    messages: state.messages,
    counts: state.counts,
  };
}
