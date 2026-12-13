/**
 * Agent-network graph builder (ui.md §3.2).
 *
 * An edge exists only when the recorded snapshot holds a real link inside the
 * selected window: a stored envelope between two agents, a recorded lock
 * conflict, a recorded handoff, or an operator command. Nothing is drawn from
 * "both are online", a layout, or an implied vendor hierarchy — the empty case
 * must produce zero edges.
 *
 * Pure and dependency-free: the offline suite compiles this file and checks the
 * empty/no-link cases without a browser.
 */

export type GraphEdgeKind = "message" | "handoff" | "lock" | "supervisor";

export interface GraphAgentInput {
  agent_id: string;
  presence_state?: string | null;
}

export interface GraphMessageInput {
  sender_agent_id: string;
  recipient_agent_id: string;
  message_type: string;
  timestamp: string;
  received_at?: string | null;
}

export interface GraphConflictInput {
  requester_agent_id: string;
  resource_id: string;
  created_at?: string | null;
  holders: Array<{ agent_id: string }>;
}

export interface GraphInput {
  agents: GraphAgentInput[];
  messages: GraphMessageInput[];
  conflicts: GraphConflictInput[];
}

export interface GraphNode {
  agent_id: string;
  online: boolean;
  /** Sum of incident edge counts; used for node sampling. */
  weight: number;
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: GraphEdgeKind;
  count: number;
  label: string;
}

export interface AgentGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  totalNodes: number;
  totalEdges: number;
  nodeLimit: number;
  edgeLimit: number;
  nodeSampled: boolean;
  edgeSampled: boolean;
  windowMs: number;
  legend: Array<{ kind: GraphEdgeKind; label: string }>;
}

const NODE_LIMIT = 60;
const EDGE_LIMIT = 200;
const RESERVED = new Set(["usb-mesh:daemon", "usb-mesh:operator", "supervisor", "workspace"]);

function isRealAgent(id: string): boolean {
  return !RESERVED.has(id) && (id.startsWith("usb-mesh:") || id.startsWith("agt_"));
}

function isOperator(id: string): boolean {
  return id === "usb-mesh:operator" || id === "supervisor";
}

function isOnline(presence: string | null | undefined): boolean {
  return presence === "ONLINE" || presence === "WORKING" || presence === "WAITING";
}

function timeOf(message: GraphMessageInput): number {
  const received = message.received_at ? Date.parse(message.received_at) : Number.NaN;
  if (Number.isFinite(received)) return received;
  const sent = Date.parse(message.timestamp);
  return Number.isFinite(sent) ? sent : Number.NaN;
}

/**
 * Build the graph for the window `(now - windowMs, now]`. Messages with an
 * unparseable timestamp are ignored rather than placed in the window, and a
 * handoff edge is still a stored `TASK_ASSIGNED`/`HANDOFF` envelope.
 */
export function buildAgentGraph(input: GraphInput, windowMs: number, now: number): AgentGraph {
  const cutoff = now - Math.max(0, windowMs);
  const nodePresence = new Map<string, boolean>();
  for (const agent of input.agents) {
    if (isRealAgent(agent.agent_id)) {
      nodePresence.set(agent.agent_id, isOnline(agent.presence_state));
    }
  }

  const edges = new Map<string, GraphEdge>();
  const addEdge = (from: string, to: string, kind: GraphEdgeKind, label: string): void => {
    if (from === to) return;
    if (!isRealAgent(from) && !isOperator(from)) return;
    if (!isRealAgent(to) && !isOperator(to)) return;
    const key = `${kind}|${from}|${to}`;
    const existing = edges.get(key);
    if (existing) {
      existing.count += 1;
      return;
    }
    edges.set(key, { from, to, kind, count: 1, label });
  };

  for (const message of input.messages) {
    const at = timeOf(message);
    if (!Number.isFinite(at) || at <= cutoff || at > now) continue;
    const sender = message.sender_agent_id;
    const recipient = message.recipient_agent_id;
    if (isOperator(sender) && isRealAgent(recipient)) {
      addEdge(sender, recipient, "supervisor", "supervised");
      continue;
    }
    if (!isRealAgent(sender) || !isRealAgent(recipient)) continue;
    if (message.message_type === "TASK_ASSIGNED" || message.message_type === "HANDOFF") {
      addEdge(sender, recipient, "handoff", "handoff");
      continue;
    }
    addEdge(sender, recipient, "message", "msg");
  }

  for (const conflict of input.conflicts) {
    const at = conflict.created_at ? Date.parse(conflict.created_at) : Number.NaN;
    if (Number.isFinite(at) && (at <= cutoff || at > now)) continue;
    for (const holder of conflict.holders) {
      addEdge(conflict.requester_agent_id, holder.agent_id, "lock", `waits on ${conflict.resource_id}`);
    }
  }

  const labels: Record<GraphEdgeKind, string> = {
    message: "message",
    handoff: "handoff",
    lock: "lock contention",
    supervisor: "supervisor",
  };
  const edgeList = [...edges.values()].map((edge) => ({
    ...edge,
    label: edge.count > 1 && edge.kind === "message" ? `${edge.count} msgs` : edge.label,
  }));
  edgeList.sort((a, b) => b.count - a.count || a.from.localeCompare(b.from));

  const edgeSampled = edgeList.length > EDGE_LIMIT;
  const selectedEdges = edgeList.slice(0, EDGE_LIMIT);

  const weights = new Map<string, number>();
  for (const edge of edgeList) {
    weights.set(edge.from, (weights.get(edge.from) ?? 0) + edge.count);
    weights.set(edge.to, (weights.get(edge.to) ?? 0) + edge.count);
  }
  for (const agent of input.agents) {
    if (isRealAgent(agent.agent_id) && !weights.has(agent.agent_id)) {
      weights.set(agent.agent_id, 0);
    }
  }
  for (const edge of selectedEdges) {
    if (!weights.has(edge.from)) weights.set(edge.from, 1);
    if (!weights.has(edge.to)) weights.set(edge.to, 1);
  }

  const nodes = [...weights.entries()]
    .map(([agentId, weight]) => ({
      agent_id: agentId,
      online: nodePresence.get(agentId) ?? false,
      weight,
    }))
    .sort((a, b) => b.weight - a.weight || a.agent_id.localeCompare(b.agent_id));
  const nodeSampled = nodes.length > NODE_LIMIT;
  const selectedNodes = nodes.slice(0, NODE_LIMIT);
  const selectedIds = new Set(selectedNodes.map((node) => node.agent_id));
  const visibleEdges = selectedEdges.filter(
    (edge) => selectedIds.has(edge.from) && selectedIds.has(edge.to),
  );

  return {
    nodes: selectedNodes,
    edges: visibleEdges,
    totalNodes: nodes.length,
    totalEdges: edgeList.length,
    nodeLimit: NODE_LIMIT,
    edgeLimit: EDGE_LIMIT,
    nodeSampled,
    edgeSampled,
    windowMs,
    legend: (["message", "lock", "handoff", "supervisor"] as GraphEdgeKind[]).map((kind) => ({
      kind,
      label: labels[kind],
    })),
  };
}

export function graphSamplingSentence(graph: AgentGraph): string | null {
  const parts: string[] = [];
  if (graph.nodeSampled) {
    parts.push(`showing ${graph.nodes.length} of ${graph.totalNodes} agents (by activity)`);
  }
  if (graph.edgeSampled) {
    parts.push(`showing ${graph.edges.length} of ${graph.totalEdges} links`);
  }
  return parts.length === 0 ? null : parts.join(" · ");
}
