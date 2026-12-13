"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import {
  Activity,
  GitBranch,
  Lock,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import {
  activeLocks,
  activityRows,
  agentLabel,
  auditHead,
  blockingTasks,
  formatClock,
  formatCount,
  formatDuration,
  formatRelative,
  isPresenceOnline,
  openConflicts,
  shortId,
  sortedAgents,
  TASK_STATUSES,
  type MeshSnapshot,
  type TaskStatus,
} from "./model";
import { buildAgentGraph, graphSamplingSentence, type GraphEdgeKind } from "./graph";
import { useMeshFeed } from "./use-mesh";
import {
  AgentRef,
  ConflictActions,
  CountTile,
  FOCUS_RING,
  MeshStateGate,
  NoAgentsPanel,
  Pill,
  PresenceDot,
  SectionCard,
  TrustBadge,
} from "./components/ui";
import type { MeshInitial } from "./server-state";

const WINDOWS = [
  { value: 5 * 60_000, label: "5 min" },
  { value: 15 * 60_000, label: "15 min" },
  { value: 60 * 60_000, label: "60 min" },
] as const;

const EDGE_COLOR: Record<GraphEdgeKind, string> = {
  message: "#67e8f9",
  lock: "#fbbf24",
  handoff: "#a78bfa",
  supervisor: "#f9a8d4",
};

function taskCounts(snapshot: MeshSnapshot): Record<TaskStatus, number> {
  const counts = {} as Record<TaskStatus, number>;
  for (const status of TASK_STATUSES) counts[status] = 0;
  for (const task of Object.values(snapshot.tasks)) {
    if ((TASK_STATUSES as readonly string[]).includes(task.status)) {
      counts[task.status as TaskStatus] += 1;
    }
  }
  return counts;
}

function AgentGraphDiagram({
  snapshot,
  windowMs,
  now,
}: {
  snapshot: MeshSnapshot;
  windowMs: number;
  now: number;
}) {
  const graph = useMemo(
    () =>
      buildAgentGraph(
        {
          agents: Object.values(snapshot.agents),
          messages: Object.values(snapshot.messages),
          conflicts: Object.values(snapshot.conflicts),
        },
        windowMs,
        now,
      ),
    [snapshot, windowMs, now],
  );
  const sampling = graphSamplingSentence(graph);
  const width = 480;
  const height = 300;
  const centerX = width / 2;
  const centerY = height / 2;
  const radius = Math.min(width, height) / 2 - 44;
  const positions = new Map<string, { x: number; y: number }>();
  graph.nodes.forEach((node, index) => {
    const angle = (Math.PI * 2 * index) / Math.max(1, graph.nodes.length) - Math.PI / 2;
    positions.set(node.agent_id, {
      x: centerX + Math.cos(angle) * radius,
      y: centerY + Math.sin(angle) * radius,
    });
  });

  return (
    <div>
      {graph.nodes.length === 0 ? (
        <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-6 text-center text-sm text-slate-400">
          No agent or recorded link exists in this window, so the graph draws nothing.
        </p>
      ) : (
        <svg
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={`Agent network: ${graph.nodes.length} agents and ${graph.edges.length} recorded links`}
          className="h-[280px] w-full rounded-lg border border-white/10 bg-slate-950/80 sm:h-[360px] lg:h-[480px]"
        >
          {graph.edges.map((edge) => {
            const from = positions.get(edge.from);
            const to = positions.get(edge.to);
            if (!from || !to) return null;
            return (
              <line
                key={`${edge.kind}:${edge.from}:${edge.to}`}
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke={EDGE_COLOR[edge.kind]}
                strokeOpacity={0.55}
                strokeWidth={Math.min(4, 1 + edge.count / 4)}
              />
            );
          })}
          {graph.nodes.map((node) => {
            const position = positions.get(node.agent_id);
            if (!position) return null;
            const label = agentLabel(node.agent_id, snapshot.agents);
            return (
              <g key={node.agent_id}>
                <circle
                  cx={position.x}
                  cy={position.y}
                  r={7}
                  fill={node.online ? "#67e8f9" : "#334155"}
                  stroke={node.online ? "#083344" : "#94a3b8"}
                  strokeDasharray={node.online ? undefined : "3 2"}
                />
                <text
                  x={position.x}
                  y={position.y + 18}
                  textAnchor="middle"
                  fill="#cbd5e1"
                  fontSize="9"
                  fontFamily="ui-monospace, monospace"
                >
                  {label.short.length > 16 ? `${label.short.slice(0, 15)}…` : label.short}
                </text>
              </g>
            );
          })}
        </svg>
      )}

      {sampling ? <p className="mt-2 font-mono text-[10px] text-amber-200">{sampling}</p> : null}

      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[10px] text-slate-500">
        {graph.legend.map((item) => (
          <span key={item.kind} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="h-0.5 w-4" style={{ backgroundColor: EDGE_COLOR[item.kind] }} />
            {item.label}
          </span>
        ))}
        <span>window {WINDOWS.find((item) => item.value === windowMs)?.label ?? "15 min"}</span>
      </div>

      <details className="mt-3 rounded-lg border border-white/10 bg-white/[0.02] p-3">
        <summary className={`cursor-pointer text-xs text-slate-300 ${FOCUS_RING}`}>
          Accessible equivalent: recorded links table
        </summary>
        {graph.edges.length === 0 ? (
          <p className="mt-2 text-xs text-slate-400">
            No message, lock, handoff or supervisor link is recorded in this window.
          </p>
        ) : (
          <table className="mt-2 w-full text-left text-xs">
            <caption className="sr-only">Agent links recorded in the selected window</caption>
            <thead>
              <tr className="text-[10px] uppercase tracking-widest text-slate-500">
                <th scope="col" className="py-1">from</th>
                <th scope="col" className="py-1">to</th>
                <th scope="col" className="py-1">kind</th>
                <th scope="col" className="py-1">count</th>
              </tr>
            </thead>
            <tbody>
              {graph.edges.map((edge) => (
                <tr key={`${edge.kind}:${edge.from}:${edge.to}`} className="border-t border-white/5">
                  <td className="py-1 font-mono text-[10px] text-slate-300">{shortId(edge.from)}</td>
                  <td className="py-1 font-mono text-[10px] text-slate-300">{shortId(edge.to)}</td>
                  <td className="py-1 text-slate-400">{edge.kind}</td>
                  <td className="py-1 text-slate-400">{edge.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </details>
    </div>
  );
}

function Overview({
  snapshot,
  retry,
}: {
  snapshot: MeshSnapshot;
  retry: () => void;
}) {
  const [now, setNow] = useState(() => Date.now());
  const [windowMs, setWindowMs] = useState<number>(15 * 60_000);
  const [paused, setPaused] = useState(false);
  const [family, setFamily] = useState("all");
  const [actor, setActor] = useState("all");

  const agents = sortedAgents(snapshot.agents);
  const locks = activeLocks(snapshot.locks, now);
  const conflicts = openConflicts(snapshot.conflicts);
  const counts = taskCounts(snapshot);
  const activities = activityRows(snapshot, 500);
  const actors = [...new Set(activities.map((row) => agentLabel(row.actor, snapshot.agents).label))].sort();
  const filtered = activities.filter(
    (row) =>
      (family === "all" || row.family === family) &&
      (actor === "all" || agentLabel(row.actor, snapshot.agents).label === actor),
  );
  const exclusive = locks.filter((lock) => lock.lock_mode === "EXCLUSIVE" || lock.lock_mode === "WRITE");
  const online = agents.filter((agent) => isPresenceOnline(agent.presence_state)).length;

  return (
    <main className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.28em] text-cyan-300">Command Center</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100">Overview</h1>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
            Every card, count and row below is read from the local daemon&apos;s recorded state. No
            agent is simulated, no metric is inferred and an unknown value stays unknown.
          </p>
        </div>
        <div className="flex flex-col items-start gap-1 sm:items-end">
          <button
            type="button"
            onClick={retry}
            className={`inline-flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-400/40 hover:text-cyan-300 ${FOCUS_RING}`}
          >
            <RefreshCw aria-hidden className="h-3.5 w-3.5" />
            Refresh
          </button>
          <p className="font-mono text-[10px] text-slate-500">audit head {auditHead(snapshot.audit)}</p>
          <p className="font-mono text-[10px] text-slate-500" title={snapshot.workspace_id}>
            {shortId(snapshot.workspace_id)}
          </p>
        </div>
      </header>

      <dl className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <CountTile label="agents" value={formatCount(snapshot.counts.agents)} detail={`${online} online`} />
        <CountTile label="messages" value={formatCount(snapshot.counts.messages)} />
        <CountTile
          label="resources"
          value={formatCount(snapshot.counts.resources)}
          detail={`${formatCount(snapshot.counts.locks_active)} active locks`}
        />
        <CountTile label="tasks" value={formatCount(snapshot.counts.tasks)} detail={`${counts.BLOCKED} blocked`} />
        <CountTile label="decisions" value={formatCount(snapshot.counts.decisions)} />
        <CountTile label="conflicts" value={formatCount(snapshot.counts.conflicts_open)} detail={`${conflicts.length} open`} />
        <CountTile label="transfers" value={formatCount(snapshot.counts.transfers)} />
        <CountTile label="held exclusive" value={formatCount(exclusive.length)} />
        <CountTile label="councils" value={formatCount(snapshot.counts.councils)} />
        <CountTile label="events" value={formatCount(snapshot.counts.events)} />
        <CountTile label="sessions" value={formatCount(snapshot.counts.sessions_active)} />
        <CountTile label="dead letters" value={formatCount(snapshot.counts.deadletters)} />
      </dl>

      <div className="mt-6 grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(300px,380px)]">
        <div className="space-y-4">
          <SectionCard
            title="Agents"
            description="One card per registered agent, ordered online → idle → degraded → offline, then by name."
            actions={
              <Link
                href="/mesh/settings"
                className={`text-xs text-cyan-300 underline decoration-dotted underline-offset-2 hover:text-cyan-100 ${FOCUS_RING}`}
              >
                Trust levels
              </Link>
            }
          >
            {agents.length === 0 ? (
              <NoAgentsPanel retry={retry} />
            ) : (
              <ul role="list" className="grid gap-3 md:grid-cols-2">
                {agents.map((agent) => {
                  const agentTasks = Object.values(snapshot.tasks).filter(
                    (task) =>
                      task.assigned_agent === agent.agent_id &&
                      (task.status === "ASSIGNED" || task.status === "IN_PROGRESS" || task.status === "REVIEW"),
                  );
                  const held = locks.filter((lock) => lock.owner_agent_id === agent.agent_id);
                  const degraded = agent.capabilities.filter((cap) => cap.status === "DEGRADED");
                  return (
                    <li
                      key={agent.agent_id}
                      data-mesh-agent-card={agent.agent_id}
                      className="rounded-lg border border-white/10 bg-white/[0.02] p-3"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <p className="truncate text-sm font-semibold text-slate-100">
                            {agent.display_name ?? "Unnamed agent"}
                          </p>
                          <p className="truncate font-mono text-[10px] text-slate-500" title={agent.agent_id}>
                            {shortId(agent.agent_id)}
                          </p>
                          {agent.adapter_id ? (
                            <p className="mt-0.5 font-mono text-[10px] text-slate-400">{agent.adapter_id}</p>
                          ) : (
                            <p className="mt-0.5 text-[10px] text-slate-500">no adapter manifest</p>
                          )}
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          <TrustBadge level={agent.trust_level} />
                          <PresenceDot presence={agent.presence_state} />
                        </div>
                      </div>
                      <p className="mt-2 text-[11px] text-slate-500">
                        last heartbeat{" "}
                        <span className="font-mono text-slate-300">
                          {formatRelative(agent.last_heartbeat_at, now)}
                        </span>
                      </p>
                      {degraded.length > 0 ? (
                        <div className="mt-2 space-y-1">
                          {degraded.map((cap) => (
                            <p key={cap.name} className="text-[11px] leading-relaxed text-amber-200">
                              reports <span className="font-mono">{cap.name}</span> as degraded
                              {cap.reason ? ` — ${cap.reason}` : " — no reason recorded"}.
                            </p>
                          ))}
                        </div>
                      ) : null}
                      {agent.capabilities.length > 0 ? (
                        <ul className="mt-2 flex flex-wrap gap-1">
                          {agent.capabilities.map((cap) => (
                            <li key={`${cap.name}:${cap.status}`}>
                              <Pill
                                tone={
                                  cap.status === "DEGRADED"
                                    ? "amber"
                                    : cap.status === "UNSUPPORTED"
                                      ? "neutral"
                                      : "cyan"
                                }
                              >
                                {cap.name} · {cap.status.toLowerCase()}
                              </Pill>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="mt-2 text-[10px] text-slate-500">No negotiated capabilities recorded.</p>
                      )}
                      <div className="mt-2 space-y-0.5 text-[11px]">
                        {agentTasks.slice(0, 2).map((task) => (
                          <p key={task.task_id} className="truncate text-slate-400">
                            task{" "}
                            <Link href="/mesh/tasks" className="text-cyan-300 hover:text-cyan-100">
                              {task.title || shortId(task.task_id)}
                            </Link>{" "}
                            <span className="font-mono text-[10px] text-slate-500">{task.status}</span>
                          </p>
                        ))}
                        {held.slice(0, 2).map((lock) => (
                          <p key={lock.lock_id} className="truncate text-slate-400">
                            lock{" "}
                            <Link href="/mesh/resources" className="text-cyan-300 hover:text-cyan-100">
                              {shortId(lock.resource_id)}
                            </Link>{" "}
                            <span className="font-mono text-[10px] text-slate-500">{lock.lock_mode}</span>
                          </p>
                        ))}
                        {agentTasks.length === 0 && held.length === 0 ? (
                          <p className="text-slate-500">No task or lock held.</p>
                        ) : null}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </SectionCard>

          <SectionCard
            title="Agent network"
            description="An edge exists only where the recorded state holds a real link in the selected window."
            actions={
              <div className="flex items-center gap-1">
                {WINDOWS.map((item) => (
                  <button
                    key={item.value}
                    type="button"
                    onClick={() => setWindowMs(item.value)}
                    aria-pressed={windowMs === item.value}
                    className={`rounded-md border px-2 py-1 text-[11px] ${FOCUS_RING} ${
                      windowMs === item.value
                        ? "border-cyan-400/40 bg-cyan-400/10 text-cyan-200"
                        : "border-white/10 bg-white/5 text-slate-300"
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setNow(Date.now())}
                  className={`rounded-md border border-white/10 bg-white/5 px-2 py-1 text-[11px] text-slate-300 ${FOCUS_RING}`}
                  title="Recompute the window against the current clock"
                >
                  Now
                </button>
              </div>
            }
          >
            <AgentGraphDiagram snapshot={snapshot} windowMs={windowMs} now={now} />
          </SectionCard>

          <SectionCard
            title="Live activity"
            description="Rows are stored envelopes, newest first. Pause stops the announcements too."
            actions={
              <button
                type="button"
                onClick={() => setPaused((value) => !value)}
                aria-pressed={paused}
                className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs ${FOCUS_RING} ${
                  paused
                    ? "border-cyan-400/40 bg-cyan-400/10 text-cyan-200"
                    : "border-white/10 bg-white/5 text-slate-200"
                }`}
              >
                {paused ? <Play aria-hidden className="h-3.5 w-3.5" /> : <Pause aria-hidden className="h-3.5 w-3.5" />}
                {paused ? "Resume" : "Pause"}
              </button>
            }
          >
            {activities.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-6 text-center text-sm text-slate-400">
                No envelope has been recorded yet. The feed stays empty until an agent sends one.
              </p>
            ) : (
              <>
                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <label className="text-[11px] text-slate-400">
                    family{" "}
                    <select
                      value={family}
                      onChange={(event) => setFamily(event.target.value)}
                      className={`ml-1 rounded-md border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 ${FOCUS_RING}`}
                    >
                      <option value="all">all</option>
                      {[...new Set(activities.map((row) => row.family))].sort().map((value) => (
                        <option key={value} value={value}>{value}</option>
                      ))}
                    </select>
                  </label>
                  <label className="text-[11px] text-slate-400">
                    actor{" "}
                    <select
                      value={actor}
                      onChange={(event) => setActor(event.target.value)}
                      className={`ml-1 rounded-md border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 ${FOCUS_RING}`}
                    >
                      <option value="all">all</option>
                      {actors.map((value) => (
                        <option key={value} value={value}>{value}</option>
                      ))}
                    </select>
                  </label>
                  <span className="ml-auto font-mono text-[10px] text-slate-500">
                    {filtered.length} of {activities.length} rows
                  </span>
                </div>
                <ol
                  role="log"
                  aria-live={paused ? "off" : "polite"}
                  aria-relevant="additions"
                  aria-label="Live mesh activity"
                  className="max-h-[420px] divide-y divide-white/5 overflow-y-auto rounded-lg border border-white/10"
                >
                  {filtered.slice(0, 200).map((row) => (
                    <li key={row.key} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2">
                      <time dateTime={row.at} className="font-mono text-[10px] text-slate-500" suppressHydrationWarning>
                        {formatClock(row.at)}
                      </time>
                      <Pill
                        tone={
                          row.severity === "conflict" || row.severity === "failure"
                            ? "rose"
                            : row.severity === "alert"
                              ? "amber"
                              : "neutral"
                        }
                      >
                        {row.family}
                      </Pill>
                      <AgentRef id={row.actor} agents={snapshot.agents} />
                      <span className="text-slate-600">→</span>
                      <AgentRef id={row.target} agents={snapshot.agents} />
                      <span className="min-w-0 flex-1 truncate text-xs text-slate-300" title={row.summary}>
                        {row.summary}
                      </span>
                    </li>
                  ))}
                </ol>
              </>
            )}
          </SectionCard>
        </div>

        <aside className="space-y-4">
          <SectionCard
            title="Conflict center"
            description="A conflict is a recorded runtime record, never a UI inference. The row clears when the daemon releases the lock."
          >
            {conflicts.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-5 text-sm text-slate-400">
                No open conflict is recorded.
              </p>
            ) : (
              <ul role="list" className="space-y-3">
                {conflicts.map((conflict) => (
                  <li key={conflict.conflict_id} className="rounded-lg border border-amber-400/25 bg-amber-400/[0.04] p-3">
                    <p className="text-sm text-slate-100">
                      {conflict.holders.length} agent{conflict.holders.length === 1 ? "" : "s"} want an{" "}
                      {conflict.requested_mode?.toLowerCase() ?? "unknown"} lock on{" "}
                      <span className="font-mono text-xs text-amber-200">{shortId(conflict.resource_id)}</span>.
                    </p>
                    <p className="mt-1 text-[11px] text-slate-400">
                      Holder:{" "}
                      {conflict.holders.length === 0
                        ? "none recorded"
                        : conflict.holders.map((holder) => (
                            <span key={holder.lock_id} className="font-mono text-slate-300">
                              {shortId(holder.agent_id)}{" "}
                            </span>
                          ))}
                      The daemon recorded the conflict; nothing has been reassigned.
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-slate-500">
                      {conflict.conflict_kind ?? "unknown"} · {conflict.requested_mode ?? "unknown"} ·{" "}
                      {formatRelative(conflict.created_at, now)}
                    </p>
                    <div className="mt-2">
                      <ConflictActions conflict={conflict} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>

          <SectionCard title="Task shape" description="Counts are per recorded task state; the board adds no state.">
            <ul role="list" className="grid grid-cols-2 gap-1.5 text-xs">
              {TASK_STATUSES.map((status) => (
                <li key={status} className="flex items-baseline justify-between rounded border border-white/5 bg-white/[0.02] px-2 py-1">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">{status}</span>
                  <span className="font-mono text-slate-200">{counts[status]}</span>
                </li>
              ))}
            </ul>
            {Object.values(snapshot.tasks).some((task) => blockingTasks(task, snapshot.tasks).length > 0) ? (
              <p className="mt-3 text-[11px] leading-relaxed text-slate-400">
                <Workflow aria-hidden className="mr-1 inline h-3.5 w-3.5 text-violet-300" />
                A lock icon on the task board names the task each blocked task is waiting for.
              </p>
            ) : null}
          </SectionCard>

          <SectionCard title="Operator authority" description="Mutations are operator-only and audited by the daemon.">
            <ul role="list" className="space-y-1.5 text-[11px] text-slate-400">
              <li className="flex items-center gap-2">
                <ShieldCheck aria-hidden className="h-3.5 w-3.5 text-emerald-300" />
                Token held server-side; never sent to the browser.
              </li>
              <li className="flex items-center gap-2">
                <Activity aria-hidden className="h-3.5 w-3.5 text-cyan-300" />
                Last audit head <span className="font-mono text-slate-300">{auditHead(snapshot.audit)}</span>
              </li>
              <li className="flex items-center gap-2">
                <GitBranch aria-hidden className="h-3.5 w-3.5 text-violet-300" />
                Commands: resolve conflict, force unlock, assign or cancel a task, set trust, create a Council.
              </li>
              <li className="flex items-center gap-2">
                <Lock aria-hidden className="h-3.5 w-3.5 text-amber-300" />
                No execution or remediation control exists in this UI.
              </li>
            </ul>
            <p className="mt-2 font-mono text-[10px] text-slate-500">
              {formatDuration(snapshot.daemon?.uptime_ms ?? null)} uptime · {snapshot.daemon?.bind ?? "unknown bind"}
            </p>
          </SectionCard>
        </aside>
      </div>
    </main>
  );
}

export function OverviewScreen({ initial }: { initial: MeshInitial }) {
  const feed = useMeshFeed(initial);
  return (
    <MeshStateGate feed={feed}>
      {(snapshot) => <Overview snapshot={snapshot} retry={feed.retry} />}
    </MeshStateGate>
  );
}
