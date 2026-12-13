"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Lock, RefreshCw, Unlock } from "lucide-react";
import {
  activeLocks,
  agentLabel,
  formatCount,
  formatDuration,
  formatRelative,
  openConflicts,
  resourceRows,
  shortId,
  type MeshConflictRecord,
  type MeshLockRecord,
  type MeshSnapshot,
} from "../model";
import { useMeshFeed } from "../use-mesh";
import {
  AgentRef,
  ConflictActions,
  Drawer,
  FOCUS_RING,
  MeshStateGate,
  OperatorAction,
  Pill,
  SectionCard,
} from "../components/ui";
import type { MeshInitial } from "../server-state";

function statusTone(status: string): string {
  return status === "conflicted"
    ? "rose"
    : status === "expiring"
      ? "amber"
      : status === "held"
        ? "cyan"
        : "neutral";
}

function LockDetail({ lock, snapshot }: { lock: MeshLockRecord; snapshot: MeshSnapshot }) {
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
      <div>
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">holder</dt>
        <dd className="mt-0.5"><AgentRef id={lock.owner_agent_id} agents={snapshot.agents} /></dd>
      </div>
      <div>
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">mode</dt>
        <dd className="mt-0.5 font-mono text-slate-200">{lock.lock_mode ?? "unknown"}</dd>
      </div>
      <div>
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">acquired</dt>
        <dd className="mt-0.5 font-mono text-slate-300">{lock.acquired_at ?? "unknown"}</dd>
      </div>
      <div>
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">expires</dt>
        <dd className="mt-0.5 font-mono text-slate-300">{lock.expires_at ?? "unknown"}</dd>
      </div>
      <div>
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">lease</dt>
        <dd className="mt-0.5 font-mono text-slate-300">{formatDuration(lock.lease_duration_ms)}</dd>
      </div>
      <div>
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">fencing token</dt>
        <dd className="mt-0.5 font-mono text-slate-300">{lock.fence ?? "unknown"}</dd>
      </div>
      <div className="sm:col-span-2">
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">lock reason</dt>
        <dd className="mt-0.5 text-slate-300">{lock.lock_reason || "No reason recorded."}</dd>
      </div>
      <div className="sm:col-span-2">
        <dt className="text-[10px] uppercase tracking-widest text-slate-500">task</dt>
        <dd className="mt-0.5">
          {lock.task_id ? (
            <Link href="/mesh/tasks" className="text-cyan-300 hover:text-cyan-100">
              {shortId(lock.task_id)}
            </Link>
          ) : (
            <span className="text-slate-500">not bound to a task</span>
          )}
        </dd>
      </div>
    </dl>
  );
}

function ConflictRow({ conflict, snapshot, now }: { conflict: MeshConflictRecord; snapshot: MeshSnapshot; now: number }) {
  return (
    <li className="rounded-lg border border-amber-400/25 bg-amber-400/[0.04] p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="text-sm text-slate-100">
            {conflict.holders.length} agent{conflict.holders.length === 1 ? "" : "s"} want an{" "}
            {conflict.requested_mode?.toLowerCase() ?? "unknown"} lock on{" "}
            <span className="font-mono text-xs text-amber-200">{conflict.resource_id}</span>.
          </p>
          <p className="mt-1 text-[11px] text-slate-400">
            Holder: {conflict.holders.length === 0 ? "none recorded" : conflict.holders.map((holder) => (
              <span key={holder.lock_id} className="font-mono text-slate-300">
                {agentLabel(holder.agent_id, snapshot.agents).label} · {shortId(holder.lock_id)}{" "}
              </span>
            ))}
            The daemon recorded the conflict; nothing has been reassigned.
          </p>
          <p className="mt-1 font-mono text-[10px] text-slate-500">
            {conflict.conflict_kind ?? "unknown"} · resolution {conflict.resolution ?? "pending"} ·{" "}
            {formatRelative(conflict.created_at, now)} · {conflict.status ?? "unknown"}
          </p>
        </div>
        <Pill tone="amber">{conflict.status ?? "unknown"}</Pill>
      </div>
      <div className="mt-2">
        <ConflictActions conflict={conflict} />
      </div>
    </li>
  );
}

function Resources({ snapshot, retry }: { snapshot: MeshSnapshot; retry: () => void }) {
  const [now, setNow] = useState(() => Date.now());
  const [kind, setKind] = useState("all");
  const [status, setStatus] = useState("all");
  const [agent, setAgent] = useState("all");
  const [task, setTask] = useState("all");
  const [selected, setSelected] = useState<string | null>(null);

  const resources = resourceRows(snapshot, now);
  const locks = activeLocks(snapshot.locks, now);
  const conflicts = openConflicts(snapshot.conflicts);
  const kinds = [...new Set(resources.map((row) => row.resource.resource_type ?? "unknown"))].sort();
  const agents = [...new Set([
    ...resources.map((row) => row.holder ?? ""),
    ...locks.map((lock) => lock.owner_agent_id),
  ].filter((value) => value.length > 0))].sort();
  const tasks = [...new Set(resources.map((row) => row.resource.task_id ?? "").filter((value) => value.length > 0))].sort();

  const filtered = resources.filter((row) => {
    if (kind !== "all" && (row.resource.resource_type ?? "unknown") !== kind) return false;
    if (status !== "all" && row.status !== status) return false;
    if (agent !== "all" && row.holder !== agent) return false;
    if (task !== "all" && row.resource.task_id !== task) return false;
    return true;
  });
  const selectedRow = resources.find((row) => row.resource.resource_id === selected) ?? null;
  const history = selectedRow
    ? Object.values(snapshot.locks)
        .filter((lock) => lock.resource_id === selectedRow.resource.resource_id)
        .sort((a, b) => (Date.parse(b.acquired_at ?? "") || 0) - (Date.parse(a.acquired_at ?? "") || 0))
    : [];
  const selectedConflicts = selectedRow
    ? Object.values(snapshot.conflicts).filter(
        (conflict) => conflict.resource_id === selectedRow.resource.resource_id,
      )
    : [];

  return (
    <main className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.28em] text-cyan-300">Command Center</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100">Resources</h1>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
            Locks, leases and fencing tokens exactly as the daemon recorded them. A lock is advisory;
            nothing here claims exclusivity the daemon did not grant.
          </p>
        </div>
        <div className="flex flex-col items-start gap-1 sm:items-end">
          <button
            type="button"
            onClick={() => {
              setNow(Date.now());
              retry();
            }}
            className={`inline-flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-400/40 hover:text-cyan-300 ${FOCUS_RING}`}
          >
            <RefreshCw aria-hidden className="h-3.5 w-3.5" />
            Refresh
          </button>
          <p className="font-mono text-[10px] text-slate-500">
            {formatCount(snapshot.counts.locks_active)} active · {formatCount(snapshot.counts.conflicts_open)} conflicts
          </p>
        </div>
      </header>

      <div className="mt-5 grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(300px,380px)]">
        <div className="space-y-4">
          <SectionCard
            title="Resources and leases"
            description="Filter by kind, status, agent or task. The detail drawer carries the recorded lock history."
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <label className="text-[11px] text-slate-400">
                  kind{" "}
                  <select
                    value={kind}
                    onChange={(event) => setKind(event.target.value)}
                    className={`ml-1 rounded-md border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 ${FOCUS_RING}`}
                  >
                    <option value="all">all</option>
                    {kinds.map((value) => <option key={value} value={value}>{value.toLowerCase()}</option>)}
                  </select>
                </label>
                <label className="text-[11px] text-slate-400">
                  status{" "}
                  <select
                    value={status}
                    onChange={(event) => setStatus(event.target.value)}
                    className={`ml-1 rounded-md border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 ${FOCUS_RING}`}
                  >
                    <option value="all">all</option>
                    {["free", "held", "expiring", "conflicted"].map((value) => (
                      <option key={value} value={value}>{value}</option>
                    ))}
                  </select>
                </label>
                <label className="text-[11px] text-slate-400">
                  agent{" "}
                  <select
                    value={agent}
                    onChange={(event) => setAgent(event.target.value)}
                    className={`ml-1 rounded-md border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 ${FOCUS_RING}`}
                  >
                    <option value="all">all</option>
                    {agents.map((value) => (
                      <option key={value} value={value}>{agentLabel(value, snapshot.agents).label}</option>
                    ))}
                  </select>
                </label>
                <label className="text-[11px] text-slate-400">
                  task{" "}
                  <select
                    value={task}
                    onChange={(event) => setTask(event.target.value)}
                    className={`ml-1 rounded-md border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 ${FOCUS_RING}`}
                  >
                    <option value="all">all</option>
                    {tasks.map((value) => <option key={value} value={value}>{shortId(value)}</option>)}
                  </select>
                </label>
              </div>
            }
          >
            {resources.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-8 text-center text-sm text-slate-400">
                No resource has been registered in this workspace. The table stays empty until an
                agent requests a lock.
              </p>
            ) : filtered.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-8 text-center text-sm text-slate-400">
                No resource matches these filters.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[720px] text-left text-[13px]">
                  <caption className="sr-only">
                    Registered resources, their holder, lock mode, status and lease expiry
                  </caption>
                  <thead>
                    <tr className="text-[10px] uppercase tracking-widest text-slate-500">
                      <th scope="col" className="py-1.5 pr-3">resource</th>
                      <th scope="col" className="py-1.5 pr-3">kind</th>
                      <th scope="col" className="py-1.5 pr-3">holder</th>
                      <th scope="col" className="py-1.5 pr-3">mode</th>
                      <th scope="col" className="py-1.5 pr-3">status</th>
                      <th scope="col" className="py-1.5 pr-3">expires</th>
                      <th scope="col" className="py-1.5">detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((row) => (
                      <tr key={row.resource.resource_id} className="border-t border-white/5 align-top">
                        <td className="py-2 pr-3">
                          <span className="font-mono text-[11px] text-slate-200">{row.resource.resource_id}</span>
                          <p className="mt-0.5 max-w-[18rem] truncate text-[10px] text-slate-500" title={row.resource.locator ?? undefined}>
                            {row.resource.locator ?? "no locator recorded"}
                          </p>
                        </td>
                        <td className="py-2 pr-3 font-mono text-[10px] uppercase text-slate-400">
                          {(row.resource.resource_type ?? "unknown").toLowerCase()}
                        </td>
                        <td className="py-2 pr-3">
                          {row.holder ? <AgentRef id={row.holder} agents={snapshot.agents} /> : <span className="text-slate-500">free</span>}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[10px] text-slate-300">{row.mode ?? "—"}</td>
                        <td className="py-2 pr-3"><Pill tone={statusTone(row.status)}>{row.status}</Pill></td>
                        <td className="py-2 pr-3 font-mono text-[10px] text-slate-400" suppressHydrationWarning>
                          {row.expiresAt ? formatRelative(row.expiresAt, now) : "—"}
                        </td>
                        <td className="py-2">
                          <button
                            type="button"
                            onClick={() => setSelected(row.resource.resource_id)}
                            className={`rounded-md border border-white/10 bg-white/5 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-400/40 hover:text-cyan-300 ${FOCUS_RING}`}
                          >
                            Details
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>

          <SectionCard
            title="Conflicts"
            description="Resolve a recorded conflict (deny, revoke holder, queue) or force-unlock the resource. Both are audited."
          >
            {conflicts.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-6 text-center text-sm text-slate-400">
                No open conflict is recorded. The section stays empty until the daemon records one.
              </p>
            ) : (
              <ul role="list" className="space-y-3">
                {conflicts.map((conflict) => (
                  <ConflictRow key={conflict.conflict_id} conflict={conflict} snapshot={snapshot} now={now} />
                ))}
              </ul>
            )}
          </SectionCard>
        </div>

        <aside className="space-y-4">
          <SectionCard title="Held locks" description="Active leases only; expired and released locks stay in the detail history.">
            {locks.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-5 text-sm text-slate-400">
                No active lease is recorded.
              </p>
            ) : (
              <ul role="list" className="space-y-2">
                {locks.map((lock) => (
                  <li key={lock.lock_id} className="rounded-lg border border-white/10 bg-white/[0.02] p-2.5">
                    <p className="truncate font-mono text-[11px] text-slate-200" title={lock.resource_id}>
                      {shortId(lock.resource_id)}
                    </p>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      <AgentRef id={lock.owner_agent_id} agents={snapshot.agents} /> ·{" "}
                      <span className="font-mono text-[10px]">{lock.lock_mode ?? "unknown"}</span>
                    </p>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-500" suppressHydrationWarning>
                      expires {formatRelative(lock.expires_at, now)} · fence {lock.fence ?? "unknown"}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>

          <SectionCard title="Unlock a resource" description="Force-unlock needs a reason and is recorded with the holder and fencing token.">
            {resources.length === 0 ? (
              <p className="text-xs text-slate-500">No resource to unlock.</p>
            ) : (
              <ul role="list" className="space-y-2">
                {resources.filter((row) => row.status !== "free").map((row) => (
                  <li key={row.resource.resource_id} className="flex flex-wrap items-center justify-between gap-2">
                    <span className="min-w-0">
                      <span className="block truncate font-mono text-[11px] text-slate-200">{shortId(row.resource.resource_id)}</span>
                      <span className="text-[10px] text-slate-500">
                        {row.holder ? agentLabel(row.holder, snapshot.agents).label : "free"}
                      </span>
                    </span>
                    <OperatorAction
                      small
                      command="force_unlock"
                      params={{ resource_id: row.resource.resource_id }}
                      label="Force unlock"
                      heading="Force-unlock the resource"
                      description={`Release every lock on ${row.resource.resource_id}. The daemon records the holder and fencing token in its audit chain.`}
                      fields={[{
                        name: "reason",
                        label: "Reason",
                        kind: "textarea",
                        required: true,
                        placeholder: "Why the holder is being revoked",
                      }]}
                      tone="danger"
                    />
                  </li>
                ))}
                {resources.every((row) => row.status === "free") ? (
                  <li className="text-xs text-slate-500">Every resource is free.</li>
                ) : null}
              </ul>
            )}
          </SectionCard>
        </aside>
      </div>

      <Drawer
        open={selectedRow !== null}
        title={selectedRow ? selectedRow.resource.resource_id : "Resource"}
        onClose={() => setSelected(null)}
      >
        {selectedRow ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Pill tone={statusTone(selectedRow.status)}>{selectedRow.status}</Pill>
              <Pill tone="neutral">{(selectedRow.resource.resource_type ?? "unknown").toLowerCase()}</Pill>
              {selectedRow.mode ? <Pill tone="cyan">{selectedRow.mode}</Pill> : null}
            </div>
            <p className="text-xs text-slate-400">
              Locator <span className="font-mono text-slate-300">{selectedRow.resource.locator ?? "unknown"}</span>
            </p>
            {selectedRow.locks.length > 0 ? (
              <div className="space-y-3">
                {selectedRow.locks.map((lock) => (
                  <div key={lock.lock_id} className="rounded-lg border border-white/10 bg-white/[0.02] p-3">
                    <p className="mb-2 font-mono text-[10px] text-slate-500">{lock.lock_id}</p>
                    <LockDetail lock={lock} snapshot={snapshot} />
                  </div>
                ))}
              </div>
            ) : (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-4 text-xs text-slate-400">
                <Unlock aria-hidden className="mr-1 inline h-3.5 w-3.5" />
                No active lease. The resource is free.
              </p>
            )}

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-widest text-slate-400">
                Holder history (recorded leases)
              </h3>
              {history.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">No lease has been recorded for this resource.</p>
              ) : (
                <table className="mt-2 w-full text-left text-xs">
                  <caption className="sr-only">Recorded lease history for this resource</caption>
                  <thead>
                    <tr className="text-[10px] uppercase tracking-widest text-slate-500">
                      <th scope="col" className="py-1">agent</th>
                      <th scope="col" className="py-1">acquired</th>
                      <th scope="col" className="py-1">released</th>
                      <th scope="col" className="py-1">reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((lock) => (
                      <tr key={lock.lock_id} className="border-t border-white/5">
                        <td className="py-1 font-mono text-[10px] text-slate-300">{shortId(lock.owner_agent_id)}</td>
                        <td className="py-1 font-mono text-[10px] text-slate-400">{lock.acquired_at ?? "unknown"}</td>
                        <td className="py-1 font-mono text-[10px] text-slate-400">{lock.released_at ?? "held"}</td>
                        <td className="py-1 text-slate-400">{lock.release_reason ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-widest text-slate-400">
                Conflict records
              </h3>
              {selectedConflicts.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">No conflict was recorded on this resource.</p>
              ) : (
                <ul role="list" className="mt-2 space-y-2">
                  {selectedConflicts.map((conflict) => (
                    <li key={conflict.conflict_id} className="rounded-lg border border-white/10 bg-white/[0.02] p-2.5 text-xs">
                      <p className="font-mono text-[10px] text-slate-500">{conflict.conflict_id}</p>
                      <p className="mt-1 text-slate-300">
                        {conflict.status ?? "unknown"} · {conflict.conflict_kind ?? "unknown"} ·{" "}
                        {conflict.resolution ?? "no resolution"}
                      </p>
                      <p className="mt-1 text-[10px] text-slate-500">
                        <Lock aria-hidden className="mr-1 inline h-3 w-3" />
                        requester {shortId(conflict.requester_agent_id)} ·{" "}
                        {formatRelative(conflict.created_at, now)}
                      </p>
                      {conflict.status === "OPEN" || conflict.status === "QUEUED" ? (
                        <div className="mt-2">
                          <ConflictActions conflict={conflict} />
                        </div>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        ) : null}
      </Drawer>
    </main>
  );
}

export function ResourcesScreen({ initial }: { initial: MeshInitial }) {
  const feed = useMeshFeed(initial);
  return (
    <MeshStateGate feed={feed}>
      {(snapshot) => <Resources snapshot={snapshot} retry={feed.retry} />}
    </MeshStateGate>
  );
}

