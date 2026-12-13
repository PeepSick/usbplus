"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { AlertTriangle, ArrowRightLeft, Ban, Lock, RefreshCw, UserPlus } from "lucide-react";
import {
  agentLabel,
  blockingTasks,
  formatClock,
  formatCount,
  formatRelative,
  shortId,
  sortedAgents,
  tasksByStatus,
  TASK_STATUSES,
  type MeshSnapshot,
  type MeshTaskRecord,
  type TaskStatus,
} from "../model";
import { useMeshFeed } from "../use-mesh";
import {
  AgentRef,
  Drawer,
  FOCUS_RING,
  MeshStateGate,
  OperatorAction,
  Pill,
  SectionCard,
  type ActionField,
} from "../components/ui";
import type { MeshInitial } from "../server-state";

const BOARD_COLUMNS: TaskStatus[] = [
  "QUEUED",
  "ASSIGNED",
  "IN_PROGRESS",
  "BLOCKED",
  "REVIEW",
  "COMPLETED",
];

const STATUS_TONE: Record<string, string> = {
  CREATED: "neutral",
  QUEUED: "cyan",
  ASSIGNED: "violet",
  IN_PROGRESS: "emerald",
  BLOCKED: "amber",
  REVIEW: "cyan",
  COMPLETED: "emerald",
  FAILED: "rose",
  CANCELLED: "neutral",
};

function TaskCard({
  task,
  snapshot,
  onOpen,
}: {
  task: MeshTaskRecord;
  snapshot: MeshSnapshot;
  onOpen: () => void;
}) {
  const blocking = blockingTasks(task, snapshot.tasks);
  return (
    <li className="rounded-lg border border-white/10 bg-white/[0.02] p-2.5">
      <button
        type="button"
        onClick={onOpen}
        className={`w-full text-left ${FOCUS_RING}`}
      >
        <span className="flex items-start justify-between gap-2">
          <span className="min-w-0">
            <span className="block truncate text-sm font-medium text-slate-100">
              {task.title || shortId(task.task_id)}
            </span>
            <span className="mt-0.5 block font-mono text-[10px] text-slate-500">{shortId(task.task_id)}</span>
          </span>
          <Pill tone={STATUS_TONE[task.status] ?? "neutral"}>{task.priority ?? "NORMAL"}</Pill>
        </span>
        <span className="mt-1.5 block">
          {task.assigned_agent ? (
            <AgentRef id={task.assigned_agent} agents={snapshot.agents} />
          ) : (
            <span className="text-[11px] text-slate-500">unassigned</span>
          )}
        </span>
      </button>
      {blocking.length > 0 ? (
        <p className="mt-1.5 text-[10px] leading-relaxed text-amber-200">
          <Lock aria-hidden className="mr-1 inline h-3 w-3" />
          waits on {blocking.map((dependency) => shortId(dependency.task_id)).join(", ")}
        </p>
      ) : null}
      {task.blocking_reason ? (
        <p className="mt-1 font-mono text-[10px] text-slate-500">{task.blocking_reason}</p>
      ) : null}
    </li>
  );
}

function Column({
  status,
  tasks,
  snapshot,
  onOpen,
  hint,
}: {
  status: TaskStatus;
  tasks: MeshTaskRecord[];
  snapshot: MeshSnapshot;
  onOpen: (taskId: string) => void;
  hint?: string;
}) {
  return (
    <section className="flex min-w-[220px] flex-col rounded-lg border border-white/10 bg-slate-950/60">
      <div className="flex items-center justify-between border-b border-white/10 px-3 py-2">
        <h2 className="font-mono text-[10px] uppercase tracking-widest text-slate-400">{status}</h2>
        <span className="font-mono text-[10px] text-slate-500">{tasks.length}</span>
      </div>
      {hint ? <p className="px-3 pt-2 text-[10px] text-slate-500">{hint}</p> : null}
      {tasks.length === 0 ? (
        <p className="px-3 py-4 text-[11px] text-slate-500">No task in this state.</p>
      ) : (
        <ul role="list" className="space-y-2 p-2">
          {tasks.map((task) => (
            <TaskCard key={task.task_id} task={task} snapshot={snapshot} onOpen={() => onOpen(task.task_id)} />
          ))}
        </ul>
      )}
    </section>
  );
}

function Tasks({ snapshot, retry }: { snapshot: MeshSnapshot; retry: () => void }) {
  const [now, setNow] = useState(() => Date.now());
  const [showTerminal, setShowTerminal] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const grouped = tasksByStatus(snapshot.tasks);
  const agents = sortedAgents(snapshot.agents).filter(
    (agent) => agent.trust_level !== "UNTRUSTED",
  );
  const selectedTask = selected ? snapshot.tasks[selected] ?? null : null;

  const assignFields = useMemo<ActionField[]>(
    () => [
      {
        name: "agent_id",
        label: "Agent",
        kind: "select",
        required: true,
        options: agents.map((agent) => ({
          value: agent.agent_id,
          label: `${agentLabel(agent.agent_id, snapshot.agents).label} · ${agent.trust_level ?? "unknown trust"}`,
        })),
        help: "Only agents the daemon records as RESTRICTED or above appear here.",
      },
    ],
    [agents, snapshot.agents],
  );

  const total = Object.keys(snapshot.tasks).length;

  return (
    <main className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.28em] text-cyan-300">Command Center</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100">Tasks</h1>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
            Columns map one-to-one to the daemon&apos;s recorded task state. An assignment is an
            operator command with confirmation, never a board edit; the daemon records it.
          </p>
        </div>
        <div className="flex flex-col items-start gap-1 sm:items-end">
          <div className="flex items-center gap-2">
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
            <button
              type="button"
              onClick={() => setShowTerminal((value) => !value)}
              aria-pressed={showTerminal}
              className={`rounded-lg border px-2.5 py-1.5 text-xs ${FOCUS_RING} ${
                showTerminal
                  ? "border-cyan-400/40 bg-cyan-400/10 text-cyan-200"
                  : "border-white/10 bg-white/5 text-slate-200"
              }`}
            >
              {showTerminal ? "Hide FAILED/CANCELLED" : "Show FAILED/CANCELLED"}
            </button>
          </div>
          <p className="font-mono text-[10px] text-slate-500">
            {formatCount(snapshot.counts.tasks)} tasks · {formatCount(snapshot.counts.tasks_open)} open
          </p>
        </div>
      </header>

      {total === 0 ? (
        <div className="mt-6 rounded-lg border border-white/10 bg-white/[0.02] px-4 py-10 text-center">
          <h2 className="text-lg font-semibold text-slate-100">No tasks recorded.</h2>
          <p className="mx-auto mt-2 max-w-xl text-sm text-slate-400">
            The daemon has no task in this workspace. The board stays empty until an agent or the
            operator creates one; nothing is seeded.
          </p>
        </div>
      ) : (
        <>
          <div className="mt-5 overflow-x-auto pb-2">
            <div className="grid min-w-[1100px] grid-cols-6 gap-2">
              {BOARD_COLUMNS.map((status) => (
                <Column
                  key={status}
                  status={status}
                  tasks={grouped[status]}
                  snapshot={snapshot}
                  onOpen={setSelected}
                  hint={status === "QUEUED" ? "set by the runtime, never by the board" : undefined}
                />
              ))}
            </div>
          </div>
          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            <Column
              status="CREATED"
              tasks={grouped.CREATED}
              snapshot={snapshot}
              onOpen={setSelected}
              hint="backlog lane"
            />
            {showTerminal ? (
              <div className="grid gap-2 sm:grid-cols-2">
                <Column status="FAILED" tasks={grouped.FAILED} snapshot={snapshot} onOpen={setSelected} />
                <Column status="CANCELLED" tasks={grouped.CANCELLED} snapshot={snapshot} onOpen={setSelected} />
              </div>
            ) : (
              <SectionCard title="Terminal states" description="FAILED and CANCELLED stay behind a toggle.">
                <p className="text-xs text-slate-400">
                  {grouped.FAILED.length} failed · {grouped.CANCELLED.length} cancelled. Toggle above to
                  show them.
                </p>
              </SectionCard>
            )}
          </div>
        </>
      )}

      <Drawer
        open={selectedTask !== null}
        title={selectedTask ? selectedTask.title || selectedTask.task_id : "Task"}
        onClose={() => setSelected(null)}
      >
        {selectedTask ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Pill tone={STATUS_TONE[selectedTask.status] ?? "neutral"}>{selectedTask.status}</Pill>
              <Pill tone="neutral">{selectedTask.priority ?? "NORMAL"}</Pill>
              <span className="font-mono text-[10px] text-slate-500">{selectedTask.task_id}</span>
            </div>
            {selectedTask.description ? (
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-slate-300">
                {selectedTask.description}
              </p>
            ) : (
              <p className="text-xs text-slate-500">No description recorded.</p>
            )}
            <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">assignee</dt>
                <dd className="mt-0.5">
                  {selectedTask.assigned_agent ? (
                    <AgentRef id={selectedTask.assigned_agent} agents={snapshot.agents} />
                  ) : (
                    <span className="text-slate-500">unassigned</span>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">version</dt>
                <dd className="mt-0.5 font-mono text-slate-300">{selectedTask.version ?? "unknown"}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">created</dt>
                <dd className="mt-0.5 font-mono text-slate-300">{selectedTask.created_at ?? "unknown"}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">updated</dt>
                <dd className="mt-0.5 font-mono text-slate-300" suppressHydrationWarning>
                  {formatRelative(selectedTask.updated_at, now)}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">dependencies</dt>
                <dd className="mt-0.5">
                  {selectedTask.dependencies.length === 0 ? (
                    <span className="text-slate-500">none recorded</span>
                  ) : (
                    <ul className="space-y-1">
                      {selectedTask.dependencies.map((dependencyId) => {
                        const dependency = snapshot.tasks[dependencyId];
                        return (
                          <li key={dependencyId} className="font-mono text-[10px] text-slate-300">
                            {dependency ? (
                              <button
                                type="button"
                                onClick={() => setSelected(dependencyId)}
                                className={`text-cyan-300 hover:text-cyan-100 ${FOCUS_RING}`}
                              >
                                {shortId(dependencyId)}
                              </button>
                            ) : (
                              shortId(dependencyId)
                            )}{" "}
                            <span className="text-slate-500">{dependency?.status ?? "not in snapshot"}</span>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </dd>
              </div>
              {selectedTask.blocking_reason ? (
                <div className="sm:col-span-2">
                  <dt className="text-[10px] uppercase tracking-widest text-slate-500">blocking reason</dt>
                  <dd className="mt-0.5 font-mono text-amber-200">{selectedTask.blocking_reason}</dd>
                </div>
              ) : null}
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">recorded policy</dt>
                <dd className="mt-0.5 text-slate-300">
                  on agent lost: <span className="font-mono">{selectedTask.on_agent_lost ?? "unknown"}</span>
                  {selectedTask.agent_lost ? " · policy fired" : ""}
                </dd>
              </div>
              {selectedTask.result ? (
                <div className="sm:col-span-2">
                  <dt className="text-[10px] uppercase tracking-widest text-slate-500">result</dt>
                  <dd className="mt-0.5 text-slate-300">{selectedTask.result.summary ?? "unknown"}</dd>
                </div>
              ) : null}
            </dl>

            <div className="flex flex-wrap gap-2 border-t border-white/10 pt-3">
              {selectedTask.status !== "COMPLETED" && selectedTask.status !== "CANCELLED" ? (
                <>
                  {agents.length === 0 ? (
                    <p className="text-xs text-slate-500">
                      No assignable agent is recorded. A task cannot be assigned to an id the daemon
                      does not know.
                    </p>
                  ) : (
                    <OperatorAction
                      command="assign_task"
                      params={{ task_id: selectedTask.task_id, reassign: selectedTask.assigned_agent !== null }}
                      label={
                        selectedTask.assigned_agent
                          ? "Reassign task"
                          : "Assign task"
                      }
                      heading={
                        selectedTask.assigned_agent ? "Reassign the task" : "Assign the task"
                      }
                      description={`The daemon records TASK_ASSIGNED${selectedTask.assigned_agent ? " / HANDOFF" : ""} for ${selectedTask.task_id}. The board does not edit the task locally.`}
                      fields={assignFields}
                      tone="primary"
                    />
                  )}
                  <OperatorAction
                    command="cancel_task"
                    params={{ task_id: selectedTask.task_id }}
                    label="Cancel task"
                    heading="Cancel the task"
                    description={`The daemon records the cancellation of ${selectedTask.task_id} with your reason.`}
                    fields={[{
                      name: "reason",
                      label: "Reason",
                      kind: "textarea",
                      required: true,
                      placeholder: "Why the task is being cancelled",
                    }]}
                    tone="danger"
                  />
                </>
              ) : (
                <p className="text-xs text-slate-500">
                  A terminal task has no board action. Its record stays readable.
                </p>
              )}
            </div>

            <div className="flex flex-wrap gap-3 text-[10px] text-slate-500">
              <Link href="/mesh/resources" className="hover:text-cyan-300">
                <Lock aria-hidden className="mr-1 inline h-3 w-3" />
                resources
              </Link>
              <Link href="/mesh/decisions" className="hover:text-cyan-300">
                <ArrowRightLeft aria-hidden className="mr-1 inline h-3 w-3" />
                decisions
              </Link>
              <span className="font-mono">created by {shortId(selectedTask.created_by ?? "unknown")}</span>
            </div>
          </div>
        ) : null}
      </Drawer>

      <p className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-slate-500">
        <span className="inline-flex items-center gap-1">
          <UserPlus aria-hidden className="h-3 w-3" /> assignment is confirmed in a dialog
        </span>
        <span className="inline-flex items-center gap-1">
          <Ban aria-hidden className="h-3 w-3" /> cancellation needs a reason
        </span>
        <span className="inline-flex items-center gap-1">
          <AlertTriangle aria-hidden className="h-3 w-3" /> drag and drop is not required and not offered
        </span>
        <span className="font-mono">snapshot {formatClock(snapshot.daemon?.started_at)}</span>
      </p>
    </main>
  );
}

export function TasksScreen({ initial }: { initial: MeshInitial }) {
  const feed = useMeshFeed(initial);
  return (
    <MeshStateGate feed={feed}>
      {(snapshot) => <Tasks snapshot={snapshot} retry={feed.retry} />}
    </MeshStateGate>
  );
}
