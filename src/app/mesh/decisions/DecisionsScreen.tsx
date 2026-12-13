"use client";

import { useMemo, useState } from "react";
import { Ban, CheckCircle2, GitMerge, RefreshCw, ShieldCheck, Vote } from "lucide-react";
import {
  agentLabel,
  auditHead,
  decisionRows,
  formatCount,
  formatRelative,
  shortId,
  sortedAgents,
  type MeshCouncilRecord,
  type MeshDecisionVersion,
  type MeshSnapshot,
} from "../model";
import { useMeshFeed } from "../use-mesh";
import {
  AgentRef,
  FOCUS_RING,
  MeshStateGate,
  OperatorAction,
  Pill,
  SectionCard,
} from "../components/ui";
import type { MeshInitial } from "../server-state";

function DecisionVersion({
  version,
  isLatest,
}: {
  version: MeshDecisionVersion;
  isLatest: boolean;
}) {
  return (
    <li className="rounded-lg border border-white/10 bg-white/[0.02] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Pill tone={isLatest ? "cyan" : "neutral"}>v{version.version}</Pill>
        <Pill tone={version.status === "SUPERSEDED" ? "neutral" : version.passed ? "emerald" : "amber"}>
          {version.status.toLowerCase()}
        </Pill>
        {version.passed ? <Pill tone="emerald">passed</Pill> : null}
        <span className="ml-auto font-mono text-[10px] text-slate-500">
          {version.created_at ?? "unknown"}
        </span>
      </div>
      <p className="mt-2 text-sm font-medium text-slate-100">{version.title || "Untitled decision"}</p>
      <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-slate-400">{version.statement}</p>
      {version.proposal ? (
        <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-slate-500">
          proposal: {version.proposal}
        </p>
      ) : null}

      <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-[10px] text-slate-500">
        <div>
          <dt className="inline uppercase tracking-wider">quorum </dt>
          <dd className="inline text-slate-300">
            {version.quorum ?? "unknown"} of {version.member_count ?? "unknown"}
          </dd>
        </div>
        <div>
          <dt className="inline uppercase tracking-wider">threshold </dt>
          <dd className="inline text-slate-300">{version.threshold ?? "unknown"}</dd>
        </div>
        <div>
          <dt className="inline uppercase tracking-wider">supersedes </dt>
          <dd className="inline text-slate-300">{version.supersedes ?? "—"}</dd>
        </div>
        <div>
          <dt className="inline uppercase tracking-wider">superseded by </dt>
          <dd className="inline text-slate-300">{version.superseded_by ?? "—"}</dd>
        </div>
        <div>
          <dt className="inline uppercase tracking-wider">owner </dt>
          <dd className="inline text-slate-300">
            {version.owner ? shortId(version.owner) : "unknown"}
          </dd>
        </div>
        <div>
          <dt className="inline uppercase tracking-wider">council </dt>
          <dd className="inline text-slate-300">{version.council_id ? shortId(version.council_id) : "none"}</dd>
        </div>
      </dl>

      <div className="mt-2 grid gap-2 sm:grid-cols-2">
        <div>
          <p className="text-[10px] uppercase tracking-widest text-slate-500">acks ({version.acks.length})</p>
          <p className="mt-1 flex flex-wrap gap-1">
            {version.acks.length === 0 ? (
              <span className="text-[11px] text-slate-500">none recorded</span>
            ) : (
              version.acks.map((ack) => (
                <span key={ack} className="font-mono text-[10px] text-slate-300">
                  {shortId(ack)}
                </span>
              ))
            )}
          </p>
        </div>
        <div>
          <p className="text-[10px] uppercase tracking-widest text-slate-500">votes ({version.votes.length})</p>
          <ul className="mt-1 space-y-0.5">
            {version.votes.length === 0 ? (
              <li className="text-[11px] text-slate-500">none recorded</li>
            ) : (
              version.votes.map((vote) => (
                <li key={`${vote.agent_id}:${vote.version ?? ""}`} className="text-[11px] text-slate-300">
                  <span className="font-mono text-[10px]">{shortId(vote.agent_id)}</span>{" "}
                  <span className={vote.vote === "OBJECT" ? "text-rose-300" : "text-emerald-300"}>
                    {vote.vote.toLowerCase()}
                  </span>
                  {vote.statement ? <span className="text-slate-500"> — {vote.statement}</span> : null}
                </li>
              ))
            )}
          </ul>
        </div>
      </div>

      {version.objections.length > 0 ? (
        <div className="mt-2">
          <p className="text-[10px] uppercase tracking-widest text-rose-300">objections</p>
          <ul className="mt-1 space-y-0.5">
            {version.objections.map((objection, index) => (
              <li key={`${objection.agent_id}:${index}`} className="text-[11px] text-slate-300">
                <span className="font-mono text-[10px]">{shortId(objection.agent_id)}</span>: {objection.statement}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {version.minority_opinions.length > 0 ? (
        <div className="mt-2">
          <p className="text-[10px] uppercase tracking-widest text-amber-300">minority opinions</p>
          <ul className="mt-1 space-y-0.5">
            {version.minority_opinions.map((opinion, index) => (
              <li key={`${opinion.agent_id}:${index}`} className="text-[11px] text-slate-300">
                <span className="font-mono text-[10px]">{shortId(opinion.agent_id)}</span>
                {opinion.inherited ? " (carried forward)" : ""}: {opinion.statement}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {version.authority ? (
        <p className="mt-2 rounded border border-white/10 bg-white/[0.02] px-2 py-1 font-mono text-[10px] text-slate-500">
          record only: executes_action {String(version.authority.executes_action)} · grants_trust{" "}
          {String(version.authority.grants_trust)} · grants_resources{" "}
          {String(version.authority.grants_resources)} · overrides_operator{" "}
          {String(version.authority.overrides_operator)}
        </p>
      ) : null}
    </li>
  );
}

function CouncilCard({
  council,
  snapshot,
  now,
}: {
  council: MeshCouncilRecord;
  snapshot: MeshSnapshot;
  now: number;
}) {
  const decisions = Object.values(snapshot.decisions)
    .map((history) => history[history.length - 1])
    .filter((decision) => decision !== undefined && decision.council_id === council.council_id);
  const passed = decisions.filter((decision) => decision.passed).length;
  return (
    <li className="rounded-lg border border-white/10 bg-white/[0.02] p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="text-sm font-semibold text-slate-100">{council.name || "Unnamed Council"}</p>
          <p className="font-mono text-[10px] text-slate-500">{council.council_id}</p>
        </div>
        <div className="flex flex-wrap gap-1">
          <Pill tone="violet">{council.threshold ?? "unknown"}</Pill>
          <Pill tone="neutral">quorum {council.quorum ?? "unknown"}</Pill>
        </div>
      </div>
      <p className="mt-2 text-[10px] uppercase tracking-widest text-slate-500">
        members ({council.members.length})
      </p>
      <ul className="mt-1 space-y-0.5">
        {council.members.length === 0 ? (
          <li className="text-[11px] text-slate-500">No member recorded.</li>
        ) : (
          council.members.map((member) => (
            <li key={member}>
              <AgentRef id={member} agents={snapshot.agents} />
            </li>
          ))
        )}
      </ul>
      <p className="mt-2 font-mono text-[10px] text-slate-500">
        {decisions.length} bound decisions · {passed} passed · {formatRelative(council.updated_at, now)}
      </p>
      {decisions.length > 0 ? (
        <ul className="mt-1 space-y-0.5">
          {decisions.slice(0, 4).map((decision) => (
            <li key={decision.decision_id} className="truncate text-[11px] text-slate-400">
              {decision.title || shortId(decision.decision_id)}{" "}
              <span className="font-mono text-[10px] text-slate-500">
                {decision.status.toLowerCase()} · {decision.votes.length} votes
              </span>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function Decisions({ snapshot, retry }: { snapshot: MeshSnapshot; retry: () => void }) {
  const [now] = useState(() => Date.now());
  const rows = decisionRows(snapshot);
  const [selectedId, setSelectedId] = useState<string | null>(rows[0]?.decision_id ?? null);
  const selected = rows.find((row) => row.decision_id === selectedId) ?? rows[0] ?? null;
  const councils = Object.values(snapshot.councils).sort((a, b) => a.name.localeCompare(b.name));
  const agents = sortedAgents(snapshot.agents);

  const councilFields = useMemo(
    () => [
      {
        name: "name",
        label: "Council name",
        kind: "text" as const,
        required: true,
        placeholder: "Architecture Council",
      },
      {
        name: "members",
        label: "Members (operator-selected)",
        kind: "agents" as const,
        required: true,
        options: agents.map((agent) => ({
          value: agent.agent_id,
          label: `${agentLabel(agent.agent_id, snapshot.agents).label} · ${agent.trust_level ?? "unknown trust"}`,
        })),
        help: "Membership is operator-managed; a decision can never add or remove a member.",
      },
      {
        name: "threshold",
        label: "Threshold",
        kind: "select" as const,
        required: true,
        defaultValue: "MAJORITY",
        options: [
          { value: "MAJORITY", label: "MAJORITY" },
          { value: "UNANIMOUS", label: "UNANIMOUS" },
        ],
      },
      {
        name: "quorum",
        label: "Quorum",
        kind: "number" as const,
        defaultValue: String(Math.max(1, agents.length)),
        help: "Between 1 and the member count.",
      },
    ],
    [agents, snapshot.agents],
  );

  return (
    <main className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.28em] text-cyan-300">Command Center</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100">Decisions</h1>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
            Every version the daemon recorded, newest last, with votes, objections and minority
            opinions kept. A decision is a record: it does not execute an action, grant trust or
            override the operator.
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
          <p className="font-mono text-[10px] text-slate-500">
            {formatCount(snapshot.counts.decisions)} decisions · {formatCount(snapshot.counts.councils)} councils
          </p>
        </div>
      </header>

      <div className="mt-5 grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(320px,420px)]">
        <div className="space-y-4">
          <SectionCard
            title="Decision log"
            description="Append-only versions. Selecting a decision shows every version, not just the latest."
          >
            {rows.length === 0 ? (
              <div className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-8 text-center">
                <h2 className="text-lg font-semibold text-slate-100">No decisions recorded.</h2>
                <p className="mx-auto mt-2 max-w-xl text-sm text-slate-400">
                  The daemon has no decision in this workspace. A decision appears here after an
                  agent proposes one; the screen never seeds a proposal.
                </p>
              </div>
            ) : (
              <ul role="list" className="space-y-3">
                {rows.map((row) => {
                  const isSelected = selected?.decision_id === row.decision_id;
                  return (
                    <li key={row.decision_id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(row.decision_id)}
                        aria-current={isSelected ? "true" : undefined}
                        className={`w-full rounded-lg border px-3 py-2.5 text-left ${FOCUS_RING} ${
                          isSelected
                            ? "border-cyan-400/40 bg-cyan-400/10"
                            : "border-white/10 bg-white/[0.02] hover:border-white/20"
                        }`}
                      >
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium text-slate-100">
                            {row.latest.title || "Untitled decision"}
                          </span>
                          <Pill tone={row.latest.passed ? "emerald" : "amber"}>
                            {row.latest.status.toLowerCase()}
                          </Pill>
                          <span className="ml-auto font-mono text-[10px] text-slate-500">
                            {row.history.length} version{row.history.length === 1 ? "" : "s"} ·{" "}
                            {formatRelative(row.latest.updated_at, now)}
                          </span>
                        </span>
                        <span className="mt-1 block truncate text-xs text-slate-400">
                          {row.latest.statement}
                        </span>
                        <span className="mt-1 block font-mono text-[10px] text-slate-500">
                          {row.decision_id} · {row.latest.votes.length} votes ·{" "}
                          {row.latest.objections.length} objections
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </SectionCard>

          {selected !== null ? (
            <SectionCard
              title={`Version history · ${selected.decision_id}`}
              description="Oldest first. A supersede appends a version; it never deletes one."
              actions={<Pill tone="neutral">{selected.history.length} versions</Pill>}
            >
              <ol className="space-y-2">
                {[...selected.history].reverse().map((version) => (
                  <DecisionVersion
                    key={`${version.decision_id}:${version.version}`}
                    version={version}
                    isLatest={version.version === selected.latest.version}
                  />
                ))}
              </ol>
            </SectionCard>
          ) : null}
        </div>

        <aside className="space-y-4">
          <SectionCard
            title="Councils"
            description="Operator-managed membership, threshold and quorum. A Council is deliberation only."
            actions={
              <OperatorAction
                small
                command="create_council"
                params={{}}
                label="Create council"
                heading="Create a Council"
                description="The daemon records the Council, its members, threshold and quorum. Nothing is executed by creating it."
                fields={councilFields}
                tone="primary"
                disabled={agents.length === 0}
              />
            }
          >
            {councils.length === 0 ? (
              <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-5 text-sm text-slate-400">
                No Council is recorded. Create one with the operator control above; membership stays
                operator-only.
              </p>
            ) : (
              <ul role="list" className="space-y-2">
                {councils.map((council) => (
                  <CouncilCard key={council.council_id} council={council} snapshot={snapshot} now={now} />
                ))}
              </ul>
            )}
          </SectionCard>

          <SectionCard title="Execution authority" description="What a decision cannot do is part of the record.">
            <ul role="list" className="space-y-1.5 text-[11px] text-slate-400">
              <li className="flex items-center gap-2">
                <CheckCircle2 aria-hidden className="h-3.5 w-3.5 text-emerald-300" />
                Votes and acks are counted per version; a vote never moves across versions.
              </li>
              <li className="flex items-center gap-2">
                <Ban aria-hidden className="h-3.5 w-3.5 text-rose-300" />
                No execute, approve-and-run, remediation or kill control exists here.
              </li>
              <li className="flex items-center gap-2">
                <Vote aria-hidden className="h-3.5 w-3.5 text-cyan-300" />
                A passed decision cannot change trust, grant a resource or override an operator denial.
              </li>
              <li className="flex items-center gap-2">
                <GitMerge aria-hidden className="h-3.5 w-3.5 text-violet-300" />
                History is append-only: supersede keeps every previous version.
              </li>
              <li className="flex items-center gap-2">
                <ShieldCheck aria-hidden className="h-3.5 w-3.5 text-emerald-300" />
                Audit head <span className="font-mono text-slate-300">{auditHead(snapshot.audit)}</span>
              </li>
            </ul>
          </SectionCard>
        </aside>
      </div>
    </main>
  );
}

export function DecisionsScreen({ initial }: { initial: MeshInitial }) {
  const feed = useMeshFeed(initial);
  return (
    <MeshStateGate feed={feed}>
      {(snapshot) => <Decisions snapshot={snapshot} retry={feed.retry} />}
    </MeshStateGate>
  );
}

