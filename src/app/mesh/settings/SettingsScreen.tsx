"use client";

import { useState } from "react";
import { BookOpen, CheckCircle2, RefreshCw, ShieldCheck, ShieldX, Terminal } from "lucide-react";
import {
  agentLabel,
  auditHead,
  formatClock,
  formatCount,
  formatDuration,
  formatRelative,
  shortId,
  sortedAgents,
  TRUST_ORDER,
  type MeshAgentRecord,
  type MeshAuditSummary,
  type MeshSnapshot,
  type TrustLevel,
} from "../model";
import { useMeshFeed } from "../use-mesh";
import {
  FOCUS_RING,
  MeshStateGate,
  OperatorAction,
  Pill,
  SectionCard,
  TrustBadge,
} from "../components/ui";
import type { MeshInitial } from "../server-state";

interface AuditVerifyState {
  status: "idle" | "loading" | "ok" | "error";
  audit: MeshAuditSummary | null;
  error: string | null;
  requestId: string | null;
  verifiedAt: string | null;
}

const DOC_LINKS = [
  {
    href: "https://github.com/PeepSick/usbplus/blob/main/docs/agent-mesh/ui.md",
    label: "Command Center IA and data contracts (ui.md)",
  },
  {
    href: "https://github.com/PeepSick/usbplus/blob/main/docs/agent-mesh/protocol.md",
    label: "Mesh protocol (protocol.md)",
  },
  {
    href: "https://github.com/PeepSick/usbplus/blob/main/docs/agent-mesh/security-validation-plan.md",
    label: "Security validation plan",
  },
  {
    href: "https://github.com/PeepSick/usbplus/blob/main/docs/agent-mesh/design-brief.md",
    label: "Design brief (D5, D9, D11)",
  },
] as const;

function elevationTargets(agent: MeshAgentRecord): TrustLevel[] {
  const current = agent.trust_level === null ? -1 : TRUST_ORDER.indexOf(agent.trust_level);
  return TRUST_ORDER.filter((level) => TRUST_ORDER.indexOf(level) > current && level !== "UNTRUSTED");
}

function Settings({ snapshot, retry }: { snapshot: MeshSnapshot; retry: () => void }) {
  const [auditState, setAuditState] = useState<AuditVerifyState>({
    status: "idle",
    audit: snapshot.audit,
    error: null,
    requestId: null,
    verifiedAt: null,
  });
  const [now, setNow] = useState(() => Date.now());
  const agents = sortedAgents(snapshot.agents);
  const audit = auditState.audit ?? snapshot.audit;

  const verify = async () => {
    setAuditState((current) => ({ ...current, status: "loading", error: null }));
    try {
      const response = await fetch("/api/mesh/audit", { cache: "no-store" });
      const body: unknown = await response.json().catch(() => null);
      const record =
        typeof body === "object" && body !== null && !Array.isArray(body)
          ? (body as Record<string, unknown>)
          : {};
      const auditRecord =
        typeof record.audit === "object" && record.audit !== null && !Array.isArray(record.audit)
          ? (record.audit as Record<string, unknown>)
          : null;
      if (!response.ok || auditRecord === null || typeof auditRecord.ok !== "boolean") {
        setAuditState({
          status: "error",
          audit: null,
          error: typeof record.error === "string" ? record.error : "audit_read_failed",
          requestId: typeof record.request_id === "string" ? record.request_id : null,
          verifiedAt: null,
        });
        return;
      }
      setAuditState({
        status: "ok",
        audit: {
          ok: auditRecord.ok,
          entries: typeof auditRecord.entries === "number" ? auditRecord.entries : 0,
          last_hash: typeof auditRecord.last_hash === "string" ? auditRecord.last_hash : "",
        },
        error: null,
        requestId: typeof record.request_id === "string" ? record.request_id : null,
        verifiedAt: new Date().toISOString(),
      });
      setNow(Date.now());
    } catch {
      setAuditState({
        status: "error",
        audit: null,
        error: "network_error",
        requestId: null,
        verifiedAt: null,
      });
    }
  };

  const daemon = snapshot.daemon;

  return (
    <main className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.28em] text-cyan-300">Command Center</p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100">Settings</h1>
          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
            Workspace and daemon facts, trust levels and the audit chain. The operator token is held
            by the server process and is never rendered, stored or sent to this page.
          </p>
        </div>
        <button
          type="button"
          onClick={retry}
          className={`inline-flex items-center gap-2 rounded-lg border border-white/10 bg-white/5 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-400/40 hover:text-cyan-300 ${FOCUS_RING}`}
        >
          <RefreshCw aria-hidden className="h-3.5 w-3.5" />
          Refresh
        </button>
      </header>

      <div className="mt-5 grid gap-4 lg:grid-cols-2">
        <SectionCard title="Workspace and daemon" description="Read-only facts from the daemon's own status.">
          <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">workspace</dt>
              <dd className="mt-0.5 break-all font-mono text-slate-200">{snapshot.workspace_id}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">cursor</dt>
              <dd className="mt-0.5 break-all font-mono text-slate-300">{snapshot.cursor}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">daemon version</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{daemon?.version ?? "unknown"}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">bind</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{daemon?.bind ?? "unknown"}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">started</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{formatClock(daemon?.started_at)}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">uptime</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{formatDuration(daemon?.uptime_ms ?? null)}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">pid</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{daemon?.pid ?? "unknown"}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-widest text-slate-500">events recorded</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{formatCount(snapshot.counts.events)}</dd>
            </div>
          </dl>
          <p className="mt-3 rounded-lg border border-emerald-400/20 bg-emerald-400/[0.04] px-3 py-2 text-[11px] leading-relaxed text-emerald-200">
            <ShieldCheck aria-hidden className="mr-1 inline h-3.5 w-3.5" />
            Operator authority: available server-side. The token is never shown to the browser, not
            even truncated.
          </p>
        </SectionCard>

        <SectionCard
          title="Audit chain"
          description="The daemon recomputes the SHA-256 hash chain from disk for every verification; a broken chain is reported and never repaired."
          actions={
            <button
              type="button"
              onClick={() => void verify()}
              disabled={auditState.status === "loading"}
              className={`inline-flex items-center gap-2 rounded-lg border border-cyan-400/40 bg-cyan-400/10 px-2.5 py-1.5 text-xs text-cyan-200 hover:border-cyan-300 disabled:opacity-60 ${FOCUS_RING}`}
            >
              <ShieldCheck aria-hidden className="h-3.5 w-3.5" />
              {auditState.status === "loading" ? "Verifying…" : "Verify chain"}
            </button>
          }
        >
          {audit === null ? (
            <p className="rounded-lg border border-amber-400/25 bg-amber-400/[0.05] px-3 py-4 text-sm text-amber-200">
              The daemon did not return an audit summary. The chain state is unknown, not assumed good.
            </p>
          ) : (
            <dl className="space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">result</dt>
                <dd>
                  {audit.ok ? (
                    <Pill tone="emerald">chain verified</Pill>
                  ) : (
                    <Pill tone="rose">chain broken</Pill>
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">entries</dt>
                <dd className="font-mono text-slate-200">{audit.entries}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-widest text-slate-500">chain head</dt>
                <dd className="mt-0.5 break-all font-mono text-[11px] text-slate-300">{auditHead(audit)}</dd>
                <dd className="mt-0.5 break-all font-mono text-[10px] text-slate-500">{audit.last_hash}</dd>
              </div>
              {auditState.verifiedAt ? (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[10px] uppercase tracking-widest text-slate-500">verified at</dt>
                  <dd className="font-mono text-slate-300" suppressHydrationWarning>
                    {formatRelative(auditState.verifiedAt, now)}
                  </dd>
                </div>
              ) : null}
            </dl>
          )}
          {auditState.status === "error" ? (
            <p role="status" className="mt-2 rounded-lg border border-rose-400/30 bg-rose-400/10 px-3 py-2 text-xs text-rose-200">
              Verification failed: {auditState.error}
              {auditState.requestId ? ` (request ${auditState.requestId})` : ""}. No earlier result is
              reused.
            </p>
          ) : null}
          {auditState.status === "ok" && audit !== null && audit.ok ? (
            <p className="mt-2 flex items-center gap-1.5 text-[11px] text-emerald-200">
              <CheckCircle2 aria-hidden className="h-3.5 w-3.5" />
              The chain verifies at {audit.entries} entries.
            </p>
          ) : null}
          {auditState.status === "ok" && audit !== null && !audit.ok ? (
            <p className="mt-2 flex items-center gap-1.5 text-[11px] text-rose-200">
              <ShieldX aria-hidden className="h-3.5 w-3.5" />
              The daemon reports a broken chain. It is reported, not repaired.
            </p>
          ) : null}
        </SectionCard>
      </div>

      <div className="mt-4">
        <SectionCard
          title="Trust levels"
          description="Only the operator can raise a level. Elevation is recorded as agent.trust_changed in the audit chain; the UI never edits trust locally."
        >
          {agents.length === 0 ? (
            <p className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-6 text-center text-sm text-slate-400">
              No agent is registered, so there is no trust level to show. The table stays empty until
              an agent registers.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-[13px]">
                <caption className="sr-only">Registered agents and their operator-controlled trust levels</caption>
                <thead>
                  <tr className="text-[10px] uppercase tracking-widest text-slate-500">
                    <th scope="col" className="py-1.5 pr-3">agent</th>
                    <th scope="col" className="py-1.5 pr-3">adapter</th>
                    <th scope="col" className="py-1.5 pr-3">presence</th>
                    <th scope="col" className="py-1.5 pr-3">trust</th>
                    <th scope="col" className="py-1.5">operator action</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((agent) => {
                    const targets = elevationTargets(agent);
                    return (
                      <tr key={agent.agent_id} className="border-t border-white/5 align-top">
                        <td className="py-2 pr-3">
                          <p className="text-sm text-slate-100">{agent.display_name ?? "Unnamed agent"}</p>
                          <p className="font-mono text-[10px] text-slate-500" title={agent.agent_id}>
                            {shortId(agent.agent_id)}
                          </p>
                        </td>
                        <td className="py-2 pr-3 font-mono text-[10px] text-slate-400">
                          {agent.adapter_id ?? "none"}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[10px] uppercase text-slate-400">
                          {agent.presence_state ?? "unknown"}
                        </td>
                        <td className="py-2 pr-3"><TrustBadge level={agent.trust_level} /></td>
                        <td className="py-2">
                          {targets.length === 0 ? (
                            <span className="text-[11px] text-slate-500">Already at the highest level.</span>
                          ) : (
                            <div className="flex flex-wrap gap-2">
                              {targets.map((target) => (
                                <OperatorAction
                                  key={target}
                                  small
                                  command="set_trust"
                                  params={{ agent_id: agent.agent_id, trust_level: target }}
                                  label={`Elevate to ${target}`}
                                  heading={`Set ${agentLabel(agent.agent_id, snapshot.agents).label} to ${target}`}
                                  description={`The daemon records ${agent.trust_level ?? "UNTRUSTED"} → ${target} for this agent and appends agent.trust_changed to the audit chain.`}
                                  tone="primary"
                                />
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <SectionCard title="Operator surface" description="What this Command Center can and cannot do.">
          <ul role="list" className="space-y-1.5 text-[11px] text-slate-400">
            <li className="flex items-center gap-2">
              <Terminal aria-hidden className="h-3.5 w-3.5 text-cyan-300" />
              Mutations go through POST /api/mesh/command with an origin, JSON and header check.
            </li>
            <li className="flex items-center gap-2">
              <ShieldCheck aria-hidden className="h-3.5 w-3.5 text-emerald-300" />
              Commands: resolve conflict, force unlock, assign/reassign task, cancel task, set trust,
              create Council.
            </li>
            <li className="flex items-center gap-2">
              <ShieldX aria-hidden className="h-3.5 w-3.5 text-rose-300" />
              No pause, disconnect, emergency stop, approve-and-execute or process control: the
              daemon exposes none of them to this UI.
            </li>
            <li className="flex items-center gap-2">
              <BookOpen aria-hidden className="h-3.5 w-3.5 text-violet-300" />
              The daemon and CLI stay independent; deleting this route tree leaves them working (D11).
            </li>
          </ul>
        </SectionCard>

        <SectionCard title="Documentation" description="The contracts this screen renders.">
          <ul role="list" className="space-y-1.5 text-xs">
            {DOC_LINKS.map((link) => (
              <li key={link.href}>
                <a
                  href={link.href}
                  target="_blank"
                  rel="noreferrer"
                  className={`text-cyan-300 underline decoration-dotted underline-offset-2 hover:text-cyan-100 ${FOCUS_RING}`}
                >
                  {link.label}
                </a>
              </li>
            ))}
          </ul>
          <p className="mt-3 font-mono text-[10px] text-slate-500">
            snapshot generated by the daemon · contract usb-mesh-state/v1
          </p>
        </SectionCard>
      </div>
    </main>
  );
}

export function SettingsScreen({ initial }: { initial: MeshInitial }) {
  const feed = useMeshFeed(initial);
  return (
    <MeshStateGate feed={feed}>
      {(snapshot) => <Settings snapshot={snapshot} retry={feed.retry} />}
    </MeshStateGate>
  );
}

