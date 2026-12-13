"use client";

import Link from "next/link";
import {
  AlertTriangle,
  Check,
  Clipboard,
  Loader2,
  RefreshCw,
  ShieldAlert,
  WifiOff,
  X,
} from "lucide-react";
import {
  useEffect,
  useId,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import {
  agentLabel,
  formatCount,
  type AgentLabel,
  type MeshAgentRecord,
  type MeshConflictRecord,
  type MeshProblem,
  type MeshSnapshot,
  type TrustLevel,
} from "../model";
import { postMeshCommand, type MeshFeed } from "../use-mesh";

export const FOCUS_RING =
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950";

export const BUTTON_BASE = `inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-sm transition-colors motion-reduce:transition-none ${FOCUS_RING}`;
export const BUTTON_NEUTRAL =
  "border-white/10 bg-white/5 text-slate-200 hover:border-cyan-400/40 hover:text-cyan-300";
export const BUTTON_PRIMARY =
  "border-cyan-400/40 bg-cyan-400/10 text-cyan-200 hover:border-cyan-300 hover:text-cyan-100";
export const BUTTON_DANGER =
  "border-rose-400/30 bg-rose-400/10 text-rose-200 hover:border-rose-300 hover:text-rose-100";

export function pillClass(className: string): string {
  return `inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider ${className}`;
}

export function Pill({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  const tones: Record<string, string> = {
    neutral: "border-white/10 bg-white/5 text-slate-300",
    cyan: "border-cyan-400/30 bg-cyan-400/10 text-cyan-200",
    violet: "border-violet-400/30 bg-violet-400/10 text-violet-200",
    amber: "border-amber-400/30 bg-amber-400/10 text-amber-200",
    rose: "border-rose-400/30 bg-rose-400/10 text-rose-200",
    emerald: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
  };
  return <span className={pillClass(tones[tone] ?? tones.neutral)}>{children}</span>;
}

const TRUST_TONE: Record<TrustLevel, string> = {
  TRUSTED: "emerald",
  VERIFIED: "cyan",
  RESTRICTED: "amber",
  UNTRUSTED: "rose",
};

export function TrustBadge({ level }: { level: TrustLevel | null }) {
  if (level === null) return <Pill tone="neutral">trust unknown</Pill>;
  return <Pill tone={TRUST_TONE[level]}>{level}</Pill>;
}

export function PresenceDot({ presence }: { presence: string | null }) {
  const tone =
    presence === "ONLINE" || presence === "WORKING"
      ? "bg-emerald-300"
      : presence === "WAITING" || presence === "IDLE"
        ? "bg-amber-300"
        : presence === "ERROR" || presence === "BLOCKED"
          ? "bg-rose-400"
          : "bg-slate-600";
  return (
    <span className="inline-flex items-center gap-1.5">
      <span aria-hidden className={`h-1.5 w-1.5 rounded-full ${tone}`} />
      <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
        {presence ?? "unknown"}
      </span>
    </span>
  );
}

export function AgentRef({
  id,
  agents,
}: {
  id: string;
  agents: Record<string, MeshAgentRecord>;
}) {
  const label: AgentLabel = agentLabel(id, agents);
  return (
    <span className="inline-flex min-w-0 items-baseline gap-1.5" title={id}>
      <span
        className={`truncate text-sm ${
          label.tone === "human"
            ? "text-cyan-200"
            : label.tone === "system"
              ? "text-slate-400"
              : label.tone === "unknown"
                ? "text-amber-200"
                : "text-slate-100"
        }`}
      >
        {label.label}
      </span>
      <span className="truncate font-mono text-[10px] text-slate-500">{label.short}</span>
    </span>
  );
}

export function CopyButton({ value, label = "Copy command" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setFailed(false);
    } catch {
      setFailed(true);
    }
  };
  return (
    <button type="button" onClick={() => void copy()} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
      {copied ? (
        <Check aria-hidden className="h-4 w-4 text-emerald-300" />
      ) : (
        <Clipboard aria-hidden className="h-4 w-4" />
      )}
      <span aria-live="polite">{copied ? "Copied" : failed ? "Copy failed" : label}</span>
    </button>
  );
}

export function SectionCard({
  title,
  description,
  actions,
  children,
  id,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  id?: string;
}) {
  return (
    <section
      id={id}
      className="rounded-lg border border-white/10 bg-slate-950/60 p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold tracking-tight text-slate-100">{title}</h2>
          {description ? (
            <p className="mt-1 max-w-2xl text-xs leading-relaxed text-slate-400">{description}</p>
          ) : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

export function StatePanel({
  tone,
  icon,
  heading,
  body,
  children,
}: {
  tone: "amber" | "rose" | "slate";
  icon: ReactNode;
  heading: string;
  body: string;
  children?: ReactNode;
}) {
  const style =
    tone === "amber"
      ? "border-amber-400/25 bg-amber-400/[0.06]"
      : tone === "rose"
        ? "border-rose-400/25 bg-rose-400/[0.06]"
        : "border-white/10 bg-white/[0.03]";
  const iconStyle =
    tone === "amber" ? "text-amber-300" : tone === "rose" ? "text-rose-300" : "text-slate-300";
  return (
    <section
      aria-live="polite"
      className={`mx-auto w-full max-w-3xl rounded-lg border p-6 sm:p-8 ${style}`}
    >
      <div
        className={`flex h-10 w-10 items-center justify-center rounded-lg border border-white/10 bg-slate-950/60 ${iconStyle}`}
      >
        {icon}
      </div>
      <h2 className="mt-4 text-xl font-semibold tracking-tight text-slate-100">{heading}</h2>
      <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">{body}</p>
      {children ? <div className="mt-5 flex flex-wrap items-center gap-3">{children}</div> : null}
    </section>
  );
}

export function OfflinePanel({ retry }: { retry: () => void }) {
  return (
    <StatePanel
      tone="amber"
      icon={<WifiOff aria-hidden className="h-5 w-5" />}
      heading="Mesh daemon is not running."
      body="The Command Center reads only from the local daemon on 127.0.0.1. Nothing is simulated while it is down."
    >
      <p className="flex flex-wrap items-center gap-2 rounded-lg border border-white/10 bg-slate-950/80 px-3 py-2 text-sm text-slate-300">
        Start the mesh:
        <code className="font-mono text-sm text-cyan-300">usb mesh up</code>
      </p>
      <CopyButton value="usb mesh up" label="Start the daemon" />
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

export function EmptyWorkspacePanel({ retry }: { retry: () => void }) {
  return (
    <StatePanel
      tone="slate"
      icon={<ShieldAlert aria-hidden className="h-5 w-5" />}
      heading="No workspace initialized."
      body="Run usb mesh init in the project you want to coordinate. This screen stays empty until there is a log to read."
    >
      <p className="flex flex-wrap items-center gap-2 rounded-lg border border-white/10 bg-slate-950/80 px-3 py-2 text-sm text-slate-300">
        Initialize a workspace:
        <code className="font-mono text-sm text-cyan-300">usb mesh init</code>
      </p>
      <CopyButton value="usb mesh init" />
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

export function NoAgentsPanel({ retry }: { retry: () => void }) {
  return (
    <StatePanel
      tone="slate"
      icon={<AlertTriangle aria-hidden className="h-5 w-5" />}
      heading="No agents connected."
      body="Agents appear here after they register with a signed manifest. Use usb agent bind to connect one."
    >
      <CopyButton value="usb agent bind" label="Copy bind command" />
      <Link href="/mesh/settings" className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        Open settings
      </Link>
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

export function AuthorityPanel({ retry }: { retry: () => void }) {
  return (
    <StatePanel
      tone="rose"
      icon={<ShieldAlert aria-hidden className="h-5 w-5" />}
      heading="Operator authority unavailable."
      body="The app could not read the operator token from the daemon file. Controls are disabled until it can; nothing is queued."
    >
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
      <Link href="/mesh/settings" className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        Open settings
      </Link>
    </StatePanel>
  );
}

export function ErrorPanel({ problem, retry }: { problem: MeshProblem; retry: () => void }) {
  return (
    <StatePanel
      tone="rose"
      icon={<AlertTriangle aria-hidden className="h-5 w-5" />}
      heading="The Command Center could not read mesh state."
      body={`Request ${problem.request_id || "unknown"}. The daemon may be restarting; values are not cached from an earlier read.`}
    >
      <p className="w-full font-mono text-[11px] text-slate-500">
        {problem.error}
        {problem.message ? ` · ${problem.message}` : ""}
      </p>
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry
      </button>
      <Link href="/mesh/settings" className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        Open settings
      </Link>
    </StatePanel>
  );
}

/**
 * The one place the exact state copy is chosen. Every screen renders this so an
 * offline daemon never shows rows from an earlier read (ui.md §5).
 */
export function MeshStateGate({
  feed,
  children,
}: {
  feed: MeshFeed;
  children: (snapshot: MeshSnapshot) => ReactNode;
}) {
  if (feed.problem !== null) {
    return (
      <main className="mx-auto w-full max-w-7xl px-4 py-8 sm:px-6">
        {feed.problem.state === "offline" ? (
          <OfflinePanel retry={feed.retry} />
        ) : feed.problem.state === "empty" ? (
          <EmptyWorkspacePanel retry={feed.retry} />
        ) : feed.problem.state === "authority_missing" ? (
          <AuthorityPanel retry={feed.retry} />
        ) : (
          <ErrorPanel problem={feed.problem} retry={feed.retry} />
        )}
      </main>
    );
  }
  if (feed.snapshot === null) {
    return (
      <main aria-busy className="mx-auto grid w-full max-w-7xl gap-3 px-4 py-8 sm:px-6">
        {[0, 1, 2, 3].map((row) => (
          <div
            key={row}
            className="h-16 animate-pulse rounded-lg border border-white/10 bg-white/[0.03] motion-reduce:animate-none"
          />
        ))}
        <span className="sr-only">Loading recorded mesh state…</span>
      </main>
    );
  }
  return <>{children(feed.snapshot)}</>;
}

/* ------------------------------------------------------------------------- */
/* Operator action dialog + detail drawer                                    */
/* ------------------------------------------------------------------------- */

export interface ActionField {
  name: string;
  label: string;
  kind?: "text" | "textarea" | "select" | "number" | "agents";
  required?: boolean;
  placeholder?: string;
  options?: Array<{ value: string; label: string }>;
  defaultValue?: string;
  help?: string;
}

export interface OperatorActionProps {
  command: string;
  params: Record<string, unknown>;
  label: string;
  heading: string;
  description: string;
  fields?: ActionField[];
  tone?: "neutral" | "primary" | "danger";
  disabled?: boolean;
  small?: boolean;
  onSuccess?: () => void;
}

/**
 * Modal-confirmed operator command. It names the exact command and sends it to
 * `/api/mesh/command`; the result (including the daemon's audit-chain head) is
 * shown inline. A refusal is reported verbatim and never retried.
 */
export function OperatorAction(props: OperatorActionProps) {
  const [open, setOpen] = useState(false);
  const [values, setValues] = useState<Record<string, string>>(() => {
    const initial: Record<string, string> = {};
    for (const field of props.fields ?? []) initial[field.name] = field.defaultValue ?? "";
    return initial;
  });
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<{ ok: boolean; text: string } | null>(null);
  const titleId = useId();
  const tone =
    props.tone === "danger" ? BUTTON_DANGER : props.tone === "primary" ? BUTTON_PRIMARY : BUTTON_NEUTRAL;

  const close = () => {
    setOpen(false);
    setOutcome(null);
    setBusy(false);
  };

  const submit = async () => {
    const params: Record<string, unknown> = { ...props.params };
    for (const field of props.fields ?? []) {
      const raw = values[field.name] ?? "";
      if (field.required && raw.trim().length === 0) {
        setOutcome({ ok: false, text: `${field.label} is required.` });
        return;
      }
      if (raw.length > 0) {
        params[field.name] =
          field.kind === "agents"
            ? raw.split(",").filter((entry) => entry.trim().length > 0)
            : field.kind === "number"
              ? Number(raw)
              : raw.trim();
      }
    }
    setBusy(true);
    const result = await postMeshCommand(props.command, params);
    setBusy(false);
    if (result.ok) {
      setOutcome({
        ok: true,
        text: `Recorded. ${result.auditHead ? `Audit chain head ${result.auditHead}` : "The daemon did not return an audit head."}`,
      });
      props.onSuccess?.();
    } else {
      setOutcome({
        ok: false,
        text: `${result.error ?? "refused"}${result.message ? ` — ${result.message}` : ""}${result.requestId ? ` (request ${result.requestId})` : ""}`,
      });
    }
  };

  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      close();
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        disabled={props.disabled}
        className={`${BUTTON_BASE} ${tone} ${props.small ? "px-2.5 py-1.5 text-xs" : ""} disabled:cursor-not-allowed disabled:opacity-50`}
      >
        {props.label}
      </button>
      {open ? (
        <div
          className="fixed inset-0 z-50 flex items-end justify-center bg-slate-950/80 p-4 sm:items-center"
          role="presentation"
          onKeyDown={onKeyDown}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby={titleId}
            className="w-full max-w-lg rounded-lg border border-white/10 bg-slate-950 p-5 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="font-mono text-[10px] uppercase tracking-widest text-cyan-300">
                  operator command · {props.command}
                </p>
                <h2 id={titleId} className="mt-1 text-lg font-semibold text-slate-100">
                  {props.heading}
                </h2>
              </div>
              <button
                type="button"
                onClick={close}
                aria-label="Close"
                className={`rounded-md border border-white/10 bg-white/5 p-1.5 text-slate-300 ${FOCUS_RING}`}
              >
                <X aria-hidden className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">{props.description}</p>

            {props.fields && props.fields.length > 0 ? (
              <div className="mt-4 space-y-3">
                {props.fields.map((field) => {
                  const id = `${titleId}-${field.name}`;
                  return (
                    <div key={field.name}>
                      <label htmlFor={id} className="block text-xs font-medium text-slate-300">
                        {field.label}
                        {field.required ? <span className="text-rose-300"> *</span> : null}
                      </label>
                      {field.kind === "textarea" ? (
                        <textarea
                          id={id}
                          value={values[field.name] ?? ""}
                          rows={3}
                          onChange={(event) =>
                            setValues((current) => ({ ...current, [field.name]: event.target.value }))
                          }
                          placeholder={field.placeholder}
                          className={`mt-1 w-full rounded-lg border border-white/10 bg-slate-950/80 px-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 ${FOCUS_RING}`}
                        />
                      ) : field.kind === "agents" ? (
                        <div className="mt-1 max-h-40 space-y-1 overflow-y-auto rounded-lg border border-white/10 bg-slate-950/80 p-2">
                          {(field.options ?? []).length === 0 ? (
                            <p className="text-xs text-slate-500">No registered agent is available.</p>
                          ) : (
                            (field.options ?? []).map((option) => {
                              const selected = new Set(
                                (values[field.name] ?? "").split(",").filter((entry) => entry.length > 0),
                              );
                              return (
                                <label
                                  key={option.value}
                                  className="flex items-center gap-2 rounded px-1 py-0.5 text-xs text-slate-300"
                                >
                                  <input
                                    type="checkbox"
                                    checked={selected.has(option.value)}
                                    onChange={(event) => {
                                      const next = new Set(selected);
                                      if (event.target.checked) next.add(option.value);
                                      else next.delete(option.value);
                                      setValues((current) => ({
                                        ...current,
                                        [field.name]: [...next].join(","),
                                      }));
                                    }}
                                    className={`h-3.5 w-3.5 accent-cyan-400 ${FOCUS_RING}`}
                                  />
                                  {option.label}
                                </label>
                              );
                            })
                          )}
                        </div>
                      ) : field.kind === "select" ? (
                        <select
                          id={id}
                          value={values[field.name] ?? ""}
                          onChange={(event) =>
                            setValues((current) => ({ ...current, [field.name]: event.target.value }))
                          }
                          className={`mt-1 w-full rounded-lg border border-white/10 bg-slate-950/80 px-3 py-2 text-sm text-slate-200 ${FOCUS_RING}`}
                        >
                          {(field.options ?? []).map((option) => (
                            <option key={option.value} value={option.value}>
                              {option.label}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <input
                          id={id}
                          type={field.kind === "number" ? "number" : "text"}
                          value={values[field.name] ?? ""}
                          onChange={(event) =>
                            setValues((current) => ({ ...current, [field.name]: event.target.value }))
                          }
                          placeholder={field.placeholder}
                          className={`mt-1 w-full rounded-lg border border-white/10 bg-slate-950/80 px-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 ${FOCUS_RING}`}
                        />
                      )}
                      {field.help ? (
                        <p className="mt-1 text-[11px] text-slate-500">{field.help}</p>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : null}

            {outcome ? (
              <p
                role="status"
                className={`mt-4 rounded-lg border px-3 py-2 text-xs ${
                  outcome.ok
                    ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-200"
                    : "border-rose-400/30 bg-rose-400/10 text-rose-200"
                }`}
              >
                {outcome.text}
              </p>
            ) : null}

            <div className="mt-5 flex flex-wrap items-center justify-end gap-2">
              <button type="button" onClick={close} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
                Close
              </button>
              <button
                type="button"
                onClick={() => void submit()}
                disabled={busy}
                className={`${BUTTON_BASE} ${props.tone === "danger" ? BUTTON_DANGER : BUTTON_PRIMARY} disabled:opacity-60`}
              >
                {busy ? <Loader2 aria-hidden className="h-4 w-4 animate-spin" /> : null}
                {outcome?.ok ? "Send again" : "Confirm"}
              </button>
            </div>
            <p className="mt-3 text-[10px] leading-relaxed text-slate-500">
              The operator token stays in the server process. This dialog sends only the command and
              its parameters.
            </p>
          </div>
        </div>
      ) : null}
    </>
  );
}

export function Drawer({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  const titleId = useId();
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/70" role="presentation">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="h-full w-full max-w-xl overflow-y-auto border-l border-white/10 bg-slate-950 p-5"
      >
        <div className="flex items-start justify-between gap-4">
          <h2 id={titleId} className="text-lg font-semibold text-slate-100">
            {title}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close detail"
            className={`rounded-md border border-white/10 bg-white/5 p-1.5 text-slate-300 ${FOCUS_RING}`}
          >
            <X aria-hidden className="h-4 w-4" />
          </button>
        </div>
        <div className="mt-4">{children}</div>
      </div>
    </div>
  );
}

export function ConflictActions({
  conflict,
  disabled,
}: {
  conflict: MeshConflictRecord;
  disabled?: boolean;
}) {
  return (
    <div className="flex flex-wrap gap-2">
      <OperatorAction
        small
        command="resolve_conflict"
        params={{ conflict_id: conflict.conflict_id }}
        label="Resolve"
        heading="Resolve the recorded conflict"
        description={`Conflict ${conflict.conflict_id} on ${conflict.resource_id}. The daemon records the resolution; nothing is reassigned by the UI.`}
        fields={[
          {
            name: "resolution",
            label: "Resolution",
            kind: "select",
            required: true,
            defaultValue: "deny",
            options: [
              { value: "deny", label: "deny — refuse the request" },
              { value: "revoke_holder", label: "revoke_holder — revoke the current holder" },
              { value: "queue", label: "queue — queue the request" },
            ],
          },
          {
            name: "note",
            label: "Note",
            kind: "textarea",
            required: true,
            placeholder: "Why this resolution was chosen",
          },
        ]}
        tone="primary"
        disabled={disabled}
      />
      <OperatorAction
        small
        command="force_unlock"
        params={{ resource_id: conflict.resource_id }}
        label="Force unlock"
        heading="Force-unlock the resource"
        description={`Release every lock on ${conflict.resource_id}. This is recorded in the audit chain with the holder and fencing token.`}
        fields={[
          {
            name: "reason",
            label: "Reason",
            kind: "textarea",
            required: true,
            placeholder: "Why the holder is being revoked",
          },
        ]}
        tone="danger"
        disabled={disabled}
      />
    </div>
  );
}

export function CountTile({
  label,
  value,
  detail,
}: {
  label: string;
  value: string;
  detail?: string;
}) {
  return (
    <div className="rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2.5">
      <dt className="font-mono text-[10px] uppercase tracking-widest text-slate-500">{label}</dt>
      <dd className="mt-0.5 font-mono text-xl text-slate-100">{value}</dd>
      {detail ? <p className="mt-0.5 text-[10px] text-slate-500">{detail}</p> : null}
    </div>
  );
}

export function countOrUnknown(value: number | null): string {
  return formatCount(value);
}
