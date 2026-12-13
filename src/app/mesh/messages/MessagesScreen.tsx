"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Clipboard,
  MessageSquare,
  Pause,
  Play,
  RefreshCw,
  Search,
  Wifi,
  WifiOff,
} from "lucide-react";
import {
  ackSummary,
  agentLabel,
  buildConversations,
  countNewMessages,
  formatClock,
  formatCount,
  messageGroup,
  shortId,
  type ChannelKind,
  type Conversation,
  type MeshAgentRecord,
  type MeshMessageRecord,
  type MeshStateSnapshot,
} from "./mesh-model";
import { useMeshFeed, type FeedProblem, type FeedStatus } from "./use-mesh-feed";
import type { MeshInitial } from "../server-state";

/** Render cap per conversation; the count above the feed stays authoritative. */
const RENDER_LIMIT = 500;

const FOCUS_RING =
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950";

const BUTTON_BASE = `inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-sm transition-colors motion-reduce:transition-none ${FOCUS_RING}`;
const BUTTON_NEUTRAL =
  "border-white/10 bg-white/5 text-slate-200 hover:border-cyan-400/40 hover:text-cyan-300";
const BUTTON_PRIMARY =
  "border-cyan-400/40 bg-cyan-400/10 text-cyan-200 hover:border-cyan-300 hover:text-cyan-100";

const TYPE_STYLES: Record<string, string> = {
  messaging: "border-cyan-400/30 bg-cyan-400/10 text-cyan-200",
  tasks: "border-violet-400/30 bg-violet-400/10 text-violet-200",
  resources: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  decisions: "border-sky-400/30 bg-sky-400/10 text-sky-200",
  alerts: "border-rose-400/30 bg-rose-400/10 text-rose-200",
  presence: "border-white/10 bg-white/5 text-slate-300",
  other: "border-white/10 bg-white/5 text-slate-300",
};

const DELIVERY_STYLES: Record<string, string> = {
  PENDING: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  DELIVERED: "border-cyan-400/30 bg-cyan-400/10 text-cyan-200",
  ACKED: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
  EXPIRED: "border-white/10 bg-white/5 text-slate-400",
  DEAD_LETTERED: "border-rose-400/30 bg-rose-400/10 text-rose-200",
};

const CHANNEL_LABEL: Record<ChannelKind, string> = {
  DIRECT: "DIRECT",
  TEAM: "TEAM",
  TASK: "TASK",
  SUPERVISOR: "SUPERVISOR",
  BROADCAST: "BROADCAST",
  OTHER: "OTHER",
};

function pill(label: string, className: string): string {
  return `inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider ${className}`;
}

function TypeBadge({ type }: { type: string }) {
  const style = TYPE_STYLES[messageGroup(type)] ?? TYPE_STYLES.other;
  return (
    <span className={pill(type, style)} title={`Message type ${type}`}>
      {type}
    </span>
  );
}

function DeliveryBadge({ status }: { status: string | undefined }) {
  if (!status) return null;
  const style = DELIVERY_STYLES[status] ?? "border-white/10 bg-white/5 text-slate-400";
  return (
    <span className={pill(status, style)} title={`Delivery state ${status}`}>
      {status.toLowerCase().replace(/_/g, " ")}
    </span>
  );
}

function AckBadge({ message }: { message: MeshMessageRecord }) {
  const ack = ackSummary(message);
  if (ack.total === 0) {
    return ack.required ? (
      <span className={pill("ACK required", "border-amber-400/30 bg-amber-400/10 text-amber-200")}>
        ack required
      </span>
    ) : null;
  }
  const detail =
    ack.statuses.length > 0 ? ack.statuses.join("/").toLowerCase() : `${ack.total} recorded`;
  return (
    <span
      className={pill(
        `ACK ${ack.total}`,
        "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
      )}
      title={`${ack.total} acknowledgement${ack.total === 1 ? "" : "s"} recorded${ack.latestAt ? `, latest ${ack.latestAt}` : ""}`}
    >
      ack {detail}
    </span>
  );
}

function AgentInline({
  id,
  agents,
  align = "left",
}: {
  id: string;
  agents: Record<string, MeshAgentRecord>;
  align?: "left" | "right";
}) {
  const label = agentLabel(id, agents);
  const tone =
    label.tone === "human"
      ? "text-cyan-200"
      : label.tone === "system"
        ? "text-slate-400"
        : label.tone === "unknown"
          ? "text-amber-200"
          : "text-slate-100";
  return (
    <span
      className={`inline-flex min-w-0 items-center gap-1.5 ${align === "right" ? "flex-row-reverse text-right" : ""}`}
      title={`${id}${label.adapter ? ` · adapter ${label.adapter}` : ""}`}
    >
      <span className={`truncate text-sm font-medium ${tone}`}>{label.label}</span>
      <span className="truncate font-mono text-[10px] text-slate-500">{label.short}</span>
      {label.adapter ? (
        <span className="hidden rounded border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
          {label.adapter}
        </span>
      ) : null}
    </span>
  );
}

function MessageRow({
  message,
  agents,
}: {
  message: MeshMessageRecord;
  agents: Record<string, MeshAgentRecord>;
}) {
  const timestamp = message.received_at ?? message.timestamp;
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <time
          dateTime={timestamp}
          className="font-mono text-[11px] text-slate-500"
          title={`Sent ${message.timestamp}${message.received_at ? ` · received ${message.received_at}` : ""}`}
        >
          {formatClock(timestamp)}
        </time>
        <TypeBadge type={message.message_type} />
        <AgentInline id={message.sender_agent_id} agents={agents} />
        <ArrowRight aria-hidden className="h-3.5 w-3.5 flex-shrink-0 text-slate-600" />
        <AgentInline id={message.recipient_agent_id} agents={agents} />
        <DeliveryBadge status={message.delivery_status} />
        <AckBadge message={message} />
        <span
          className="ml-auto font-mono text-[10px] text-slate-600"
          title="Runtime log sequence for this envelope"
        >
          #{typeof message.log_seq === "number" ? message.log_seq : "unknown"}
        </span>
      </div>
      {message.text !== null ? (
        <p className="mt-1.5 whitespace-pre-wrap break-words text-sm leading-relaxed text-slate-200">
          {message.text}
        </p>
      ) : null}
      <p className="mt-1 truncate font-mono text-[10px] text-slate-600" title={message.message_id}>
        {message.message_id}
        {message.channel_id ? ` · ${shortId(message.channel_id)}` : ""}
        {message.signed ? " · signed envelope" : ""}
      </p>
    </li>
  );
}

function StatusDot({ status }: { status: FeedStatus }) {
  const tone =
    status === "live"
      ? "bg-emerald-300"
      : status === "polling"
        ? "bg-amber-300"
        : status === "connecting"
          ? "bg-cyan-300"
          : "bg-rose-400";
  const pulse = status === "live" || status === "connecting" ? "animate-pulse motion-reduce:animate-none" : "";
  return <span aria-hidden className={`h-1.5 w-1.5 rounded-full ${tone} ${pulse}`} />;
}

function LiveBadge({
  status,
  lastEventAt,
}: {
  status: FeedStatus;
  lastEventAt: number | null;
}) {
  const label =
    status === "live"
      ? "Live"
      : status === "polling"
        ? "Polling every 5s"
        : status === "connecting"
          ? "Connecting"
          : "Offline";
  const tone =
    status === "live"
      ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-200"
      : status === "polling"
        ? "border-amber-400/30 bg-amber-400/10 text-amber-200"
        : status === "connecting"
          ? "border-cyan-400/30 bg-cyan-400/10 text-cyan-200"
          : "border-rose-400/30 bg-rose-400/10 text-rose-200";
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
      <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 ${tone}`}>
        <StatusDot status={status} />
        <span className="font-medium">{label}</span>
      </span>
      <span className="text-slate-500">
        last event{" "}
        <span className="font-mono text-slate-300">
          {lastEventAt === null ? "unknown" : formatClock(lastEventAt)}
        </span>
      </span>
    </div>
  );
}

function CopyCommandButton({
  command,
  label = "Copy command",
}: {
  command: string;
  label?: string;
}) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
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

function StatePanel({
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
      <div className={`flex h-10 w-10 items-center justify-center rounded-lg border border-white/10 bg-slate-950/60 ${iconStyle}`}>
        {icon}
      </div>
      <h2 className="mt-4 text-xl font-semibold tracking-tight text-slate-100">{heading}</h2>
      <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">{body}</p>
      {children ? <div className="mt-5 flex flex-wrap items-center gap-3">{children}</div> : null}
    </section>
  );
}

function ConversationRail({
  conversations,
  selectedKey,
  onSelect,
}: {
  conversations: Conversation[];
  selectedKey: string | null;
  onSelect: (key: string) => void;
}) {
  return (
    <aside
      aria-label="Conversations"
      className="rounded-lg border border-white/10 bg-slate-950/60 lg:sticky lg:top-4 lg:max-h-[calc(100vh-8rem)] lg:self-start lg:overflow-hidden"
    >
      <div className="flex items-center justify-between border-b border-white/10 px-4 py-3">
        <h2 className="text-xs font-bold uppercase tracking-[0.24em] text-cyan-300">
          Conversations
        </h2>
        <span className="font-mono text-[11px] text-slate-500">{conversations.length}</span>
      </div>
      <ul role="list" className="max-h-[420px] space-y-1 overflow-y-auto p-2 lg:max-h-[calc(100vh-14rem)]">
        {conversations.map((conversation) => {
          const selected = conversation.key === selectedKey;
          return (
            <li key={conversation.key}>
              <button
                type="button"
                onClick={() => onSelect(conversation.key)}
                aria-current={selected ? "true" : undefined}
                className={`w-full rounded-lg border px-3 py-2.5 text-left transition-colors motion-reduce:transition-none ${FOCUS_RING} ${
                  selected
                    ? "border-cyan-400/40 bg-cyan-400/10"
                    : "border-transparent bg-white/[0.02] hover:border-white/10 hover:bg-white/5"
                }`}
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-widest text-slate-400">
                    {CHANNEL_LABEL[conversation.kind]}
                  </span>
                  <time dateTime={conversation.latestAt} className="font-mono text-[10px] text-slate-500">
                    {formatClock(conversation.latestAt)}
                  </time>
                </span>
                <span className="mt-1 block truncate text-sm font-medium text-slate-100">
                  {conversation.title}
                </span>
                <span className="mt-0.5 block text-[11px] text-slate-500">
                  {conversation.count} {conversation.count === 1 ? "envelope" : "envelopes"}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </aside>
  );
}

function LoadingSkeleton() {
  return (
    <div aria-busy className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
      <div className="grid gap-4 lg:grid-cols-[minmax(260px,320px)_minmax(0,1fr)]">
        <div className="h-64 animate-pulse rounded-lg border border-white/10 bg-white/[0.03] motion-reduce:animate-none" />
        <div className="space-y-3 rounded-lg border border-white/10 bg-white/[0.03] p-4">
          {[0, 1, 2, 3, 4].map((row) => (
            <div
              key={row}
              className="h-14 animate-pulse rounded-lg bg-white/[0.04] motion-reduce:animate-none"
            />
          ))}
          <span className="sr-only">Loading recorded mesh state…</span>
        </div>
      </div>
    </div>
  );
}

function OfflinePanel({ retry }: { retry: () => void }) {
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
      <CopyCommandButton command="usb mesh up" />
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

function EmptyWorkspacePanel({ retry }: { retry: () => void }) {
  return (
    <StatePanel
      tone="slate"
      icon={<MessageSquare aria-hidden className="h-5 w-5" />}
      heading="No workspace initialized."
      body="Run usb mesh init in the project you want to coordinate. This screen stays empty until there is a log to read."
    >
      <CopyCommandButton command="usb mesh init" label="Copy command" />
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

function AuthorityPanel({ retry }: { retry: () => void }) {
  return (
    <StatePanel
      tone="rose"
      icon={<AlertTriangle aria-hidden className="h-5 w-5" />}
      heading="Operator authority unavailable."
      body="The app could not read the operator token from the daemon file. Controls are disabled until it can; nothing is queued."
    >
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

function ErrorPanel({ problem, retry }: { problem: FeedProblem; retry: () => void }) {
  return (
    <StatePanel
      tone="rose"
      icon={<AlertTriangle aria-hidden className="h-5 w-5" />}
      heading="The Command Center could not read mesh state."
      body={`Request ${problem.requestId ?? "unknown"}. The daemon may be restarting; values are not cached from an earlier read.`}
    >
      <p className="w-full font-mono text-[11px] text-slate-500">
        {problem.error}
        {problem.message ? ` · ${problem.message}` : ""}
      </p>
      <button type="button" onClick={retry} className={`${BUTTON_BASE} ${BUTTON_NEUTRAL}`}>
        <RefreshCw aria-hidden className="h-4 w-4" />
        Retry connection
      </button>
    </StatePanel>
  );
}

function EmptyPanel({ snapshot }: { snapshot: MeshStateSnapshot }) {
  return (
    <StatePanel
      tone="slate"
      icon={<MessageSquare aria-hidden className="h-5 w-5" />}
      heading="No messages recorded yet."
      body="The daemon has no stored envelopes in this workspace. This view stays empty until agents send one; nothing is simulated."
    >
      <dl className="grid w-full gap-3 font-mono text-[11px] text-slate-500 sm:grid-cols-3">
        <div>
          <dt className="uppercase tracking-widest text-slate-600">Workspace</dt>
          <dd className="mt-0.5 break-all text-slate-300">{snapshot.workspace_id}</dd>
        </div>
        <div>
          <dt className="uppercase tracking-widest text-slate-600">Agents</dt>
          <dd className="mt-0.5 text-slate-300">{formatCount(snapshot.counts.agents)}</dd>
        </div>
        <div>
          <dt className="uppercase tracking-widest text-slate-600">Messages</dt>
          <dd className="mt-0.5 text-slate-300">{formatCount(snapshot.counts.messages)}</dd>
        </div>
      </dl>
    </StatePanel>
  );
}

export function MessagesScreen({ initial }: { initial: MeshInitial }) {
  const feed = useMeshFeed(initial);
  const [query, setQuery] = useState("");
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [frozenSnapshot, setFrozenSnapshot] = useState<MeshStateSnapshot | null>(null);
  const searchRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      const typing =
        target !== null &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
      if (event.key === "/" && !typing) {
        event.preventDefault();
        searchRef.current?.focus();
      } else if (event.key === "Escape" && typing) {
        setQuery("");
        target.blur();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const displaySnapshot =
    feed.problem !== null ? null : paused ? frozenSnapshot ?? feed.snapshot : feed.snapshot;
  const agents = useMemo(() => displaySnapshot?.agents ?? {}, [displaySnapshot]);
  const conversations = useMemo(
    () => (displaySnapshot ? buildConversations(displaySnapshot.messages, displaySnapshot.agents) : []),
    [displaySnapshot],
  );
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (needle.length === 0) return conversations;
    return conversations
      .map((conversation) => {
        const messages = conversation.messages.filter((message) => {
          const sender = agentLabel(message.sender_agent_id, displaySnapshot?.agents ?? {}).label;
          const recipient = agentLabel(message.recipient_agent_id, displaySnapshot?.agents ?? {}).label;
          return [
            message.message_type,
            message.message_id,
            message.sender_agent_id,
            message.recipient_agent_id,
            sender,
            recipient,
          ].some((value) => value.toLowerCase().includes(needle));
        });
        return messages.length === 0 ? null : { ...conversation, messages, count: messages.length };
      })
      .filter((conversation): conversation is Conversation => conversation !== null);
  }, [conversations, displaySnapshot, query]);

  const selected = filtered.find((conversation) => conversation.key === selectedKey) ?? filtered[0] ?? null;
  const buffered =
    paused && frozenSnapshot !== null && feed.snapshot !== null
      ? countNewMessages(frozenSnapshot, feed.snapshot)
      : 0;

  const togglePause = () => {
    if (paused) {
      setPaused(false);
      setFrozenSnapshot(null);
    } else {
      setFrozenSnapshot(feed.snapshot);
      setPaused(true);
    }
  };

  return (
    <main className="flex-1">
      <header className="border-b border-white/10 bg-slate-950/60">
        <div className="mx-auto flex max-w-7xl flex-wrap items-start justify-between gap-4 px-4 py-5 sm:px-6">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.28em] text-cyan-300">
              Command Center
            </p>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-100">Messages</h1>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-400">
              Every row is an envelope the local daemon recorded. The screen holds no mock agent and
              no fixture data; an envelope appears only after the daemon stored it.
            </p>
          </div>
          <div className="flex flex-col items-start gap-2 sm:items-end">
            <LiveBadge status={feed.status} lastEventAt={feed.lastEventAt} />
            {displaySnapshot ? (
              <dl className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-slate-500">
                <div className="flex gap-1.5">
                  <dt className="uppercase tracking-widest text-slate-600">ws</dt>
                  <dd className="max-w-[14rem] truncate text-slate-300" title={displaySnapshot.workspace_id}>
                    {displaySnapshot.workspace_id}
                  </dd>
                </div>
                <div className="flex gap-1.5">
                  <dt className="uppercase tracking-widest text-slate-600">agents</dt>
                  <dd className="text-slate-300">{formatCount(displaySnapshot.counts.agents)}</dd>
                </div>
                <div className="flex gap-1.5">
                  <dt className="uppercase tracking-widest text-slate-600">messages</dt>
                  <dd className="text-slate-300">{formatCount(displaySnapshot.counts.messages)}</dd>
                </div>
              </dl>
            ) : null}
          </div>
        </div>
      </header>

      {feed.status === "polling" && !feed.problem ? (
        <div
          role="status"
          className="border-b border-amber-400/20 bg-amber-400/[0.06] px-4 py-2 text-center text-xs text-amber-200 sm:px-6"
        >
          Live updates paused — polling every 5s
        </div>
      ) : null}

      {feed.loading && displaySnapshot === null && feed.problem === null ? <LoadingSkeleton /> : null}

      {feed.problem !== null ? (
        <div className="px-4 py-8 sm:px-6">
          {feed.problem.status === "offline" ? (
            <OfflinePanel retry={feed.retry} />
          ) : feed.problem.status === "empty" ? (
            <EmptyWorkspacePanel retry={feed.retry} />
          ) : feed.problem.status === "authority" ? (
            <AuthorityPanel retry={feed.retry} />
          ) : (
            <ErrorPanel problem={feed.problem} retry={feed.retry} />
          )}
        </div>
      ) : null}

      {feed.problem === null && displaySnapshot !== null && conversations.length === 0 ? (
        <div className="px-4 py-8 sm:px-6">
          <EmptyPanel snapshot={displaySnapshot} />
        </div>
      ) : null}

      {feed.problem === null && displaySnapshot !== null && conversations.length > 0 ? (
        <div className="mx-auto grid max-w-7xl gap-4 px-4 py-6 sm:px-6 lg:grid-cols-[minmax(260px,320px)_minmax(0,1fr)]">
          <ConversationRail
            conversations={filtered}
            selectedKey={selected?.key ?? null}
            onSelect={setSelectedKey}
          />

          <section
            aria-label="Conversation transcript"
            className="flex min-w-0 flex-col rounded-lg border border-white/10 bg-slate-950/60"
          >
            <div className="flex flex-wrap items-center gap-3 border-b border-white/10 px-4 py-3">
              <div className="min-w-0">
                <span className="font-mono text-[10px] uppercase tracking-widest text-slate-400">
                  {selected ? CHANNEL_LABEL[selected.kind] : "NO CONVERSATION"}
                </span>
                <h2 className="truncate text-sm font-semibold text-slate-100">
                  {selected ? selected.title : "No conversation selected"}
                </h2>
                <p className="text-[11px] text-slate-500">
                  {selected
                    ? `${selected.count} ${selected.count === 1 ? "envelope" : "envelopes"} · newest first`
                    : "Filter matched no recorded envelope"}
                </p>
              </div>

              <div className="ml-auto flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    aria-hidden
                    className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                  />
                  <label htmlFor="mesh-message-filter" className="sr-only">
                    Filter envelopes
                  </label>
                  <input
                    id="mesh-message-filter"
                    ref={searchRef}
                    type="search"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Filter envelopes  ( / )"
                    className={`w-48 rounded-lg border border-white/10 bg-slate-950/80 py-1.5 pl-8 pr-2.5 text-xs text-slate-200 placeholder:text-slate-600 sm:w-56 ${FOCUS_RING}`}
                  />
                </div>
                <button
                  type="button"
                  onClick={togglePause}
                  aria-pressed={paused}
                  className={`${BUTTON_BASE} ${paused ? BUTTON_PRIMARY : BUTTON_NEUTRAL} px-2.5 py-1.5 text-xs`}
                >
                  {paused ? (
                    <Play aria-hidden className="h-3.5 w-3.5" />
                  ) : (
                    <Pause aria-hidden className="h-3.5 w-3.5" />
                  )}
                  {paused ? "Resume" : "Pause"}
                </button>
                <button
                  type="button"
                  onClick={feed.retry}
                  className={`${BUTTON_BASE} ${BUTTON_NEUTRAL} px-2.5 py-1.5 text-xs`}
                  title="Re-read state and reconnect the stream"
                >
                  <RefreshCw aria-hidden className="h-3.5 w-3.5" />
                  Refresh
                </button>
              </div>
            </div>

            {paused ? (
              <div
                role="status"
                className="border-b border-cyan-400/20 bg-cyan-400/[0.06] px-4 py-2 text-xs text-cyan-200"
              >
                Feed paused — {buffered} new {buffered === 1 ? "envelope" : "envelopes"} buffered.{" "}
                <button
                  type="button"
                  onClick={togglePause}
                  className={`rounded underline decoration-dotted underline-offset-2 hover:text-cyan-100 ${FOCUS_RING}`}
                >
                  Resume
                </button>
              </div>
            ) : null}

            {selected !== null && selected.messages.length > 0 ? (
              <ol
                role="log"
                aria-live={paused ? "off" : "polite"}
                aria-relevant="additions"
                aria-label={`Messages in ${selected.title}`}
                className="max-h-[calc(100vh-18rem)] divide-y divide-white/5 overflow-y-auto"
              >
                {selected.messages.slice(0, RENDER_LIMIT).map((message) => (
                  <MessageRow
                    key={message.message_id}
                    message={message}
                    agents={agents}
                  />
                ))}
              </ol>
            ) : (
              <p className="px-4 py-10 text-center text-sm text-slate-400" role="status">
                No envelope matches this filter. Clear the filter to see what the daemon recorded.
              </p>
            )}

            {selected !== null && selected.messages.length > RENDER_LIMIT ? (
              <p className="border-t border-white/10 px-4 py-2 text-[11px] text-slate-500">
                Showing the newest {RENDER_LIMIT} of {selected.messages.length} envelopes in this
                conversation.
              </p>
            ) : null}

            <div className="mt-auto flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-white/10 px-4 py-2.5 text-[10px] text-slate-500">
              <span className="inline-flex items-center gap-1.5">
                <Wifi aria-hidden className="h-3 w-3 text-cyan-300" />
                Live from the local daemon
              </span>
              <span>
                Source: GET /mesh/v1/state. Body text appears only when the stored record carries
                the signed envelope; nothing is reconstructed.
              </span>
            </div>
          </section>
        </div>
      ) : null}
    </main>
  );
}
