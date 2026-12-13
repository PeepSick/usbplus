"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useMemo, useState } from "react";
import {
  activeLocks,
  formatCount,
  openConflicts,
  type MeshSnapshot,
} from "../model";
import { useMeshFeed } from "../use-mesh";
import type { MeshInitial } from "../server-state";

export const MESH_NAV = [
  { href: "/mesh", label: "Overview", exact: true },
  { href: "/mesh/messages", label: "Messages", exact: false },
  { href: "/mesh/resources", label: "Resources", exact: false },
  { href: "/mesh/tasks", label: "Tasks", exact: false },
  { href: "/mesh/decisions", label: "Decisions", exact: false },
  { href: "/mesh/settings", label: "Settings", exact: false },
] as const;

const FOCUS =
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950";

function isActive(pathname: string, href: string, exact: boolean): boolean {
  if (exact) return pathname === href;
  return pathname === href || pathname.startsWith(`${href}/`);
}

function counter(
  snapshot: MeshSnapshot | null,
  pick: (snapshot: MeshSnapshot) => number | null,
): string {
  if (snapshot === null) return "unknown";
  const value = pick(snapshot);
  return value === null ? "unknown" : formatCount(value);
}

export function MeshNav({ initial }: { initial: MeshInitial }) {
  const pathname = usePathname();
  const feed = useMeshFeed(initial);
  const snapshot = feed.snapshot;
  const [now] = useState(() => Date.now());

  const online = useMemo(() => {
    if (snapshot === null) return null;
    return Object.values(snapshot.agents).filter(
      (agent) => agent.presence_state === "ONLINE" || agent.presence_state === "WORKING",
    ).length;
  }, [snapshot]);

  const blocked = useMemo(() => {
    if (snapshot === null) return null;
    return Object.values(snapshot.tasks).filter((task) => task.status === "BLOCKED").length;
  }, [snapshot]);

  const exclusive = useMemo(() => {
    if (snapshot === null) return null;
    return activeLocks(snapshot.locks, now).filter(
      (lock) => lock.lock_mode === "EXCLUSIVE" || lock.lock_mode === "WRITE",
    ).length;
  }, [snapshot, now]);

  const statusLabel =
    feed.problem !== null
      ? feed.problem.state === "empty"
        ? "no workspace"
        : feed.problem.state === "authority_missing"
          ? "no authority"
          : feed.problem.state === "offline"
            ? "daemon offline"
            : "read error"
      : feed.status === "live"
        ? "daemon online"
        : feed.status === "polling"
          ? "polling"
          : "connecting";

  const statusTone =
    feed.problem !== null
      ? "border-rose-400/30 bg-rose-400/10 text-rose-200"
      : feed.status === "live"
        ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-200"
        : "border-amber-400/30 bg-amber-400/10 text-amber-200";

  return (
    <div className="border-b border-white/10 bg-slate-950/80 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3 sm:px-6">
        <Link href="/mesh" className={`flex items-baseline gap-2 rounded-md ${FOCUS}`}>
          <span className="bg-gradient-to-r from-cyan-300 to-violet-400 bg-clip-text text-lg font-black tracking-tight text-transparent">
            mesh
          </span>
          <span className="text-[10px] uppercase tracking-[0.24em] text-slate-500">
            USB Agent Mesh
          </span>
        </Link>

        <nav aria-label="Command Center" className="flex flex-wrap items-center gap-1">
          {MESH_NAV.map((item) => {
            const active = isActive(pathname ?? "/mesh", item.href, item.exact);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`rounded-md border px-3 py-1.5 text-sm transition-colors motion-reduce:transition-none ${FOCUS} ${
                  active
                    ? "border-cyan-400/40 bg-cyan-400/10 text-cyan-200"
                    : "border-white/10 bg-white/5 text-slate-100 hover:border-cyan-400/40 hover:text-cyan-300"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="ml-auto flex flex-wrap items-center gap-x-4 gap-y-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider ${statusTone}`}
          >
            <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-current" />
            {statusLabel}
          </span>
          <dl className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[10px] text-slate-500">
            <div className="flex items-baseline gap-1">
              <dt className="uppercase tracking-widest text-slate-600">online</dt>
              <dd className="text-slate-300">{online === null ? "unknown" : online}</dd>
            </div>
            <div className="flex items-baseline gap-1">
              <dt className="uppercase tracking-widest text-slate-600">conflicts</dt>
              <dd className="text-slate-300">
                {counter(snapshot, (s) => s.counts.conflicts_open ?? openConflicts(s.conflicts).length)}
              </dd>
            </div>
            <div className="flex items-baseline gap-1">
              <dt className="uppercase tracking-widest text-slate-600">blocked</dt>
              <dd className="text-slate-300">{blocked === null ? "unknown" : blocked}</dd>
            </div>
            <div className="flex items-baseline gap-1">
              <dt className="uppercase tracking-widest text-slate-600">exclusive</dt>
              <dd className="text-slate-300">{exclusive === null ? "unknown" : exclusive}</dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  );
}

