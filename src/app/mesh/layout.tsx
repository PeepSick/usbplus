import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";

/**
 * Shell for the USB Agent Mesh Command Center (ui.md §1, D11).
 *
 * It is additive: the root layout, landing page and Footer are untouched. The
 * left rail is replaced by a top bar under 1024px; only routes that exist are
 * linked, so no dead dashboard link is drawn before its screen ships.
 */
export const metadata: Metadata = {
  title: "Agent Mesh — Command Center | USB",
  description:
    "Operator Command Center for the local USB Agent Mesh daemon. Reads recorded agents, envelopes and delivery state from 127.0.0.1 only.",
  robots: { index: false, follow: false },
};

const NAV = [{ href: "/mesh/messages", label: "Messages" }] as const;

export default function MeshLayout({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-1 flex-col">
      <div className="border-b border-white/10 bg-slate-950/80 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3 sm:px-6">
          <Link
            href="/mesh/messages"
            className="flex items-baseline gap-2 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950"
          >
            <span className="bg-gradient-to-r from-cyan-300 to-violet-400 bg-clip-text text-lg font-black tracking-tight text-transparent">
              mesh
            </span>
            <span className="text-[10px] uppercase tracking-[0.24em] text-slate-500">
              USB Agent Mesh
            </span>
          </Link>

          <nav aria-label="Command Center" className="flex items-center gap-1">
            {NAV.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                aria-current="page"
                className="rounded-md border border-white/10 bg-white/5 px-3 py-1.5 text-sm text-slate-100 transition-colors hover:border-cyan-400/40 hover:text-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950 motion-reduce:transition-none"
              >
                {item.label}
              </Link>
            ))}
          </nav>

          <p className="ml-auto hidden items-center gap-2 font-mono text-[11px] text-slate-500 sm:flex">
            <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-cyan-300" />
            loopback only · operator view
          </p>
        </div>
      </div>

      <div className="flex-1">{children}</div>
    </div>
  );
}
