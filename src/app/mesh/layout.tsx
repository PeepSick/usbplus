import type { Metadata } from "next";
import type { ReactNode } from "react";
import { MeshNav } from "./components/MeshNav";
import { loadMeshInitial } from "./server-state";

/**
 * Shell for the USB Agent Mesh Command Center (ui.md §1, D11).
 *
 * It is additive: the root layout, landing page and Footer are untouched. The
 * left rail is replaced by a top bar under 1024px. The server reads the same
 * snapshot the screens read so the status chip and the four counters are honest
 * on first paint; the client feed keeps them live afterwards.
 */
export const metadata: Metadata = {
  title: "Agent Mesh — Command Center | USB",
  description:
    "Operator Command Center for the local USB Agent Mesh daemon. Reads recorded agents, envelopes, resources, tasks and decisions from 127.0.0.1 only.",
  robots: { index: false, follow: false },
};

// The shell shows live daemon state; statically optimizing it would freeze a
// snapshot or, worse, bake a build-time read (ui.md §2.1).
export const dynamic = "force-dynamic";

export default async function MeshLayout({ children }: { children: ReactNode }) {
  const initial = await loadMeshInitial();
  return (
    <div className="flex flex-1 flex-col">
      <MeshNav initial={initial} />
      <div className="flex-1">{children}</div>
    </div>
  );
}
