import type { Metadata } from "next";
import { OverviewScreen } from "./OverviewScreen";
import { loadMeshInitial } from "./server-state";

export const metadata: Metadata = {
  title: "Overview — Agent Mesh | USB",
  description:
    "Operator overview of the local USB Agent Mesh daemon: agents, presence, counts, live activity, agent network and recorded conflicts.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function MeshOverviewPage() {
  const initial = await loadMeshInitial();
  return <OverviewScreen initial={initial} />;
}
