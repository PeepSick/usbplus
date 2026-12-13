import type { Metadata } from "next";
import { loadMeshInitial } from "../server-state";
import { DecisionsScreen } from "./DecisionsScreen";

export const metadata: Metadata = {
  title: "Decisions — Agent Mesh | USB",
  description:
    "Operator decision log and Councils for the local USB Agent Mesh daemon: versions, votes, objections, minority opinions and record-only authority.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function MeshDecisionsPage() {
  const initial = await loadMeshInitial();
  return <DecisionsScreen initial={initial} />;
}
