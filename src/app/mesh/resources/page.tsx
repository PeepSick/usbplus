import type { Metadata } from "next";
import { loadMeshInitial } from "../server-state";
import { ResourcesScreen } from "./ResourcesScreen";

export const metadata: Metadata = {
  title: "Resources — Agent Mesh | USB",
  description:
    "Operator resource manager for the local USB Agent Mesh daemon: locks, leases, fencing tokens, holders and recorded conflicts.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function MeshResourcesPage() {
  const initial = await loadMeshInitial();
  return <ResourcesScreen initial={initial} />;
}
