import type { Metadata } from "next";
import { loadMeshInitial } from "../server-state";
import { SettingsScreen } from "./SettingsScreen";

export const metadata: Metadata = {
  title: "Settings — Agent Mesh | USB",
  description:
    "Workspace, daemon, trust levels and audit-chain verification for the local USB Agent Mesh daemon. The operator token stays server-side.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function MeshSettingsPage() {
  const initial = await loadMeshInitial();
  return <SettingsScreen initial={initial} />;
}
