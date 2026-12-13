import type { Metadata } from "next";
import { loadMeshInitial } from "../server-state";
import { MessagesScreen } from "./MessagesScreen";

export const metadata: Metadata = {
  title: "Messages — Agent Mesh | USB",
  description:
    "Live agent-to-agent envelope view for the local USB Agent Mesh daemon. Operator-only, localhost, no simulated data.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function MeshMessagesPage() {
  const initial = await loadMeshInitial();
  return <MessagesScreen initial={initial} />;
}
