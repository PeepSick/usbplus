import type { Metadata } from "next";
import { loadMeshInitial } from "../server-state";
import { TasksScreen } from "./TasksScreen";

export const metadata: Metadata = {
  title: "Tasks — Agent Mesh | USB",
  description:
    "Operator task board for the local USB Agent Mesh daemon: recorded states, dependencies, assignment and cancellation.",
  robots: { index: false, follow: false },
};

export const dynamic = "force-dynamic";

export default async function MeshTasksPage() {
  const initial = await loadMeshInitial();
  return <TasksScreen initial={initial} />;
}
