/**
 * First-paint state for the `/mesh` server components.
 *
 * It calls the same server-side bridge the API routes call (`readMeshState`), so
 * the initial HTML already renders the honest offline / empty / authority state
 * instead of a loading shell, and the offline suite can assert the copy and the
 * absence of agent cards from the SSR response without a browser. It never
 * reads `~/.usb-mesh/` directly and never exposes the operator token.
 */
import { readMeshState } from "@/lib/mesh-proxy";
import type { MeshProblem } from "./model";

export type MeshInitial =
  | { kind: "data"; body: unknown }
  | { kind: "problem"; problem: MeshProblem };

export async function loadMeshInitial(): Promise<MeshInitial> {
  const result = await readMeshState();
  if (!result.ok) return { kind: "problem", problem: result.problem };
  return { kind: "data", body: result.body };
}
