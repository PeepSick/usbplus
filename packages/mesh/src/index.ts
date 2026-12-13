/**
 * @peepsick/usb-mesh — USB Agent Mesh core runtime (phases 1–6).
 *
 * Scope: protocol types + validators, Ed25519 identity, `FileStore`, the local
 * daemon (presence, heartbeat, replay, audit), the communication engine
 * (direct/team/task/broadcast/supervisor messages, inbox, acknowledgement,
 * retry, dead-letter, history paging), phase-3 coordination (per-agent
 * workspaces, managed transfers, resource locks with leases/fencing/conflicts),
 * phase-4 orchestration (task registry with a dependency DAG, handoff,
 * append-only decisions and operator-managed Councils) and the phase-6 adapter
 * ecosystem (capability contract, signed `usb-mesh-adapter/v1` manifests,
 * negotiation, honest matrix and evidence verification). The Command Center UI
 * lives in the app. Nothing here claims vendor agent support: no evidence
 * bundle exists, so the matrix reports `degraded`/`unsupported` only.
 */
export * from "./protocol/index.js";
export * from "./identity/index.js";
export * from "./store/index.js";
export * from "./audit/index.js";
export * from "./runtime/index.js";
export * from "./workspace/index.js";
export * from "./resources/index.js";
export * from "./tasks/index.js";
export * from "./decisions/index.js";
export * from "./adapters/index.js";
