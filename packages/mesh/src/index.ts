/**
 * @peepsick/usb-mesh — USB Agent Mesh core runtime (phases 1–4).
 *
 * Scope: protocol types + validators, Ed25519 identity, `FileStore`, the local
 * daemon (presence, heartbeat, replay, audit), the communication engine
 * (direct/team/task/broadcast/supervisor messages, inbox, acknowledgement,
 * retry, dead-letter, history paging), phase-3 coordination (per-agent
 * workspaces, managed transfers, resource locks with leases/fencing/conflicts)
 * and phase-4 orchestration (task registry with a dependency DAG, handoff,
 * append-only decisions and operator-managed Councils). Adapters and the Command
 * Center UI are later phases; nothing here claims agent support.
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
