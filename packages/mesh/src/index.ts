/**
 * @peepsick/usb-mesh — USB Agent Mesh core runtime (phases 1–2).
 *
 * Scope: protocol types + validators, Ed25519 identity, `FileStore`, the local
 * daemon (presence, heartbeat, replay, audit) and the communication engine
 * (direct/team/task/broadcast/supervisor messages, inbox, acknowledgement,
 * retry, dead-letter, history paging). Locks, tasks, decisions, adapters and the
 * Command Center UI are later phases; nothing here claims agent support.
 */
export * from "./protocol/index.js";
export * from "./identity/index.js";
export * from "./store/index.js";
export * from "./audit/index.js";
export * from "./runtime/index.js";
