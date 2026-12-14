/**
 * Transport-independent adapter SDK (family B). Exported from the package index
 * so a third-party connector can implement `TransportAdapter` and reuse the
 * core's session, ordering, ACK, dedupe, backpressure and reconnect semantics.
 */
export * from "./types.js";
export * from "./core.js";
