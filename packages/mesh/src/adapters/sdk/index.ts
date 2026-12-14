/**
 * Transport-independent adapter SDK. Exported from the package index so a
 * third-party connector can implement `TransportAdapter` and reuse the core's
 * session, ordering, ACK, dedupe, backpressure and reconnect semantics. The
 * bundled `PollTransport` is the family-C HTTP-polling implementation; the
 * family-B process supplies its own WebSocket transport.
 */
export * from "./types.js";
export * from "./core.js";
export * from "./poll-transport.js";
