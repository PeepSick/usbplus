/**
 * `@peepsick/usb-mesh-relay` — self-hosted WSS relay for federation phase 7.1.
 *
 * The relay is a transport with routing policy, not an identity or trust
 * authority. It cannot mint, rotate or vouch for a node and it has no
 * store-and-forward event replication in 7.1. See README.md.
 */
export * from "./protocol.js";
export * from "./canonical.js";
export * from "./identity.js";
export * from "./operator.js";
export * from "./state.js";
export * from "./server.js";
