/**
 * Phase 7.1 federation (node side): node identity, relay client, operator
 * pairing, revocation and health.
 *
 * Deliberately absent: batch replication (7.2), E2E DIRECT content (7.2/7.4) and
 * cross-node locks/tasks (7.3). Federation is off until
 * `usb mesh federation init`; the local daemon never imports this module at
 * startup, so local-only mode has no federation sockets or keys.
 */
export * from "./protocol.js";
export * from "./paths.js";
export * from "./keyfile.js";
export {
  NODE_KEY_SCHEMA,
  fingerprintOfRaw,
  generateNodeIdentity,
  isNodeId,
  isRelayId,
  loadNodeIdentity,
  loadOrCreateNodeIdentity,
  nodeIdFromPublicKeyB64,
  nodeIdentityFromFile,
  nodeIdentityToFile,
  nodeKeyPermissionReport,
  publicKeyFromB64,
  relayIdFromPublicKeyB64,
  signNodePayload,
  verifyNodePayload,
  verifyNodeProof,
} from "./identity.js";
export type { LoadOrCreateNodeIdentityResult, NodeIdentity, NodeKeyFile } from "./identity.js";
export * from "./operator.js";
export * from "./state.js";
export * from "./pairing.js";
export * from "./revocation.js";
export * from "./client.js";
export * from "./node.js";
