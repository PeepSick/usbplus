/**
 * Federation (node side): 7.1 node identity, relay client, operator pairing,
 * revocation and health; 7.2 signed batches, replicated events, receipts and
 * E2E DIRECT/TEAM/BROADCAST content.
 *
 * Phase 7.3 adds the signed coordination authority (locks/tasks). Federation is off until
 * `usb mesh federation init`; local-only mode has no federation sockets or keys.
 */
export * from "./protocol.js";
export * from "./paths.js";
export * from "./keyfile.js";
export {
  NODE_KEY_SCHEMA,
  fingerprintOfRaw,
  createRotatedNodeIdentity,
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
  writeNodeIdentity,
  relayIdFromPublicKeyB64,
  signNodePayload,
  verifyNodePayload,
  verifyNodeProof,
} from "./identity.js";
export type {
  CreateRotatedNodeIdentityOptions,
  LoadOrCreateNodeIdentityResult,
  NodeIdentity,
  NodeKeyFile,
  NodeKeyFileV1,
  NodeKeyFileV2,
} from "./identity.js";
export * from "./operator.js";
export * from "./state.js";
export * from "./pairing.js";
export * from "./revocation.js";
export * from "./client.js";
export * from "./batch.js";
export * from "./e2e.js";
export * from "./coordination-e2e.js";
export * from "./replication.js";
export * from "./replication-runtime.js";
export * from "./node.js";
export * from "./coordination.js";
export * from "./coordination-runtime.js";
export * from "./resource-enforcement.js";
export * from "./qualification.js";
export * from "./key-rotation.js";
