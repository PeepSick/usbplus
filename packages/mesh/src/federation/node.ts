/**
 * Node-side federation behaviour for phase 7.1: identity, relay connection,
 * operator pairing, revocation, unpairing, health and the fail-closed
 * authorization gate.
 *
 * The relay is transport only. Membership exists solely because two operators
 * created/approved a pairing token and both nodes persisted a peer record. A
 * relay message that claims authorization (`relay.authorize`, `pair.grant`, …)
 * is refused and recorded, never applied.
 *
 * 7.2 replication batches/receipts are handed to an attached replication
 * runtime (`setReplicationHandler`); this class still owns no lock/task
 * federation - 7.3 coordination lives in coordination.ts / coordination-runtime.ts.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  FederationError,
  FEDERATION_FRESHNESS_MAX_AGE_MS,
  FEDERATION_PAIRING_TTL_MS,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_RELAY_PROTOCOL_VERSION,
  type FederationErrorCode,
  type FederationKeyring,
  type FederationKeyRotateMessage,
  type FederationPeerStatus,
  type NodeKeyRotation,
  type FederationRevokeMessage,
  type FederationRuntimeSnapshot,
  type FederationStatus,
  type FederationUnpairMessage,
  type PairApproveMessage,
  type PairDenyMessage,
  type PairForwardedMessage,
  type PairRequestMessage,
  type RelayErrorMessage,
  type RelayHealthResponse,
  type RelayRevokeAckMessage,
  type RelayToNodeMessage,
} from "./protocol.js";
import {
  assertBinding,
  createPairingApproval,
  createPairingRequest,
  createPairingToken,
  derivePairingTokenHash,
  normalizePairingCode,
  verifyPairingApproval,
  verifyPairingRequest,
  type VerifiedPairingRequest,
} from "./pairing.js";
import {
  activePeers,
  addPairingToken,
  deriveNodeState,
  evaluateRevocationFreshness,
  expireStaleTokens,
  findPeer,
  isDistrusted,
  isOperatorPinned,
  isRevoked,
  isoNow,
  localHighWater,
  pinOperatorKey,
  prunePairingTokens,
  removePeer,
  upsertPeer,
  type FederationPairingTokenRecord,
  type FederationRevocationRecord,
  type FederationStateFile,
  type StoredRelayRevocation,
  FederationStateStore,
} from "./state.js";
import {
  FederationRelayClient,
  type FederationRelayClientOptions,
  type RelayTlsOptions,
} from "./client.js";
import {
  keyRotationAcceptedKeys,
  keyRotationRecordHash,
  verifyNodeKeyRotationChain,
} from "./key-rotation.js";
import { FederationReplicationRuntime } from "./replication-runtime.js";
import { FederationCoordinationRuntime, loadCoordinationDesignation } from "./coordination-runtime.js";
import type { CoordinatorLocalPermissionDecision, CoordinatorLocalPermissionInput } from "./coordination.js";
import {
  isNodeId,
  loadNodeIdentity,
  nodeIdFromPublicKeyB64,
  type NodeIdentity,
} from "./identity.js";
import { ensureCoordinationE2eKeyEntry } from "./coordination-e2e.js";
import {
  loadOperatorIdentity,
  type OperatorIdentity,
} from "./operator.js";
import {
  applyRevocation,
  createDistrustRecord,
  createRevocation,
  createUnpairMessage,
  localRevocationGeneration,
  revocationRecordToSigned,
  verifyRevocationRecord,
  verifyUnpairMessage,
  verifyStoredRelaySnapshot,
} from "./revocation.js";
import { atomicWriteFile0600, isProcessAlive, readJsonFile } from "../store/fsutil.js";
import { ensureFederationDir, federationRuntimePath, federationStatePath, nodeKeyPath, operatorKeyPath } from "./paths.js";

export interface FederationNodeOptions {
  stateRoot: string;
  relayUrl?: string | null;
  expectedRelayId?: string | null;
  workspaceId?: string | null;
  tls?: RelayTlsOptions;
  freshnessMaxAgeMs?: number;
  now?: () => number;
  log?: (entry: Record<string, unknown>) => void;
}

export interface FederationAuthorization {
  ok: boolean;
  code: FederationErrorCode | null;
  detail: string;
  peer?: FederationPeerStatus;
}

export interface PairResult {
  code: string;
  token_hash: string;
  expires_at: string;
  node_id: string;
  peer_node_id: string;
  workspace_id: string;
  relay_url: string;
  peer: FederationPeerStatus;
}

export interface ApproveResult {
  token_hash: string;
  peer_node_id: string;
  workspace_id: string;
  peer: FederationPeerStatus;
  relay_url: string;
}

export interface RevokeResult {
  revoked_node_id: string;
  generation: number;
  operator_id: string;
  operator_scope_generation: number;
  record: { node_id: string; generation: number; revoked_at: string };
  broadcast: "sent" | "deferred" | "unavailable" | "refused";
  /** Relay refusal code when `broadcast` is `refused` (scope/operator/stale). */
  refusal_code?: string;
  already_revoked: boolean;
}

export interface DistrustResult {
  distrusted_node_id: string;
  workspace_id: string;
  operator_id: string;
  local_only: true;
  broadcast: "none";
  already_distrusted: boolean;
}

export interface UnpairResult {
  target_node_id: string;
  removed: boolean;
  broadcast: "sent" | "deferred" | "unavailable";
}

function runtimePath(stateRoot: string): string {
  return federationRuntimePath(stateRoot);
}

function peerStatus(state: FederationStateFile, peerId: string): FederationPeerStatus {
  const peer = findPeer(state, peerId);
  if (!peer) throw new FederationError("federation_not_paired", `peer ${peerId} is not paired`);
  return {
    node_id: peer.node_id,
    workspace_id: peer.workspace_id,
    state: peer.state,
    paired_at: peer.paired_at,
    updated_at: peer.updated_at,
    remote: true,
  };
}

function isAuthorizeClaim(type: string): boolean {
  return type === "pair.grant"
    || type === "relay.authorize"
    || type === "relay.grant"
    || type === "relay.node_authorized"
    || type.startsWith("relay.authorize.");
}

export function relayErrorToFederationError(message: RelayErrorMessage): FederationError {
  const map: Record<string, FederationErrorCode> = {
    relay_revoked: "federation_revoked",
    relay_peer_unavailable: "federation_peer_unavailable",
    relay_not_addressed: "federation_pairing_binding_mismatch",
    relay_rate_limited: "federation_rate_limited",
    relay_connection_limit: "federation_rate_limited",
    relay_frame_too_large: "federation_invalid_message",
    relay_version_unsupported: "federation_version_unsupported",
    relay_unauthenticated: "federation_not_paired",
    relay_pairing_expired: "federation_pairing_token_expired",
    relay_signature_invalid: "federation_signature_invalid",
    relay_operator_signature_required: "federation_operator_signature_required",
    relay_operator_signature_invalid: "federation_operator_signature_invalid",
    relay_operator_scope_invalid: "federation_operator_scope_invalid",
    relay_operator_not_authorized: "federation_operator_not_authorized",
    relay_operator_nonce_replayed: "federation_operator_nonce_replayed",
    relay_revocation_stale: "federation_revocation_stale",
    relay_workspace_mismatch: "federation_workspace_mismatch",
    relay_not_paired: "federation_not_paired",
    relay_queue_full: "federation_queue_full",
    "relay.revoked": "federation_revoked",
    "relay.peer_unavailable": "federation_peer_unavailable",
    "relay.not_addressed": "federation_pairing_binding_mismatch",
    "relay.rate_limited": "federation_rate_limited",
    "relay.connection_limit": "federation_rate_limited",
    "relay.frame_too_large": "federation_invalid_message",
    "relay.version_unsupported": "federation_version_unsupported",
    "relay.unauthenticated": "federation_not_paired",
    "relay.node_id_mismatch": "federation_not_paired",
    "relay.challenge_mismatch": "federation_replay",
    "relay.challenge_replayed": "federation_replay",
    "relay.timestamp_skew": "federation_replay",
    "relay.pairing_expired": "federation_pairing_token_expired",
    "relay.signature_invalid": "federation_signature_invalid",
    "relay.operator_signature_required": "federation_operator_signature_required",
    "relay.operator_signature_invalid": "federation_operator_signature_invalid",
    "relay.operator_scope_invalid": "federation_operator_scope_invalid",
    "relay.operator_not_authorized": "federation_operator_not_authorized",
    "relay.operator_nonce_replayed": "federation_operator_nonce_replayed",
    "relay.revocation_stale": "federation_revocation_stale",
    "relay.workspace_mismatch": "federation_workspace_mismatch",
    "relay.not_paired": "federation_not_paired",
    "relay.queue_full": "federation_queue_full",
    "relay.invalid_message": "federation_invalid_message",
  };
  return new FederationError(
    map[message.code] ?? "federation_invalid_message",
    `relay_error:${message.code}${message.detail ? `:${message.detail}` : ""}`,
  );
}

export class FederationNode {
  readonly stateRoot: string;
  readonly identity: NodeIdentity;
  readonly operator: OperatorIdentity | null;
  readonly store: FederationStateStore;
  private readonly options: FederationNodeOptions;
  private client: FederationRelayClient | null = null;
  private lastFreshness: ReturnType<typeof evaluateRevocationFreshness> | null = null;
  private replicationHandler: ((message: RelayToNodeMessage) => void) | null = null;
  private coordinationHandler: ((message: RelayToNodeMessage) => void) | null = null;
  private readonly revocationListeners: Array<(nodeId: string) => void> = [];

  private constructor(options: FederationNodeOptions, identity: NodeIdentity, operator: OperatorIdentity | null) {
    this.options = options;
    this.stateRoot = options.stateRoot;
    this.identity = identity;
    this.operator = operator;
    this.store = new FederationStateStore(options.stateRoot, identity.node_id);
  }

  static open(options: FederationNodeOptions): FederationNode {
    const stateRoot = options.stateRoot;
    const identity = loadNodeIdentity(stateRoot);
    if (!identity) {
      throw new FederationError("federation_not_initialized", "run: usb mesh federation init");
    }
    const store = new FederationStateStore(stateRoot, identity.node_id);
    const state = store.load();
    if (!state) {
      throw new FederationError("federation_not_initialized", "federation state is missing; run: usb mesh federation init");
    }
    const operator = loadOperatorIdentity(stateRoot);
    return new FederationNode(options, identity, operator);
  }

  private requireOperator(): OperatorIdentity {
    if (!this.operator) {
      throw new FederationError(
        "federation_operator_required",
        "no operator key: run usb mesh federation operator-init (a node key cannot authorize revocation)",
      );
    }
    return this.operator;
  }

  /** Pin our own operator public key for the workspace (public half only). */
  private ensureOwnOperatorPinned(): void {
    if (!this.operator) return;
    const state = this.store.require();
    const workspaceId = state.workspace_id;
    if (!workspaceId) return;
    if (isOperatorPinned(state, this.operator.public_key, workspaceId)) return;
    this.store.update((current) => {
      pinOperatorKey(current, {
        operator_id: this.operator!.operator_id,
        public_key: this.operator!.public_key,
        workspace_id: workspaceId,
        source_node_id: this.identity.node_id,
        pinned_at: isoNow((this.options.now ?? Date.now)()),
      });
    });
  }

  get relayUrl(): string | null {
    if (this.options.relayUrl !== undefined) return this.options.relayUrl;
    return this.store.require().relay_url;
  }

  get expectedRelayId(): string | null {
    if (this.options.expectedRelayId !== undefined) return this.options.expectedRelayId;
    return this.store.require().relay_fingerprint;
  }

  get connected(): boolean {
    return this.client?.isOpen === true;
  }

  /** Relay public key of the live session (used to verify relay receipts). */
  get relayPublicKey(): string | null {
    return this.client?.session?.relay_public_key ?? this.store.load()?.relay_public_key ?? null;
  }

  /** Phase 7.2: attach the replication runtime's inbound message handler. */
  setReplicationHandler(handler: ((message: RelayToNodeMessage) => void) | null): void {
    this.replicationHandler = handler;
  }

  /** Route signed coordination frames (7.3). One coordinator runtime per node. */
  setCoordinationHandler(handler: ((message: RelayToNodeMessage) => void) | null): void {
    this.coordinationHandler = handler;
  }

  /** Observe locally applied/created revocations (used to fence active leases/tasks). */
  onRevocation(listener: (nodeId: string) => void): () => void {
    this.revocationListeners.push(listener);
    return () => {
      const index = this.revocationListeners.indexOf(listener);
      if (index >= 0) this.revocationListeners.splice(index, 1);
    };
  }

  private emitRevocation(nodeId: string): void {
    for (const listener of [...this.revocationListeners]) {
      try {
        listener(nodeId);
      } catch {
        // A listener must never block revocation application.
      }
    }
  }

  /** Send one federation frame over the live relay session; false when offline. */
  sendFrame(message: Record<string, unknown>): boolean {
    if (!this.client?.isOpen) return false;
    try {
      this.client.send(message);
      return true;
    } catch {
      return false;
    }
  }

  /** Active, non-revoked, non-distrusted paired peers with a public key. */
  replicationRecipients(): Array<{ node_id: string; public_key: string; workspace_id: string }> {
    const state = this.store.load();
    if (!state) return [];
    return state.peers
      .filter((peer) => peer.state === "PAIRED"
        && !isRevoked(state, peer.node_id)
        && !isDistrusted(state, peer.node_id)
        && (!state.workspace_id || peer.workspace_id === state.workspace_id))
      .map((peer) => ({ node_id: peer.node_id, public_key: peer.public_key, workspace_id: peer.workspace_id }));
  }

  /** Look up a paired peer's pinned public key (replication signature checks). */
  peerPublicKey(nodeId: string): string | null {
    const state = this.store.load();
    if (!state) return null;
    const peer = findPeer(state, nodeId);
    return peer && peer.state === "PAIRED" ? peer.public_key : null;
  }

  /** This node's signed-pairing coordination E2E public key (X25519). */
  coordinationE2ePublicKey(now: number = (this.options.now ?? Date.now)()): { public_key: string; key_id: string } {
    const entry = ensureCoordinationE2eKeyEntry(this.stateRoot, this.identity.node_id, now);
    return { public_key: entry.public_key, key_id: entry.key_id };
  }

  /** Paired peer's announced coordination E2E public key, or null (fail closed). */
  peerCoordinationE2ePublicKey(nodeId: string): { public_key: string; key_id: string } | null {
    const state = this.store.load();
    if (!state) return null;
    const peer = findPeer(state, nodeId);
    if (!peer || peer.state !== "PAIRED" || !peer.e2e_public_key || !peer.e2e_key_id) return null;
    return { public_key: peer.e2e_public_key, key_id: peer.e2e_key_id };
  }

  /** Authorized keys for this node's own stable id at `now`. */
  identityKeyring(now: number = (this.options.now ?? Date.now)()): FederationKeyring {
    const chain = verifyNodeKeyRotationChain(this.identity.rotation_chain, {
      genesisPublicKey: this.identity.genesis_public_key,
      expectedNodeId: this.identity.node_id,
    });
    return {
      node_id: this.identity.node_id,
      keys: chain.ok
        ? keyRotationAcceptedKeys(chain, now).map((entry) => ({
          key_id: entry.key_id,
          public_key: entry.public_key,
        }))
        : [{ key_id: this.identity.key_id, public_key: this.identity.public_key }],
    };
  }

  /**
   * Authorized peer keys from the verified stable-id chain at `now`: the current
   * key plus retired keys still inside their grace window. Fails closed (null)
   * if the stored chain cannot be verified against pinned operator keys.
   */
  peerKeyring(nodeId: string, now: number = (this.options.now ?? Date.now)()): FederationKeyring | null {
    const state = this.store.load();
    if (!state) return null;
    const peer = findPeer(state, nodeId);
    if (!peer || peer.state !== "PAIRED" || isRevoked(state, peer.node_id) || isDistrusted(state, peer.node_id)) {
      return null;
    }
    const chain = verifyNodeKeyRotationChain(peer.rotation_chain ?? [], {
      genesisPublicKey: peer.genesis_public_key ?? peer.public_key,
      expectedNodeId: peer.node_id,
      expectedWorkspaceId: peer.workspace_id,
      isOperatorAuthorized: (operatorPublicKey) => isOperatorPinned(state, operatorPublicKey, peer.workspace_id),
    });
    if (!chain.ok) return null;
    return {
      node_id: peer.node_id,
      keys: keyRotationAcceptedKeys(chain, now).map((entry) => ({
        key_id: entry.key_id,
        public_key: entry.public_key,
      })),
    };
  }

  private log(entry: Record<string, unknown>): void {
    this.options.log?.({ ...entry, node_id: this.identity.node_id });
  }

  /* ---------------------------------------------------------------- */
  /* Status                                                           */
  /* ---------------------------------------------------------------- */

  status(): FederationStatus {
    const state = this.store.load();
    if (!state) {
      return {
        initialized: false,
        node_id: null,
        fingerprint: null,
        state: "UNINITIALIZED",
        workspace_id: null,
        relay_url: null,
        relay_fingerprint: null,
        relay_public_key_known: false,
        peers: [],
        pending_pairings: 0,
        revocation_generation: 0,
        revocation_high_water: 0,
        revocations: [],
        distrusts: [],
        operator_id: null,
        operator_key_file: null,
        operator_keys: [],
        revocation_freshness: {
          verified: false,
          code: "federation_revocation_unverified",
          generation: null,
          issued_at: null,
          digest: null,
        },
        last_refusal: null,
        key_file: fs.existsSync(nodeKeyPath(this.stateRoot)) ? nodeKeyPath(this.stateRoot) : null,
        state_dir: fs.existsSync(federationStatePath(this.stateRoot)) ? this.stateRoot : null,
        federation_enabled: false,
        runtime: null,
      };
    }
    const freshness = this.currentFreshness(state);
    const runtime = readFederationRuntime(this.stateRoot);
    return {
      initialized: true,
      node_id: state.node_id,
      fingerprint: this.identity.fingerprint,
      state: state.state,
      workspace_id: state.workspace_id,
      relay_url: state.relay_url,
      relay_fingerprint: state.relay_fingerprint,
      relay_public_key_known: typeof state.relay_public_key === "string",
      peers: state.peers.map((peer) => ({
        node_id: peer.node_id,
        workspace_id: peer.workspace_id,
        state: peer.state,
        paired_at: peer.paired_at,
        updated_at: peer.updated_at,
        remote: true,
      })),
      pending_pairings: state.pairing_tokens.filter((token) => token.status === "PENDING").length,
      revocation_generation: localRevocationGeneration(state),
      revocation_high_water: localHighWater(state),
      revocations: state.revocations.map((entry) => ({
        node_id: entry.node_id,
        by_node_id: entry.by_node_id,
        reason: entry.reason,
        revoked_at: entry.revoked_at,
        generation: entry.generation,
      })),
      distrusts: state.distrusts.map((entry) => ({
        node_id: entry.node_id,
        reason: entry.reason,
        created_at: entry.created_at,
      })),
      operator_id: this.operator?.operator_id ?? null,
      operator_key_file: this.operator ? operatorKeyPath(this.stateRoot) : null,
      operator_keys: state.operator_keys.map((entry) => ({
        operator_id: entry.operator_id,
        workspace_id: entry.workspace_id,
        source_node_id: entry.source_node_id,
      })),
      revocation_freshness: freshness,
      last_refusal: state.last_refusal,
      key_file: nodeKeyPath(this.stateRoot),
      state_dir: this.stateRoot,
      federation_enabled: true,
      runtime,
    };
  }

  currentFreshness(state: FederationStateFile | null = this.store.load()): ReturnType<typeof evaluateRevocationFreshness> {
    if (this.client?.isOpen) {
      // A live session's signed snapshot is authoritative for freshness, even
      // when it says "unverified": an unverified live relay must fail closed.
      this.lastFreshness = this.client.freshness;
      return this.client.freshness;
    }
    if (!state) {
      return { verified: false, code: "federation_not_initialized", generation: null, issued_at: null, digest: null };
    }
    const relayPublicKey = state.relay_public_key;
    const freshness = evaluateRevocationFreshness(state.relay_revocation, {
      expectedRelayId: state.relay_fingerprint,
      verifySignature: relayPublicKey
        ? (snapshot) => verifyStoredRelaySnapshot(snapshot, relayPublicKey)
        : null,
      now: (this.options.now ?? Date.now)(),
      maxAgeMs: this.options.freshnessMaxAgeMs ?? FEDERATION_FRESHNESS_MAX_AGE_MS,
      minGeneration: localHighWater(state),
    });
    this.lastFreshness = freshness;
    return freshness;
  }

  /* ---------------------------------------------------------------- */
  /* Fail-closed authorization                                        */
  /* ---------------------------------------------------------------- */

  /**
   * Authorize federated interaction with a peer. Pairing is necessary but not
   * sufficient: revocation freshness must also be verifiable. Unknown freshness
   * refuses (fail-closed) with `federation_revocation_unverified`.
   */
  authorizePeer(nodeId: string): FederationAuthorization {
    const state = this.store.load();
    if (!state) {
      return { ok: false, code: "federation_not_initialized", detail: "federation is not initialized" };
    }
    if (!isNodeId(nodeId)) {
      return { ok: false, code: "federation_not_paired", detail: "not a usb-mesh-node id" };
    }
    if (isDistrusted(state, nodeId)) {
      return { ok: false, code: "federation_distrusted", detail: `${nodeId} is locally distrusted (local-only decision)` };
    }
    if (isRevoked(state, nodeId)) {
      return { ok: false, code: "federation_revoked", detail: `${nodeId} is in the local revocation set` };
    }
    const peer = findPeer(state, nodeId);
    if (!peer || peer.state !== "PAIRED") {
      return { ok: false, code: "federation_not_paired", detail: `${nodeId} has no pairing record` };
    }
    const freshness = this.currentFreshness(state);
    if (!freshness.verified) {
      return {
        ok: false,
        code: freshness.code ?? "federation_revocation_unverified",
        detail: "revocation freshness could not be verified; federated authorization fails closed",
      };
    }
    return { ok: true, code: null, detail: "paired and freshness verified", peer: peerStatus(state, nodeId) };
  }

  /* ---------------------------------------------------------------- */
  /* Relay connection                                                 */
  /* ---------------------------------------------------------------- */

  async connect(): Promise<FederationRelayClient> {
    const state = this.store.require();
    if (state.state === "REVOKED") {
      throw new FederationError("federation_revoked", "this node is revoked; operator re-pair with a fresh identity");
    }
    const relayUrl = this.relayUrl;
    const expectedRelayId = this.expectedRelayId;
    if (!relayUrl || !expectedRelayId) {
      throw new FederationError("federation_relay_unpinned", "federation init needs --relay and --relay-key");
    }
    if (this.client?.isOpen) return this.client;
    const options: FederationRelayClientOptions = {
      url: relayUrl,
      identity: this.identity,
      workspaceId: state.workspace_id,
      expectedRelayId,
      tls: this.options.tls,
      freshnessMaxAgeMs: this.options.freshnessMaxAgeMs,
      minGeneration: localHighWater(state),
      now: this.options.now,
      log: this.options.log,
    };
    const client = await FederationRelayClient.connect(options);
    this.client = client;
    client.on("message", (message: RelayToNodeMessage) => this.handleMessage(message));
    client.on("revocation", (snapshot: StoredRelayRevocation, freshness?: ReturnType<typeof evaluateRevocationFreshness>) => {
      this.recordRelaySnapshot(snapshot, freshness);
    });
    this.log({ event: "federation.connected", relay_id: expectedRelayId, session_id: client.session?.session_id });
    if (client.revocation) this.recordRelaySnapshot(client.revocation, client.freshness);
    this.store.update((current) => {
      current.relay_url = relayUrl;
      current.relay_fingerprint = expectedRelayId;
      current.relay_public_key = client.session?.relay_public_key ?? current.relay_public_key;
      if (client.revocation && !current.relay_revocation) current.relay_revocation = client.revocation;
      if (current.state !== "REVOKED") current.state = deriveNodeState(current, true);
    });
    return client;
  }

  async disconnect(): Promise<void> {
    const client = this.client;
    this.client = null;
    if (client) await client.close();
    const state = this.store.load();
    if (state && state.state !== "REVOKED") {
      this.store.update((current) => {
        current.state = deriveNodeState(current, false);
      });
    }
  }

  private recordRelaySnapshot(
    snapshot: StoredRelayRevocation,
    freshness?: ReturnType<typeof evaluateRevocationFreshness>,
  ): void {
    if (!snapshot) return;
    this.store.update((state) => {
      const floor = localHighWater(state);
      const rolledBack = snapshot.generation < floor;
      // Store the snapshot even when it is rolled back: offline authorization
      // must then fail closed (the persisted high-water mark rejects it), rather
      // than silently keep trusting the previous snapshot.
      state.relay_revocation = snapshot;
      state.relay_public_key = state.relay_public_key ?? this.client?.session?.relay_public_key ?? null;
      if (freshness?.verified && !rolledBack) {
        state.revocation_high_water = Math.max(state.revocation_high_water, snapshot.generation);
      } else if (rolledBack) {
        state.last_refusal = {
          code: "federation_revocation_stale",
          detail: `relay snapshot generation ${snapshot.generation} is below the persisted high-water mark ${floor}`,
          at: isoNow((this.options.now ?? Date.now)()),
          message_type: "relay.revocation",
        };
      }
    });
  }

  private recordRefusal(code: string, detail: string, messageType: string): void {
    const entry = { code, detail, at: isoNow((this.options.now ?? Date.now)()), message_type: messageType };
    this.store.update((state) => {
      state.last_refusal = entry;
    });
    this.log({ event: "federation.refused", code, message_type: messageType });
    this.emitRefusal(entry);
  }

  private refusalListeners: Array<(entry: { code: string; detail: string; at: string; message_type: string }) => void> = [];

  onRefusal(listener: (entry: { code: string; detail: string; at: string; message_type: string }) => void): void {
    this.refusalListeners.push(listener);
  }

  private emitRefusal(entry: { code: string; detail: string; at: string; message_type: string }): void {
    for (const listener of this.refusalListeners) listener(entry);
  }

  /* ---------------------------------------------------------------- */
  /* Inbound relay messages                                           */
  /* ---------------------------------------------------------------- */

  handleMessage(message: RelayToNodeMessage): void {
    if (!message || typeof message !== "object" || typeof message.type !== "string") return;
    const now = (this.options.now ?? Date.now)();
    if (isAuthorizeClaim(message.type)) {
      // A relay cannot authorize membership. Refuse and keep the terminal-ish
      // refusal visible in `status`.
      this.recordRefusal("federation_not_paired", "the relay cannot authorize a node; membership needs operator pairing", message.type);
      return;
    }
    switch (message.type) {
      case "pair.request":
        this.handlePairRequest(message as PairRequestMessage, now);
        return;
      case "pair.approve":
        this.handlePairApproval(message as PairApproveMessage, now);
        return;
      case "pair.deny":
        this.handlePairDeny(message as PairDenyMessage);
        return;
      case "federation.revoke":
        this.handleRevoke((message as FederationRevokeMessage), now);
        return;
      case "federation.unpair":
        this.handleUnpair(message as FederationUnpairMessage, now);
        return;
      case "relay.revocation":
        return;
      case "key.rotate":
        this.handleKeyRotation(message as FederationKeyRotateMessage, now);
        return;
      case "federation.revoke_ack":
        this.handleRevokeAck(message as RelayRevokeAckMessage);
        return;
      case "pair.forwarded":
      case "relay.health":
      case "federation.unpair_ack":
      case "pong":
      case "relay.error":
        return;
      case "batch":
      case "relay.receipt":
      case "federation.receipt":
      case "federation.resync":
        if (this.replicationHandler) {
          this.replicationHandler(message);
        } else {
          this.recordRefusal("federation_invalid_message", "replication runtime is not attached to this node", message.type);
        }
        return;
      case "coordination.request":
      case "coordination.response":
        if (this.coordinationHandler) {
          this.coordinationHandler(message);
        } else {
          this.recordRefusal("federation_invalid_message", "coordination runtime is not attached to this node", message.type);
        }
        return;
      default:
        this.recordRefusal("federation_invalid_message", "unknown federated message type", message.type);
        return;
    }
  }

  private handleKeyRotation(message: FederationKeyRotateMessage, now: number): void {
    const state = this.store.load();
    if (!state || !state.workspace_id || message.workspace_id !== state.workspace_id) return;
    if (typeof message.node_id !== "string" || !isNodeId(message.node_id)) return;
    const peer = findPeer(state, message.node_id);
    if (!peer || peer.state !== "PAIRED") return;
    if (isRevoked(state, peer.node_id) || isDistrusted(state, peer.node_id)) return;
    const genesis = peer.genesis_public_key ?? peer.public_key;
    if (message.genesis_public_key !== genesis) {
      this.recordRefusal("federation_key_chain_invalid", "key.rotate genesis does not match the paired peer", "key.rotate");
      return;
    }
    const verified = verifyNodeKeyRotationChain(message.rotation_chain, {
      genesisPublicKey: genesis,
      expectedNodeId: peer.node_id,
      expectedWorkspaceId: state.workspace_id,
      isOperatorAuthorized: (operatorPublicKey) => isOperatorPinned(state, operatorPublicKey, state.workspace_id!),
    });
    if (!verified.ok) {
      this.recordRefusal(verified.code ?? "federation_key_chain_invalid", verified.detail, "key.rotate");
      return;
    }
    if (verified.generation !== message.key_generation || verified.current_public_key === null) return;
    const currentGeneration = peer.key_generation ?? 0;
    if (verified.generation < currentGeneration) {
      this.recordRefusal("federation_key_rotation_stale", "key.rotate is below the stored peer key generation", "key.rotate");
      return;
    }
    let existingHead: string | null = null;
    if (currentGeneration > 0) {
      const existingRecord = (peer.rotation_chain ?? [])[currentGeneration - 1];
      if (!existingRecord) {
        this.recordRefusal("federation_key_chain_invalid", "stored peer chain is missing its head record", "key.rotate");
        return;
      }
      existingHead = keyRotationRecordHash(existingRecord as NodeKeyRotation);
    }
    if (verified.generation === currentGeneration) {
      if (existingHead !== verified.chain_head_hash || peer.public_key !== verified.current_public_key) {
        this.recordRefusal("federation_key_rotation_fork", "key.rotate forks the stored peer key chain", "key.rotate");
      }
      return;
    }
    if (currentGeneration > 0) {
      const prefix = (message.rotation_chain as NodeKeyRotation[])[currentGeneration - 1];
      if (!prefix || keyRotationRecordHash(prefix) !== existingHead) {
        this.recordRefusal("federation_key_rotation_fork", "key.rotate does not extend the stored peer key chain", "key.rotate");
        return;
      }
    }
    this.store.update((current) => {
      const target = findPeer(current, peer.node_id);
      if (!target || target.state !== "PAIRED") return;
      target.public_key = verified.current_public_key!;
      target.key_id = verified.current_key_id!;
      target.key_generation = verified.generation;
      target.genesis_public_key = genesis;
      target.rotation_chain = message.rotation_chain;
      target.updated_at = isoNow(now);
    });
  }

  private handleRevokeAck(message: RelayRevokeAckMessage): void {
    const snapshot = message.revocation;
    if (!snapshot) return;
    const state = this.store.load();
    if (!state) return;
    const now = (this.options.now ?? Date.now)();
    const stored: StoredRelayRevocation = {
      relay_id: snapshot.relay_id,
      generation: snapshot.generation,
      digest: snapshot.digest,
      issued_at: snapshot.issued_at,
      signature: snapshot.signature,
    };
    const relayPublicKey = state.relay_public_key;
    const freshness = evaluateRevocationFreshness(stored, {
      expectedRelayId: state.relay_fingerprint,
      verifySignature: relayPublicKey
        ? (value) => verifyStoredRelaySnapshot(value, relayPublicKey)
        : null,
      now,
      maxAgeMs: this.options.freshnessMaxAgeMs ?? FEDERATION_FRESHNESS_MAX_AGE_MS,
      minGeneration: localHighWater(state),
    });
    this.recordRelaySnapshot(stored, freshness);
  }

  private handlePairRequest(message: PairRequestMessage, now: number): void {
    const verified = verifyPairingRequest(message, { now });
    if (!verified.ok) {
      this.recordRefusal(verified.code, verified.detail, "pair.request");
      return;
    }
    const request = verified.value;
    if (request.target_node_id !== this.identity.node_id) {
      this.recordRefusal("federation_pairing_binding_mismatch", "pairing request is not addressed to this node", "pair.request");
      return;
    }
    const state = this.store.load();
    if (!state) return;
    if (isDistrusted(state, request.requester_node_id)) {
      this.recordRefusal("federation_distrusted", "pairing request from a locally distrusted peer", "pair.request");
      return;
    }
    if (state.workspace_id && request.workspace_id !== state.workspace_id) {
      this.recordRefusal("federation_workspace_mismatch", "pairing request is for another workspace", "pair.request");
      return;
    }
    if (isRevoked(state, request.requester_node_id) || isRevoked(state, this.identity.node_id)) {
      this.recordRefusal("federation_revoked", "pairing request from or to a revoked node", "pair.request");
      return;
    }
    this.store.update((current) => {
      const exists = current.pairing_tokens.some((token) => token.token_hash === request.token_hash);
      if (!exists) {
        addPairingToken(current, {
          token_hash: request.token_hash,
          workspace_id: request.workspace_id,
          requester_node_id: request.requester_node_id,
          target_node_id: request.target_node_id,
          direction: "INBOUND",
          status: "PENDING",
          created_at: request.issued_at,
          expires_at: request.expires_at,
          used_at: null,
          request_nonce: request.nonce,
          relay_url: current.relay_url,
          requester_public_key: request.requester_public_key,
          requester_e2e_public_key: request.requester_e2e_public_key ?? null,
          requester_e2e_key_id: request.requester_e2e_key_id ?? null,
          operator_id: request.operator_id,
          operator_public_key: request.operator_public_key,
          requester_genesis_public_key: request.requester_genesis_public_key ?? null,
          requester_key_generation: request.requester_key_generation ?? null,
          requester_rotation_chain: request.requester_rotation_chain,
        });
        current.state = current.state === "REVOKED" ? "REVOKED" : deriveNodeState(current, true);
      }
      // Pin the requester's operator key from this operator-signed record. The
      // public half only; private keys never leave their node.
      pinOperatorKey(current, {
        operator_id: request.operator_id,
        public_key: request.operator_public_key,
        workspace_id: request.workspace_id,
        source_node_id: request.requester_node_id,
        pinned_at: isoNow(now),
      });
    });
    this.log({ event: "federation.pair.request", requester: request.requester_node_id });
  }

  private handlePairApproval(message: PairApproveMessage, now: number): void {
    const state = this.store.load();
    if (!state) return;
    if (isDistrusted(state, message.target_node_id ?? "")) {
      this.recordRefusal("federation_distrusted", "pairing approval from a locally distrusted peer", "pair.approve");
      return;
    }
    const token = state.pairing_tokens.find(
      (entry) => entry.direction === "OUTBOUND" && entry.token_hash === message.token_hash
        && entry.status === "PENDING",
    );
    if (!token) {
      // A daemon may already have consumed the token; treat a matching peer as
      // success and ignore a stray/duplicate approval.
      const peer = findPeer(state, message.target_node_id);
      if (peer && peer.state === "PAIRED") return;
      this.recordRefusal("federation_pairing_token_unknown", "approval does not match a pending local token", "pair.approve");
      return;
    }
    try {
      this.applyApproval(message, token, now);
    } catch (error) {
      const code = error instanceof FederationError ? error.code : "federation_invalid_message";
      const detail = error instanceof Error ? error.message : String(error);
      this.recordRefusal(code, detail, "pair.approve");
    }
  }

  private applyApproval(message: PairApproveMessage, token: FederationPairingTokenRecord, now: number): FederationPeerStatus {
    const verified = verifyPairingApproval(message, {
      now,
      expectedRequesterNodeId: this.identity.node_id,
      expectedTargetNodeId: token.target_node_id,
      expectedTokenHash: token.token_hash,
      expectedRequestNonce: token.request_nonce ?? undefined,
    });
    if (!verified.ok) throw new FederationError(verified.code, verified.detail);
    const approval = verified.value;
    if (!isNodeId(approval.target_node_id)) throw new FederationError("federation_not_paired", "approval target is invalid");
    const result = this.store.update((state) => {
      const current = state.pairing_tokens.find((entry) => entry.token_hash === token.token_hash);
      if (!current) throw new FederationError("federation_pairing_token_unknown", "token disappeared during approval");
      if (current.status === "DENIED") throw new FederationError("federation_pairing_denied", "token was denied");
      if (current.status !== "PENDING") {
        const existing = findPeer(state, approval.target_node_id);
        if (existing) return existing;
        throw new FederationError("federation_pairing_token_used", "token was already consumed");
      }
      if (Date.parse(current.expires_at) <= now) {
        current.status = "EXPIRED";
        throw new FederationError("federation_pairing_token_expired", "pairing token expired");
      }
      current.status = "APPROVED";
      current.used_at = isoNow(now);
      const pairedAt = isoNow(now);
      upsertPeer(state, {
        node_id: approval.target_node_id,
        public_key: approval.approver_public_key,
        workspace_id: approval.workspace_id,
        relay_url: state.relay_url,
        state: "PAIRED",
        paired_at: pairedAt,
        updated_at: pairedAt,
        pairing_token_hash: current.token_hash,
        last_seen_at: pairedAt,
        ...(approval.approver_e2e_public_key && approval.approver_e2e_key_id ? {
          e2e_public_key: approval.approver_e2e_public_key,
          e2e_key_id: approval.approver_e2e_key_id,
        } : {}),
        ...(approval.approver_rotation_chain && approval.approver_rotation_chain.length > 0 ? {
          genesis_public_key: approval.approver_genesis_public_key ?? approval.approver_public_key,
          key_generation: approval.approver_key_generation ?? approval.approver_rotation_chain.length,
          key_id: nodeIdFromPublicKeyB64(approval.approver_public_key).key_id,
          rotation_chain: approval.approver_rotation_chain,
        } : {}),
      });
      pinOperatorKey(state, {
        operator_id: approval.operator_id,
        public_key: approval.operator_public_key,
        workspace_id: approval.workspace_id,
        source_node_id: approval.target_node_id,
        pinned_at: pairedAt,
      });
      state.state = deriveNodeState(state, true);
      return findPeer(state, approval.target_node_id)!;
    });
    const peer = peerStatus(result.state, result.value.node_id);
    this.log({ event: "federation.paired", peer_node_id: peer.node_id, workspace_id: peer.workspace_id });
    return peer;
  }

  private handlePairDeny(message: PairDenyMessage): void {
    const state = this.store.load();
    if (!state) return;
    if (isDistrusted(state, message.requester_node_id ?? "")) {
      this.recordRefusal("federation_distrusted", "pairing denial from a locally distrusted peer", "pair.deny");
      return;
    }
    const token = state.pairing_tokens.find(
      (entry) => entry.token_hash === message.token_hash && entry.direction === "OUTBOUND",
    );
    if (!token) {
      this.recordRefusal("federation_pairing_token_unknown", "denial does not match a local token", "pair.deny");
      return;
    }
    this.store.update((current) => {
      const entry = current.pairing_tokens.find((row) => row.token_hash === message.token_hash);
      if (entry && entry.status === "PENDING") {
        entry.status = "DENIED";
        current.state = deriveNodeState(current, true);
      }
    });
    this.log({ event: "federation.pair.denied", reason: message.reason });
  }

  private handleRevoke(message: FederationRevokeMessage, now: number): void {
    const record = message.revocation;
    if (!record || typeof record !== "object") {
      this.recordRefusal("federation_invalid_message", "revocation is missing", "federation.revoke");
      return;
    }
    const state = this.store.load();
    if (!state) return;
    if (isDistrusted(state, record.by_node_id)) {
      this.recordRefusal("federation_distrusted", "revocation from a locally distrusted peer", "federation.revoke");
      return;
    }
    const signerKeyring = record.by_node_id === this.identity.node_id
      ? this.identityKeyring(now)
      : this.peerKeyring(record.by_node_id, now);
    const trusted = signerKeyring?.keys.some((key) => key.public_key === record.by_public_key) ?? false;
    if (!trusted) {
      this.recordRefusal("federation_not_paired", "revocation signer is not a paired peer", "federation.revoke");
      return;
    }
    const candidate: FederationRevocationRecord = {
      node_id: record.revoked_node_id,
      workspace_id: record.workspace_id,
      by_node_id: record.by_node_id,
      by_public_key: record.by_public_key,
      reason: record.reason,
      revoked_at: record.revoked_at,
      generation: record.generation,
      operator_scope: record.operator_scope,
      operator_signature: record.operator_signature,
      signature: { alg: "Ed25519" as const, key_id: "", value: message.signature },
    };
    const verified = verifyRevocationRecord({
      revocation: candidate,
      now,
      minGeneration: localHighWater(state),
      isOperatorAuthorized: (operatorPublicKey, workspaceId) =>
        isOperatorPinned(state, operatorPublicKey, workspaceId)
        || this.operator?.public_key === operatorPublicKey,
      signerKeyring,
    });
    if (!verified.ok) {
      this.recordRefusal(verified.code, verified.detail, "federation.revoke");
      return;
    }
    if (record.workspace_id !== this.workspaceIdFor(state, record.by_node_id)) {
      this.recordRefusal("federation_workspace_mismatch", "revocation workspace differs from the pairing workspace", "federation.revoke");
      return;
    }
    this.store.update((current) => {
      applyRevocation(current, candidate, { now });
    });
    this.log({ event: "federation.revoked", revoked_node_id: record.revoked_node_id, generation: record.generation });
    this.emitRevocation(record.revoked_node_id);
  }

  private workspaceIdFor(state: FederationStateFile, signerNodeId: string): string {
    return state.workspace_id
      ?? state.peers.find((peer) => peer.node_id === signerNodeId)?.workspace_id
      ?? state.peers.find((peer) => peer.node_id === this.identity.node_id)?.workspace_id
      ?? "";
  }

  private handleUnpair(message: FederationUnpairMessage, now: number): void {
    const state = this.store.load();
    if (!state) return;
    const verified = verifyUnpairMessage(message, { now, expectedTargetNodeId: this.identity.node_id });
    if (!verified.ok) {
      this.recordRefusal(verified.code, verified.detail, "federation.unpair");
      return;
    }
    const peer = findPeer(state, verified.value.by_node_id);
    if (!peer || peer.state !== "PAIRED") {
      this.recordRefusal("federation_not_paired", "unpair sender is not a paired peer", "federation.unpair");
      return;
    }
    if (isDistrusted(state, verified.value.by_node_id)) {
      this.recordRefusal("federation_distrusted", "unpair from a locally distrusted peer", "federation.unpair");
      return;
    }
    this.store.update((current) => {
      removePeer(current, verified.value.by_node_id);
      current.state = deriveNodeState(current, this.client?.isOpen === true);
    });
    this.log({ event: "federation.unpaired", peer_node_id: verified.value.by_node_id });
  }

  /* ---------------------------------------------------------------- */
  /* Operator actions                                                 */
  /* ---------------------------------------------------------------- */

  async pair(options: {
    workspaceId: string;
    peerNodeId: string;
    ttlMs?: number;
    waitMs?: number;
    onCode?: (code: string, tokenHash: string) => void;
  }): Promise<PairResult> {
    const now = (this.options.now ?? Date.now)();
    const state = this.store.require();
    if (state.state === "REVOKED") throw new FederationError("federation_revoked", "this node is revoked");
    const operator = this.requireOperator();
    if (isDistrusted(state, options.peerNodeId)) {
      throw new FederationError("federation_distrusted", "the target node is locally distrusted");
    }
    if (isRevoked(state, options.peerNodeId)) {
      throw new FederationError("federation_revoked", "the target node is in the local revocation set");
    }
    if (!isNodeId(options.peerNodeId)) throw new FederationError("federation_not_paired", "peer must be a usb-mesh-node id");
    assertBinding({
      workspace_id: options.workspaceId,
      requester_node_id: this.identity.node_id,
      target_node_id: options.peerNodeId,
    });
    const existing = findPeer(state, options.peerNodeId);
    if (existing?.state === "PAIRED") {
      throw new FederationError("federation_already_initialized" as FederationErrorCode, `already paired with ${options.peerNodeId}`);
    }
    const token = createPairingToken({
      binding: {
        workspace_id: options.workspaceId,
        requester_node_id: this.identity.node_id,
        target_node_id: options.peerNodeId,
      },
      ttlMs: options.ttlMs ?? FEDERATION_PAIRING_TTL_MS,
      now,
    });
    this.store.update((current) => {
      addPairingToken(current, {
        token_hash: token.token_hash,
        workspace_id: token.workspace_id,
        requester_node_id: token.requester_node_id,
        target_node_id: token.target_node_id,
        direction: "OUTBOUND",
        status: "PENDING",
        created_at: token.created_at,
        expires_at: token.expires_at,
        used_at: null,
        request_nonce: null,
        relay_url: current.relay_url,
        requester_public_key: this.identity.public_key,
        operator_id: operator.operator_id,
        operator_public_key: operator.public_key,
      });
      prunePairingTokens(current);
      current.state = deriveNodeState(current, this.client?.isOpen === true);
    });
    options.onCode?.(token.code, token.token_hash);
    this.ensureOwnOperatorPinned();
    const wasConnected = this.connected;
    let client: FederationRelayClient | null = null;
    try {
      client = await this.connect();
      const e2e = this.coordinationE2ePublicKey(now);
      const request = createPairingRequest({
        identity: this.identity,
        operator,
        workspaceId: token.workspace_id,
        targetNodeId: token.target_node_id,
        tokenHash: token.token_hash,
        expiresAt: token.expires_at,
        e2ePublicKey: e2e.public_key,
        e2eKeyId: e2e.key_id,
        now,
      });
      this.store.update((current) => {
        const record = current.pairing_tokens.find((entry) => entry.token_hash === token.token_hash);
        if (record) record.request_nonce = request.nonce;
      });
      client.send(request as unknown as Record<string, unknown>);
      const forwarded = await client.waitFor(
        (message) => (message.type === "pair.forwarded"
          && (message as PairForwardedMessage).token_hash === token.token_hash)
          || message.type === "relay.error",
        10_000,
        "pair.forwarded",
      );
      if (forwarded.type === "relay.error") throw relayErrorToFederationError(forwarded as RelayErrorMessage);
      const reply = await client.waitFor(
        (message) => (message.type === "pair.approve" && (message as PairApproveMessage).token_hash === token.token_hash)
          || (message.type === "pair.deny" && (message as PairDenyMessage).token_hash === token.token_hash)
          || message.type === "relay.error",
        options.waitMs ?? 120_000,
        "pair.approve",
      );
      if (reply.type === "relay.error") throw relayErrorToFederationError(reply as RelayErrorMessage);
      if (reply.type === "pair.deny") {
        throw new FederationError("federation_pairing_denied", (reply as PairDenyMessage).reason);
      }
      const current = this.store.require();
      const record = current.pairing_tokens.find((entry) => entry.token_hash === token.token_hash);
      if (!record) throw new FederationError("federation_pairing_token_unknown", "local token was pruned");
      const peer = this.applyApproval(reply as PairApproveMessage, record, (this.options.now ?? Date.now)());
      return {
        code: token.code,
        token_hash: token.token_hash,
        expires_at: token.expires_at,
        node_id: this.identity.node_id,
        peer_node_id: options.peerNodeId,
        workspace_id: token.workspace_id,
        relay_url: this.relayUrl ?? "",
        peer,
      };
    } catch (error) {
      this.store.update((current) => {
        const record = current.pairing_tokens.find((entry) => entry.token_hash === token.token_hash);
        if (record && record.status === "PENDING" && Date.parse(record.expires_at) <= (this.options.now ?? Date.now)()) {
          record.status = "EXPIRED";
        }
      });
      throw error;
    } finally {
      if (client && !wasConnected) {
        // One-shot CLI connections close so a daemon keeps the long-lived one.
        await client.close().catch(() => undefined);
        this.client = null;
      }
    }
  }

  async approve(options: { code: string; now?: number }): Promise<ApproveResult> {
    const now = options.now ?? (this.options.now ?? Date.now)();
    const state = this.store.require();
    if (state.state === "REVOKED") throw new FederationError("federation_revoked", "this node is revoked");
    const operator = this.requireOperator();
    expireStaleTokens(state, now);
    const code = normalizePairingCode(options.code);
    if (code.length < 16) throw new FederationError("federation_pairing_token_invalid", "pairing code is malformed");

    let matched: FederationPairingTokenRecord | null = null;
    let expiredMatch: FederationPairingTokenRecord | null = null;
    for (const token of state.pairing_tokens) {
      if (token.direction !== "INBOUND") continue;
      if (token.requester_node_id === this.identity.node_id) continue;
      let hash: string;
      try {
        hash = derivePairingTokenHash(code, {
          workspace_id: token.workspace_id,
          requester_node_id: token.requester_node_id,
          target_node_id: token.target_node_id,
        });
      } catch {
        continue;
      }
      if (hash !== token.token_hash) continue;
      if (token.status === "PENDING") matched = token;
      else expiredMatch = token;
    }
    if (!matched) {
      if (expiredMatch?.status === "EXPIRED") {
        throw new FederationError("federation_pairing_token_expired", "pairing token expired");
      }
      if (expiredMatch) throw new FederationError("federation_pairing_token_used", "pairing token was already consumed");
      throw new FederationError("federation_pairing_token_unknown", "no pending pairing request matches that code");
    }
    if (Date.parse(matched.expires_at) <= now) {
      this.store.update((current) => {
        const record = current.pairing_tokens.find((entry) => entry.token_hash === matched!.token_hash);
        if (record) record.status = "EXPIRED";
      });
      throw new FederationError("federation_pairing_token_expired", "pairing token expired");
    }
    if (matched.target_node_id !== this.identity.node_id) {
      throw new FederationError("federation_pairing_binding_mismatch", "pending request is not addressed to this node");
    }
    if (state.workspace_id && matched.workspace_id !== state.workspace_id) {
      throw new FederationError("federation_workspace_mismatch", "pending request is for another workspace");
    }
    if (!matched.requester_public_key) {
      throw new FederationError("federation_pairing_token_invalid", "pending request has no requester key");
    }
    const requesterGeneration = matched.requester_key_generation ?? 0;
    const requesterChain = matched.requester_rotation_chain ?? [];
    if (requesterGeneration > 0 || requesterChain.length > 0) {
      if (!matched.requester_genesis_public_key || requesterChain.length !== requesterGeneration) {
        throw new FederationError("federation_key_rotation_invalid", "pending request rotation chain is incomplete");
      }
      const chain = verifyNodeKeyRotationChain(requesterChain, {
        genesisPublicKey: matched.requester_genesis_public_key,
        expectedNodeId: matched.requester_node_id,
        expectedWorkspaceId: matched.workspace_id,
        isOperatorAuthorized: (operatorPublicKey) => operatorPublicKey === matched.operator_public_key,
      });
      if (!chain.ok || chain.current_public_key !== matched.requester_public_key) {
        throw new FederationError(chain.code ?? "federation_key_rotation_invalid", chain.detail || "pending request rotation chain does not verify");
      }
    } else {
      const derivedRequester = nodeIdFromPublicKeyB64(matched.requester_public_key);
      if (derivedRequester.node_id !== matched.requester_node_id) {
        throw new FederationError("federation_not_paired", "pending request requester key does not match its node id");
      }
    }
    if (isRevoked(state, matched.requester_node_id)) {
      throw new FederationError("federation_revoked", "the requester is revoked");
    }
    const request: VerifiedPairingRequest = {
      workspace_id: matched.workspace_id,
      requester_node_id: matched.requester_node_id,
      target_node_id: matched.target_node_id,
      token_hash: matched.token_hash,
      nonce: matched.request_nonce ?? "",
      issued_at: matched.created_at,
      expires_at: matched.expires_at,
      requester_public_key: matched.requester_public_key,
      requester_e2e_public_key: matched.requester_e2e_public_key ?? undefined,
      requester_e2e_key_id: matched.requester_e2e_key_id ?? undefined,
      operator_id: matched.operator_id ?? "",
      operator_public_key: matched.operator_public_key ?? "",
      operator_signature: "",
      requester_genesis_public_key: matched.requester_genesis_public_key ?? undefined,
      requester_key_generation: matched.requester_key_generation ?? undefined,
      requester_rotation_chain: matched.requester_rotation_chain,
    };
    const ownE2e = this.coordinationE2ePublicKey(now);
    const approval = createPairingApproval({
      identity: this.identity,
      operator,
      request,
      now,
      e2ePublicKey: ownE2e.public_key,
      e2eKeyId: ownE2e.key_id,
    });
    this.ensureOwnOperatorPinned();

    const wasConnected = this.connected;
    let client: FederationRelayClient | null = null;
    try {
      client = await this.connect();
      client.send(approval as unknown as Record<string, unknown>);
      const forwarded = await client.waitFor(
        (message) => (message.type === "pair.forwarded"
          && (message as PairForwardedMessage).token_hash === matched!.token_hash)
          || message.type === "relay.error",
        10_000,
        "pair.forwarded",
      );
      if (forwarded.type === "relay.error") throw relayErrorToFederationError(forwarded as RelayErrorMessage);
    } finally {
      if (client && !wasConnected) {
        await client.close().catch(() => undefined);
        this.client = null;
      }
    }

    const result = this.store.update((current) => {
      const record = current.pairing_tokens.find((entry) => entry.token_hash === matched!.token_hash);
      if (!record) throw new FederationError("federation_pairing_token_unknown", "token disappeared during approval");
      if (record.status === "APPROVED") {
        const existing = findPeer(current, record.requester_node_id);
        if (existing) return existing;
      }
      record.status = "APPROVED";
      record.used_at = isoNow(now);
      const pairedAt = isoNow(now);
      upsertPeer(current, {
        node_id: record.requester_node_id,
        public_key: record.requester_public_key!,
        workspace_id: record.workspace_id,
        relay_url: record.relay_url,
        state: "PAIRED",
        paired_at: pairedAt,
        updated_at: pairedAt,
        pairing_token_hash: record.token_hash,
        last_seen_at: pairedAt,
        ...(record.requester_e2e_public_key && record.requester_e2e_key_id ? {
          e2e_public_key: record.requester_e2e_public_key,
          e2e_key_id: record.requester_e2e_key_id,
        } : {}),
        ...(record.requester_rotation_chain && record.requester_rotation_chain.length > 0 ? {
          genesis_public_key: record.requester_genesis_public_key ?? record.requester_public_key!,
          key_generation: record.requester_key_generation ?? record.requester_rotation_chain.length,
          key_id: nodeIdFromPublicKeyB64(record.requester_public_key!).key_id,
          rotation_chain: record.requester_rotation_chain,
        } : {}),
      });
      current.state = deriveNodeState(current, true);
      prunePairingTokens(current);
      return findPeer(current, record.requester_node_id)!;
    });
    this.log({ event: "federation.pair.approved", peer_node_id: result.value.node_id });
    return {
      token_hash: matched.token_hash,
      peer_node_id: result.value.node_id,
      workspace_id: result.value.workspace_id,
      peer: peerStatus(result.state, result.value.node_id),
      relay_url: this.relayUrl ?? "",
    };
  }

  /**
   * `federation revoke <node>` — **federation-wide**. A node key alone can never
   * do this: the frame carries an operator signature over
   * `{workspace_id, target_node_id, action:"revoke", generation, issued_at,
   * expires_at, nonce}`, and the relay only applies it after verifying that
   * signature, the scope binding, freshness, the replay nonce, the workspace
   * operator registry and the generation high-water mark.
   */
  async revoke(options: { nodeId: string; reason?: string }): Promise<RevokeResult> {
    const now = (this.options.now ?? Date.now)();
    const state = this.store.require();
    const operator = this.requireOperator();
    if (!isNodeId(options.nodeId)) throw new FederationError("federation_not_paired", "revoke needs a usb-mesh-node id");
    if (options.nodeId === this.identity.node_id) {
      throw new FederationError("federation_operator_required", "a node cannot revoke itself; use federation unpair on the peer");
    }
    if (isDistrusted(state, options.nodeId)) {
      throw new FederationError("federation_distrusted", "the target node is locally distrusted; distrust is local-only");
    }
    this.ensureOwnOperatorPinned();
    const existing = state.revocations.find((entry) => entry.node_id === options.nodeId);
    if (existing) {
      return {
        revoked_node_id: existing.node_id,
        generation: existing.generation,
        operator_id: operator.operator_id,
        operator_scope_generation: existing.generation,
        record: { node_id: existing.node_id, generation: existing.generation, revoked_at: existing.revoked_at },
        broadcast: "deferred",
        already_revoked: true,
      };
    }
    const generation = Math.max(
      localRevocationGeneration(state),
      state.revocation_generation,
      state.relay_revocation?.generation ?? 0,
    ) + 1;
    const record = createRevocation({
      identity: this.identity,
      operator,
      targetNodeId: options.nodeId,
      workspaceId: this.workspaceId ?? state.workspace_id ?? state.peers.find((p) => p.node_id === options.nodeId)?.workspace_id ?? "",
      reason: options.reason ?? "operator revocation",
      generation,
      now,
    });
    if (!record.workspace_id) {
      throw new FederationError("federation_workspace_mismatch", "no workspace is bound to this node yet");
    }
    this.store.update((current) => {
      applyRevocation(current, record, { now });
    });
    this.emitRevocation(record.node_id);
    const outcome = await this.broadcastRevocation(record, now);
    this.log({ event: "federation.revoke.local", revoked_node_id: record.node_id, generation });
    return {
      revoked_node_id: record.node_id,
      generation,
      operator_id: operator.operator_id,
      operator_scope_generation: record.operator_scope.generation,
      record: { node_id: record.node_id, generation, revoked_at: record.revoked_at },
      broadcast: outcome.broadcast,
      refusal_code: outcome.refusal_code,
      already_revoked: false,
    };
  }

  /**
   * `federation distrust <node>` — **local only**. Records a local operator
   * decision that stops authorizing/receiving from that peer here. Nothing is
   * broadcast, the relay registry is untouched and the peer's own membership
   * stays exactly as it was.
   */
  distrust(options: { nodeId: string; reason?: string; now?: number }): DistrustResult {
    const now = options.now ?? (this.options.now ?? Date.now)();
    const state = this.store.require();
    const operator = this.requireOperator();
    if (!isNodeId(options.nodeId)) throw new FederationError("federation_not_paired", "distrust needs a usb-mesh-node id");
    if (options.nodeId === this.identity.node_id) {
      throw new FederationError("federation_operator_required", "a node cannot distrust itself");
    }
    const existing = state.distrusts.find((entry) => entry.node_id === options.nodeId);
    if (existing) {
      return {
        distrusted_node_id: existing.node_id,
        workspace_id: existing.workspace_id,
        operator_id: operator.operator_id,
        local_only: true,
        broadcast: "none",
        already_distrusted: true,
      };
    }
    const workspaceId = state.workspace_id
      ?? findPeer(state, options.nodeId)?.workspace_id
      ?? "";
    if (!workspaceId) throw new FederationError("federation_workspace_mismatch", "no workspace is bound to this node yet");
    const record = createDistrustRecord({
      operator,
      targetNodeId: options.nodeId,
      workspaceId,
      reason: options.reason ?? "local operator distrust",
      now,
    });
    this.store.update((current) => {
      current.distrusts.push(record);
    });
    this.log({ event: "federation.distrust.local", distrusted_node_id: options.nodeId });
    return {
      distrusted_node_id: record.node_id,
      workspace_id: record.workspace_id,
      operator_id: operator.operator_id,
      local_only: true,
      broadcast: "none",
      already_distrusted: false,
    };
  }

  private get workspaceId(): string | null {
    return this.options.workspaceId ?? this.store.require().workspace_id;
  }

  private async broadcastRevocation(
    record: ReturnType<typeof createRevocation>,
    now: number,
  ): Promise<{ broadcast: "sent" | "deferred" | "unavailable" | "refused"; refusal_code?: string }> {
    const state = this.store.require();
    if (!state.relay_url || !state.relay_fingerprint) return { broadcast: "unavailable" };
    const wasConnected = this.connected;
    let client: FederationRelayClient | null = null;
    try {
      client = await this.connect();
      const message: FederationRevokeMessage = {
        type: "federation.revoke",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        revocation: revocationRecordToSigned(record),
        signature: record.signature.value,
      };
      client.send(message as unknown as Record<string, unknown>);
      const ack = await client.waitFor(
        (reply) => reply.type === "federation.revoke_ack" || reply.type === "relay.error",
        5_000,
        "federation.revoke_ack",
      );
      if (ack.type === "relay.error") {
        const error = relayErrorToFederationError(ack as RelayErrorMessage);
        if (error.code === "federation_revoked") return { broadcast: "sent" };
        const refused = error.code === "federation_operator_signature_required"
          || error.code === "federation_operator_signature_invalid"
          || error.code === "federation_operator_scope_invalid"
          || error.code === "federation_operator_not_authorized"
          || error.code === "federation_operator_nonce_replayed"
          || error.code === "federation_revocation_stale"
          || error.code === "federation_workspace_mismatch";
        this.log({ event: "federation.revoke.broadcast.refused", code: error.code });
        return refused
          ? { broadcast: "refused", refusal_code: error.code }
          : { broadcast: "deferred", refusal_code: error.code };
      }
      return { broadcast: "sent" };
    } catch (error) {
      this.log({
        event: "federation.revoke.broadcast.deferred",
        code: error instanceof FederationError ? error.code : "federation_unknown_error",
        at: isoNow(now),
      });
      return { broadcast: "deferred" };
    } finally {
      if (client && !wasConnected) {
        await client.close().catch(() => undefined);
        this.client = null;
      }
    }
  }

  async unpair(options: { nodeId: string; reason?: string }): Promise<UnpairResult> {
    const now = (this.options.now ?? Date.now)();
    const state = this.store.require();
    if (!isNodeId(options.nodeId)) throw new FederationError("federation_not_paired", "unpair needs a usb-mesh-node id");
    const peer = findPeer(state, options.nodeId);
    if (!peer) throw new FederationError("federation_not_paired", `${options.nodeId} is not a paired peer`);
    const message = createUnpairMessage({
      identity: this.identity,
      targetNodeId: options.nodeId,
      workspaceId: peer.workspace_id,
      reason: options.reason ?? "operator unpair",
      now,
    });
    this.store.update((current) => {
      removePeer(current, options.nodeId);
      for (const token of current.pairing_tokens) {
        if (token.status === "PENDING"
          && (token.requester_node_id === options.nodeId || token.target_node_id === options.nodeId)) {
          token.status = "DENIED";
        }
      }
      current.state = deriveNodeState(current, this.client?.isOpen === true);
    });
    let broadcast: "sent" | "deferred" | "unavailable" = "unavailable";
    const latest = this.store.require();
    if (latest.relay_url && latest.relay_fingerprint) {
      const wasConnected = this.connected;
      let client: FederationRelayClient | null = null;
      try {
        client = await this.connect();
        client.send(message as unknown as Record<string, unknown>);
        const ack = await client.waitFor(
          (reply) => reply.type === "federation.unpair_ack" || reply.type === "relay.error",
          5_000,
          "federation.unpair_ack",
        );
        broadcast = ack.type === "federation.unpair_ack" ? "sent" : "deferred";
      } catch {
        broadcast = "deferred";
      } finally {
        if (client && !wasConnected) {
          await client.close().catch(() => undefined);
          this.client = null;
        }
      }
    }
    return { target_node_id: options.nodeId, removed: true, broadcast };
  }

  async health(): Promise<RelayHealthResponse> {
    const client = await this.connect();
    try {
      client.send({
        type: "relay.health",
        protocol_version: FEDERATION_RELAY_PROTOCOL_VERSION,
        request_id: crypto.randomBytes(8).toString("base64url"),
      });
      const reply = await client.waitFor(
        (message) => message.type === "relay.health" || message.type === "relay.error",
        5_000,
        "relay.health",
      );
      if (reply.type === "relay.error") throw relayErrorToFederationError(reply as RelayErrorMessage);
      return reply as RelayHealthResponse;
    } finally {
      await client.close().catch(() => undefined);
      this.client = null;
    }
  }
}

/* ------------------------------------------------------------------ */
/* Daemon runtime                                                      */
/* ------------------------------------------------------------------ */

export function readFederationRuntime(stateRoot: string): FederationRuntimeSnapshot | null {
  const file = runtimePath(stateRoot);
  if (!fs.existsSync(file)) return null;
  const parsed = readJsonFile<FederationRuntimeSnapshot>(file);
  if (!parsed) return null;
  const alive = isProcessAlive(parsed.pid);
  return alive ? parsed : { ...parsed, connected: false, last_error: parsed.last_error ?? "daemon_not_running" };
}

export function writeFederationRuntime(stateRoot: string, runtime: FederationRuntimeSnapshot): void {
  ensureFederationDir(stateRoot);
  atomicWriteFile0600(runtimePath(stateRoot), `${JSON.stringify(runtime, null, 2)}\n`);
}

export interface FederationDaemonOptions extends FederationNodeOptions {
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  maxRuntimeMs?: number;
  signal?: AbortSignal;
  onRuntime?: (runtime: FederationRuntimeSnapshot) => void;
  /** Test/CLI hook, called after each successful handshake. */
  onConnected?: (node: FederationNode) => void;
  /**
   * Phase 7.2 replication runtime. When omitted it is enabled automatically iff
   * a local workspace store exists at `<state>/<workspace_id>` (so local-only
   * mode and 7.1 relay-link-only daemons create no replica store).
   */
  replication?: {
    sourceStateDir?: string | null;
    replicaStateDir?: string | null;
    pollMs?: number;
  } | false;
  /**
   * Phase 7.3 coordination. When omitted it is enabled automatically iff a
   * valid operator-signed authority designation exists for the workspace.
   * A missing/invalid designation leaves coordination off; no grant exists.
   */
  coordination?: {
    timeoutMs?: number;
    authorizeLocalAgent?: (input: CoordinatorLocalPermissionInput) => CoordinatorLocalPermissionDecision;
  } | false;
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => {
      clearTimeout(timer);
      resolve();
    }, { once: true });
  });
}

/**
 * Long-lived node daemon: connect, re-handshake with exponential backoff on
 * drops, persist `runtime.json`, and never block local mesh operation (it only
 * owns its own socket). Relay restart and network partition are ordinary
 * reconnect paths.
 */
export async function runFederationDaemon(options: FederationDaemonOptions): Promise<FederationRuntimeSnapshot> {
  const node = FederationNode.open(options);
  let replication: FederationReplicationRuntime | null = null;
  if (options.replication !== false) {
    const federationState = node.store.require();
    const workspaceId = federationState.workspace_id;
    const defaultSource = workspaceId ? path.join(node.stateRoot, workspaceId, "store.json") : null;
    const wantsReplication = typeof options.replication === "object"
      || (defaultSource !== null && fs.existsSync(defaultSource));
    if (workspaceId && wantsReplication) {
      try {
        replication = new FederationReplicationRuntime({
          node,
          stateRoot: node.stateRoot,
          workspaceId,
          sourceStateDir: options.replication && typeof options.replication === "object"
            ? options.replication.sourceStateDir
            : null,
          replicaStateDir: options.replication && typeof options.replication === "object"
            ? options.replication.replicaStateDir
            : null,
          pollMs: options.replication && typeof options.replication === "object"
            ? options.replication.pollMs
            : undefined,
          now: options.now,
        });
      } catch (error) {
        options.log?.({
          event: "federation.replication.disabled",
          code: error instanceof FederationError ? error.code : "federation_unknown_error",
        });
        replication = null;
      }
    }
  }
  let coordination: FederationCoordinationRuntime | null = null;
  if (options.coordination !== false) {
    try {
      const federationState = node.store.require();
      const workspaceId = federationState.workspace_id;
      if (workspaceId) {
        const loaded = loadCoordinationDesignation(node, workspaceId, (options.now ?? Date.now)());
        if (loaded) {
          coordination = new FederationCoordinationRuntime({
            node,
            stateRoot: node.stateRoot,
            workspaceId,
            designation: loaded.designation,
            now: options.now,
            timeoutMs: options.coordination && typeof options.coordination === "object"
              ? options.coordination.timeoutMs
              : undefined,
            authorizeLocalAgent: options.coordination && typeof options.coordination === "object"
              ? options.coordination.authorizeLocalAgent
              : undefined,
            log: options.log,
          });
        }
      }
    } catch (error) {
      options.log?.({
        event: "federation.coordination.disabled",
        code: error instanceof FederationError ? error.code : "federation_unknown_error",
      });
      coordination = null;
    }
  }
  const startedAt = isoNow((options.now ?? Date.now)());
  let runtime: FederationRuntimeSnapshot = {
    schema: "usb-mesh-federation-runtime/v1",
    pid: process.pid,
    node_id: node.identity.node_id,
    relay_url: node.relayUrl,
    connected: false,
    started_at: startedAt,
    updated_at: startedAt,
    reconnect_attempts: 0,
    last_error: null,
    session_id: null,
    tls_version: "TLSv1.3",
  };
  const publish = (): void => {
    runtime.updated_at = isoNow((options.now ?? Date.now)());
    writeFederationRuntime(node.stateRoot, runtime);
    options.onRuntime?.(runtime);
  };
  publish();
  const deadline = options.maxRuntimeMs ? Date.now() + options.maxRuntimeMs : null;
  let attempt = 0;
  let stopped = false;
  const stop = (): void => {
    stopped = true;
  };
  options.signal?.addEventListener("abort", stop, { once: true });
  const base = Math.max(50, options.reconnectBaseMs ?? 250);
  const max = Math.max(base, options.reconnectMaxMs ?? 5_000);

  while (!stopped) {
    if (deadline !== null && Date.now() >= deadline) break;
    replication?.tick();
    coordination?.tick();
    let client: FederationRelayClient | null = null;
    try {
      client = await node.connect();
      attempt = 0;
      runtime = {
        ...runtime,
        connected: true,
        reconnect_attempts: 0,
        last_error: null,
        session_id: client.session?.session_id ?? null,
      };
      publish();
      options.onConnected?.(node);
      if (coordination) {
        void coordination.onConnected().catch(() => undefined);
      }
      await new Promise<void>((resolve) => {
        const done = (): void => resolve();
        replication?.tick();
        const poll = replication || coordination
          ? setInterval(() => {
            try {
              replication?.tick();
              coordination?.tick();
            } catch {
              // A tick failure never blocks the relay link or local work.
            }
          }, replication?.pollMs ?? 250)
          : null;
        poll?.unref?.();
        const finish = (): void => {
          if (poll) clearInterval(poll);
          resolve();
        };
        client!.once("close", finish);
        options.signal?.addEventListener("abort", finish, { once: true });
        if (deadline !== null) {
          const remaining = Math.max(0, deadline - Date.now());
          setTimeout(finish, remaining).unref?.();
        }
      });
      await client.close().catch(() => undefined);
      client = null;
      runtime = { ...runtime, connected: false, session_id: null };
      publish();
    } catch (error) {
      const code = error instanceof FederationError ? error.code : "federation_unknown_error";
      if (client) await client.close().catch(() => undefined);
      try {
        replication?.tick();
      } catch {
        // Local-first: a failed tick leaves events in the local store.
      }
      attempt += 1;
      runtime = {
        ...runtime,
        connected: false,
        reconnect_attempts: attempt,
        last_error: code,
        session_id: null,
      };
      publish();
    }
    if (stopped) break;
    if (deadline !== null && Date.now() >= deadline) break;
    const backoff = Math.min(max, base * 2 ** Math.max(0, attempt - 1));
    await delay(backoff, options.signal);
  }
  coordination?.close();
  replication?.close();
  await node.disconnect().catch(() => undefined);
  runtime = { ...runtime, connected: false, session_id: null, updated_at: isoNow((options.now ?? Date.now)()) };
  publish();
  return runtime;
}
