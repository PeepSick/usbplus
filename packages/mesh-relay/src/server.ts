/**
 * Self-hosted WSS relay for phase 7.1.
 *
 * What it does:
 *   - terminates TLS 1.3 (optionally mutual TLS with a client CA),
 *   - issues a fresh signed challenge, verifies `node.hello` (node key proof,
 *     nonce single use, timestamp window, node-id/key match, replay cache),
 *   - routes operator pairing frames between authenticated node sessions,
 *   - fans out node-signed revocation frames, records the revoked node and
 *     terminates its live connections immediately,
 *   - publishes a signed revocation-generation snapshot (freshness only),
 *   - answers `relay.health` / HTTP `GET /health`.
 *
 * Phase 7.2 adds a bounded durable store-and-forward queue for signed batches
 * between paired nodes, signed relay receipts (acceptance/storage only) and
 * forwarding of destination-signed receipts. DIRECT payloads stay ciphertext.
 *
 * What it never does:
 *   - authorize a node, mint membership, vouch for a peer or alter node-signed
 *     frames (there is no code path that creates `pair.approve`),
 *   - sign a destination/delivery receipt or read E2E DIRECT content,
 *   - log keys, pairing tokens, token hashes or event payloads.
 */
import crypto from "node:crypto";
import https from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Duplex } from "node:stream";
import type { AddressInfo } from "node:net";
import { URL } from "node:url";
import WebSocket, { WebSocketServer } from "ws";
import {
  CLOCK_SKEW_MS,
  DEFAULT_LIMITS,
  FEDERATION_PROTOCOL_VERSION,
  NODE_ID_RE,
  RELAY_PROTOCOL_VERSION,
  RELAY_BATCH_SCHEMA,
  RELAY_RECEIPT_SCHEMA,
  TOKEN_HASH_RE,
  WORKSPACE_RE,
  type RelayLimits,
  type RelayLogEntry,
  type RelayReceipt,
  type RelayRevocationSnapshot,
  relayChallengePayload,
  relayReadyPayload,
  relayReceiptPayload,
  relaySnapshotPayload,
  signPayload,
  verifyPayload,
} from "./protocol.js";
import { loadOrCreateRelayIdentity, nodeIdFromPublicKeyB64, relayPublicKeyFromB64, type RelayIdentity } from "./identity.js";
import { verifyOperatorScopeSignature, verifyPairingOperatorSignature } from "./operator.js";
import { RelayStateStore, type RelayNodeKeyRecord, type RelayQueuedBatch } from "./state.js";
import { revocationDigest } from "./protocol.js";
import {
  relayKeyRotationAcceptedKeys,
  relayKeyRotationRecordHash,
  verifyRelayKeyRotationChain,
  type RelayNodeKeyRotation,
} from "./rotation.js";

export interface MeshRelayOptions {
  port?: number;
  host?: string;
  tlsCert: string | Buffer;
  tlsKey: string | Buffer;
  tlsClientCa?: string | Buffer | null;
  stateDir: string;
  pairingTtlMs?: number;
  maxFrameBytes?: number;
  maxConnections?: number;
  maxMessagesPerMinute?: number;
  idleTimeoutMs?: number;
  queueLimit?: number;
  handshakeTimeoutMs?: number;
  /** Phase 7.2 store-and-forward bounds. */
  maxQueueBatches?: number;
  maxQueueBatchesPerOrigin?: number;
  maxQueueBytes?: number;
  batchTtlMs?: number;
  log?: (entry: RelayLogEntry) => void;
  now?: () => number;
}

export interface RelayHealth {
  /** Liveness/readiness only: no ids, counts, keys or dependency versions. */
  ok: boolean;
  status: "ok" | "degraded";
  protocol_version: string;
}

interface Conn {
  id: string;
  ws: WebSocket;
  remote: string;
  tlsVersion: string | null;
  challengeNonce: string | null;
  challengeIssuedAt: number;
  sessionId: string;
  nodeId: string | null;
  workspaceId: string | null;
  authenticatedAt: number | null;
  lastSeenAt: number;
  rateWindowStart: number;
  rateCount: number;
  queueDepth: number;
  handshakeTimer: NodeJS.Timeout | null;
  closed: boolean;
}

interface PendingPairRequest {
  requester_node_id: string;
  target_node_id: string;
  request_nonce: string;
  workspace_id: string;
  token_hash: string;
  expires_at: number;
  created_at: number;
  requester_operator_id: string;
  requester_operator_public_key: string;
}

const MAX_PENDING_PAIR_REQUESTS = 512;
const HELLO_REPLAY_TTL_MS = 10 * 60_000;
const HELLO_REPLAY_MAX = 4096;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(record: Record<string, unknown>, field: string): string | null {
  const value = record[field];
  return typeof value === "string" && value.length > 0 ? value : null;
}

function isNonce(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(value);
}

function isoNow(now: number): string {
  return new Date(now).toISOString();
}

export class MeshRelay {
  readonly relay_id: string;
  readonly fingerprint: string;
  readonly public_key: string;
  readonly host: string;
  port: number;
  readonly limits: RelayLimits;
  private readonly identity: RelayIdentity;
  private readonly server: https.Server;
  private readonly wss: WebSocketServer;
  private readonly state: RelayStateStore;
  private readonly connections = new Map<string, Conn>();
  private readonly registry = new Map<string, Set<Conn>>();
  private readonly pendingPairRequests = new Map<string, PendingPairRequest>();
  private readonly seenHelloNonces = new Map<string, number>();
  private readonly seenOperatorNonces = new Map<string, number>();
  private readonly log: (entry: RelayLogEntry) => void;
  private readonly clock: () => number;
  private readonly idleTimer: NodeJS.Timeout;
  private closing = false;

  private constructor(options: MeshRelayOptions, identity: RelayIdentity, server: https.Server, wss: WebSocketServer) {
    this.identity = identity;
    this.relay_id = identity.relay_id;
    this.fingerprint = identity.fingerprint;
    this.public_key = identity.public_key;
    this.server = server;
    this.wss = wss;
    this.state = new RelayStateStore(options.stateDir, identity.relay_id);
    this.limits = {
      ...DEFAULT_LIMITS,
      pairingTtlMs: Math.min(Math.max(options.pairingTtlMs ?? DEFAULT_LIMITS.pairingTtlMs, 1_000), 10 * 60_000),
      maxFrameBytes: Math.max(512, options.maxFrameBytes ?? DEFAULT_LIMITS.maxFrameBytes),
      maxConnections: Math.max(1, options.maxConnections ?? DEFAULT_LIMITS.maxConnections),
      maxMessagesPerMinute: Math.max(1, options.maxMessagesPerMinute ?? DEFAULT_LIMITS.maxMessagesPerMinute),
      idleTimeoutMs: Math.max(100, options.idleTimeoutMs ?? DEFAULT_LIMITS.idleTimeoutMs),
      queueLimit: Math.max(1, options.queueLimit ?? DEFAULT_LIMITS.queueLimit),
      handshakeTimeoutMs: Math.max(1_000, options.handshakeTimeoutMs ?? DEFAULT_LIMITS.handshakeTimeoutMs),
      maxQueueBatches: Math.max(1, options.maxQueueBatches ?? DEFAULT_LIMITS.maxQueueBatches),
      maxQueueBatchesPerOrigin: Math.max(1, options.maxQueueBatchesPerOrigin ?? DEFAULT_LIMITS.maxQueueBatchesPerOrigin),
      maxQueueBytes: Math.max(1024, options.maxQueueBytes ?? DEFAULT_LIMITS.maxQueueBytes),
      batchTtlMs: Math.max(1_000, options.batchTtlMs ?? DEFAULT_LIMITS.batchTtlMs),
    };
    this.log = options.log ?? ((entry) => {
      process.stdout.write(`${JSON.stringify(entry)}\n`);
    });
    this.clock = options.now ?? Date.now;
    this.host = options.host ?? "127.0.0.1";
    this.port = 0;
    this.idleTimer = setInterval(() => this.sweepIdle(), 1_000);
    this.idleTimer.unref?.();
  }

  static async start(options: MeshRelayOptions): Promise<MeshRelay> {
    const stateDir = options.stateDir;
    const { identity } = loadOrCreateRelayIdentity(stateDir);
    const tlsOptions: https.ServerOptions = {
      key: options.tlsKey,
      cert: options.tlsCert,
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
    };
    if (options.tlsClientCa) {
      tlsOptions.ca = options.tlsClientCa;
      tlsOptions.requestCert = true;
      tlsOptions.rejectUnauthorized = true;
    }
    const server = https.createServer(tlsOptions, (request, response) => {
      handleHttp(request, response, () => relay.health());
    });
    const maxPayload = Math.max(512, options.maxFrameBytes ?? DEFAULT_LIMITS.maxFrameBytes);
    const wss = new WebSocketServer({ noServer: true, clientTracking: false, maxPayload, perMessageDeflate: false });
    const relay = new MeshRelay(options, identity, server, wss);

    server.on("upgrade", (request: IncomingMessage, socket: Duplex, head: Buffer) => {
      relay.handleUpgrade(request, socket, head);
    });
    wss.on("connection", (ws: WebSocket, request: IncomingMessage) => {
      relay.handleConnection(ws, request);
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(options.port ?? 8787, options.host ?? "127.0.0.1", () => {
        server.off("error", reject);
        resolve();
      });
    });
    relay.port = (server.address() as AddressInfo | null)?.port ?? relay.port;
    relay.log({
      ts: isoNow(Date.now()),
      event: "relay.listening",
      relay_id: relay.relay_id,
      port: relay.port,
      tls: "TLSv1.3",
      store_and_forward: "on",
    });
    return relay;
  }

  get url(): string {
    return `wss://${this.host}:${this.port}`;
  }

  health(): RelayHealth {
    return {
      ok: !this.closing,
      status: this.closing ? "degraded" : "ok",
      protocol_version: RELAY_PROTOCOL_VERSION,
    };
  }

  /* ---------------------------------------------------------------- */
  /* Connection lifecycle                                             */
  /* ---------------------------------------------------------------- */

  private handleUpgrade(request: IncomingMessage, socket: Duplex, head: Buffer): void {
    if (this.closing) {
      rejectUpgrade(socket, 503, "relay is shutting down");
      return;
    }
    if (this.connections.size >= this.limits.maxConnections) {
      this.log({ ts: isoNow(this.clock()), event: "relay.connection.rejected", code: "relay_connection_limit" });
      rejectUpgrade(socket, 503, "connection limit reached");
      return;
    }
    try {
      const parsed = new URL(request.url ?? "/", `https://${request.headers.host ?? "localhost"}`);
      if (parsed.pathname !== "/" && parsed.pathname !== "") {
        rejectUpgrade(socket, 404, "not found");
        return;
      }
    } catch {
      rejectUpgrade(socket, 400, "bad request");
      return;
    }
    this.wss.handleUpgrade(request, socket as unknown, head, (ws: WebSocket) => {
      this.wss.emit("connection", ws, request);
    });
  }

  private handleConnection(ws: WebSocket, request: IncomingMessage): void {
    const now = this.clock();
    const socket = request.socket as unknown as { getProtocol?: () => string; remoteAddress?: string };
    const conn: Conn = {
      id: crypto.randomBytes(8).toString("hex"),
      ws,
      remote: socket.remoteAddress ?? "unknown",
      tlsVersion: typeof socket.getProtocol === "function" ? socket.getProtocol() : null,
      challengeNonce: crypto.randomBytes(32).toString("base64url"),
      challengeIssuedAt: now,
      sessionId: `ses_${crypto.randomBytes(12).toString("base64url")}`,
      nodeId: null,
      workspaceId: null,
      authenticatedAt: null,
      lastSeenAt: now,
      rateWindowStart: now,
      rateCount: 0,
      queueDepth: 0,
      handshakeTimer: null,
      closed: false,
    };
    this.connections.set(conn.id, conn);
    this.log({ ts: isoNow(now), event: "relay.connection.opened", conn: conn.id, remote: conn.remote, tls: conn.tlsVersion });
    conn.handshakeTimer = setTimeout(() => {
      if (!conn.nodeId) this.closeWithError(conn, "relay.unauthenticated", "handshake timeout", 1008);
    }, this.limits.handshakeTimeoutMs);
    conn.handshakeTimer.unref?.();
    const challengeIssuedAt = isoNow(now);
    this.send(conn, {
      type: "relay.challenge",
      protocol_version: RELAY_PROTOCOL_VERSION,
      relay_id: this.relay_id,
      relay_public_key: this.public_key,
      nonce: conn.challengeNonce,
      issued_at: challengeIssuedAt,
      signature: signPayload(relayChallengePayload({
        relay_id: this.relay_id,
        relay_public_key: this.public_key,
        nonce: conn.challengeNonce!,
        issued_at: challengeIssuedAt,
      }), this.identity.privateKey),
    });

    ws.on("message", (data: Buffer | string) => this.handleData(conn, data));
    ws.on("close", (code: number, reason: Buffer) => this.handleClose(conn, code, reason?.toString?.() ?? ""));
    ws.on("error", (error: Error) => {
      this.log({ ts: isoNow(this.clock()), event: "relay.connection.error", conn: conn.id, detail: error.message });
    });
  }

  private handleClose(conn: Conn, code: number, reason: string): void {
    if (conn.closed) return;
    conn.closed = true;
    if (conn.handshakeTimer) clearTimeout(conn.handshakeTimer);
    this.connections.delete(conn.id);
    if (conn.nodeId) {
      const set = this.registry.get(conn.nodeId);
      set?.delete(conn);
      if (set && set.size === 0) this.registry.delete(conn.nodeId);
    }
    this.log({ ts: isoNow(this.clock()), event: "relay.connection.closed", conn: conn.id, code, reason, node_id: conn.nodeId });
  }

  private sweepIdle(): void {
    const now = this.clock();
    for (const conn of [...this.connections.values()]) {
      if (now - conn.lastSeenAt > this.limits.idleTimeoutMs) {
        this.closeWithError(conn, "relay.idle_timeout", "idle timeout", 1001);
      }
    }
    for (const [key, seenAt] of this.seenHelloNonces) {
      if (now - seenAt > HELLO_REPLAY_TTL_MS) this.seenHelloNonces.delete(key);
    }
    for (const [key, seenAt] of this.seenOperatorNonces) {
      if (now - seenAt > HELLO_REPLAY_TTL_MS) this.seenOperatorNonces.delete(key);
    }
    for (const [hash, pending] of this.pendingPairRequests) {
      if (pending.expires_at <= now) this.pendingPairRequests.delete(hash);
    }
    // Bounded store-and-forward: drop expired batches (the gap becomes visible
    // on the receiver as federation_sequence_gap).
    const queue = this.state.queue;
    const live = queue.filter((entry) => Date.parse(entry.expires_at) > now
      && !this.state.isRevoked(entry.recipient_node_id)
      && !this.state.isRevoked(entry.origin_node_id));
    if (live.length !== queue.length) {
      const dropped = queue.length - live.length;
      this.state.saveQueue(live);
      this.log({ ts: isoNow(now), event: "relay.queue.expired", dropped, remaining: live.length });
    }
  }

  /* ---------------------------------------------------------------- */
  /* Inbound message handling                                         */
  /* ---------------------------------------------------------------- */

  private handleData(conn: Conn, data: Buffer | string): void {
    const now = this.clock();
    const text = typeof data === "string" ? data : data.toString("utf8");
    if (Buffer.byteLength(text, "utf8") > this.limits.maxFrameBytes) {
      this.closeWithError(conn, "relay.frame_too_large", `frame exceeds ${this.limits.maxFrameBytes} bytes`, 1009);
      return;
    }
    conn.lastSeenAt = now;
    // Token bucket per connection, fixed one-minute window.
    if (now - conn.rateWindowStart >= 60_000) {
      conn.rateWindowStart = now;
      conn.rateCount = 0;
    }
    conn.rateCount += 1;
    if (conn.rateCount > this.limits.maxMessagesPerMinute) {
      this.closeWithError(conn, "relay.rate_limited", "per-connection message rate exceeded", 1008);
      return;
    }
    let message: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(text);
      if (!isRecord(parsed)) throw new Error("not an object");
      message = parsed;
    } catch {
      this.sendError(conn, "relay.invalid_message", "frame is not a JSON object");
      return;
    }
    const type = asString(message, "type");
    if (!type) {
      this.sendError(conn, "relay.invalid_message", "type is required");
      return;
    }
    if (!conn.nodeId) {
      this.handlePreAuth(conn, type, message);
      return;
    }
    this.handleAuthenticated(conn, type, message);
  }

  private handlePreAuth(conn: Conn, type: string, message: Record<string, unknown>): void {
    if (type === "node.hello") {
      this.handleHello(conn, message);
      return;
    }
    if (type === "relay.health") {
      const health = this.health();
      this.send(conn, {
        type: "relay.health",
        protocol_version: RELAY_PROTOCOL_VERSION,
        ok: health.ok,
        status: health.status,
      });
      return;
    }
    if (type === "ping") {
      this.send(conn, { type: "pong", protocol_version: RELAY_PROTOCOL_VERSION, issued_at: isoNow(this.clock()) });
      return;
    }
    this.closeWithError(conn, "relay.unauthenticated", `${type} requires an authenticated node`, 1008);
  }

  private handleHello(conn: Conn, message: Record<string, unknown>): void {
    const now = this.clock();
    if (message.protocol_version !== RELAY_PROTOCOL_VERSION) {
      this.closeWithError(conn, "relay.version_unsupported", "relay protocol version unsupported", 1008);
      return;
    }
    const nodeId = asString(message, "node_id");
    const publicKey = asString(message, "public_key");
    const nonce = message.nonce;
    const relayNonce = asString(message, "relay_nonce");
    const issuedAt = asString(message, "issued_at");
    const signature = asString(message, "signature");
    const workspaceId = message.workspace_id === null ? null : asString(message, "workspace_id");
    const capabilities = message.capabilities;
    if (!nodeId || !publicKey || !relayNonce || !issuedAt || !signature || !isNonce(nonce)) {
      this.closeWithError(conn, "relay.invalid_message", "node.hello fields are missing or malformed", 1008);
      return;
    }
    if (!Array.isArray(capabilities) || capabilities.some((item) => typeof item !== "string")) {
      this.closeWithError(conn, "relay.invalid_message", "node.hello.capabilities is invalid", 1008);
      return;
    }
    if (workspaceId !== null && !WORKSPACE_RE.test(workspaceId)) {
      this.closeWithError(conn, "relay.invalid_message", "node.hello.workspace_id is invalid", 1008);
      return;
    }
    if (!conn.challengeNonce || relayNonce !== conn.challengeNonce) {
      this.closeWithError(conn, "relay.challenge_mismatch", "node.hello does not answer this connection's challenge", 1008);
      return;
    }
    if (now - conn.challengeIssuedAt > this.limits.handshakeTimeoutMs + CLOCK_SKEW_MS) {
      this.closeWithError(conn, "relay.challenge_replayed", "challenge is older than the handshake window", 1008);
      return;
    }
    const issued = Date.parse(issuedAt);
    if (!Number.isFinite(issued) || Math.abs(now - issued) > CLOCK_SKEW_MS) {
      this.closeWithError(conn, "relay.timestamp_skew", "node.hello issued_at is outside the clock window", 1008);
      return;
    }
    if (!NODE_ID_RE.test(nodeId)) {
      this.closeWithError(conn, "relay.node_id_mismatch", "node_id is not usb-mesh-node:<base32>", 1008);
      return;
    }
    const rawPublic = Buffer.from(publicKey, "base64url");
    if (rawPublic.length !== 32) {
      this.closeWithError(conn, "relay.invalid_message", "node public key is invalid", 1008);
      return;
    }
    const hasRotationFields = message.rotation_chain !== undefined
      || message.genesis_public_key !== undefined || message.key_generation !== undefined;
    let keyInfo: {
      genesis_public_key: string;
      key_generation: number;
      key_id: string;
      public_key: string;
      rotation_chain: RelayNodeKeyRotation[];
      chain_head_hash: string | null;
    };
    if (hasRotationFields) {
      const genesis = asString(message, "genesis_public_key");
      const generation = message.key_generation;
      const rotationChain = message.rotation_chain;
      if (!genesis || !Number.isSafeInteger(generation) || (generation as number) < 0
        || !Array.isArray(rotationChain) || rotationChain.length !== generation) {
        this.closeWithError(conn, "relay.key_rotation_invalid", "node.hello rotation fields are missing or inconsistent", 1008);
        return;
      }
      if (!workspaceId) {
        this.closeWithError(conn, "relay.key_rotation_invalid", "a rotated node.hello requires a workspace", 1008);
        return;
      }
      const verified = verifyRelayKeyRotationChain(rotationChain, {
        genesisPublicKey: genesis,
        expectedNodeId: nodeId,
        expectedWorkspaceId: workspaceId,
        isOperatorAuthorized: this.state.hasAnyOperatorKey(workspaceId)
          ? (operatorPublicKey) => this.state.isOperatorAuthorized(workspaceId, operatorPublicKey)
          : undefined,
      });
      if (!verified.ok) {
        this.closeWithError(conn, verified.code ?? "relay.key_rotation_invalid", verified.detail, 1008);
        return;
      }
      if (verified.current_public_key !== publicKey || verified.current_key_id === null) {
        this.closeWithError(conn, "relay.key_rotation_invalid", "node.hello public key is not the verified chain head", 1008);
        return;
      }
      keyInfo = {
        genesis_public_key: genesis,
        key_generation: generation as number,
        key_id: verified.current_key_id,
        public_key: publicKey,
        rotation_chain: verified.rotation_chain,
        chain_head_hash: verified.chain_head_hash,
      };
    } else {
      const derivedNodeId = `usb-mesh-node:${this.base32OfSha256(rawPublic)}`;
      if (derivedNodeId !== nodeId) {
        this.closeWithError(conn, "relay.node_id_mismatch", "node_id does not derive from the presented key", 1008);
        return;
      }
      keyInfo = {
        genesis_public_key: publicKey,
        key_generation: 0,
        key_id: `ed25519:${this.base32OfSha256(rawPublic)}`,
        public_key: publicKey,
        rotation_chain: [],
        chain_head_hash: null,
      };
    }
    const payload = {
      type: "node.hello",
      protocol_version: RELAY_PROTOCOL_VERSION,
      node_id: nodeId,
      public_key: publicKey,
      workspace_id: workspaceId,
      nonce,
      relay_nonce: relayNonce,
      issued_at: issuedAt,
      capabilities,
      ...(hasRotationFields ? {
        genesis_public_key: keyInfo.genesis_public_key,
        key_generation: keyInfo.key_generation,
        rotation_chain: keyInfo.rotation_chain,
      } : {}),
    };
    if (!verifyPayload(payload, signature, relayPublicKeyFromB64(publicKey))) {
      this.closeWithError(conn, "relay.signature_invalid", "node.hello signature is invalid", 1008);
      return;
    }
    let keyUpdated = false;
    if (workspaceId) {
      const stored = this.state.getNodeKey(workspaceId, nodeId);
      if (stored) {
        if (keyInfo.key_generation < stored.generation) {
          this.closeWithError(conn, "relay.key_rotation_stale", "node.hello key generation is below the relay high-water mark", 1008);
          return;
        }
        if (keyInfo.genesis_public_key !== stored.genesis_public_key) {
          this.closeWithError(conn, "relay.key_rotation_fork", "node.hello genesis key changed", 1008);
          return;
        }
        if (keyInfo.key_generation === stored.generation) {
          if (keyInfo.public_key !== stored.public_key || keyInfo.chain_head_hash !== stored.chain_head_hash) {
            this.closeWithError(conn, "relay.key_rotation_fork", "node.hello forks the stored key chain at this generation", 1008);
            return;
          }
        } else {
          if (stored.generation > 0) {
            const prefixHead = keyInfo.rotation_chain[stored.generation - 1];
            if (!prefixHead || relayKeyRotationRecordHash(prefixHead) !== stored.chain_head_hash) {
              this.closeWithError(conn, "relay.key_rotation_fork", "node.hello does not extend the stored key chain", 1008);
              return;
            }
          } else if (keyInfo.genesis_public_key !== stored.public_key) {
            this.closeWithError(conn, "relay.key_rotation_fork", "node.hello does not extend the stored unrotated key", 1008);
            return;
          }
        }
      }
      const generationChanged = !stored || stored.generation !== keyInfo.key_generation
        || stored.chain_head_hash !== keyInfo.chain_head_hash
        || stored.public_key !== keyInfo.public_key;
      if (generationChanged) {
        const record: RelayNodeKeyRecord = {
          workspace_id: workspaceId,
          node_id: nodeId,
          genesis_public_key: keyInfo.genesis_public_key,
          generation: keyInfo.key_generation,
          key_id: keyInfo.key_id,
          public_key: keyInfo.public_key,
          chain_head_hash: keyInfo.chain_head_hash,
          rotation_chain: keyInfo.rotation_chain,
          updated_at: new Date(now).toISOString(),
        };
        this.state.recordNodeKey(record);
        keyUpdated = true;
      }
    }
    const replayKey = `${nodeId}|${nonce}`;
    if (this.seenHelloNonces.has(replayKey)) {
      this.closeWithError(conn, "relay.challenge_replayed", "node.hello nonce was already used", 1008);
      return;
    }
    if (this.seenHelloNonces.size >= HELLO_REPLAY_MAX) {
      const oldest = this.seenHelloNonces.keys().next().value;
      if (oldest !== undefined) this.seenHelloNonces.delete(oldest);
    }
    this.seenHelloNonces.set(replayKey, now);
    conn.challengeNonce = null;
    if (this.state.isRevoked(nodeId)) {
      this.log({ ts: isoNow(now), event: "relay.node.refused", node_id: nodeId, code: "relay_revoked" });
      this.closeWithError(conn, "relay.revoked", "this node is revoked", 1008);
      return;
    }
    conn.nodeId = nodeId;
    conn.workspaceId = workspaceId;
    conn.authenticatedAt = now;
    if (conn.handshakeTimer) {
      clearTimeout(conn.handshakeTimer);
      conn.handshakeTimer = null;
    }
    let set = this.registry.get(nodeId);
    if (!set) {
      set = new Set();
      this.registry.set(nodeId, set);
    }
    set.add(conn);
    const revocation = this.snapshot();
    const readyIssuedAt = isoNow(now);
    this.send(conn, {
      type: "relay.ready",
      protocol_version: RELAY_PROTOCOL_VERSION,
      relay_id: this.relay_id,
      session_id: conn.sessionId,
      issued_at: readyIssuedAt,
      revocation,
      signature: signPayload(relayReadyPayload({
        relay_id: this.relay_id,
        session_id: conn.sessionId,
        issued_at: readyIssuedAt,
        revocation,
      }), this.identity.privateKey),
    });
    this.log({
      ts: isoNow(now),
      event: "relay.node.authenticated",
      node_id: nodeId,
      workspace_id: workspaceId,
      session: conn.sessionId,
      tls: conn.tlsVersion,
    });
    this.sendPeerRotations(conn);
    if (keyUpdated && workspaceId) this.broadcastNodeRotation(workspaceId, nodeId);
    this.flushQueue(conn);
  }

  /** Transport the latest signed key chains for paired peers before queued batches. */
  private sendPeerRotations(conn: Conn): void {
    if (!conn.nodeId || !conn.workspaceId) return;
    for (const pairing of this.state.pairingsFor(conn.nodeId)) {
      if (pairing.workspace_id !== conn.workspaceId) continue;
      const peer = pairing.node_a === conn.nodeId ? pairing.node_b : pairing.node_a;
      const key = this.state.getNodeKey(conn.workspaceId, peer);
      if (key && key.rotation_chain.length > 0) this.sendKeyRotation(conn, key);
    }
  }

  private broadcastNodeRotation(workspaceId: string, nodeId: string): void {
    const key = this.state.getNodeKey(workspaceId, nodeId);
    if (!key || key.rotation_chain.length === 0) return;
    for (const [peerId, connections] of this.registry) {
      if (peerId === nodeId) continue;
      if (!this.state.isPaired(workspaceId, nodeId, peerId)) continue;
      for (const conn of connections) {
        if (conn.workspaceId !== workspaceId) continue;
        this.sendKeyRotation(conn, key);
      }
    }
  }

  private sendKeyRotation(conn: Conn, key: RelayNodeKeyRecord): void {
    this.send(conn, {
      type: "key.rotate",
      protocol_version: FEDERATION_PROTOCOL_VERSION,
      node_id: key.node_id,
      workspace_id: key.workspace_id,
      genesis_public_key: key.genesis_public_key,
      key_generation: key.generation,
      rotation_chain: key.rotation_chain,
    });
  }

  /** Deliver durable offline batches to a reconnected authenticated node. */
  private flushQueue(conn: Conn): void {
    if (!conn.nodeId || !conn.workspaceId) return;
    if (this.state.isRevoked(conn.nodeId)) return;
    const queue = this.state.queue;
    if (queue.length === 0) return;
    const remaining: RelayQueuedBatch[] = [];
    let delivered = 0;
    for (const entry of queue) {
      if (entry.recipient_node_id !== conn.nodeId || entry.workspace_id !== conn.workspaceId) {
        remaining.push(entry);
        continue;
      }
      const ok = this.send(conn, {
        type: "batch",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        batch: entry.batch,
      });
      if (ok) delivered += 1;
      else remaining.push(entry);
    }
    if (delivered > 0) {
      this.state.saveQueue(remaining);
      this.log({ ts: isoNow(this.clock()), event: "relay.queue.flushed", node_id: conn.nodeId, delivered, remaining: remaining.length });
    }
  }

  private base32OfSha256(raw: Buffer): string {
    const digest = crypto.createHash("sha256").update(raw).digest();
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = 0;
    let value = 0;
    let out = "";
    for (const byte of digest) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        out += alphabet[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
    return out;
  }

  private handleAuthenticated(conn: Conn, type: string, message: Record<string, unknown>): void {
    const now = this.clock();
    switch (type) {
      case "ping":
        this.send(conn, { type: "pong", protocol_version: RELAY_PROTOCOL_VERSION, issued_at: isoNow(now) });
        return;
      case "relay.health": {
        const health = this.health();
        this.send(conn, {
          type: "relay.health",
          protocol_version: RELAY_PROTOCOL_VERSION,
          ok: health.ok,
          status: health.status,
        });
        return;
      }
      case "pair.request":
        this.handlePairRequest(conn, message, now);
        return;
      case "pair.approve":
        this.handlePairApprove(conn, message, now);
        return;
      case "pair.deny":
        this.forwardToNode(conn, message, asString(message, "requester_node_id"));
        return;
      case "federation.revoke":
        this.handleRevoke(conn, message, now);
        return;
      case "federation.unpair":
        this.handleUnpair(conn, message, now);
        return;
      case "batch":
        this.handleBatch(conn, message, now);
        return;
      case "federation.receipt":
        this.handleReceiptFrame(conn, message, now);
        return;
      case "federation.resync":
        this.handleResync(conn, message, now);
        return;
      case "coordination.request":
        this.handleCoordinationRequest(conn, message, now);
        return;
      case "coordination.response":
        this.handleCoordinationResponse(conn, message, now);
        return;
      default:
        this.sendError(conn, "relay.invalid_message", `unexpected message type ${type}`);
    }
  }

  private verifyNodeFrame(
    payload: Record<string, unknown>,
    signature: unknown,
    publicKeyB64: unknown,
    nodeId: unknown,
  ): boolean {
    if (typeof signature !== "string" || typeof publicKeyB64 !== "string" || typeof nodeId !== "string") return false;
    try {
      if (nodeIdFromPublicKeyB64(publicKeyB64) !== nodeId) return false;
      return verifyPayload(payload, signature, relayPublicKeyFromB64(publicKeyB64));
    } catch {
      return false;
    }
  }

  private handlePairRequest(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "pair.request protocol version unsupported");
      return;
    }
    const workspaceId = asString(message, "workspace_id");
    const requester = asString(message, "requester_node_id");
    const target = asString(message, "target_node_id");
    const tokenHash = asString(message, "token_hash");
    const requestNonce = message.nonce;
    const expiresAt = asString(message, "expires_at");
    const issuedAt = asString(message, "issued_at");
    if (!workspaceId || !WORKSPACE_RE.test(workspaceId) || !requester || !target
      || !NODE_ID_RE.test(requester) || !NODE_ID_RE.test(target) || requester === target
      || !tokenHash || !TOKEN_HASH_RE.test(tokenHash) || !isNonce(requestNonce)
      || !expiresAt || !issuedAt || !asString(message, "requester_public_key") || !asString(message, "signature")) {
      this.sendError(conn, "relay.invalid_message", "pair.request fields are invalid");
      return;
    }
    if (requester !== conn.nodeId) {
      this.sendError(conn, "relay.not_addressed", "pair.request requester must be the authenticated node");
      return;
    }
    // Membership-affecting frame: the node signature must cover the operator
    // fields too, so the relay can pin the operator key from a signed record.
    const requesterPublicKey = asString(message, "requester_public_key")!;
    const signature = asString(message, "signature")!;
    const operatorId = asString(message, "operator_id");
    const operatorPublicKey = asString(message, "operator_public_key");
    const operatorSignature = asString(message, "operator_signature");
    if (!operatorId || !operatorPublicKey || !operatorSignature) {
      this.sendError(conn, "relay.operator_signature_required", "pair.request must carry an operator authorization");
      return;
    }
    const requesterHasRotation = message.requester_rotation_chain !== undefined
      || message.requester_genesis_public_key !== undefined
      || message.requester_key_generation !== undefined;
    const signedBody = {
      workspace_id: workspaceId,
      requester_node_id: requester,
      target_node_id: target,
      token_hash: tokenHash,
      nonce: requestNonce,
      issued_at: issuedAt,
      expires_at: expiresAt,
      requester_public_key: requesterPublicKey,
      ...(message.requester_e2e_public_key !== undefined || message.requester_e2e_key_id !== undefined ? {
        requester_e2e_public_key: message.requester_e2e_public_key,
        requester_e2e_key_id: message.requester_e2e_key_id,
      } : {}),
      operator_id: operatorId,
      operator_public_key: operatorPublicKey,
      operator_signature: operatorSignature,
      ...(requesterHasRotation ? {
        requester_genesis_public_key: message.requester_genesis_public_key,
        requester_key_generation: message.requester_key_generation,
        requester_rotation_chain: message.requester_rotation_chain,
      } : {}),
    };
    let requesterSignerVerified = false;
    if (requesterHasRotation) {
      const generation = message.requester_key_generation;
      const chain = message.requester_rotation_chain;
      if (typeof message.requester_genesis_public_key !== "string" || !Number.isSafeInteger(generation)
        || (generation as number) < 0 || !Array.isArray(chain) || chain.length !== generation) {
        this.sendError(conn, "relay.key_rotation_invalid", "pair.request rotation fields are missing or inconsistent");
        return;
      }
      const verified = verifyRelayKeyRotationChain(chain, {
        genesisPublicKey: message.requester_genesis_public_key,
        expectedNodeId: requester,
        expectedWorkspaceId: workspaceId,
        isOperatorAuthorized: (key) => key === operatorPublicKey,
      });
      if (!verified.ok || verified.current_public_key !== requesterPublicKey
        || verified.generation !== generation) {
        this.sendError(conn, verified.code ?? "relay.key_rotation_invalid", verified.detail);
        return;
      }
      requesterSignerVerified = verifyPayload(
        { type: "pair.request", protocol_version: FEDERATION_PROTOCOL_VERSION, ...signedBody },
        signature,
        relayPublicKeyFromB64(requesterPublicKey),
      );
    } else {
      requesterSignerVerified = this.verifyNodeFrame(
        { type: "pair.request", protocol_version: FEDERATION_PROTOCOL_VERSION, ...signedBody },
        signature,
        requesterPublicKey,
        requester,
      );
    }
    if (!requesterSignerVerified) {
      this.sendError(conn, "relay.signature_invalid", "pair.request node signature is invalid");
      return;
    }
    const operator = verifyPairingOperatorSignature({
      binding: {
        role: "request",
        workspace_id: workspaceId,
        requester_node_id: requester,
        target_node_id: target,
        token_hash: tokenHash,
        nonce: requestNonce as string,
        expires_at: expiresAt,
        operator_id: operatorId,
        operator_public_key: operatorPublicKey,
      },
      signature: operatorSignature,
    });
    if (!operator.ok) {
      this.sendError(conn, operator.code, operator.detail);
      return;
    }
    const expires = Date.parse(expiresAt);
    const issued = Date.parse(issuedAt);
    if (!Number.isFinite(expires) || !Number.isFinite(issued)) {
      this.sendError(conn, "relay.invalid_message", "pair.request timestamps are invalid");
      return;
    }
    if (expires <= now) {
      this.sendError(conn, "relay.pairing_expired", "pairing request already expired");
      return;
    }
    if (expires - now > this.limits.pairingTtlMs + CLOCK_SKEW_MS) {
      this.sendError(conn, "relay.invalid_message", "pairing request TTL exceeds the relay pairing TTL");
      return;
    }
    if (Math.abs(now - issued) > CLOCK_SKEW_MS) {
      this.sendError(conn, "relay.timestamp_skew", "pairing request is outside the clock window");
      return;
    }
    if (this.pendingPairRequests.size >= MAX_PENDING_PAIR_REQUESTS && !this.pendingPairRequests.has(tokenHash)) {
      this.sendError(conn, "relay.rate_limited", "too many pending pairing requests");
      return;
    }
    const pending: PendingPairRequest = {
      requester_node_id: requester,
      target_node_id: target,
      request_nonce: requestNonce,
      workspace_id: workspaceId,
      token_hash: tokenHash,
      expires_at: expires,
      created_at: now,
      requester_operator_id: operatorId,
      requester_operator_public_key: operatorPublicKey,
    };
    this.pendingPairRequests.set(tokenHash, pending);
    const targets = this.registry.get(target);
    if (!targets || targets.size === 0) {
      this.sendError(conn, "relay.peer_unavailable", "target node is not connected (7.1 has no store-and-forward)");
      return;
    }
    for (const targetConn of [...targets]) this.send(targetConn, message);
    this.send(conn, {
      type: "pair.forwarded",
      protocol_version: RELAY_PROTOCOL_VERSION,
      for_type: "pair.request",
      token_hash: tokenHash,
      request_nonce: requestNonce,
    });
    this.log({ ts: isoNow(now), event: "relay.pair.request.forwarded", requester, target });
  }

  private handlePairApprove(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "pair.approve protocol version unsupported");
      return;
    }
    const workspaceId = asString(message, "workspace_id");
    const requester = asString(message, "requester_node_id");
    const target = asString(message, "target_node_id");
    const tokenHash = asString(message, "token_hash");
    const requestNonce = asString(message, "request_nonce");
    if (!workspaceId || !requester || !target || !tokenHash || !requestNonce
      || !NODE_ID_RE.test(requester) || !NODE_ID_RE.test(target) || !TOKEN_HASH_RE.test(tokenHash)
      || !asString(message, "signature")) {
      this.sendError(conn, "relay.invalid_message", "pair.approve fields are invalid");
      return;
    }
    if (target !== conn.nodeId) {
      this.sendError(conn, "relay.not_addressed", "pair.approve must be sent by the target node");
      return;
    }
    const approverPublicKey = asString(message, "approver_public_key")!;
    const approvalSignature = asString(message, "signature")!;
    const operatorId = asString(message, "operator_id");
    const operatorPublicKey = asString(message, "operator_public_key");
    const operatorSignature = asString(message, "operator_signature");
    if (!operatorId || !operatorPublicKey || !operatorSignature) {
      this.sendError(conn, "relay.operator_signature_required", "pair.approve must carry an operator authorization");
      return;
    }
    const approverHasRotation = message.approver_rotation_chain !== undefined
      || message.approver_genesis_public_key !== undefined
      || message.approver_key_generation !== undefined;
    const signedBody = {
      workspace_id: workspaceId,
      requester_node_id: requester,
      target_node_id: target,
      token_hash: tokenHash,
      request_nonce: requestNonce,
      nonce: message.nonce,
      issued_at: message.issued_at,
      expires_at: message.expires_at,
      approver_public_key: approverPublicKey,
      ...(message.approver_e2e_public_key !== undefined || message.approver_e2e_key_id !== undefined ? {
        approver_e2e_public_key: message.approver_e2e_public_key,
        approver_e2e_key_id: message.approver_e2e_key_id,
      } : {}),
      operator_id: operatorId,
      operator_public_key: operatorPublicKey,
      operator_signature: operatorSignature,
      ...(approverHasRotation ? {
        approver_genesis_public_key: message.approver_genesis_public_key,
        approver_key_generation: message.approver_key_generation,
        approver_rotation_chain: message.approver_rotation_chain,
      } : {}),
    };
    let approverSignerVerified = false;
    if (approverHasRotation) {
      const generation = message.approver_key_generation;
      const chain = message.approver_rotation_chain;
      if (typeof message.approver_genesis_public_key !== "string" || !Number.isSafeInteger(generation)
        || (generation as number) < 0 || !Array.isArray(chain) || chain.length !== generation) {
        this.sendError(conn, "relay.key_rotation_invalid", "pair.approve rotation fields are missing or inconsistent");
        return;
      }
      const verified = verifyRelayKeyRotationChain(chain, {
        genesisPublicKey: message.approver_genesis_public_key,
        expectedNodeId: target,
        expectedWorkspaceId: workspaceId,
        isOperatorAuthorized: (key) => key === operatorPublicKey,
      });
      if (!verified.ok || verified.current_public_key !== approverPublicKey
        || verified.generation !== generation) {
        this.sendError(conn, verified.code ?? "relay.key_rotation_invalid", verified.detail);
        return;
      }
      approverSignerVerified = verifyPayload(
        { type: "pair.approve", protocol_version: FEDERATION_PROTOCOL_VERSION, ...signedBody },
        approvalSignature,
        relayPublicKeyFromB64(approverPublicKey),
      );
    } else {
      approverSignerVerified = this.verifyNodeFrame(
        { type: "pair.approve", protocol_version: FEDERATION_PROTOCOL_VERSION, ...signedBody },
        approvalSignature,
        approverPublicKey,
        target,
      );
    }
    if (!approverSignerVerified) {
      this.sendError(conn, "relay.signature_invalid", "pair.approve node signature is invalid");
      return;
    }
    const operator = verifyPairingOperatorSignature({
      binding: {
        role: "approve",
        workspace_id: workspaceId,
        requester_node_id: requester,
        target_node_id: target,
        token_hash: tokenHash,
        nonce: message.nonce as string,
        expires_at: message.expires_at as string,
        request_nonce: requestNonce,
        operator_id: operatorId,
        operator_public_key: operatorPublicKey,
      },
      signature: operatorSignature,
    });
    if (!operator.ok) {
      this.sendError(conn, operator.code, operator.detail);
      return;
    }
    const pending = this.pendingPairRequests.get(tokenHash);
    if (!pending) {
      this.sendError(conn, "relay.pairing_expired", "no pending pairing request for this token");
      return;
    }
    if (pending.requester_node_id !== requester || pending.target_node_id !== target
      || pending.request_nonce !== requestNonce || pending.workspace_id !== workspaceId) {
      this.sendError(conn, "relay.not_addressed", "pair.approve does not match the pending request binding");
      return;
    }
    // Phase 7.2: a complete, matching operator-signed pairing also establishes
    // the routing pair the relay may store-and-forward batches between. The
    // relay learns membership only from this verified node+operator exchange.
    this.state.recordPairing(workspaceId, requester, target);
    // A complete, operator-signed pairing record pins both operator keys for the
    // workspace (first-use). Only these pinned keys may authorize a later
    // federation-wide revocation in this workspace.
    const requesterKey = this.state.recordOperatorKey(
      workspaceId,
      pending.requester_operator_id,
      pending.requester_operator_public_key,
    );
    const targetKey = this.state.recordOperatorKey(workspaceId, operatorId, operatorPublicKey);
    if (requesterKey.conflict || targetKey.conflict) {
      this.sendError(conn, "relay.operator_not_authorized", "workspace operator registry is full");
      return;
    }
    this.log({
      ts: isoNow(now),
      event: "relay.operator.registry",
      workspace_id: workspaceId,
      requester_operator_recorded: requesterKey.recorded,
      target_operator_recorded: targetKey.recorded,
    });
    const requesters = this.registry.get(requester);
    if (!requesters || requesters.size === 0) {
      this.sendError(conn, "relay.peer_unavailable", "requesting node is not connected; approval was not consumed");
      return;
    }
    for (const requesterConn of [...requesters]) this.send(requesterConn, message);
    this.pendingPairRequests.delete(tokenHash);
    this.send(conn, {
      type: "pair.forwarded",
      protocol_version: RELAY_PROTOCOL_VERSION,
      for_type: "pair.approve",
      token_hash: tokenHash,
      request_nonce: requestNonce,
    });
    this.log({ ts: isoNow(now), event: "relay.pair.approve.forwarded", requester, target });
  }

  private refuseMembershipAction(
    conn: Conn,
    code: string,
    detail: string,
    context: { workspaceId?: string | null; targetNodeId?: string | null },
  ): void {
    this.state.recordRefusal({
      at: isoNow(this.clock()),
      code,
      workspace_id: context.workspaceId ?? null,
      target_node_id: context.targetNodeId ?? null,
      by_node_id: conn.nodeId,
    });
    this.log({
      ts: isoNow(this.clock()),
      event: "relay.membership.refused",
      code,
      workspace_id: context.workspaceId ?? null,
      target_node_id: context.targetNodeId ?? null,
      by_node_id: conn.nodeId,
    });
    this.sendError(conn, code, detail);
  }

  private handleRevoke(conn: Conn, message: Record<string, unknown>, now: number): void {
    const revocation = message.revocation;
    if (!isRecord(revocation)) {
      this.sendError(conn, "relay.invalid_message", "federation.revoke.revocation is missing");
      return;
    }
    const revoked = asString(revocation, "revoked_node_id");
    const by = asString(revocation, "by_node_id");
    const workspaceId = asString(revocation, "workspace_id");
    const generation = revocation.generation;
    if (!revoked || !NODE_ID_RE.test(revoked) || !by || by !== conn.nodeId
      || !workspaceId || !WORKSPACE_RE.test(workspaceId)
      || !Number.isInteger(generation) || (generation as number) <= 0
      || !asString(message, "signature")) {
      this.sendError(conn, "relay.invalid_message", "federation.revoke fields are invalid or not signed by the sender");
      return;
    }
    if (revoked === by) {
      this.sendError(conn, "relay.invalid_message", "a node cannot revoke itself through the relay");
      return;
    }
    const byPublicKey = asString(revocation, "by_public_key");
    if (!byPublicKey) {
      this.sendError(conn, "relay.invalid_message", "federation.revoke has no signer key");
      return;
    }
    // Step 1: the authenticated node's own signature over the whole revocation
    // (including the operator fields). This proves *who sent it*, never authority.
    try {
      const stored = this.state.getNodeKey(workspaceId, by);
      let signerAccepted = false;
      if (stored) {
        const chain = verifyRelayKeyRotationChain(stored.rotation_chain, {
          genesisPublicKey: stored.genesis_public_key,
          expectedNodeId: by,
          expectedWorkspaceId: workspaceId,
        });
        if (!chain.ok) {
          this.sendError(conn, "relay.key_rotation_invalid", chain.detail);
          return;
        }
        signerAccepted = relayKeyRotationAcceptedKeys(chain, now).some((key) => key.public_key === byPublicKey);
      } else {
        signerAccepted = nodeIdFromPublicKeyB64(byPublicKey) === by;
      }
      if (!signerAccepted) {
        this.sendError(conn, "relay.not_addressed", "federation.revoke signer key is not the node's current or grace key");
        return;
      }
      const payload = {
        type: "federation.revoke",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        revocation,
      };
      if (!verifyPayload(payload, asString(message, "signature")!, relayPublicKeyFromB64(byPublicKey))) {
        this.sendError(conn, "relay.signature_invalid", "federation.revoke signature is invalid");
        return;
      }
    } catch {
      this.sendError(conn, "relay.invalid_message", "federation.revoke signer key is invalid");
      return;
    }
    // Step 2: operator authorization. A node key alone is never enough.
    const scope = revocation.operator_scope;
    const operatorSignature = revocation.operator_signature;
    if (!isRecord(scope) || !isRecord(operatorSignature)) {
      this.refuseMembershipAction(
        conn,
        "relay.operator_signature_required",
        "federation.revoke needs an operator-signed scope; a node key cannot revoke a peer",
        { workspaceId, targetNodeId: revoked },
      );
      return;
    }
    if (conn.workspaceId && conn.workspaceId !== workspaceId) {
      this.refuseMembershipAction(conn, "relay.workspace_mismatch", "revocation workspace does not match the connection", {
        workspaceId,
        targetNodeId: revoked,
      });
      return;
    }
    if ((scope as Record<string, unknown>).generation !== generation) {
      this.refuseMembershipAction(conn, "relay.operator_scope_invalid", "scope generation differs from the revocation generation", {
        workspaceId,
        targetNodeId: revoked,
      });
      return;
    }
    const nonce = (scope as Record<string, unknown>).nonce;
    if (typeof nonce === "string") {
      const nonceKey = `${workspaceId}|${nonce}`;
      if (this.seenOperatorNonces.has(nonceKey)) {
        this.refuseMembershipAction(conn, "relay.operator_nonce_replayed", "operator scope nonce was already used", {
          workspaceId,
          targetNodeId: revoked,
        });
        return;
      }
    }
    const operator = verifyOperatorScopeSignature({
      scope,
      signature: operatorSignature,
      expected: { workspaceId, targetNodeId: revoked, action: "revoke" },
      now,
      minGeneration: this.state.highWaterFor(workspaceId),
    });
    if (!operator.ok) {
      const detail = operator.code === "relay.revocation_stale"
        ? `generation ${generation} is not above the workspace high-water mark ${this.state.highWaterFor(workspaceId)}`
        : operator.detail;
      this.refuseMembershipAction(conn, operator.code, detail, { workspaceId, targetNodeId: revoked });
      return;
    }
    if (!this.state.isOperatorAuthorized(workspaceId, operator.operator_public_key)) {
      this.refuseMembershipAction(
        conn,
        "relay.operator_not_authorized",
        "operator key is not pinned for this workspace (learned from signed pairing records)",
        { workspaceId, targetNodeId: revoked },
      );
      return;
    }
    const applied = this.state.applyRevocation({ workspaceId, nodeId: revoked, generation: generation as number });
    if (!applied.ok) {
      const code = applied.code === "relay.revocation_stale" ? applied.code : "relay.operator_scope_invalid";
      this.refuseMembershipAction(conn, code, "revocation generation was rejected", {
        workspaceId,
        targetNodeId: revoked,
      });
      return;
    }
    if (typeof nonce === "string") {
      this.seenOperatorNonces.set(`${workspaceId}|${nonce}`, now);
      if (this.seenOperatorNonces.size > 4096) {
        const oldest = this.seenOperatorNonces.keys().next().value;
        if (oldest !== undefined) this.seenOperatorNonces.delete(oldest);
      }
    }
    // A revoked node receives no new content: drop its queued batches at once.
    const queueBefore = this.state.queue;
    const queueAfter = queueBefore.filter((entry) => entry.recipient_node_id !== revoked && entry.origin_node_id !== revoked);
    if (queueAfter.length !== queueBefore.length) this.state.saveQueue(queueAfter);
    const snapshot = this.snapshot();
    for (const conn2 of [...this.connections.values()]) {
      if (conn2.nodeId) this.send(conn2, message);
    }
    this.broadcastSnapshot(snapshot, conn.id);
    this.send(conn, {
      type: "federation.revoke_ack",
      protocol_version: RELAY_PROTOCOL_VERSION,
      revoked_node_id: revoked,
      generation: this.state.generation,
      revocation: snapshot,
    });
    this.log({
      ts: isoNow(now),
      event: "relay.revoked",
      revoked_node_id: revoked,
      by_node_id: by,
      changed: applied.changed,
      operator_id: operator.operator_id,
      generation: this.state.generation,
      digest: snapshot.digest,
    });
    const victims = this.registry.get(revoked);
    if (victims && victims.size > 0) {
      // Announce first, then terminate immediately; the revoked node learns it
      // is revoked, and every other peer sees the signed revocation.
      setTimeout(() => {
        for (const victim of [...victims]) {
          this.closeWithError(victim, "relay.revoked", "revoked by operator", 1008);
        }
      }, 25);
    }
  }

  private handleUnpair(conn: Conn, message: Record<string, unknown>, now: number): void {
    const by = asString(message, "by_node_id");
    const target = asString(message, "target_node_id");
    if (!by || by !== conn.nodeId || !target || !NODE_ID_RE.test(target)
      || !asString(message, "signature") || !asString(message, "workspace_id")) {
      this.sendError(conn, "relay.invalid_message", "federation.unpair fields are invalid");
      return;
    }
    this.forwardToNode(conn, message, target);
    this.send(conn, {
      type: "federation.unpair_ack",
      protocol_version: RELAY_PROTOCOL_VERSION,
      target_node_id: target,
    });
    this.log({ ts: isoNow(now), event: "relay.unpaired", by_node_id: by, target_node_id: target });
  }

  private forwardToNode(conn: Conn, message: Record<string, unknown>, targetNodeId: string | null): void {
    if (!targetNodeId) {
      this.sendError(conn, "relay.not_addressed", "target node is required");
      return;
    }
    const targets = this.registry.get(targetNodeId);
    if (!targets || targets.size === 0) {
      this.sendError(conn, "relay.peer_unavailable", "target node is not connected");
      return;
    }
    for (const target of [...targets]) this.send(target, message);
  }

  /* ---------------------------------------------------------------- */
  /* Phase 7.2 — store-and-forward batches and receipts                 */
  /* ---------------------------------------------------------------- */

  private liveConnectionsFor(nodeId: string, workspaceId: string): Conn[] {
    return [...(this.registry.get(nodeId) ?? [])].filter(
      (entry) => !entry.closed && entry.workspaceId === workspaceId && entry.ws.readyState === WebSocket.OPEN,
    );
  }

  /* ---------------------------------------------------------------- */
  /* Phase 7.3 - route signed coordination frames (never sign them)     */
  /* ---------------------------------------------------------------- */

  private handleCoordinationRequest(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "coordination protocol version unsupported");
      return;
    }
    const request = message.request;
    if (!isRecord(request) || request.schema !== "usb-mesh-coordination-request/v1") {
      this.sendError(conn, "relay.invalid_message", "coordination.request must carry a signed request");
      return;
    }
    const workspaceId = asString(request, "workspace_id");
    const authority = asString(request, "authority_node_id");
    const requester = asString(request, "requester_node_id");
    const requestId = asString(request, "request_id");
    if (!workspaceId || !WORKSPACE_RE.test(workspaceId) || !authority || !NODE_ID_RE.test(authority)
      || !requester || !NODE_ID_RE.test(requester) || !requestId
      || typeof request.request_seq !== "number" || !Number.isSafeInteger(request.request_seq)
      || !asString(request, "action") || !isRecord(request.payload) || !isRecord(request.signature)
      || typeof request.signature.value !== "string") {
      this.sendError(conn, "relay.invalid_message", "coordination.request fields are invalid");
      return;
    }
    if (requester !== conn.nodeId) {
      this.sendError(conn, "relay.not_addressed", "coordination requester must be the authenticated sender");
      return;
    }
    if (authority === requester) {
      this.sendError(conn, "relay.not_addressed", "a coordination request must target another node");
      return;
    }
    if (conn.workspaceId && conn.workspaceId !== workspaceId) {
      this.sendError(conn, "relay.workspace_mismatch", "coordination request workspace does not match the connection");
      return;
    }
    if (this.state.isRevoked(authority) || this.state.isRevoked(requester)) {
      this.sendError(conn, "relay.revoked", "coordination participant is revoked");
      return;
    }
    if (!this.state.isPaired(workspaceId, requester, authority)) {
      this.sendError(conn, "relay.not_paired", "coordination participants are not a paired routing pair");
      return;
    }
    const targets = this.liveConnectionsFor(authority, workspaceId);
    if (targets.length === 0) {
      // Coordination requests are never queued: an unavailable authority must
      // fail closed, not receive a delayed grant opportunity.
      this.sendError(conn, "relay.peer_unavailable", "coordination authority is not connected");
      return;
    }
    for (const target of targets) this.send(target, message);
    // Routing-only metadata: the relay does not need to persist or log the
    // action or any resource/task payload it merely forwards in memory.
    this.log({
      ts: isoNow(now),
      event: "relay.coordination.request.forwarded",
      request_id: requestId,
      from_node_id: requester,
      authority_node_id: authority,
    });
  }

  private handleCoordinationResponse(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "coordination protocol version unsupported");
      return;
    }
    const response = message.response;
    if (!isRecord(response) || response.schema !== "usb-mesh-coordination-response/v1") {
      this.sendError(conn, "relay.invalid_message", "coordination.response must carry a signed response");
      return;
    }
    const authority = asString(response, "authority_node_id");
    const requester = asString(response, "requester_node_id");
    const workspaceId = asString(response, "workspace_id");
    const requestId = asString(response, "request_id");
    if (!workspaceId || !WORKSPACE_RE.test(workspaceId) || !authority || !NODE_ID_RE.test(authority)
      || !requester || !NODE_ID_RE.test(requester) || !requestId
      || !isRecord(response.signature) || typeof response.signature.value !== "string") {
      this.sendError(conn, "relay.invalid_message", "coordination.response fields are invalid");
      return;
    }
    if (authority !== conn.nodeId) {
      this.sendError(conn, "relay.not_addressed", "coordination response must be signed/sent by the authority");
      return;
    }
    if (conn.workspaceId && conn.workspaceId !== workspaceId) {
      this.sendError(conn, "relay.workspace_mismatch", "coordination response workspace does not match the connection");
      return;
    }
    if (this.state.isRevoked(requester)) {
      // Revocation stops new content: drop rather than deliver to the revoked node.
      this.log({ ts: isoNow(now), event: "relay.coordination.response.dropped_revoked", request_id: requestId });
      return;
    }
    if (!this.state.isPaired(workspaceId, authority, requester)) {
      this.sendError(conn, "relay.not_paired", "coordination participants are not a paired routing pair");
      return;
    }
    const targets = this.liveConnectionsFor(requester, workspaceId);
    if (targets.length === 0) {
      // Responses are not queued: the requester retries idempotently or fails closed.
      this.log({ ts: isoNow(now), event: "relay.coordination.response.target_offline", request_id: requestId });
      return;
    }
    for (const target of targets) this.send(target, message);
    this.log({
      ts: isoNow(now),
      event: "relay.coordination.response.forwarded",
      request_id: requestId,
      authority_node_id: authority,
      to_node_id: requester,
    });
  }

  private handleBatch(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "batch protocol version unsupported");
      return;
    }
    const batch = message.batch;
    if (!isRecord(batch)) {
      this.sendError(conn, "relay.invalid_message", "batch is missing");
      return;
    }
    const workspaceId = asString(batch, "workspace_id");
    const origin = asString(batch, "origin_node_id");
    const batchId = asString(batch, "batch_id");
    const originSeq = batch.origin_seq;
    const recipients = batch.recipients;
    const events = batch.events;
    if (batch.schema !== RELAY_BATCH_SCHEMA
      || !workspaceId || !WORKSPACE_RE.test(workspaceId)
      || !origin || !NODE_ID_RE.test(origin)
      || !batchId || !/^fb_[0-9A-HJKMNP-TV-Z]{26}$/.test(batchId)
      || !Number.isInteger(originSeq) || (originSeq as number) < 1
      || !Array.isArray(recipients) || recipients.length === 0
      || !Array.isArray(events) || events.length > 256) {
      this.sendError(conn, "relay.invalid_message", "batch fields are invalid");
      return;
    }
    if (origin !== conn.nodeId) {
      this.sendError(conn, "relay.not_addressed", "batch origin must be the authenticated sender");
      return;
    }
    if (conn.workspaceId && conn.workspaceId !== workspaceId) {
      this.sendError(conn, "relay.workspace_mismatch", "batch workspace does not match the connection");
      return;
    }
    if (this.state.isRevoked(origin)) {
      this.sendError(conn, "relay.revoked", "batch origin is revoked");
      return;
    }
    const seenRecipients = new Set<string>();
    for (const recipient of recipients) {
      if (typeof recipient !== "string" || !NODE_ID_RE.test(recipient) || recipient === origin || seenRecipients.has(recipient)) {
        this.sendError(conn, "relay.invalid_message", "batch recipient is invalid");
        return;
      }
      seenRecipients.add(recipient);
      if (this.state.isRevoked(recipient)) {
        this.sendError(conn, "relay.not_paired", "batch recipient is revoked; no content is forwarded");
        return;
      }
      if (!this.state.isPaired(workspaceId, origin, recipient)) {
        this.sendError(conn, "relay.not_paired", "batch recipient is not paired with the origin");
        return;
      }
    }

    const bytes = Buffer.byteLength(JSON.stringify(batch), "utf8");
    // Expire stale queue entries before enforcing bounds.
    this.sweepIdle();
    const queue = this.state.queue;
    const results: Array<{ node_id: string; state: "forwarded" | "queued" }> = [];
    const newEntries: RelayQueuedBatch[] = [];
    let queueChanged = false;
    let queueBytes = queue.reduce((sum, entry) => sum + entry.bytes, 0);
    const perOrigin = queue.filter((entry) => entry.origin_node_id === origin).length;

    for (const recipient of recipients as string[]) {
      const live = this.liveConnectionsFor(recipient, workspaceId);
      if (live.length > 0) {
        let sent = false;
        for (const target of live) {
          if (this.send(target, {
            type: "batch",
            protocol_version: FEDERATION_PROTOCOL_VERSION,
            batch,
          })) sent = true;
        }
        results.push({ node_id: recipient, state: sent ? "forwarded" : "queued" });
        if (sent) {
          // A live delivery supersedes an older queued copy for this recipient.
          const existingIndex = queue.findIndex((entry) => entry.recipient_node_id === recipient && entry.batch_id === batchId);
          if (existingIndex >= 0) {
            queueBytes -= queue[existingIndex].bytes;
            queue.splice(existingIndex, 1);
            this.state.saveQueue([...queue]);
          }
          continue;
        }
      }
      const existing = queue.find((entry) => entry.recipient_node_id === recipient && entry.batch_id === batchId);
      if (existing) {
        results.push({ node_id: recipient, state: "queued" });
        continue;
      }
      if (queue.length + newEntries.length >= this.limits.maxQueueBatches
        || perOrigin + newEntries.length >= this.limits.maxQueueBatchesPerOrigin
        || queueBytes + bytes > this.limits.maxQueueBytes) {
        this.sendError(conn, "relay.queue_full", "store-and-forward queue is full; retry later");
        return;
      }
      newEntries.push({
        recipient_node_id: recipient,
        workspace_id: workspaceId,
        origin_node_id: origin,
        batch_id: batchId,
        origin_seq: originSeq as number,
        batch: batch as Record<string, unknown>,
        bytes,
        queued_at: isoNow(now),
        expires_at: isoNow(now + this.limits.batchTtlMs),
      });
      queueBytes += bytes;
      results.push({ node_id: recipient, state: "queued" });
    }
    if (newEntries.length > 0) {
      this.state.saveQueue([...queue, ...newEntries]);
      queueChanged = true;
    }
    void queueChanged;

    const queuedCount = results.filter((entry) => entry.state === "queued").length;
    const status: RelayReceipt["status"] = queuedCount > 0 ? "stored" : "forwarded";
    const unsigned: Omit<RelayReceipt, "signature"> = {
      schema: RELAY_RECEIPT_SCHEMA,
      kind: "relay",
      relay_id: this.relay_id,
      batch_id: batchId,
      workspace_id: workspaceId,
      origin_node_id: origin,
      origin_seq: originSeq as number,
      status,
      recipients: results,
      protocol_version: FEDERATION_PROTOCOL_VERSION,
      issued_at: isoNow(now),
    };
    const receipt: RelayReceipt = {
      ...unsigned,
      signature: {
        alg: "Ed25519",
        key_id: this.relay_id,
        value: signPayload(relayReceiptPayload(unsigned), this.identity.privateKey),
      },
    };
    this.send(conn, {
      type: "relay.receipt",
      protocol_version: RELAY_PROTOCOL_VERSION,
      receipt,
    });
    this.log({
      ts: isoNow(now),
      event: "relay.batch.accepted",
      batch_id: batchId,
      origin_node_id: origin,
      origin_seq: originSeq,
      recipients: results,
      stored: status === "stored",
    });
  }

  private handleReceiptFrame(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "receipt protocol version unsupported");
      return;
    }
    const receipt = message.receipt;
    if (!isRecord(receipt) || receipt.schema !== "usb-mesh-federation-receipt/v1" || receipt.kind !== "destination") {
      this.sendError(conn, "relay.invalid_message", "federation.receipt must carry a destination receipt");
      return;
    }
    const recipient = asString(receipt, "recipient_node_id");
    const origin = asString(receipt, "origin_node_id");
    const workspaceId = asString(receipt, "workspace_id");
    if (!recipient || recipient !== conn.nodeId || !origin || !NODE_ID_RE.test(origin) || origin === conn.nodeId
      || !workspaceId || (conn.workspaceId && conn.workspaceId !== workspaceId)) {
      this.sendError(conn, "relay.not_addressed", "receipt binding is invalid");
      return;
    }
    if (this.state.isRevoked(origin)) {
      this.sendError(conn, "relay.revoked", "receipt target is revoked");
      return;
    }
    const targets = this.liveConnectionsFor(origin, workspaceId);
    if (targets.length === 0) {
      // The origin will retry the batch and the destination will re-emit the
      // receipt; receipts are not a durable delivery ledger.
      this.log({ ts: isoNow(now), event: "relay.receipt.target_offline", target_node_id: origin });
      return;
    }
    for (const target of targets) {
      this.send(target, {
        type: "federation.receipt",
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        target_node_id: origin,
        receipt,
      });
    }
    this.log({
      ts: isoNow(now),
      event: "relay.receipt.forwarded",
      batch_id: asString(receipt, "batch_id"),
      from_node_id: conn.nodeId,
      target_node_id: origin,
    });
  }

  private handleResync(conn: Conn, message: Record<string, unknown>, now: number): void {
    if (message.protocol_version !== FEDERATION_PROTOCOL_VERSION) {
      this.sendError(conn, "relay.version_unsupported", "resync protocol version unsupported");
      return;
    }
    const target = asString(message, "target_node_id");
    const workspaceId = asString(message, "workspace_id");
    if (!target || !NODE_ID_RE.test(target) || target === conn.nodeId || !workspaceId
      || (conn.workspaceId && conn.workspaceId !== workspaceId)) {
      this.sendError(conn, "relay.not_addressed", "resync binding is invalid");
      return;
    }
    if (this.state.isRevoked(target)) return;
    const targets = this.liveConnectionsFor(target, workspaceId);
    for (const entry of targets) {
      this.send(entry, { ...message, type: "federation.resync" });
    }
    this.log({ ts: isoNow(now), event: "relay.resync.forwarded", from_node_id: conn.nodeId, target_node_id: target });
  }

  private snapshot(): RelayRevocationSnapshot {
    const now = this.clock();
    const issuedAt = isoNow(now);
    const generation = this.state.generation;
    const digest = revocationDigest(this.state.snapshot.revoked_nodes);
    const signature = signPayload(relaySnapshotPayload({
      relay_id: this.relay_id,
      generation,
      digest,
      issued_at: issuedAt,
    }), this.identity.privateKey);
    return { relay_id: this.relay_id, generation, digest, issued_at: issuedAt, signature };
  }

  private broadcastSnapshot(snapshot: RelayRevocationSnapshot, exceptConnId?: string): void {
    for (const conn of [...this.connections.values()]) {
      if (!conn.nodeId || conn.id === exceptConnId) continue;
      this.send(conn, {
        type: "relay.revocation",
        protocol_version: RELAY_PROTOCOL_VERSION,
        relay_id: this.relay_id,
        revocation: snapshot,
        signature: signPayload({
          type: "relay.revocation",
          protocol_version: RELAY_PROTOCOL_VERSION,
          relay_id: this.relay_id,
          revocation: snapshot,
        }, this.identity.privateKey),
      });
    }
  }

  /* ---------------------------------------------------------------- */
  /* Low-level send / close                                           */
  /* ---------------------------------------------------------------- */

  private send(conn: Conn, payload: Record<string, unknown>): boolean {
    if (conn.closed || conn.ws.readyState !== WebSocket.OPEN) return false;
    const text = JSON.stringify(payload);
    if (Buffer.byteLength(text, "utf8") > this.limits.maxFrameBytes) {
      this.closeWithError(conn, "relay.frame_too_large", "outbound frame exceeds the configured limit", 1009);
      return false;
    }
    if (conn.queueDepth >= this.limits.queueLimit) {
      this.closeWithError(conn, "relay.rate_limited", "outbound queue is full", 1013);
      return false;
    }
    conn.queueDepth += 1;
    conn.ws.send(text, (error?: Error) => {
      conn.queueDepth = Math.max(0, conn.queueDepth - 1);
      if (error) {
        this.log({ ts: isoNow(this.clock()), event: "relay.send.error", conn: conn.id, detail: error.message });
      }
    });
    return true;
  }

  private sendError(conn: Conn, code: string, detail: string): void {
    this.send(conn, {
      type: "relay.error",
      protocol_version: RELAY_PROTOCOL_VERSION,
      code,
      detail,
    });
  }

  private closeWithError(conn: Conn, code: string, detail: string, closeCode: number): void {
    if (conn.handshakeTimer) {
      clearTimeout(conn.handshakeTimer);
      conn.handshakeTimer = null;
    }
    // Send the error frame and close only after it has been flushed to the
    // socket; closing immediately can drop the frame on some platforms, leaving
    // the peer with an unexplained close instead of the refusal code.
    const frame = JSON.stringify({
      type: "relay.error",
      protocol_version: RELAY_PROTOCOL_VERSION,
      code,
      detail,
    });
    try {
      conn.ws.send(frame, () => {
        try {
          conn.ws.close(closeCode, code);
        } catch {
          conn.ws.terminate();
        }
      });
    } catch {
      try {
        conn.ws.terminate();
      } catch {
        /* already closed */
      }
    }
  }

  async close(): Promise<void> {
    if (this.closing) return;
    this.closing = true;
    clearInterval(this.idleTimer);
    for (const conn of [...this.connections.values()]) {
      try {
        conn.ws.close(1001, "relay shutting down");
      } catch {
        conn.ws.terminate();
      }
    }
    await new Promise<void>((resolve) => {
      this.wss.close(() => resolve());
      setTimeout(resolve, 2_000).unref?.();
    });
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
      setTimeout(resolve, 2_000).unref?.();
    });
    this.log({ ts: isoNow(this.clock()), event: "relay.closed", relay_id: this.relay_id });
  }
}

function rejectUpgrade(socket: Duplex, status: number, message: string): void {
  try {
    socket.write(`HTTP/1.1 ${status} ${message}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  } catch {
    /* socket already gone */
  }
  socket.destroy();
}

function handleHttp(request: IncomingMessage, response: ServerResponse, health: () => RelayHealth): void {
  const url = request.url ?? "/";
  if (request.method === "GET" && (url === "/health" || url.startsWith("/health?"))) {
    const body = JSON.stringify(health());
    response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    response.end(body);
    return;
  }
  response.writeHead(426, { "content-type": "application/json" });
  response.end(JSON.stringify({ error: "websocket_required", protocol_version: RELAY_PROTOCOL_VERSION }));
}
