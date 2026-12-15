/**
 * Node-side WSS client to the self-hosted relay (phase 7.1).
 *
 * Handshake (`usb-mesh-relay/v1`):
 *   relay -> node   `relay.challenge`  fresh nonce, signed by the relay key
 *   node  -> relay  `node.hello`       node key proof bound to that nonce
 *   relay -> node   `relay.ready`      session + signed revocation freshness
 *
 * The relay is pinned by fingerprint (`expectedRelayId`), so a relay presenting
 * any other key is refused before a single node message is sent. The node never
 * trusts the relay for membership: it only consumes a signed revocation
 * liveness snapshot, and a missing/stale/tampered snapshot makes federated
 * authorization fail closed (see `node.ts`).
 *
 * Replay: the relay challenge nonce is remembered per process for the challenge
 * TTL, so a captured `relay.challenge` (even a correctly signed one) cannot be
 * replayed to a node in this process. The relay independently rejects a reused
 * `node.hello` nonce/timestamp.
 */
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import WebSocket from "ws";
import {
  FederationError,
  FEDERATION_CLOCK_SKEW_MS,
  FEDERATION_FRESHNESS_MAX_AGE_MS,
  FEDERATION_PROTOCOL_VERSION,
  FEDERATION_RELAY_PROTOCOL_VERSION,
  type FederationErrorCode,
  type RelayChallengeMessage,
  type RelayErrorMessage,
  type RelayReadyMessage,
  type RelayRevocationMessage,
  type RelayRevocationSnapshot,
  type RelayToNodeMessage,
  relayChallengePayload,
  relayReadyPayload,
  relayRevocationPayload,
} from "./protocol.js";
import { canonicalJson } from "../protocol/canonical.js";
import {
  publicKeyFromB64,
  relayIdFromPublicKeyB64,
  signNodePayload,
  verifyNodePayload,
  type NodeIdentity,
} from "./identity.js";
import { verifyRelaySnapshotSignature } from "./revocation.js";
import {
  evaluateRevocationFreshness,
  type FreshnessEvaluation,
  type StoredRelayRevocation,
} from "./state.js";

export interface RelayTlsOptions {
  ca?: string | Buffer;
  cert?: string | Buffer;
  key?: string | Buffer;
  rejectUnauthorized?: boolean;
  servername?: string;
}

export interface FederationRelayClientOptions {
  url: string;
  identity: NodeIdentity;
  workspaceId?: string | null;
  expectedRelayId: string;
  tls?: RelayTlsOptions;
  handshakeTimeoutMs?: number;
  nonceSkewMs?: number;
  freshnessMaxAgeMs?: number;
  /** Persisted high-water mark: a lower relay snapshot fails closed. */
  minGeneration?: number;
  now?: () => number;
  log?: (entry: Record<string, unknown>) => void;
}

export interface RelaySession {
  relay_id: string;
  relay_public_key: string;
  session_id: string;
  issued_at: string;
}

const NONCE_CACHE_TTL_MS = 15 * 60_000;
const NONCE_CACHE_MAX = 512;
const seenRelayNonces = new Map<string, number>();

/** Test hook: clears the per-process relay-challenge replay cache. */
export function resetRelayNonceCache(): void {
  seenRelayNonces.clear();
}

function rememberRelayNonce(relayId: string, nonce: string, now: number): boolean {
  for (const [key, seenAt] of seenRelayNonces) {
    if (now - seenAt > NONCE_CACHE_TTL_MS) seenRelayNonces.delete(key);
  }
  if (seenRelayNonces.size >= NONCE_CACHE_MAX) {
    const oldest = seenRelayNonces.keys().next().value;
    if (oldest !== undefined) seenRelayNonces.delete(oldest);
  }
  const key = `${relayId}|${nonce}`;
  if (seenRelayNonces.has(key)) return false;
  seenRelayNonces.set(key, now);
  return true;
}

const RELAY_ERROR_MAP: Record<string, FederationErrorCode> = {
  relay_version_unsupported: "federation_version_unsupported",
  relay_unauthenticated: "federation_not_paired",
  relay_node_id_mismatch: "federation_not_paired",
  relay_challenge_mismatch: "federation_replay",
  relay_challenge_replayed: "federation_replay",
  relay_signature_invalid: "federation_signature_invalid",
  relay_timestamp_skew: "federation_replay",
  relay_revoked: "federation_revoked",
  relay_rate_limited: "federation_rate_limited",
  relay_connection_limit: "federation_rate_limited",
  relay_frame_too_large: "federation_invalid_message",
  relay_not_addressed: "federation_pairing_binding_mismatch",
  relay_peer_unavailable: "federation_peer_unavailable",
  relay_store_and_forward_off: "federation_peer_unavailable",
  relay_pairing_expired: "federation_pairing_token_expired",
  relay_invalid_message: "federation_invalid_message",
  relay_operator_signature_required: "federation_operator_signature_required",
  relay_operator_signature_invalid: "federation_operator_signature_invalid",
  relay_operator_scope_invalid: "federation_operator_scope_invalid",
  relay_operator_not_authorized: "federation_operator_not_authorized",
  relay_operator_nonce_replayed: "federation_operator_nonce_replayed",
  relay_revocation_stale: "federation_revocation_stale",
  relay_workspace_mismatch: "federation_workspace_mismatch",
  relay_not_paired: "federation_not_paired",
  relay_queue_full: "federation_queue_full",
  // The relay wire uses dotted codes in some frames; accept both spellings.
  "relay.version_unsupported": "federation_version_unsupported",
  "relay.unauthenticated": "federation_not_paired",
  "relay.node_id_mismatch": "federation_not_paired",
  "relay.challenge_mismatch": "federation_replay",
  "relay.challenge_replayed": "federation_replay",
  "relay.signature_invalid": "federation_signature_invalid",
  "relay.timestamp_skew": "federation_replay",
  "relay.revoked": "federation_revoked",
  "relay.rate_limited": "federation_rate_limited",
  "relay.connection_limit": "federation_rate_limited",
  "relay.frame_too_large": "federation_invalid_message",
  "relay.not_addressed": "federation_pairing_binding_mismatch",
  "relay.peer_unavailable": "federation_peer_unavailable",
  "relay.store_and_forward_off": "federation_peer_unavailable",
  "relay.pairing_expired": "federation_pairing_token_expired",
  "relay.invalid_message": "federation_invalid_message",
  "relay.operator_signature_required": "federation_operator_signature_required",
  "relay.operator_signature_invalid": "federation_operator_signature_invalid",
  "relay.operator_scope_invalid": "federation_operator_scope_invalid",
  "relay.operator_not_authorized": "federation_operator_not_authorized",
  "relay.operator_nonce_replayed": "federation_operator_nonce_replayed",
  "relay.revocation_stale": "federation_revocation_stale",
  "relay.workspace_mismatch": "federation_workspace_mismatch",
  "relay.not_paired": "federation_not_paired",
  "relay.queue_full": "federation_queue_full",
};

function relayErrorToFederation(error: RelayErrorMessage): FederationError {
  const code = RELAY_ERROR_MAP[error.code] ?? "federation_invalid_message";
  const detail = `relay_error:${error.code}${error.detail ? `:${error.detail}` : ""}`;
  return new FederationError(code, detail);
}

interface Waiter {
  predicate: (message: RelayToNodeMessage) => boolean;
  resolve: (message: RelayToNodeMessage) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireString(record: Record<string, unknown>, field: string): string {
  const value = record[field];
  if (typeof value !== "string" || value.length === 0) {
    throw new FederationError("federation_invalid_message", `${field} is required`);
  }
  return value;
}

function isNonce(value: string): boolean {
  return /^[A-Za-z0-9_-]{16,128}$/.test(value);
}

export class FederationRelayClient extends EventEmitter {
  readonly url: string;
  readonly expectedRelayId: string;
  readonly identity: NodeIdentity;
  private readonly socket: WebSocket;
  private readonly handshakeTimeoutMs: number;
  private readonly nonceSkewMs: number;
  private readonly freshnessMaxAgeMs: number;
  private readonly minGeneration: number;
  private readonly clock: () => number;
  private readonly log: (entry: Record<string, unknown>) => void;
  private readonly waiters = new Set<Waiter>();
  private readonly workspaceId: string | null;
  private ready = false;
  private closeEmitted = false;
  private closeError: FederationError | null = null;

  session: RelaySession | null = null;
  revocation: StoredRelayRevocation | null = null;
  freshness: FreshnessEvaluation = {
    verified: false,
    code: "federation_revocation_unverified",
    generation: null,
    issued_at: null,
    digest: null,
  };
  lastError: FederationError | null = null;

  private constructor(socket: WebSocket, options: FederationRelayClientOptions) {
    super();
    this.socket = socket;
    this.url = options.url;
    this.expectedRelayId = options.expectedRelayId;
    this.identity = options.identity;
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? 10_000;
    this.nonceSkewMs = options.nonceSkewMs ?? FEDERATION_CLOCK_SKEW_MS;
    this.freshnessMaxAgeMs = options.freshnessMaxAgeMs ?? FEDERATION_FRESHNESS_MAX_AGE_MS;
    this.minGeneration = options.minGeneration ?? 0;
    this.clock = options.now ?? Date.now;
    this.log = options.log ?? (() => {});
    this.workspaceId = options.workspaceId ?? null;
  }

  get isOpen(): boolean {
    return this.ready && this.socket.readyState === WebSocket.OPEN;
  }

  /** Connect and complete the mutual handshake. Rejects on any refusal. */
  static async connect(options: FederationRelayClientOptions): Promise<FederationRelayClient> {
    if (!options.expectedRelayId || !/^usb-mesh-relay:[A-Z2-7]{52}$/.test(options.expectedRelayId)) {
      throw new FederationError("federation_relay_unpinned", "a relay fingerprint pin is required before connecting");
    }
    const wsUrl = new URL(options.url);
    if (wsUrl.protocol !== "wss:") {
      throw new FederationError("federation_relay_unavailable", "federation requires wss:// (TLS 1.3)");
    }
    const tls = options.tls ?? {};
    const socket = new WebSocket(wsUrl.toString(), {
      ca: tls.ca,
      cert: tls.cert,
      key: tls.key,
      rejectUnauthorized: tls.rejectUnauthorized ?? true,
      minVersion: "TLSv1.3",
      servername: tls.servername,
      handshakeTimeout: options.handshakeTimeoutMs ?? 10_000,
      perMessageDeflate: false,
    });
    const client = new FederationRelayClient(socket, options);
    await client.runHandshake();
    return client;
  }

  private runHandshake(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        finish(new FederationError("federation_handshake_timeout", "relay handshake timed out"));
      }, this.handshakeTimeoutMs);
      let finished = false;
      let challenge: RelayChallengeMessage | null = null;

      const finish = (error: FederationError | null): void => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        if (error) {
          this.lastError = error;
          this.log({ event: "federation.handshake.failed", code: error.code });
          try {
            this.socket.terminate();
          } catch {
            /* already gone */
          }
          reject(error);
        } else {
          this.ready = true;
          this.log({
            event: "federation.handshake.ready",
            relay_id: this.session?.relay_id,
            freshness_verified: this.freshness.verified,
          });
          resolve();
        }
      };

      const failHandshake = (error: unknown): void => {
        finish(error instanceof FederationError ? error : new FederationError("federation_invalid_message", String(error)));
      };

      this.socket.on("error", (error: Error) => {
        if (!finished) {
          finish(new FederationError("federation_relay_unavailable", error.message));
        } else {
          this.emit("socket-error", error);
        }
      });
      this.socket.on("close", (code: number, reason: Buffer) => {
        this.ready = false;
        const text = reason?.toString?.() ?? "";
        this.rejectWaiters(new FederationError("federation_relay_unavailable", `relay connection closed (${code})`));
        if (!finished) {
          finish(new FederationError("federation_relay_unavailable", `relay closed during handshake (${code}) ${text}`));
          return;
        }
        if (!this.closeEmitted) {
          this.closeEmitted = true;
          this.emit("close", { code, reason: text });
        }
      });
      this.socket.on("message", (data: Buffer | string) => {
        let message: RelayToNodeMessage;
        try {
          message = JSON.parse(typeof data === "string" ? data : data.toString("utf8")) as RelayToNodeMessage;
        } catch {
          failHandshake(new FederationError("federation_invalid_message", "relay sent non-JSON"));
          return;
        }
        if (!isRecord(message) || typeof message.type !== "string") {
          failHandshake(new FederationError("federation_invalid_message", "relay sent a message without a type"));
          return;
        }
        const raw = message as unknown as Record<string, unknown>;
        const type = raw.type as string;
        if (!this.ready) {
          if (type === "relay.challenge") {
            try {
              this.acceptChallenge(raw as unknown as RelayChallengeMessage);
              challenge = raw as unknown as RelayChallengeMessage;
              this.sendHello(challenge);
            } catch (error) {
              failHandshake(error);
            }
            return;
          }
          if (type === "relay.ready") {
            try {
              this.acceptReady(raw as unknown as RelayReadyMessage, challenge);
              finish(null);
            } catch (error) {
              failHandshake(error);
            }
            return;
          }
          if (type === "relay.error") {
            failHandshake(relayErrorToFederation(raw as unknown as RelayErrorMessage));
            return;
          }
          failHandshake(new FederationError("federation_invalid_message", `unexpected ${type} before relay.ready`));
          return;
        }
        this.handlePostReady(message);
      });
    });
  }

  private acceptChallenge(message: RelayChallengeMessage): void {
    const now = this.clock();
    if (message.protocol_version !== FEDERATION_RELAY_PROTOCOL_VERSION) {
      throw new FederationError("federation_version_unsupported", `relay protocol ${message.protocol_version} is not supported`);
    }
    const relayId = requireString(message as unknown as Record<string, unknown>, "relay_id");
    const relayPublicKey = requireString(message as unknown as Record<string, unknown>, "relay_public_key");
    const nonce = requireString(message as unknown as Record<string, unknown>, "nonce");
    const issuedAt = requireString(message as unknown as Record<string, unknown>, "issued_at");
    const signature = requireString(message as unknown as Record<string, unknown>, "signature");
    if (!isNonce(nonce)) throw new FederationError("federation_challenge_invalid", "relay nonce is malformed");
    const issued = Date.parse(issuedAt);
    if (!Number.isFinite(issued) || Math.abs(now - issued) > this.nonceSkewMs) {
      throw new FederationError("federation_challenge_invalid", "relay challenge is outside the clock window");
    }
    const derived = relayIdFromPublicKeyB64(relayPublicKey);
    if (derived.relay_id !== relayId) {
      throw new FederationError("federation_relay_key_mismatch", "relay id does not derive from the presented key");
    }
    if (relayId !== this.expectedRelayId) {
      throw new FederationError("federation_relay_key_mismatch", `pinned relay ${this.expectedRelayId} does not match ${relayId}`);
    }
    const payload = relayChallengePayload({
      protocol_version: message.protocol_version,
      relay_id: relayId,
      relay_public_key: relayPublicKey,
      nonce,
      issued_at: issuedAt,
    });
    if (!verifyNodePayload(payload, signature, relayPublicKey)) {
      throw new FederationError("federation_relay_signature_invalid", "relay challenge signature is invalid");
    }
    if (!rememberRelayNonce(relayId, nonce, now)) {
      throw new FederationError("federation_challenge_replayed", "relay challenge nonce was already used");
    }
    this.session = {
      relay_id: relayId,
      relay_public_key: relayPublicKey,
      session_id: "",
      issued_at: issuedAt,
    };
  }

  private sendHello(challenge: RelayChallengeMessage): void {
    const now = this.clock();
    const unsigned = {
      type: "node.hello" as const,
      protocol_version: FEDERATION_RELAY_PROTOCOL_VERSION,
      node_id: this.identity.node_id,
      public_key: this.identity.public_key,
      workspace_id: this.workspaceId,
      nonce: crypto.randomBytes(32).toString("base64url"),
      relay_nonce: challenge.nonce,
      issued_at: new Date(now).toISOString(),
      capabilities: ["pairing", "revocation", "health", "key-rotation"],
      ...(this.identity.key_generation > 0 || this.identity.rotation_chain.length > 0 ? {
        genesis_public_key: this.identity.genesis_public_key,
        key_generation: this.identity.key_generation,
        rotation_chain: this.identity.rotation_chain,
      } : {}),
    };
    const hello = {
      ...unsigned,
      signature: signNodePayload(unsigned, this.identity),
    };
    this.rawSend(hello);
  }

  private acceptReady(message: RelayReadyMessage, challenge: RelayChallengeMessage | null): void {
    if (!challenge || !this.session) {
      throw new FederationError("federation_replay", "relay.ready arrived without a challenge");
    }
    const now = this.clock();
    if (message.protocol_version !== FEDERATION_RELAY_PROTOCOL_VERSION) {
      throw new FederationError("federation_version_unsupported", "relay.ready protocol version mismatch");
    }
    const relayId = requireString(message as unknown as Record<string, unknown>, "relay_id");
    const sessionId = requireString(message as unknown as Record<string, unknown>, "session_id");
    const issuedAt = requireString(message as unknown as Record<string, unknown>, "issued_at");
    const signature = requireString(message as unknown as Record<string, unknown>, "signature");
    if (relayId !== this.session.relay_id) {
      throw new FederationError("federation_relay_key_mismatch", "relay.ready changed the relay id mid-handshake");
    }
    const issued = Date.parse(issuedAt);
    if (!Number.isFinite(issued) || Math.abs(now - issued) > this.nonceSkewMs) {
      throw new FederationError("federation_replay", "relay.ready is outside the clock window");
    }
    const payload = relayReadyPayload({
      protocol_version: message.protocol_version,
      relay_id: relayId,
      session_id: sessionId,
      issued_at: issuedAt,
      revocation: message.revocation ?? null,
    });
    if (!verifyNodePayload(payload, signature, this.session.relay_public_key)) {
      throw new FederationError("federation_relay_signature_invalid", "relay.ready signature is invalid");
    }
    this.session.session_id = sessionId;
    this.session.issued_at = issuedAt;
    this.applyRevocationSnapshot(message.revocation ?? null);
  }

  private applyRevocationSnapshot(snapshot: RelayRevocationSnapshot | null): void {
    const now = this.clock();
    const lastGeneration = this.revocation?.generation;
    if (!snapshot) {
      this.revocation = null;
      this.freshness = {
        verified: false,
        code: "federation_revocation_unverified",
        generation: null,
        issued_at: null,
        digest: null,
      };
      return;
    }
    const relayPublicKey = this.session?.relay_public_key ?? null;
    const stored: StoredRelayRevocation = {
      relay_id: snapshot.relay_id,
      generation: snapshot.generation,
      digest: snapshot.digest,
      issued_at: snapshot.issued_at,
      signature: snapshot.signature,
    };
    this.revocation = stored;
    this.freshness = evaluateRevocationFreshness(stored, {
      expectedRelayId: this.expectedRelayId,
      verifySignature: relayPublicKey
        ? (value) => verifyRelaySnapshotSignature(value, relayPublicKey)
        : null,
      now,
      maxAgeMs: this.freshnessMaxAgeMs,
      lastGeneration,
      minGeneration: this.minGeneration,
    });
  }

  private handlePostReady(message: RelayToNodeMessage): void {
    if (message.type === "relay.revocation") {
      const frame = message as RelayRevocationMessage;
      const relayPublicKey = this.session?.relay_public_key ?? null;
      if (relayPublicKey && frame.relay_id === this.expectedRelayId) {
        const payload = relayRevocationPayload({
          protocol_version: frame.protocol_version,
          relay_id: frame.relay_id,
          revocation: frame.revocation,
        });
        if (verifyNodePayload(payload, frame.signature, relayPublicKey)) {
          const stored: StoredRelayRevocation = {
            relay_id: frame.revocation.relay_id,
            generation: frame.revocation.generation,
            digest: frame.revocation.digest,
            issued_at: frame.revocation.issued_at,
            signature: frame.revocation.signature,
          };
          const lastGeneration = this.revocation?.generation;
          this.revocation = stored;
          this.freshness = evaluateRevocationFreshness(stored, {
            expectedRelayId: this.expectedRelayId,
            verifySignature: (value) => verifyRelaySnapshotSignature(value, relayPublicKey),
            now: this.clock(),
            maxAgeMs: this.freshnessMaxAgeMs,
            lastGeneration,
            minGeneration: this.minGeneration,
          });
          this.emit("revocation", stored, this.freshness);
        } else {
          this.lastError = new FederationError("federation_relay_signature_invalid", "relay.revocation signature is invalid");
          this.emit("refused", this.lastError);
        }
      }
    }
    if (message.type === "relay.error") {
      const error = relayErrorToFederation(message as RelayErrorMessage);
      this.lastError = error;
      this.emit("relay-error", error);
    }
    for (const waiter of [...this.waiters]) {
      if (waiter.predicate(message)) {
        clearTimeout(waiter.timer);
        this.waiters.delete(waiter);
        waiter.resolve(message);
      }
    }
    this.emit("message", message);
  }

  rawSend(message: Record<string, unknown>): void {
    if (this.socket.readyState !== WebSocket.OPEN) {
      throw new FederationError("federation_relay_unavailable", "relay socket is not open");
    }
    this.socket.send(JSON.stringify(message));
  }

  send(message: Record<string, unknown>): void {
    if (!this.isOpen) throw new FederationError("federation_relay_unavailable", "relay session is not ready");
    this.rawSend(message);
  }

  waitFor(
    predicate: (message: RelayToNodeMessage) => boolean,
    timeoutMs = 5_000,
    label = "relay message",
  ): Promise<RelayToNodeMessage> {
    return new Promise<RelayToNodeMessage>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters.delete(waiter);
        reject(new FederationError("federation_handshake_timeout", `timed out waiting for ${label}`));
      }, timeoutMs);
      const waiter: Waiter = { predicate, resolve, reject, timer };
      this.waiters.add(waiter);
    });
  }

  private rejectWaiters(error: Error): void {
    for (const waiter of [...this.waiters]) {
      clearTimeout(waiter.timer);
      this.waiters.delete(waiter);
      waiter.reject(error);
    }
  }

  async close(): Promise<void> {
    if (this.socket.readyState === WebSocket.CLOSED) return;
    const closed = new Promise<void>((resolve) => {
      this.socket.once("close", () => resolve());
      setTimeout(resolve, 2_000).unref?.();
    });
    try {
      this.socket.close(1000, "operator");
    } catch {
      /* already closing */
    }
    await closed;
  }
}
