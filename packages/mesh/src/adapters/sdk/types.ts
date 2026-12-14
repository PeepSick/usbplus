/**
 * Transport-independent adapter SDK (phase 6, family B).
 *
 * The core in `core.ts` knows nothing about sockets or HTTP: it talks to a
 * `TransportAdapter`, a two-way frame channel with explicit capability flags.
 * A WebSocket connector, a test double and a future stdio bridge all implement
 * the same three methods, so ordering, dedupe, ACK, backpressure and reconnect
 * semantics are written once and tested without a network.
 *
 * This module carries no runtime dependency on `ws`, `fetch` or `http`.
 */
import type { Envelope } from "../../protocol/envelope.js";
import type { AckStatus } from "../../protocol/messages.js";

/** One JSON frame; the transport owns encoding. */
export type AdapterFrame = Record<string, unknown>;

export interface TransportCloseInfo {
  code: number;
  reason: string;
  wasClean: boolean;
}

/**
 * The whole transport contract. `push` and `poll` are capability facts, not
 * hints: a push transport can keep an `events.subscribe` capability, a poll
 * transport must report it `degraded`/`unsupported`.
 */
export interface TransportAdapter {
  /** Stable transport name for logs ("ws", "in-memory", …). */
  readonly name: string;
  /** True when the server can push frames without a client poll. */
  readonly push: boolean;
  /** True when the transport can pull history/inbox on demand. */
  readonly poll: boolean;
  send(frame: AdapterFrame): void | Promise<void>;
  onFrame(handler: (frame: AdapterFrame) => void): () => void;
  onClose(handler: (info: TransportCloseInfo) => void): () => void;
  close(reason?: string): void | Promise<void>;
}

export type NegotiatedCapabilityState = "supported" | "degraded" | "unsupported";

export interface DeclaredCapability {
  state: NegotiatedCapabilityState;
  reason?: string;
}

export interface NegotiatedCapability {
  capability: string;
  state: NegotiatedCapabilityState;
  reason: string | null;
  /** True when negotiation downgraded what the manifest declared. */
  downgraded: boolean;
}

/** A message the core accepted for its handler. */
export interface InboundMessage {
  envelope: Envelope;
  message_id: string;
  log_seq: number;
  scope_seq: number;
  scope_key: string;
  channel_kind: string;
  delivery: "push" | "replay";
}

export type OverflowPolicy = "drop_oldest" | "drop_new";

export interface AdapterCoreOptions {
  agentId: string;
  workspaceId?: string;
  transport: TransportAdapter;
  /** Manifest-declared capabilities; negotiated against the transport. */
  capabilities?: Record<string, DeclaredCapability>;
  /** Bounded inbound queue; a burst larger than this is dropped, not buffered. */
  maxQueue?: number;
  overflowPolicy?: OverflowPolicy;
  /** Duplicate suppression window; defaults to the protocol dedupe window (24 h). */
  dedupeWindowMs?: number;
  /** Hard cap on remembered message ids so memory stays bounded. */
  dedupeMaxEntries?: number;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  /** Reconnect backoff jitter (0 disables). */
  backoffJitter?: number;
  protocolVersion?: string;
  /** Auto-ACK accepted messages that require it. Default true. */
  autoAck?: boolean;
  now?: () => number;
  random?: () => number;
}
