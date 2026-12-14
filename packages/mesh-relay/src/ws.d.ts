/**
 * Minimal ambient types for the `ws` package (relay side).
 *
 * `ws` 8 ships no declarations and the relay must not add a dependency, so this
 * file declares only the surface the relay uses. Kept in sync with
 * `packages/mesh/src/ws.d.ts`.
 */
declare module "ws" {
  import type { EventEmitter } from "node:events";
  import type { IncomingMessage } from "node:http";

  export interface WebSocketOptions {
    headers?: Record<string, string>;
    handshakeTimeout?: number;
    ca?: string | Buffer | Array<string | Buffer>;
    cert?: string | Buffer;
    key?: string | Buffer;
    rejectUnauthorized?: boolean;
    minVersion?: string;
    maxVersion?: string;
    servername?: string;
    perMessageDeflate?: boolean;
  }

  export default class WebSocket extends EventEmitter {
    static readonly OPEN: number;
    static readonly CLOSED: number;
    readonly readyState: number;
    readonly bufferedAmount: number;
    constructor(address: string, options?: WebSocketOptions);
    send(data: string | Buffer, callback?: (error?: Error) => void): void;
    close(code?: number, reason?: string): void;
    terminate(): void;
    ping(data?: Buffer): void;
    on(event: "open", listener: () => void): this;
    on(event: "message", listener: (data: Buffer | string, isBinary: boolean) => void): this;
    on(event: "close", listener: (code: number, reason: Buffer) => void): this;
    on(event: "error", listener: (error: Error) => void): this;
    on(event: "pong", listener: () => void): this;
    on(event: string, listener: (...args: unknown[]) => void): this;
  }

  export interface WebSocketServerOptions {
    noServer?: boolean;
    clientTracking?: boolean;
    maxPayload?: number;
    perMessageDeflate?: boolean;
  }

  export class WebSocketServer extends EventEmitter {
    constructor(options?: WebSocketServerOptions);
    readonly clients: Set<WebSocket>;
    handleUpgrade(
      request: IncomingMessage,
      socket: unknown,
      head: Buffer,
      callback: (socket: WebSocket) => void,
    ): void;
    close(callback?: () => void): void;
    on(event: "connection", listener: (socket: WebSocket, request: IncomingMessage) => void): this;
    on(event: string, listener: (...args: unknown[]) => void): this;
  }
}
