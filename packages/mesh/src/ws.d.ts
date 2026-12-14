/**
 * Minimal ambient types for the `ws` package.
 *
 * The task constraint is that `ws` is the only dependency added for the mesh.
 * `ws` 8 does not ship its own TypeScript declarations and adding `@types/ws`
 * would add a second dependency to the install graph, so the surface this
 * package actually uses is declared here. Keep it to what the runtime and
 * client call; anything else needs a real reason first.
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
