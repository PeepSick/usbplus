/** Heartbeat scheduling and lease math (protocol.md §6.1, §6.3, §8). */

export function leaseExpiresAtIso(lastHeartbeatMs: number, ttlMs: number): string {
  return new Date(lastHeartbeatMs + ttlMs).toISOString();
}

export function leaseRemainingMs(expiresAtMs: number, nowMs: number): number {
  return Math.max(0, expiresAtMs - nowMs);
}

export function isLeaseExpired(expiresAtMs: number, nowMs: number): boolean {
  return nowMs >= expiresAtMs;
}

/**
 * A small interval wrapper. The daemon owns the timer; tests shrink the interval
 * through `DaemonOptions` instead of waiting 45 seconds.
 */
export class HeartbeatScheduler {
  private timer: NodeJS.Timeout | null = null;
  private readonly intervalMs: number;
  private readonly tick: () => void;

  constructor(intervalMs: number, tick: () => void) {
    this.intervalMs = Math.max(10, intervalMs);
    this.tick = tick;
  }

  start(): void {
    if (this.timer !== null) return;
    this.timer = setInterval(() => {
      try {
        this.tick();
      } catch {
        // A sweep failure must not kill the daemon; the next tick retries.
      }
    }, this.intervalMs);
    if (typeof this.timer.unref === "function") this.timer.unref();
  }

  stop(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}
