/**
 * Minimal per-key token bucket (protocol.md §12). Phase 1 rate-limits
 * registration and message ingest; the counters live in memory because a daemon
 * restart is a new process and never resurrects a client's budget.
 */

export interface RateDecision {
  ok: boolean;
  retry_after_s?: number;
}

interface Bucket {
  timestamps: number[];
}

export class RateLimiter {
  private readonly limit: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, Bucket>();

  constructor(limit: number, windowMs: number) {
    this.limit = Math.max(1, limit);
    this.windowMs = Math.max(1, windowMs);
  }

  take(key: string, nowMs: number): RateDecision {
    const bucket = this.buckets.get(key) ?? { timestamps: [] };
    const cutoff = nowMs - this.windowMs;
    const recent = bucket.timestamps.filter((ts) => ts > cutoff);
    if (recent.length >= this.limit) {
      const oldest = recent[0];
      const retryMs = Math.max(1, oldest + this.windowMs - nowMs);
      this.buckets.set(key, { timestamps: recent });
      return { ok: false, retry_after_s: Math.ceil(retryMs / 1000) };
    }
    recent.push(nowMs);
    this.buckets.set(key, { timestamps: recent });
    return { ok: true };
  }
}
