// @part W01 Security core + HTTP resilience | author: writer-01
import type { RateLimitSpec } from "../providers/types";
import { sleep, type Sleep } from "./retry";

/**
 * Token bucket. Capacity is `burst ?? requests`, refilled continuously at requests/perMs.
 * `acquire` reserves a token immediately (the balance may go negative) and sleeps for the corresponding debt,
 * so concurrent callers are served in order and never stampede.
 */
export class TokenBucket {
  private readonly capacity: number;
  private readonly refillPerMs: number;
  private tokens: number;
  private last: number;

  constructor(
    spec: RateLimitSpec,
    private readonly now: () => number = Date.now,
    private readonly wait: Sleep = sleep,
  ) {
    const capacity = spec.burst ?? spec.requests;
    if (!(spec.requests > 0) || !(spec.perMs > 0) || !(capacity >= 1)) {
      throw new RangeError("rate limit requires requests > 0, perMs > 0 and burst >= 1");
    }
    this.capacity = capacity;
    this.refillPerMs = spec.requests / spec.perMs;
    this.tokens = capacity;
    this.last = now();
  }

  private refill(): void {
    const t = this.now();
    const elapsed = Math.max(0, t - this.last);
    this.last = t;
    this.tokens = Math.min(this.capacity, this.tokens + elapsed * this.refillPerMs);
  }

  /** Takes a token if one is available right now. */
  tryAcquire(): boolean {
    this.refill();
    if (this.tokens >= 1) {
      this.tokens -= 1;
      return true;
    }
    return false;
  }

  /** Resolves when a token has been granted. Rejects (and refunds the token) if `signal` aborts first. */
  async acquire(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new DOMException("The operation was aborted", "AbortError");
    this.refill();
    this.tokens -= 1;
    if (this.tokens >= 0) return;
    const delay = Math.ceil(-this.tokens / this.refillPerMs);
    try {
      await this.wait(delay, signal);
    } catch (error) {
      this.refill();
      this.tokens = Math.min(this.capacity, this.tokens + 1);
      throw error;
    }
  }
}
