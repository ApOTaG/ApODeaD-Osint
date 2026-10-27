// @part W01 Security core + HTTP resilience | author: writer-01

export type BreakerState = "closed" | "open" | "half-open";

export class CircuitOpenError extends Error {
  constructor(readonly retryAfterMs: number) {
    super("Circuit breaker is open");
    this.name = "CircuitOpenError";
  }
}

export interface CircuitBreakerOptions {
  /** Consecutive counted failures that open the circuit. */
  failureThreshold: number;
  /** How long the circuit stays open before a single probe is allowed. */
  cooldownMs: number;
  now?: () => number;
  /** Which thrown errors count as failures. Default: all. Uncounted errors neither open nor close the circuit. */
  isFailure?: (error: unknown) => boolean;
}

/**
 * closed -> (failureThreshold consecutive failures) -> open -> (cooldownMs) -> half-open.
 * Half-open admits exactly one probe: success closes the circuit, a counted failure re-opens it.
 */
export class CircuitBreaker {
  private readonly threshold: number;
  private readonly cooldownMs: number;
  private readonly now: () => number;
  private readonly isFailure: (error: unknown) => boolean;
  private failures = 0;
  private openedAt: number | null = null;
  private probeInFlight = false;
  /** Incremented every time the circuit opens; invalidates outcomes of requests admitted earlier. */
  private epoch = 0;

  constructor(opts: CircuitBreakerOptions) {
    if (!Number.isInteger(opts.failureThreshold) || opts.failureThreshold < 1) {
      throw new RangeError("failureThreshold must be an integer >= 1");
    }
    if (!(opts.cooldownMs >= 0)) throw new RangeError("cooldownMs must be >= 0");
    this.threshold = opts.failureThreshold;
    this.cooldownMs = opts.cooldownMs;
    this.now = opts.now ?? Date.now;
    this.isFailure = opts.isFailure ?? (() => true);
  }

  get state(): BreakerState {
    if (this.openedAt === null) return "closed";
    return this.now() - this.openedAt >= this.cooldownMs ? "half-open" : "open";
  }

  /**
   * Runs `fn` through the breaker. `isFailure` overrides the instance classifier for this call, so callers can
   * decide per request what counts as an upstream failure without configuring a shared breaker.
   */
  async exec<T>(fn: () => Promise<T>, isFailure: (error: unknown) => boolean = this.isFailure): Promise<T> {
    const state = this.state;
    if (state === "open") throw new CircuitOpenError(this.cooldownMs - (this.now() - (this.openedAt ?? 0)));
    const isProbe = state === "half-open";
    if (isProbe) {
      if (this.probeInFlight) throw new CircuitOpenError(this.cooldownMs);
      this.probeInFlight = true;
    }
    const epoch = this.epoch;
    try {
      const result = await fn();
      // A late success from a request admitted before the circuit (re)opened must not close it.
      if (epoch === this.epoch) {
        this.failures = 0;
        this.openedAt = null;
      }
      return result;
    } catch (error) {
      if (epoch === this.epoch && isFailure(error)) {
        this.failures += 1;
        if (isProbe || this.failures >= this.threshold) {
          this.openedAt = this.now();
          this.epoch += 1;
        }
      }
      throw error;
    } finally {
      if (isProbe) this.probeInFlight = false;
    }
  }
}
