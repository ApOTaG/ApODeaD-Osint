// @part W01 Security core + HTTP resilience | author: writer-01

export type Sleep = (ms: number, signal?: AbortSignal) => Promise<void>;

const abortError = (): Error => new DOMException("The operation was aborted", "AbortError");

/** Abortable timer. Rejects with an AbortError as soon as `signal` aborts. */
export const sleep: Sleep = (ms, signal) =>
  new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError());
      return;
    }
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(abortError());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, Math.max(0, ms));
    signal?.addEventListener("abort", onAbort, { once: true });
  });

/**
 * Exponential backoff with "equal jitter": half of the (capped) exponential step is guaranteed, the other half is
 * random. `attempt` is 0-based (0 = delay before the first retry).
 */
export function backoffDelay(attempt: number, baseMs: number, maxMs: number, random: () => number = Math.random): number {
  const step = Math.min(maxMs, baseMs * 2 ** Math.min(attempt, 30));
  const half = step / 2;
  return Math.floor(half + Math.min(0.999999, Math.max(0, random())) * half);
}

/**
 * Parses a Retry-After header (delta-seconds or HTTP-date) into milliseconds, capped at `capMs`.
 * Returns undefined when absent or unparseable.
 */
export function parseRetryAfter(value: string | null | undefined, nowMs: number, capMs: number): number | undefined {
  if (value === null || value === undefined) return undefined;
  const v = value.trim();
  if (v === "") return undefined;
  if (/^\d{1,9}$/.test(v)) return Math.min(capMs, Number(v) * 1000);
  if (!/[a-z]/i.test(v)) return undefined; // HTTP-dates contain day/month names; reject bare numbers like "-5"
  const at = Date.parse(v);
  if (Number.isNaN(at)) return undefined;
  return Math.min(capMs, Math.max(0, at - nowMs));
}

export interface RetryOptions {
  /** Number of retries after the first attempt (0 = no retries). */
  retries: number;
  baseMs: number;
  maxMs: number;
  random?: () => number;
  /** Decides whether a thrown error is retried. Default: every error. */
  shouldRetry?: (error: unknown, attempt: number) => boolean;
  /** Optional server-provided minimum delay (e.g. Retry-After), already capped by the caller. */
  retryAfterMs?: (error: unknown) => number | undefined;
  sleep?: Sleep;
  /** Aborts waiting between attempts. */
  signal?: AbortSignal;
}

/** Runs `fn`, retrying failures with jittered exponential backoff. The last error is rethrown unchanged. */
export async function withRetry<T>(fn: (attempt: number) => Promise<T>, opts: RetryOptions): Promise<T> {
  const { retries, baseMs, maxMs } = opts;
  if (!Number.isInteger(retries) || retries < 0) throw new RangeError("retries must be a non-negative integer");
  if (!(baseMs >= 0) || !(maxMs >= baseMs)) throw new RangeError("require 0 <= baseMs <= maxMs");
  const wait = opts.sleep ?? sleep;
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn(attempt);
    } catch (error) {
      if (attempt >= retries || opts.signal?.aborted || (opts.shouldRetry && !opts.shouldRetry(error, attempt))) {
        throw error;
      }
      const jittered = backoffDelay(attempt, baseMs, maxMs, opts.random);
      const hinted = opts.retryAfterMs?.(error);
      await wait(hinted === undefined ? jittered : Math.max(jittered, hinted), opts.signal);
    }
  }
}
