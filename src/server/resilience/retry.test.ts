// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it, vi } from "vitest";
import { backoffDelay, parseRetryAfter, sleep, withRetry, type Sleep } from "./retry";

describe("backoffDelay", () => {
  it("grows exponentially with equal jitter and respects the cap", () => {
    expect(backoffDelay(0, 100, 10_000, () => 0)).toBe(50);
    expect(backoffDelay(0, 100, 10_000, () => 0.999)).toBe(99);
    expect(backoffDelay(1, 100, 10_000, () => 0)).toBe(100);
    expect(backoffDelay(3, 100, 10_000, () => 0)).toBe(400);
    expect(backoffDelay(10, 100, 1000, () => 0)).toBe(500);
    expect(backoffDelay(10, 100, 1000, () => 0.5)).toBe(750);
  });
  it("stays within [step/2, step) for any random() value", () => {
    for (const r of [0, 0.1, 0.5, 0.9999999, 1, 2, -1]) {
      const d = backoffDelay(2, 100, 10_000, () => r);
      expect(d).toBeGreaterThanOrEqual(200);
      expect(d).toBeLessThanOrEqual(400);
    }
  });
  it("does not overflow for huge attempt numbers", () => {
    expect(backoffDelay(10_000, 100, 5000, () => 0)).toBe(2500);
  });
});

describe("parseRetryAfter", () => {
  const now = Date.parse("2026-01-01T00:00:00Z");
  it("parses delta-seconds and caps", () => {
    expect(parseRetryAfter("2", now, 30_000)).toBe(2000);
    expect(parseRetryAfter(" 0 ", now, 30_000)).toBe(0);
    expect(parseRetryAfter("120", now, 30_000)).toBe(30_000);
  });
  it("parses HTTP dates relative to now", () => {
    expect(parseRetryAfter("Thu, 01 Jan 2026 00:00:05 GMT", now, 30_000)).toBe(5000);
    expect(parseRetryAfter("Wed, 31 Dec 2025 23:00:00 GMT", now, 30_000)).toBe(0);
    expect(parseRetryAfter("Thu, 01 Jan 2026 01:00:00 GMT", now, 30_000)).toBe(30_000);
  });
  it("returns undefined for absent or garbage values", () => {
    expect(parseRetryAfter(null, now, 1000)).toBeUndefined();
    expect(parseRetryAfter(undefined, now, 1000)).toBeUndefined();
    expect(parseRetryAfter("", now, 1000)).toBeUndefined();
    expect(parseRetryAfter("soon", now, 1000)).toBeUndefined();
    expect(parseRetryAfter("-5", now, 1000)).toBeUndefined();
    expect(parseRetryAfter("99999999999999", now, 1000)).toBeUndefined();
  });
});

describe("sleep", () => {
  it("resolves after the delay", async () => {
    vi.useFakeTimers();
    try {
      let done = false;
      const p = sleep(100).then(() => {
        done = true;
      });
      await vi.advanceTimersByTimeAsync(99);
      expect(done).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await p;
      expect(done).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
  it("rejects immediately when already aborted and on abort", async () => {
    const pre = new AbortController();
    pre.abort();
    await expect(sleep(10_000, pre.signal)).rejects.toMatchObject({ name: "AbortError" });
    const c = new AbortController();
    const p = sleep(10_000, c.signal);
    c.abort();
    await expect(p).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("withRetry", () => {
  const noSleep = () => vi.fn<Sleep>(async () => undefined);

  it("returns the first success without sleeping", async () => {
    const wait = noSleep();
    await expect(withRetry(async () => 7, { retries: 3, baseMs: 10, maxMs: 100, sleep: wait })).resolves.toBe(7);
    expect(wait).not.toHaveBeenCalled();
  });

  it("retries failures with growing, jittered delays then succeeds", async () => {
    const wait = noSleep();
    let calls = 0;
    const result = await withRetry(
      async (attempt) => {
        calls++;
        if (attempt < 3) throw new Error("boom");
        return "ok";
      },
      { retries: 5, baseMs: 100, maxMs: 10_000, random: () => 0, sleep: wait },
    );
    expect(result).toBe("ok");
    expect(calls).toBe(4);
    expect(wait.mock.calls.map((c) => c[0])).toEqual([50, 100, 200]);
  });

  it("rethrows the last error once retries are exhausted", async () => {
    const wait = noSleep();
    const fn = vi.fn(async (attempt: number) => {
      throw new Error(`fail ${attempt}`);
    });
    await expect(withRetry(fn, { retries: 2, baseMs: 1, maxMs: 2, sleep: wait })).rejects.toThrow("fail 2");
    expect(fn).toHaveBeenCalledTimes(3);
    expect(wait).toHaveBeenCalledTimes(2);
  });

  it("does not retry when retries is 0 or shouldRetry says no", async () => {
    const fn = vi.fn(async () => {
      throw new Error("nope");
    });
    await expect(withRetry(fn, { retries: 0, baseMs: 1, maxMs: 1, sleep: noSleep() })).rejects.toThrow("nope");
    expect(fn).toHaveBeenCalledTimes(1);
    const fn2 = vi.fn(async () => {
      throw new TypeError("fatal");
    });
    await expect(
      withRetry(fn2, { retries: 5, baseMs: 1, maxMs: 1, sleep: noSleep(), shouldRetry: (e) => !(e instanceof TypeError) }),
    ).rejects.toThrow("fatal");
    expect(fn2).toHaveBeenCalledTimes(1);
  });

  it("uses the larger of backoff and the server hint", async () => {
    const wait = noSleep();
    let n = 0;
    await withRetry(
      async () => {
        if (n++ < 2) throw new Error("rl");
        return 1;
      },
      {
        retries: 3,
        baseMs: 100,
        maxMs: 1000,
        random: () => 0,
        sleep: wait,
        retryAfterMs: () => (n === 1 ? 5000 : undefined),
      },
    );
    expect(wait.mock.calls.map((c) => c[0])).toEqual([5000, 100]);
  });

  it("stops retrying once the signal aborts", async () => {
    const c = new AbortController();
    const fn = vi.fn(async () => {
      c.abort();
      throw new Error("x");
    });
    await expect(withRetry(fn, { retries: 5, baseMs: 1, maxMs: 1, sleep: noSleep(), signal: c.signal })).rejects.toThrow("x");
    expect(fn).toHaveBeenCalledTimes(1);
  });

  it("validates its options", async () => {
    await expect(withRetry(async () => 1, { retries: -1, baseMs: 1, maxMs: 1 })).rejects.toThrow(RangeError);
    await expect(withRetry(async () => 1, { retries: 1.5, baseMs: 1, maxMs: 1 })).rejects.toThrow(RangeError);
    await expect(withRetry(async () => 1, { retries: 1, baseMs: 10, maxMs: 1 })).rejects.toThrow(RangeError);
    await expect(withRetry(async () => 1, { retries: 1, baseMs: Number.NaN, maxMs: 1 })).rejects.toThrow(RangeError);
  });
});
