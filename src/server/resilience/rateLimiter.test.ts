// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it, vi } from "vitest";
import { TokenBucket } from "./rateLimiter";

function setup(spec: { requests: number; perMs: number; burst?: number }) {
  let t = 1_000_000;
  const sleeps: number[] = [];
  const wait = vi.fn(async (ms: number) => {
    sleeps.push(ms);
  });
  const bucket = new TokenBucket(spec, () => t, wait);
  return { bucket, sleeps, wait, advance: (ms: number) => (t += ms) };
}

describe("TokenBucket", () => {
  it("starts full and tryAcquire drains the burst", () => {
    const { bucket } = setup({ requests: 3, perMs: 1000 });
    expect([bucket.tryAcquire(), bucket.tryAcquire(), bucket.tryAcquire(), bucket.tryAcquire()]).toEqual([true, true, true, false]);
  });

  it("honours an explicit burst capacity", () => {
    const { bucket } = setup({ requests: 1, perMs: 1000, burst: 2 });
    expect([bucket.tryAcquire(), bucket.tryAcquire(), bucket.tryAcquire()]).toEqual([true, true, false]);
  });

  it("refills continuously and never exceeds capacity", () => {
    const { bucket, advance } = setup({ requests: 2, perMs: 1000 });
    bucket.tryAcquire();
    bucket.tryAcquire();
    expect(bucket.tryAcquire()).toBe(false);
    advance(499);
    expect(bucket.tryAcquire()).toBe(false);
    advance(1);
    expect(bucket.tryAcquire()).toBe(true);
    advance(60_000);
    expect([bucket.tryAcquire(), bucket.tryAcquire(), bucket.tryAcquire()]).toEqual([true, true, false]);
  });

  it("acquire returns immediately while tokens remain", async () => {
    const { bucket, wait } = setup({ requests: 2, perMs: 1000 });
    await bucket.acquire();
    await bucket.acquire();
    expect(wait).not.toHaveBeenCalled();
  });

  it("acquire waits for the exact token debt, in order", async () => {
    const { bucket, sleeps } = setup({ requests: 1, perMs: 1000 });
    await bucket.acquire();
    await bucket.acquire();
    expect(sleeps).toEqual([1000]);
    const third = bucket.acquire();
    const fourth = bucket.acquire();
    await Promise.all([third, fourth]);
    expect(sleeps).toEqual([1000, 2000, 3000]);
  });

  it("concurrent waiters do not all wake at once", async () => {
    const { bucket, sleeps } = setup({ requests: 10, perMs: 1000 });
    await Promise.all(Array.from({ length: 13 }, () => bucket.acquire()));
    expect(sleeps).toEqual([100, 200, 300]);
  });

  it("refunds the reserved token when the wait is aborted", async () => {
    let t = 0;
    const bucket = new TokenBucket({ requests: 1, perMs: 1000 }, () => t, (_ms, signal) =>
      new Promise<void>((_resolve, reject) => {
        signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      }),
    );
    await bucket.acquire();
    const c = new AbortController();
    const pending = bucket.acquire(c.signal);
    c.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    t += 1000;
    expect(bucket.tryAcquire()).toBe(true);
  });

  it("rejects immediately for an already-aborted signal without consuming a token", async () => {
    const { bucket } = setup({ requests: 1, perMs: 1000 });
    const c = new AbortController();
    c.abort();
    await expect(bucket.acquire(c.signal)).rejects.toMatchObject({ name: "AbortError" });
    expect(bucket.tryAcquire()).toBe(true);
  });

  it("validates the spec", () => {
    expect(() => new TokenBucket({ requests: 0, perMs: 1000 })).toThrow(RangeError);
    expect(() => new TokenBucket({ requests: 1, perMs: 0 })).toThrow(RangeError);
    expect(() => new TokenBucket({ requests: 1, perMs: 1000, burst: 0 })).toThrow(RangeError);
    expect(() => new TokenBucket({ requests: Number.NaN, perMs: 1000 })).toThrow(RangeError);
  });

  it("copes with a clock that moves backwards", () => {
    let t = 5000;
    const bucket = new TokenBucket({ requests: 1, perMs: 1000 }, () => t);
    expect(bucket.tryAcquire()).toBe(true);
    t = 1000;
    expect(bucket.tryAcquire()).toBe(false);
  });
});
