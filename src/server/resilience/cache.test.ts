// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it } from "vitest";
import { MemoryTtlCache } from "./cache";

function make(opts: { maxEntries?: number; maxTotalChars?: number } = {}) {
  let t = 0;
  const cache = new MemoryTtlCache({ ...opts, now: () => t });
  return { cache, advance: (ms: number) => (t += ms) };
}

describe("MemoryTtlCache", () => {
  it("stores and returns values until the TTL expires", async () => {
    const { cache, advance } = make();
    await cache.set("a", "1", 1000);
    expect(await cache.get("a")).toBe("1");
    advance(999);
    expect(await cache.get("a")).toBe("1");
    advance(1);
    expect(await cache.get("a")).toBeUndefined();
    expect(cache.size).toBe(0);
  });

  it("returns undefined for unknown keys", async () => {
    expect(await make().cache.get("missing")).toBeUndefined();
  });

  it("does not store with a non-positive TTL", async () => {
    const { cache } = make();
    await cache.set("a", "1", 0);
    await cache.set("b", "1", -5);
    await cache.set("c", "1", Number.NaN);
    expect(cache.size).toBe(0);
  });

  it("overwrites existing entries and refreshes their TTL", async () => {
    const { cache, advance } = make();
    await cache.set("a", "old", 1000);
    advance(900);
    await cache.set("a", "new", 1000);
    advance(900);
    expect(await cache.get("a")).toBe("new");
    expect(cache.size).toBe(1);
  });

  it("evicts the least recently used entry beyond maxEntries", async () => {
    const { cache } = make({ maxEntries: 2 });
    await cache.set("a", "1", 1000);
    await cache.set("b", "2", 1000);
    await cache.get("a"); // a is now most recent
    await cache.set("c", "3", 1000);
    expect(await cache.get("b")).toBeUndefined();
    expect(await cache.get("a")).toBe("1");
    expect(await cache.get("c")).toBe("3");
    expect(cache.size).toBe(2);
  });

  it("enforces the total size bound and skips oversize values", async () => {
    const { cache } = make({ maxTotalChars: 10 });
    await cache.set("a", "aaaaaa", 1000);
    await cache.set("b", "bbbbbb", 1000);
    expect(await cache.get("a")).toBeUndefined();
    expect(await cache.get("b")).toBe("bbbbbb");
    await cache.set("big", "x".repeat(11), 1000);
    expect(await cache.get("big")).toBeUndefined();
    expect(await cache.get("b")).toBe("bbbbbb");
  });

  it("validates options", () => {
    expect(() => new MemoryTtlCache({ maxEntries: 0 })).toThrow(RangeError);
    expect(() => new MemoryTtlCache({ maxTotalChars: 0 })).toThrow(RangeError);
  });
});
