// @part Q1 fixes | author: fixer-01
import { describe, expect, it } from "vitest";
import { createStreamLimiter } from "./streamLimit";

// @fix Q1-4 | author: fixer-01
describe("createStreamLimiter", () => {
  it("caps streams per client and frees a slot on release", () => {
    const limiter = createStreamLimiter(2, 10);
    const a = limiter.acquire("a");
    const b = limiter.acquire("a");
    expect(a && b).toBeTruthy();
    expect(limiter.acquire("a")).toBeNull();
    expect(limiter.acquire("other")).not.toBeNull();
    a?.();
    expect(limiter.acquire("a")).not.toBeNull();
  });

  it("caps the process total", () => {
    const limiter = createStreamLimiter(5, 3);
    const held = ["a", "b", "c"].map((id) => limiter.acquire(id));
    expect(held.every(Boolean)).toBe(true);
    expect(limiter.active).toBe(3);
    expect(limiter.acquire("d")).toBeNull();
    held[0]?.();
    expect(limiter.acquire("d")).not.toBeNull();
  });

  it("ignores a second release of the same stream", () => {
    const limiter = createStreamLimiter(1, 5);
    const release = limiter.acquire("a");
    release?.();
    release?.();
    expect(limiter.active).toBe(0);
    expect(limiter.acquire("a")).not.toBeNull();
    expect(limiter.acquire("a")).toBeNull();
  });
});
