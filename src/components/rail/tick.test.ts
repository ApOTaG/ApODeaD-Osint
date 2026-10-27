// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it } from "vitest";
import { attemptRetry } from "./retry";
import { runTick } from "./tick";
import type { FrameScheduler } from "./tick";

function fakeScheduler() {
  let clock = 0;
  let nextId = 1;
  const queue = new Map<number, (now: number) => void>();
  const scheduler: FrameScheduler = {
    now: () => clock,
    request: (cb) => {
      const id = nextId++;
      queue.set(id, cb);
      return id;
    },
    cancel: (id) => {
      queue.delete(id);
    },
  };
  /** Advance the clock and fire every pending frame callback once. */
  const advance = (ms: number) => {
    clock += ms;
    const pending = [...queue.entries()];
    queue.clear();
    for (const [, cb] of pending) cb(clock);
  };
  return { scheduler, advance, pending: () => queue.size };
}

describe("runTick", () => {
  it("eases monotonically and lands exactly on the target", () => {
    const { scheduler, advance, pending } = fakeScheduler();
    const seen: number[] = [];
    runTick({ from: 0, to: 100, durationMs: 600, scheduler, onValue: (v) => seen.push(v) });
    for (let i = 0; i < 10; i++) advance(100);
    expect(seen[seen.length - 1]).toBe(100);
    expect([...seen].sort((a, b) => a - b)).toEqual(seen);
    expect(seen.length).toBeLessThanOrEqual(7);
    expect(pending()).toBe(0);
  });
  it("jumps straight to the target when nothing changes or no duration", () => {
    const { scheduler, pending } = fakeScheduler();
    const seen: number[] = [];
    runTick({ from: 5, to: 5, durationMs: 600, scheduler, onValue: (v) => seen.push(v) });
    runTick({ from: 1, to: 9, durationMs: 0, scheduler, onValue: (v) => seen.push(v) });
    expect(seen).toEqual([5, 9]);
    expect(pending()).toBe(0);
  });
  it("stops emitting after cancel", () => {
    const { scheduler, advance, pending } = fakeScheduler();
    const seen: number[] = [];
    const cancel = runTick({ from: 0, to: 50, durationMs: 600, scheduler, onValue: (v) => seen.push(v) });
    advance(100);
    const count = seen.length;
    cancel();
    advance(100);
    expect(seen).toHaveLength(count);
    expect(pending()).toBe(0);
  });
});

describe("attemptRetry", () => {
  it("reports success", async () => {
    await expect(attemptRetry(() => Promise.resolve())).resolves.toBe("ok");
  });
  it("folds rejections and sync throws into failed", async () => {
    await expect(attemptRetry(() => Promise.reject(new Error("x")))).resolves.toBe("failed");
    await expect(
      attemptRetry(() => {
        throw new Error("sync");
      }),
    ).resolves.toBe("failed");
  });
});
