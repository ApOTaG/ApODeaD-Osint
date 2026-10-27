// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it, vi } from "vitest";
import type { GraphNode, InvestigationEvent } from "@/server/core/types";
import { createFrameCoalescer } from "./frameCoalescer";
import { buildIndex, createIndexCache } from "./replayMath";
import type { ReplaySpeed } from "./replayMath";
import { MAX_FRAME_DELTA_MS, advancePlayback, startPlayback, startPlaybackLoop } from "./replayPlayer";
import type { FrameClock } from "./replayPlayer";

const T0 = Date.parse("2026-10-26T12:00:00.000Z");
const nodeOf = (id: string): GraphNode => ({
  id, key: id, type: "domain", value: id, label: id, firstSeen: new Date(T0).toISOString(), lastSeen: new Date(T0).toISOString(),
  sources: [], confidence: 0.5, attrs: {}, tags: [], depth: 0, evidenceCount: 0,
});
/** n events, 100ms apart (inside the min/max step range so the playback clock is 100ms per event). */
function log(n: number, startSeq = 0): InvestigationEvent[] {
  return Array.from({ length: n }, (_, i) => ({
    investigationId: "inv", seq: startSeq + i, ts: new Date(T0 + (startSeq + i) * 100).toISOString(),
    type: "node.added" as const, node: nodeOf(`n${startSeq + i}`), parentId: null,
  }));
}

function fakeClock() {
  let now = 0;
  let nextId = 1;
  const queue = new Map<number, (t: number) => void>();
  const clock: FrameClock = {
    now: () => now,
    request: (cb) => { const id = nextId++; queue.set(id, cb); return id; },
    cancel: (id) => { queue.delete(id); },
  };
  const frame = (ms: number) => {
    now += ms;
    const due = [...queue.entries()];
    queue.clear();
    for (const [, cb] of due) cb(now);
  };
  return { clock, frame, pending: () => queue.size };
}

describe("startPlayback", () => {
  const idx = buildIndex(log(10));
  it("restarts from the first event when started at the live edge", () => {
    expect(startPlayback(idx, null)).toEqual({ state: { clock: 0, lastSeq: 0 }, initialCursor: 0 });
  });
  it("resumes from the cursor without republishing it", () => {
    const start = startPlayback(idx, 4);
    expect(start.initialCursor).toBeNull();
    expect(start.state).toEqual({ clock: 400, lastSeq: 4 });
  });
  it("has nothing to publish for an empty log", () => {
    expect(startPlayback(buildIndex([]), null).initialCursor).toBeNull();
  });
});

describe("advancePlayback", () => {
  const idx = buildIndex(log(10)); // playT = 0,100,...,900
  const start = { clock: 0, lastSeq: 0 };

  it("publishes the cursor only when it changes", () => {
    const a = advancePlayback(start, 50, 1, idx);
    expect(a).toMatchObject({ cursor: undefined, finished: false });
    const b = advancePlayback(a.state, 60, 1, idx);
    expect(b).toMatchObject({ cursor: 1, finished: false });
  });
  it("scales with speed", () => {
    expect(advancePlayback(start, 100, 1, idx).cursor).toBe(1);
    expect(advancePlayback(start, 100, 4, idx).cursor).toBe(4);
    const fast = advancePlayback({ clock: 0, lastSeq: 0 }, 50, 16 as ReplaySpeed, idx);
    expect(fast.cursor).toBe(8);
  });
  it("caps a long frame so a hidden tab does not skip the replay", () => {
    const step = advancePlayback(start, 60_000, 1, idx);
    expect(step.state.clock).toBe(MAX_FRAME_DELTA_MS);
    expect(step.finished).toBe(false);
  });
  it("returns to live when the end of the log is reached", () => {
    const step = advancePlayback({ clock: 850, lastSeq: 8 }, 100, 1, idx);
    expect(step).toMatchObject({ cursor: null, finished: true });
  });
  it("finishes immediately for an empty log", () => {
    expect(advancePlayback(start, 16, 1, buildIndex([]))).toMatchObject({ cursor: null, finished: true });
  });
});

describe("startPlaybackLoop", () => {
  function harness(events: InvestigationEvent[], cursor: number | null, speed: ReplaySpeed = 1) {
    const { clock, frame, pending } = fakeClock();
    let index = buildIndex(events);
    let cur = cursor;
    let spd = speed;
    const published: (number | null)[] = [];
    const onFinished = vi.fn();
    const stop = startPlaybackLoop({
      getIndex: () => index, getCursor: () => cur, getSpeed: () => spd,
      setCursor: (c) => { cur = c; published.push(c); }, onFinished, clock,
    });
    return {
      frame, pending, stop, published, onFinished,
      setIndex: (e: InvestigationEvent[]) => { index = buildIndex(e); },
      setSpeed: (s: ReplaySpeed) => { spd = s; },
      cursor: () => cur,
    };
  }

  it("plays from live: publishes the first event, steps forward, then returns to live and stops", () => {
    const h = harness(log(5), null);
    expect(h.published).toEqual([0]);
    for (let i = 0; i < 8; i++) h.frame(50);
    expect(h.published[0]).toBe(0);
    expect(h.published.slice(0, -1)).toEqual([0, 1, 2, 3]);
    expect(h.published[h.published.length - 1]).toBeNull();
    expect(h.onFinished).toHaveBeenCalledTimes(1);
    expect(h.pending()).toBe(0);
    expect(h.cursor()).toBeNull();
  });

  it("resumes from a scrubbed cursor", () => {
    const h = harness(log(10), 5);
    expect(h.published).toEqual([]);
    h.frame(100);
    expect(h.published).toEqual([6]);
  });

  it("honours speed changes mid-playback", () => {
    const h = harness(log(40), 0, 1);
    h.frame(100);
    h.setSpeed(16);
    h.frame(100);
    expect(h.cursor()).toBe(17);
  });

  it("keeps following a log that grows while playing", () => {
    const h = harness(log(5), 3);
    h.setIndex(log(30));
    for (let i = 0; i < 6; i++) h.frame(100);
    expect(h.cursor()).toBe(9);
    expect(h.onFinished).not.toHaveBeenCalled();
  });

  it("stops cleanly when cancelled", () => {
    const h = harness(log(10), 0);
    h.frame(100);
    const count = h.published.length;
    h.stop();
    h.frame(100);
    expect(h.published).toHaveLength(count);
    expect(h.pending()).toBe(0);
    expect(h.onFinished).not.toHaveBeenCalled();
  });

  it("works against the incremental index cache", () => {
    const get = createIndexCache();
    expect(get(log(3)).length).toBe(3);
    expect(get(log(6)).length).toBe(6);
  });
});

describe("createFrameCoalescer", () => {
  function setup() {
    let nextId = 1;
    const queue = new Map<number, () => void>();
    const clock = {
      request: (cb: () => void) => { const id = nextId++; queue.set(id, cb); return id; },
      cancel: (id: number) => { queue.delete(id); },
    };
    const commit = vi.fn();
    const coalescer = createFrameCoalescer<number | null>(commit, clock);
    const flush = () => { const due = [...queue.values()]; queue.clear(); due.forEach((cb) => cb()); };
    return { coalescer, commit, flush, size: () => queue.size };
  }

  it("commits only the latest value once per frame", () => {
    const { coalescer, commit, flush, size } = setup();
    coalescer.schedule(1);
    coalescer.schedule(2);
    coalescer.schedule(3);
    expect(size()).toBe(1);
    flush();
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit).toHaveBeenCalledWith(3);
    coalescer.schedule(4);
    flush();
    expect(commit).toHaveBeenLastCalledWith(4);
  });

  it("can commit null (live)", () => {
    const { coalescer, commit, flush } = setup();
    coalescer.schedule(null);
    flush();
    expect(commit).toHaveBeenCalledWith(null);
  });

  it("a cancelled drag value never fires after an explicit action (go live race)", () => {
    const { coalescer, commit, flush, size } = setup();
    coalescer.schedule(42);
    coalescer.cancel();
    expect(size()).toBe(0);
    flush();
    expect(commit).not.toHaveBeenCalled();
    coalescer.schedule(7); // still usable afterwards
    flush();
    expect(commit).toHaveBeenCalledWith(7);
  });
});
