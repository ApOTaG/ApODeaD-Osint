// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode, InvestigationEvent } from "@/server/core/types";
import {
  MAX_STEP_MS, MIN_STEP_MS, buildIndex, clampSeq, connectionLabel, createIndexCache, formatClock, formatOffset, maxSeq,
  pageStep, playTimeAtSeq, positionAtSeq, seqAtPlayTime, seqForKey, seqFraction, seqFromPointer, sliderValueText,
  snapSeq, summaryAtSeq, waveAtSeq,
} from "./replayMath";

const T0 = Date.parse("2026-10-26T12:00:00.000Z");
const iso = (ms: number) => new Date(T0 + ms).toISOString();
const base = (seq: number, ms: number, inv = "inv1") => ({ investigationId: inv, seq, ts: iso(ms) });

const nodeOf = (id: string): GraphNode => ({
  id, key: id, type: "domain", value: id, label: id, firstSeen: iso(0), lastSeen: iso(0),
  sources: [], confidence: 0.5, attrs: {}, tags: [], depth: 0, evidenceCount: 0,
});
const edgeOf = (id: string): GraphEdge => ({
  id, key: id, type: "resolves_to", source: "a", target: "b", firstSeen: iso(0), lastSeen: iso(0),
  sources: [], confidence: 0.5, attrs: {},
});

function sample(inv = "inv1"): InvestigationEvent[] {
  return [
    { ...base(0, 0, inv), type: "wave.started", wave: 0, frontier: 1 },
    { ...base(1, 10, inv), type: "node.added", node: nodeOf("a"), parentId: null },
    { ...base(2, 5000, inv), type: "node.added", node: nodeOf("b"), parentId: "a" },
    { ...base(3, 5100, inv), type: "edge.added", edge: edgeOf("e1") },
    { ...base(4, 5200, inv), type: "node.updated", node: nodeOf("a") },
    { ...base(5, 5300, inv), type: "wave.finished", wave: 0, nodes: 2, edges: 1 },
    { ...base(6, 5400, inv), type: "wave.started", wave: 1, frontier: 2 },
    { ...base(7, 5500, inv), type: "node.added", node: nodeOf("c"), parentId: "b" },
  ];
}

describe("buildIndex / summaryAtSeq", () => {
  const idx = buildIndex(sample());
  it("computes max seq and prefix counts", () => {
    expect(maxSeq(idx)).toBe(7);
    expect(summaryAtSeq(idx, 0)).toMatchObject({ nodes: 0, edges: 0 });
    expect(summaryAtSeq(idx, 1).nodes).toBe(1);
    expect(summaryAtSeq(idx, 3)).toMatchObject({ nodes: 2, edges: 1 });
    expect(summaryAtSeq(idx, 4)).toMatchObject({ nodes: 2, edges: 1 }); // node.updated does not add
    expect(summaryAtSeq(idx, 99)).toMatchObject({ nodes: 3, edges: 1 });
  });
  it("handles cursor before the first event and empty logs", () => {
    expect(summaryAtSeq(idx, -1)).toEqual({ nodes: 0, edges: 0, tsMs: null, offsetMs: 0 });
    const empty = buildIndex([]);
    expect(maxSeq(empty)).toBe(0);
    expect(summaryAtSeq(empty, 0).tsMs).toBeNull();
  });
  it("reports timestamp and offset", () => {
    expect(summaryAtSeq(idx, 2)).toMatchObject({ tsMs: T0 + 5000, offsetMs: 5000 });
  });
});

describe("positionAtSeq with gaps", () => {
  const events: InvestigationEvent[] = [
    { ...base(0, 0), type: "wave.started", wave: 0, frontier: 1 },
    { ...base(10, 10), type: "wave.finished", wave: 0, nodes: 0, edges: 0 },
    { ...base(20, 20), type: "wave.started", wave: 1, frontier: 1 },
  ];
  const idx = buildIndex(events);
  it("finds the last event at or before the seq", () => {
    expect(positionAtSeq(idx, 5)).toBe(0);
    expect(positionAtSeq(idx, 10)).toBe(1);
    expect(positionAtSeq(idx, 19)).toBe(1);
    expect(positionAtSeq(idx, 500)).toBe(2);
    expect(positionAtSeq(idx, -3)).toBe(-1);
  });
});

describe("waves", () => {
  const idx = buildIndex(sample());
  it("collects start and end markers", () => {
    expect(idx.waves).toEqual([
      { seq: 0, wave: 0, kind: "start" },
      { seq: 5, wave: 0, kind: "end" },
      { seq: 6, wave: 1, kind: "start" },
    ]);
  });
  it("returns the active wave at a seq", () => {
    expect(waveAtSeq(idx, 0)).toBe(0);
    expect(waveAtSeq(idx, 5)).toBe(0);
    expect(waveAtSeq(idx, 7)).toBe(1);
    expect(waveAtSeq(buildIndex([]), 3)).toBeNull();
  });
});

describe("playback clock", () => {
  const idx = buildIndex(sample());
  it("compresses gaps to the min/max step", () => {
    // gap 0->10ms clamps to MIN, 10->5000ms clamps to MAX, then 100ms gaps stay as-is
    expect(playTimeAtSeq(idx, 0)).toBe(0);
    expect(playTimeAtSeq(idx, 1)).toBe(MIN_STEP_MS);
    expect(playTimeAtSeq(idx, 2)).toBe(MIN_STEP_MS + MAX_STEP_MS);
    expect(playTimeAtSeq(idx, 3)).toBe(MIN_STEP_MS + MAX_STEP_MS + 100);
  });
  it("maps playback time back to a seq monotonically", () => {
    expect(seqAtPlayTime(idx, 0)).toBe(0);
    expect(seqAtPlayTime(idx, MIN_STEP_MS)).toBe(1);
    expect(seqAtPlayTime(idx, MIN_STEP_MS + MAX_STEP_MS - 1)).toBe(1);
    expect(seqAtPlayTime(idx, 1e9)).toBe(7);
    let prev = -1;
    for (let t = 0; t < 2000; t += 25) {
      const s = seqAtPlayTime(idx, t);
      expect(s).toBeGreaterThanOrEqual(prev);
      prev = s;
    }
  });
});

describe("createIndexCache", () => {
  it("returns the same object for the same log and length", () => {
    const get = createIndexCache();
    const events = sample();
    expect(get(events)).toBe(get(events));
  });
  it("extends incrementally when the log only grows", () => {
    const get = createIndexCache();
    const events = sample();
    const first = get(events.slice(0, 4));
    expect(first.length).toBe(4);
    const second = get(events);
    expect(second.length).toBe(8);
    expect(summaryAtSeq(second, 7)).toMatchObject({ nodes: 3, edges: 1 });
    // the older wrapper is still bounded by its own length, including its wave markers
    expect(maxSeq(first)).toBe(3);
    expect(summaryAtSeq(first, 99)).toMatchObject({ nodes: 2, edges: 1 });
    expect(first.waveCount).toBe(1);
    expect(second.waveCount).toBe(3);
    expect(waveAtSeq(first, 99)).toBe(0);
    expect(waveAtSeq(second, 99)).toBe(1);
  });
  it("keeps independent caches per instance", () => {
    const a = createIndexCache();
    const b = createIndexCache();
    expect(a(sample("inv1")).investigationId).toBe("inv1");
    expect(b(sample("inv2")).investigationId).toBe("inv2");
    expect(a(sample("inv1").slice(0, 2)).length).toBe(2);
  });
  it("rebuilds for a different investigation", () => {
    const get = createIndexCache();
    get(sample("inv1"));
    const idx = get(sample("inv2").slice(0, 3));
    expect(idx.length).toBe(3);
    expect(idx.investigationId).toBe("inv2");
    expect(summaryAtSeq(idx, 99).nodes).toBe(2);
  });
  it("rebuilds when the prefix changed", () => {
    const get = createIndexCache();
    get(sample());
    const changed = sample().slice(0, 6).map((e, i) => (i === 3 ? { ...e, ts: iso(9999) } : e));
    const idx = get(changed);
    expect(idx.length).toBe(6);
    expect(idx.tsMs[3]).toBe(T0 + 9999);
  });
});

describe("keyboard / pointer mapping (by event position)", () => {
  // seqs are deliberately non-contiguous: 0, 10, 20, 40, 50
  const gappy: InvestigationEvent[] = [0, 10, 20, 40, 50].map((seq, i) => ({
    ...base(seq, i * 100), type: "node.added", node: nodeOf(`n${seq}`), parentId: null,
  }));
  const idx = buildIndex(gappy);

  it("steps to the neighbouring event, never to a seq that has no event", () => {
    expect(seqForKey("ArrowRight", idx, 0)).toBe(10);
    expect(seqForKey("ArrowUp", idx, 10)).toBe(20);
    expect(seqForKey("ArrowRight", idx, 20)).toBe(40);
    expect(seqForKey("ArrowLeft", idx, 40)).toBe(20);
    expect(seqForKey("ArrowDown", idx, 0)).toBe(0);
    expect(seqForKey("ArrowRight", idx, 50)).toBe(50);
  });
  it("treats an in-between cursor as the preceding event", () => {
    expect(seqForKey("ArrowRight", idx, 25)).toBe(40);
    expect(seqForKey("ArrowLeft", idx, 25)).toBe(10);
  });
  it("pages, Home and End", () => {
    expect(seqForKey("PageUp", idx, 0)).toBe(50);
    expect(seqForKey("PageDown", idx, 50)).toBe(0);
    expect(seqForKey("Home", idx, 40)).toBe(0);
    expect(seqForKey("End", idx, 0)).toBe(50);
    expect(seqForKey("a", idx, 0)).toBeNull();
    expect(seqForKey("ArrowRight", buildIndex([]), 0)).toBeNull();
  });
  it("sizes pages from the event count", () => {
    expect(pageStep(20)).toBe(10);
    expect(pageStep(1000)).toBe(100);
  });
  it("clamps raw seqs", () => {
    expect(clampSeq(150, 100)).toBe(100);
    expect(clampSeq(-4, 100)).toBe(0);
    expect(clampSeq(Number.NaN, 100)).toBe(0);
  });
  it("snaps seqs to existing events", () => {
    expect(snapSeq(idx, 25)).toBe(20);
    expect(snapSeq(idx, -5)).toBe(0);
    expect(snapSeq(idx, 999)).toBe(50);
    expect(snapSeq(buildIndex([]), 3)).toBe(0);
  });
  it("maps pointer positions to event seqs", () => {
    expect(seqFromPointer(100, 100, 200, idx)).toBe(0);
    expect(seqFromPointer(200, 100, 200, idx)).toBe(20); // 50% of 50 = 25 -> 20
    expect(seqFromPointer(999, 100, 200, idx)).toBe(50);
    expect(seqFromPointer(0, 100, 200, idx)).toBe(0);
    expect(seqFromPointer(10, 0, 0, idx)).toBe(0);
    expect(seqFraction(25, 100)).toBe(0.25);
    expect(seqFraction(5, 0)).toBe(0);
  });
});

describe("formatting", () => {
  it("formats clock and offset", () => {
    expect(formatClock(T0 + 3 * 1000)).toBe("12:00:03 UTC");
    expect(formatOffset(65300)).toBe("+1:05.3");
    expect(formatOffset(-5)).toBe("+0:00.0");
  });
  it("builds slider value text", () => {
    const idx = buildIndex(sample());
    const summary = summaryAtSeq(idx, 3);
    expect(sliderValueText({ live: false, seq: 3, max: 7, summary, wave: 0 }))
      .toBe("Event 3 of 7, wave 0, 12:00:05 UTC, 2 nodes, 1 edges");
    expect(sliderValueText({ live: true, seq: 7, max: 7, summary: summaryAtSeq(idx, 7), wave: null }))
      .toBe("Live, 12:00:05 UTC, 3 nodes, 1 edges");
  });
});

describe("connectionLabel", () => {
  it("labels every state", () => {
    expect(connectionLabel("live")).toBe("Receiving events");
    expect(connectionLabel("error")).toBe("Disconnected");
    expect(connectionLabel("closed")).toBe("Stream closed");
    expect(connectionLabel("connecting")).toBe("Connecting");
    expect(connectionLabel("idle")).toBe("Idle");
  });
});
