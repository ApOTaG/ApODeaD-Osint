// @part W08 Graph view | author: writer-08
import { describe, expect, it, vi } from "vitest";
import { createGraph, loadSnapshotIntoGraph } from "./builder";
import { LayoutController, buildSyncPayload, type LayoutWorkerLike } from "./layoutController";
import type { LayoutInMessage, LayoutPositionsMessage } from "./layoutEngine";
import { FALLBACK_PALETTE } from "./palette";
import type { GraphEdge, GraphNode } from "@/server/core/types";

const TS = "2026-01-01T00:00:00.000Z";
const node = (id: string): GraphNode => ({
  id,
  key: id,
  type: "ip",
  value: id,
  label: id,
  firstSeen: TS,
  lastSeen: TS,
  sources: [],
  confidence: 1,
  attrs: {},
  tags: [],
  depth: 0,
  evidenceCount: 0,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id,
  key: id,
  type: "resolves_to",
  source,
  target,
  firstSeen: TS,
  lastSeen: TS,
  sources: [],
  confidence: 1,
  attrs: {},
});

class FakeWorker implements LayoutWorkerLike {
  sent: LayoutInMessage[] = [];
  terminated = false;
  onmessage: ((event: MessageEvent<LayoutPositionsMessage>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  postMessage(message: LayoutInMessage) {
    this.sent.push(message);
  }
  terminate() {
    this.terminated = true;
  }
  reply(msg: LayoutPositionsMessage) {
    this.onmessage?.({ data: msg } as MessageEvent<LayoutPositionsMessage>);
  }
}

function harness(reducedMotion = false) {
  const worker = new FakeWorker();
  const timers: { fn: () => void; ms: number }[] = [];
  let clock = 1000;
  const onPositions = vi.fn();
  const onError = vi.fn();
  const controller = new LayoutController({
    createWorker: () => worker,
    onPositions,
    onError,
    reducedMotion,
    now: () => clock,
    setTimer: (fn, ms) => {
      timers.push({ fn, ms });
      return timers.length;
    },
    clearTimer: () => {
      timers.length = 0;
    },
  });
  const graph = createGraph();
  loadSnapshotIntoGraph(
    graph,
    [node("a"), node("b"), node("c")],
    [edge("e1", "a", "b"), edge("e2", "b", "c")],
    FALLBACK_PALETTE,
  );
  return { worker, timers, controller, graph, onPositions, onError, advance: (ms: number) => (clock += ms) };
}

describe("buildSyncPayload", () => {
  it("flattens positions, pins and edge indices", () => {
    const { graph } = harness();
    graph.setNodeAttribute("b", "tx", 7);
    graph.setNodeAttribute("b", "ty", 9);
    const payload = buildSyncPayload(graph, new Set(["c"]));
    const idx = (id: string) => payload.ids.indexOf(id);
    expect(payload.positions[idx("b") * 2]).toBe(7);
    expect(payload.positions[idx("b") * 2 + 1]).toBe(9);
    expect(payload.fixed[idx("c")]).toBe(1);
    expect(payload.fixed[idx("a")]).toBe(0);
    expect(Array.from(payload.edges)).toEqual([idx("a"), idx("b"), idx("b"), idx("c")]);
  });
});

describe("LayoutController", () => {
  it("coalesces requests into one sync per interval", () => {
    const h = harness();
    h.controller.requestSync(h.graph, () => new Set());
    h.controller.requestSync(h.graph, () => new Set());
    h.controller.requestSync(h.graph, () => new Set());
    expect(h.timers).toHaveLength(1);
    expect(h.worker.sent).toHaveLength(0);
    h.timers[0]?.fn();
    expect(h.worker.sent).toHaveLength(1);
    expect(h.worker.sent[0]).toMatchObject({ type: "sync", epoch: 1, mode: "live" });
    expect(h.controller.settled).toBe(false);
  });

  it("uses converge mode and a longer interval for reduced motion", () => {
    const waitAfterFirstSync = (h: ReturnType<typeof harness>) => {
      h.controller.requestSync(h.graph, () => new Set());
      h.timers.shift()?.fn();
      h.advance(10);
      h.controller.requestSync(h.graph, () => new Set());
      return h.timers[0]?.ms ?? 0;
    };
    const live = harness(false);
    const reduced = harness(true);
    expect(waitAfterFirstSync(reduced)).toBeGreaterThan(waitAfterFirstSync(live));
    expect(reduced.worker.sent[0]).toMatchObject({ mode: "converge" });
    expect(live.worker.sent[0]).toMatchObject({ mode: "live" });
  });

  it("forwards results of the current epoch and drops stale ones", () => {
    const h = harness();
    h.controller.requestSync(h.graph, () => new Set());
    h.timers.shift()?.fn();
    const first = h.worker.sent[0] as { epoch: number };
    h.advance(500);
    h.controller.requestSync(h.graph, () => new Set());
    h.timers.shift()?.fn();
    const positions = new Float32Array(6);
    h.worker.reply({ type: "positions", epoch: first.epoch, positions, settled: false });
    expect(h.onPositions).not.toHaveBeenCalled();
    h.worker.reply({ type: "positions", epoch: first.epoch + 1, positions, settled: true });
    expect(h.onPositions).toHaveBeenCalledTimes(1);
    expect(h.onPositions.mock.calls[0]?.[0]).toHaveLength(3);
    expect(h.controller.settled).toBe(true);
  });

  it("reports worker failures and stops", () => {
    const h = harness();
    h.controller.requestSync(h.graph, () => new Set());
    h.timers.shift()?.fn();
    h.worker.onerror?.({ message: "boom" } as ErrorEvent);
    expect(h.onError).toHaveBeenCalledWith("boom");
    expect(h.controller.settled).toBe(true);
  });

  it("reports a worker that cannot be created", () => {
    const onError = vi.fn();
    const timers: (() => void)[] = [];
    const c = new LayoutController({
      createWorker: () => {
        throw new Error("no workers");
      },
      onPositions: vi.fn(),
      onError,
      reducedMotion: false,
      setTimer: (fn) => timers.push(fn),
    });
    c.requestSync(createGraph(), () => new Set());
    timers[0]?.();
    expect(onError).toHaveBeenCalledWith("no workers");
  });

  it("dispose terminates the worker and ignores later requests", () => {
    const h = harness();
    h.controller.requestSync(h.graph, () => new Set());
    h.timers.shift()?.fn();
    h.controller.dispose();
    expect(h.worker.terminated).toBe(true);
    h.controller.requestSync(h.graph, () => new Set());
    expect(h.timers).toHaveLength(0);
  });
});
