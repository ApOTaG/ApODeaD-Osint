// @part W08 Graph view | author: writer-08
import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode } from "@/server/core/types";
import { createGraph, hash01, loadSnapshotIntoGraph, type AppGraph } from "./builder";
import { FALLBACK_PALETTE } from "./palette";
import {
  RefreshQueue,
  SettingsGate,
  applyRefreshPlan,
  mergePlans,
  planViewRefresh,
  type RefreshOptions,
  type ViewFocus,
} from "./sigmaGate";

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

function bigGraph(n: number): AppGraph {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  for (let i = 0; i < n; i++) {
    nodes.push(node(`n${i}`));
    if (i > 0) edges.push(edge(`e${i}`, `n${Math.floor(hash01(`p${i}`) * i)}`, `n${i}`));
  }
  const g = createGraph();
  loadSnapshotIntoGraph(g, nodes, edges, FALLBACK_PALETTE);
  return g;
}

const none: ViewFocus = {
  hovered: null,
  selected: null,
  focusNodes: null,
  focusIsPath: false,
  pathEdges: new Set(),
  pinned: new Set(),
};
function hoverFocus(g: AppGraph, id: string | null): ViewFocus {
  if (id === null) return none;
  const focus = new Set<string>([id]);
  g.forEachNeighbor(id, (n) => focus.add(n));
  return { ...none, hovered: id, focusNodes: focus };
}

class FakeSigma {
  refreshCalls: RefreshOptions[] = [];
  settingCalls: [string, unknown][] = [];
  failPartial = false;
  refresh(opts: RefreshOptions = {}) {
    if (this.failPartial && opts.partialGraph) throw new Error("node can't be repaint");
    this.refreshCalls.push(opts);
  }
  setSetting(key: string, value: unknown) {
    this.settingCalls.push([key, value]);
  }
  get fullRefreshes() {
    return this.refreshCalls.filter((c) => !c.partialGraph).length;
  }
}

describe("planViewRefresh", () => {
  const g = bigGraph(60);

  it("returns null when nothing visible changed", () => {
    expect(planViewRefresh(none, none, g)).toBeNull();
    const h = hoverFocus(g, "n5");
    expect(planViewRefresh(h, h, g)).toBeNull();
  });

  it("touches everything only when entering or leaving a dimmed state", () => {
    expect(planViewRefresh(none, hoverFocus(g, "n5"), g)).toEqual({ nodes: "all", edges: "all" });
    expect(planViewRefresh(hoverFocus(g, "n5"), none, g)).toEqual({ nodes: "all", edges: "all" });
  });

  it("limits a hover-to-hover move to the changed neighbourhoods and their edges", () => {
    const plan = planViewRefresh(hoverFocus(g, "n5"), hoverFocus(g, "n6"), g);
    expect(plan).not.toBeNull();
    expect(plan?.nodes).not.toBe("all");
    const nodes = plan?.nodes as Set<string>;
    expect(nodes.has("n5") && nodes.has("n6")).toBe(true);
    expect(nodes.size).toBeLessThan(g.order / 2);
    for (const e of plan?.edges as Set<string>) {
      const [s, t] = g.extremities(e);
      expect(nodes.has(s) || nodes.has(t)).toBe(true);
    }
  });

  it("covers selection and pin changes with just those nodes", () => {
    const sel = planViewRefresh({ ...none, selected: "n1" }, { ...none, selected: "n2" }, g);
    expect([...(sel?.nodes as Set<string>)].sort()).toEqual(["n1", "n2"]);
    const pin = planViewRefresh(none, { ...none, pinned: new Set(["n3"]) }, g);
    expect([...(pin?.nodes as Set<string>)]).toEqual(["n3"]);
  });

  it("includes path edges that appear or disappear", () => {
    const withPath: ViewFocus = {
      ...none,
      focusNodes: new Set(["n1", "n2"]),
      focusIsPath: true,
      pathEdges: new Set(["e2"]),
    };
    const other: ViewFocus = { ...withPath, pathEdges: new Set(["e3"]) };
    const plan = planViewRefresh(withPath, other, g);
    expect((plan?.edges as Set<string>).has("e2")).toBe(true);
    expect((plan?.edges as Set<string>).has("e3")).toBe(true);
  });

  it("merges plans, letting 'all' win", () => {
    const a = { nodes: new Set(["a"]), edges: new Set(["x"]) };
    const b = { nodes: new Set(["b"]), edges: new Set<string>() };
    const m = mergePlans(a, b);
    expect([...(m?.nodes as Set<string>)].sort()).toEqual(["a", "b"]);
    expect(mergePlans(a, { nodes: "all", edges: "all" })).toEqual({ nodes: "all", edges: "all" });
    expect(mergePlans(null, a)).toBe(a);
    expect(mergePlans(null, null)).toBeNull();
  });
});

describe("refresh cost is bounded (counting fake renderer)", () => {
  it("5k graph: 1000 hover transitions never trigger a full re-index and mostly touch few items", () => {
    const g = bigGraph(5000);
    const sigma = new FakeSigma();
    let current: ViewFocus = none;
    let touched = 0;
    let calls = 0;
    const ids = g.nodes();
    for (let i = 0; i < 1000; i++) {
      // pointer sweeps across nodes, with a gap (leave) every 10th move
      const nextId = i % 10 === 9 ? null : (ids[Math.floor(hash01(`h${i}`) * ids.length)] ?? null);
      const next = hoverFocus(g, nextId);
      const plan = planViewRefresh(current, next, g);
      current = next;
      if (!plan) continue;
      applyRefreshPlan(sigma, g, plan);
      calls += 1;
      const last = sigma.refreshCalls[sigma.refreshCalls.length - 1];
      expect(last?.skipIndexation).toBe(true);
      expect(last?.schedule).toBe(true);
      touched += last?.partialGraph?.nodes?.length ?? 0;
    }
    expect(sigma.fullRefreshes).toBe(0);
    expect(sigma.refreshCalls.length).toBe(calls);
    // enter/leave transitions touch everything (2 of every 10), the other moves a handful of nodes
    const allCalls = 200;
    const smallCalls = calls - allCalls;
    expect((touched - allCalls * g.order) / smallCalls).toBeLessThan(80);
  });

  it("falls back to one full refresh when Sigma cannot repaint in place", () => {
    const g = bigGraph(20);
    const sigma = new FakeSigma();
    sigma.failPartial = true;
    const result = applyRefreshPlan(sigma, g, { nodes: new Set(["n1"]), edges: new Set() });
    expect(result).toBe("full");
    expect(sigma.refreshCalls).toEqual([{ schedule: true }]);
  });

  it("drops ids that no longer exist from the partial refresh", () => {
    const g = bigGraph(5);
    const sigma = new FakeSigma();
    applyRefreshPlan(sigma, g, { nodes: new Set(["n1", "gone"]), edges: new Set() });
    expect(sigma.refreshCalls[0]?.partialGraph?.nodes).toEqual(["n1"]);
  });
});

describe("RefreshQueue (reducers run at most once per frame)", () => {
  it("collapses a burst of hover events within a frame into one partial refresh", () => {
    const g = bigGraph(300);
    const sigma = new FakeSigma();
    const queue = new RefreshQueue();
    let current: ViewFocus = none;
    const ids = g.nodes();
    for (let i = 0; i < 40; i++) {
      const next = hoverFocus(g, ids[(i * 7) % ids.length] ?? null);
      queue.add(planViewRefresh(current, next, g));
      current = next;
    }
    const plan = queue.take();
    expect(plan).not.toBeNull();
    if (plan) applyRefreshPlan(sigma, g, plan);
    expect(sigma.refreshCalls).toHaveLength(1);
    expect(sigma.fullRefreshes).toBe(0);
    expect(queue.take()).toBeNull(); // the queue is empty until the next change
  });

  it("clear() drops a pending plan (detach/rebuild)", () => {
    const queue = new RefreshQueue();
    queue.add({ nodes: "all", edges: "all" });
    queue.clear();
    expect(queue.take()).toBeNull();
  });
});

describe("SettingsGate", () => {
  function timers() {
    const pending: { fn: () => void; ms: number; id: number }[] = [];
    let id = 0;
    return {
      pending,
      clock: {
        setTimer: (fn: () => void, ms: number) => {
          const h = ++id;
          pending.push({ fn, ms, id: h });
          return h;
        },
        clearTimer: (h: unknown) => {
          const i = pending.findIndex((p) => p.id === h);
          if (i >= 0) pending.splice(i, 1);
        },
      },
    };
  }

  it("writes only when the value changes (computeStats-style calls every 400 ms)", () => {
    const sigma = new FakeSigma();
    const gate = new SettingsGate(sigma);
    gate.prime("hideEdgesOnMove", false);
    for (let i = 0; i < 1000; i++) gate.set("hideEdgesOnMove", false);
    expect(sigma.settingCalls).toHaveLength(0);
    for (let i = 0; i < 1000; i++) gate.set("hideEdgesOnMove", true);
    expect(sigma.settingCalls).toEqual([["hideEdgesOnMove", true]]);
    gate.set("hideEdgesOnMove", false);
    expect(sigma.settingCalls).toHaveLength(2);
  });

  it("debounces a zoom animation into a single write of the final value", () => {
    const sigma = new FakeSigma();
    const t = timers();
    const gate = new SettingsGate(sigma, t.clock);
    gate.prime("labelRenderedSizeThreshold", 7);
    for (let step = 0; step < 14; step++)
      gate.setDebounced("labelRenderedSizeThreshold", 7 - step * 0.5, 250);
    expect(sigma.settingCalls).toHaveLength(0);
    expect(t.pending).toHaveLength(1);
    t.pending[0]?.fn();
    expect(sigma.settingCalls).toEqual([["labelRenderedSizeThreshold", 0.5]]);
  });

  it("does not schedule a write for the value Sigma already has, and cancels a pending one", () => {
    const sigma = new FakeSigma();
    const t = timers();
    const gate = new SettingsGate(sigma, t.clock);
    gate.prime("labelRenderedSizeThreshold", 7);
    gate.setDebounced("labelRenderedSizeThreshold", 3, 250);
    gate.setDebounced("labelRenderedSizeThreshold", 7, 250); // zoomed back before the timer fired
    expect(t.pending).toHaveLength(0);
    expect(sigma.settingCalls).toHaveLength(0);
  });

  it("dispose cancels pending writes", () => {
    const sigma = new FakeSigma();
    const t = timers();
    const gate = new SettingsGate(sigma, t.clock);
    gate.setDebounced("labelRenderedSizeThreshold", 3, 250);
    gate.dispose();
    expect(t.pending).toHaveLength(0);
    expect(sigma.settingCalls).toHaveLength(0);
  });
});
