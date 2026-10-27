// @part W08 Graph view | author: writer-08
import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode } from "@/server/core/types";
import { DEFAULT_FILTERS } from "@/lib/stores/graph-store";
import {
  computeVisibility,
  filtersAreDefault,
  isEdgeVisible,
  isNodeVisible,
  type VisibilityInputs,
} from "./visibility";

const TS = "2026-01-01T00:00:00.000Z";
const node = (id: string, over: Partial<GraphNode> = {}): GraphNode => ({
  id,
  key: `domain:${id}`,
  type: "domain",
  value: id,
  label: id,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.9,
  attrs: {},
  tags: [],
  depth: 0,
  evidenceCount: 0,
  ...over,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id,
  key: id,
  type: "resolves_to",
  source,
  target,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.8,
  attrs: {},
});
const inputs = (over: Partial<VisibilityInputs> = {}): VisibilityInputs => ({
  filters: DEFAULT_FILTERS,
  hiddenIds: new Set(),
  replayCursor: null,
  ...over,
});

describe("isNodeVisible", () => {
  it("shows everything with default inputs", () => {
    expect(isNodeVisible(node("a"), 5, inputs())).toBe(true);
    expect(filtersAreDefault(DEFAULT_FILTERS)).toBe(true);
  });

  it("applies type, source, confidence and shared-infra filters", () => {
    const n = node("a", { type: "ip", sources: ["crtsh"], confidence: 0.4, tags: ["shared-infra"] });
    expect(isNodeVisible(n, 0, inputs({ filters: { ...DEFAULT_FILTERS, types: ["ip"] } }))).toBe(true);
    expect(isNodeVisible(n, 0, inputs({ filters: { ...DEFAULT_FILTERS, types: ["domain"] } }))).toBe(false);
    expect(isNodeVisible(n, 0, inputs({ filters: { ...DEFAULT_FILTERS, sources: ["doh"] } }))).toBe(false);
    expect(isNodeVisible(n, 0, inputs({ filters: { ...DEFAULT_FILTERS, sources: ["doh", "crtsh"] } }))).toBe(
      true,
    );
    expect(isNodeVisible(n, 0, inputs({ filters: { ...DEFAULT_FILTERS, minConfidence: 0.5 } }))).toBe(false);
    expect(isNodeVisible(n, 0, inputs({ filters: { ...DEFAULT_FILTERS, hideShared: true } }))).toBe(false);
    expect(filtersAreDefault({ ...DEFAULT_FILTERS, hideShared: true })).toBe(false);
  });

  it("hides user-hidden nodes and nodes created after the replay cursor", () => {
    expect(isNodeVisible(node("a"), 0, inputs({ hiddenIds: new Set(["a"]) }))).toBe(false);
    expect(isNodeVisible(node("a"), 10, inputs({ replayCursor: 9 }))).toBe(false);
    expect(isNodeVisible(node("a"), 9, inputs({ replayCursor: 9 }))).toBe(true);
  });
});

describe("isEdgeVisible", () => {
  it("needs both endpoints and respects the replay cursor", () => {
    expect(isEdgeVisible(3, true, true, inputs())).toBe(true);
    expect(isEdgeVisible(3, false, true, inputs())).toBe(false);
    expect(isEdgeVisible(3, true, true, inputs({ replayCursor: 2 }))).toBe(false);
    expect(isEdgeVisible(3, true, true, inputs({ replayCursor: 3 }))).toBe(true);
  });
});

describe("computeVisibility (replay rebuild without rebuilding the graph)", () => {
  const nodes = { a: node("a"), b: node("b"), c: node("c") };
  const edges = { e1: edge("e1", "a", "b"), e2: edge("e2", "b", "c") };
  const seqs: Record<string, number> = { a: 1, b: 2, c: 5, e1: 3, e2: 6 };
  const seq = (id: string) => seqs[id] ?? 0;

  it("rewinds nodes and edges to the cursor", () => {
    const at = (cursor: number | null) =>
      computeVisibility(nodes, edges, seq, seq, inputs({ replayCursor: cursor }));
    expect([...at(null).hiddenNodes]).toEqual([]);
    expect([...at(2).hiddenNodes]).toEqual(["c"]);
    expect([...at(2).hiddenEdges].sort()).toEqual(["e1", "e2"]);
    expect([...at(3).hiddenEdges]).toEqual(["e2"]);
    expect([...at(0).hiddenNodes].sort()).toEqual(["a", "b", "c"]);
  });

  it("hides edges whose endpoint is filtered or hidden", () => {
    const r = computeVisibility(nodes, edges, seq, seq, inputs({ hiddenIds: new Set(["b"]) }));
    expect([...r.hiddenNodes]).toEqual(["b"]);
    expect([...r.hiddenEdges].sort()).toEqual(["e1", "e2"]);
  });
});
