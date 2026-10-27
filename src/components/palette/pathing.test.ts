// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode } from "@/server/core/types";
import type { GraphFilters } from "@/lib/stores/graph-store.types";
import { isNodeVisible, pathPrompt, pathStatusText, resolvePath } from "./pathing";

const node = (id: string, over: Partial<GraphNode> = {}): GraphNode => ({
  id, key: id, type: "domain", value: id, label: id.toUpperCase(),
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {}, tags: [], depth: 0, evidenceCount: 0, ...over,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id, key: id, type: "resolves_to", source, target,
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {},
});

const nodes = Object.fromEntries(["a", "b", "c", "d", "x"].map((id) => [id, node(id)]));
const edges = { e1: edge("e1", "a", "b"), e2: edge("e2", "c", "b"), e3: edge("e3", "c", "d") };
const cleared: GraphFilters = { types: null, sources: null, minConfidence: 0, hideShared: false };

describe("resolvePath (real BFS)", () => {
  it("finds the shortest path and counts hops", () => {
    expect(resolvePath(nodes, edges, "a", "d")).toEqual({ kind: "found", path: ["a", "b", "c", "d"], hops: 3 });
  });
  it("treats edges as undirected", () => {
    expect(resolvePath(nodes, edges, "d", "a")).toMatchObject({ kind: "found", hops: 3 });
  });
  it("reports unreachable nodes", () => {
    expect(resolvePath(nodes, edges, "a", "x")).toEqual({ kind: "none", restricted: false });
  });
  it("short-circuits identical endpoints", () => {
    expect(resolvePath(nodes, edges, "a", "a")).toEqual({ kind: "same" });
  });
});

describe("resolvePath (injected finder)", () => {
  it("passes arrays of nodes and edges to the finder", () => {
    let seen: { n: number; e: number } | null = null;
    const out = resolvePath(nodes, edges, "a", "b", {}, (n, e) => {
      seen = { n: n.length, e: e.length };
      return ["a", "b"];
    });
    expect(seen).toEqual({ n: 5, e: 3 });
    expect(out).toEqual({ kind: "found", path: ["a", "b"], hops: 1 });
  });
  it("treats degenerate paths as none", () => {
    expect(resolvePath(nodes, edges, "a", "b", {}, () => ["a"])).toEqual({ kind: "none", restricted: false });
    expect(resolvePath(nodes, edges, "a", "b", {}, () => null)).toEqual({ kind: "none", restricted: false });
  });
});

describe("isNodeVisible", () => {
  const none = new Set<string>();
  it("honours manual hiding and each filter", () => {
    const n = node("a", { type: "ip", sources: ["doh"], confidence: 0.6, tags: ["shared-infra"] });
    expect(isNodeVisible(n, {}, none)).toBe(true);
    expect(isNodeVisible(n, {}, new Set(["a"]))).toBe(false);
    expect(isNodeVisible(n, { filters: cleared }, none)).toBe(true);
    expect(isNodeVisible(n, { filters: { ...cleared, types: ["domain"] } }, none)).toBe(false);
    expect(isNodeVisible(n, { filters: { ...cleared, types: ["ip"] } }, none)).toBe(true);
    expect(isNodeVisible(n, { filters: { ...cleared, sources: ["crtsh"] } }, none)).toBe(false);
    expect(isNodeVisible(n, { filters: { ...cleared, sources: ["doh", "crtsh"] } }, none)).toBe(true);
    expect(isNodeVisible(n, { filters: { ...cleared, minConfidence: 0.8 } }, none)).toBe(false);
    expect(isNodeVisible(n, { filters: { ...cleared, hideShared: true } }, none)).toBe(false);
  });
});

describe("resolvePath respects what is visible", () => {
  it("never routes through hidden nodes", () => {
    const out = resolvePath(nodes, edges, "a", "d", { hiddenIds: ["b"] });
    expect(out).toEqual({ kind: "none", restricted: true });
    expect(pathStatusText(out)).toBe("No path among visible nodes");
  });
  it("never routes through nodes removed by filters, but keeps the picked endpoints", () => {
    const typed = {
      a: node("a"), b: node("b", { type: "ip" }), c: node("c"), d: node("d"), x: node("x"),
    };
    const filters = { ...cleared, types: ["domain" as const] };
    expect(resolvePath(typed, edges, "a", "d", { filters })).toEqual({ kind: "none", restricted: true });
    // b is filtered out but was explicitly picked as an endpoint, so it is still searched
    expect(resolvePath(typed, edges, "b", "d", { filters })).toMatchObject({ kind: "found", path: ["b", "c", "d"] });
  });
  it("is not restricted when nothing is hidden", () => {
    expect(resolvePath(nodes, edges, "a", "x", { hiddenIds: [] })).toEqual({ kind: "none", restricted: false });
  });
});

describe("status text and prompts", () => {
  it("formats hops", () => {
    expect(pathStatusText({ kind: "found", path: ["a", "b"], hops: 1 })).toBe("1 hop");
    expect(pathStatusText({ kind: "found", path: ["a", "b", "c", "d"], hops: 3 })).toBe("3 hops");
    expect(pathStatusText({ kind: "none", restricted: false })).toBe("No path");
    expect(pathStatusText({ kind: "same" })).toBe("Start and end are the same node");
  });
  it("prompts for each step", () => {
    const label = (id: string) => id.toUpperCase();
    expect(pathPrompt({ step: "idle" }, label)).toBeNull();
    expect(pathPrompt({ step: "pickFrom" }, label)).toContain("start node");
    expect(pathPrompt({ step: "pickTo", from: "a" }, label)).toBe("Path finding: choose the end node (start: A)");
  });
});
