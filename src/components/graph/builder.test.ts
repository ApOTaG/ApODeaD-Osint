// @part W08 Graph view | author: writer-08
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { GraphSnapshotSchema, type GraphEdge, type GraphNode, type GraphSnapshot } from "@/server/core/types";
import { NODE_TYPES } from "@/server/core/types";
import {
  NODE_SHAPES,
  createGraph,
  edgeSize,
  hash01,
  jitterAround,
  loadSnapshotIntoGraph,
  nodeSize,
  seedPositions,
} from "./builder";
import { FALLBACK_PALETTE } from "./palette";

const TS = "2026-01-01T00:00:00.000Z";
const node = (id: string, depth = 0, type: GraphNode["type"] = "domain"): GraphNode => ({
  id,
  key: `${type}:${id}`,
  type,
  value: id,
  label: id,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.8,
  attrs: {},
  tags: [],
  depth,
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
  sources: ["doh"],
  confidence: 0.8,
  attrs: {},
});

describe("sizing helpers", () => {
  it("grows with degree on a log scale and is capped", () => {
    expect(nodeSize(0)).toBeCloseTo(3);
    expect(nodeSize(10)).toBeGreaterThan(nodeSize(1));
    expect(nodeSize(100000)).toBe(18); // @fix U-2 | author: fixer-01
    expect(nodeSize(-5)).toBeCloseTo(3);
    expect(edgeSize(0)).toBeCloseTo(0.6);
    expect(edgeSize(2)).toBeCloseTo(1.5);
  });

  it("hash01 is deterministic and within [0,1)", () => {
    expect(hash01("a")).toBe(hash01("a"));
    expect(hash01("a")).not.toBe(hash01("b"));
    for (const k of ["a", "bb", "ccc", ""]) {
      expect(hash01(k)).toBeGreaterThanOrEqual(0);
      expect(hash01(k)).toBeLessThan(1);
    }
    const p = jitterAround({ x: 10, y: 10 }, "n1", 20);
    expect(Math.hypot(p.x - 10, p.y - 10)).toBeGreaterThan(0);
    expect(Math.hypot(p.x - 10, p.y - 10)).toBeLessThanOrEqual(20 * 1.45);
  });
});

describe("node shapes", () => {
  it("assign every node type a shape and use at least four distinct shapes", () => {
    for (const t of NODE_TYPES) expect(NODE_SHAPES[t]).toBeDefined();
    expect(new Set(Object.values(NODE_SHAPES)).size).toBe(4);
  });
  it("puts the shape on the node attributes", () => {
    const graph = createGraph();
    loadSnapshotIntoGraph(graph, [node("a", 0, "ip")], [], FALLBACK_PALETTE);
    expect(graph.getNodeAttribute("a", "shape")).toBe("square");
  });
});

describe("seedPositions", () => {
  it("places neighbours near their BFS parent and separates components", () => {
    const nodes = [node("root"), node("a", 1), node("b", 2), node("lonely", 0)];
    const edges = [edge("e1", "root", "a"), edge("e2", "a", "b")];
    const pos = seedPositions(nodes, edges);
    expect(pos.size).toBe(4);
    const d = (a: string, b: string) =>
      Math.hypot((pos.get(a)?.x ?? 0) - (pos.get(b)?.x ?? 0), (pos.get(a)?.y ?? 0) - (pos.get(b)?.y ?? 0));
    expect(d("root", "a")).toBeLessThan(45);
    expect(d("a", "b")).toBeLessThan(45);
    expect(d("root", "lonely")).toBeGreaterThan(100);
  });

  it("is deterministic", () => {
    const nodes = [node("r"), node("x", 1)];
    const edges = [edge("e", "r", "x")];
    expect(seedPositions(nodes, edges).get("x")).toEqual(seedPositions(nodes, edges).get("x"));
  });
});

describe("loadSnapshotIntoGraph", () => {
  it("builds nodes and edges, derives sizes from degree and skips dangling edges", () => {
    const graph = createGraph();
    const nodes = [node("hub"), node("a", 1), node("b", 1), node("c", 1)];
    const edges = [
      edge("e1", "hub", "a"),
      edge("e2", "hub", "b"),
      edge("e3", "hub", "c"),
      edge("bad", "hub", "ghost"),
    ];
    const res = loadSnapshotIntoGraph(graph, nodes, edges, FALLBACK_PALETTE);
    expect(graph.order).toBe(4);
    expect(graph.size).toBe(3);
    expect(res.skippedEdges).toBe(1);
    expect(graph.getNodeAttribute("hub", "size")).toBeGreaterThan(graph.getNodeAttribute("a", "size"));
    expect(graph.getNodeAttribute("hub", "color")).toBe(FALLBACK_PALETTE.nodes.domain);
    expect(graph.getNodeAttribute("a", "fade")).toBe(1);
  });

  it("replaces previous content and tolerates duplicate ids and parallel edges", () => {
    const graph = createGraph();
    loadSnapshotIntoGraph(graph, [node("old")], [], FALLBACK_PALETTE);
    loadSnapshotIntoGraph(
      graph,
      [node("a"), node("a"), node("b")],
      [edge("e1", "a", "b"), edge("e2", "a", "b"), edge("e1", "a", "b")],
      FALLBACK_PALETTE,
    );
    expect(graph.hasNode("old")).toBe(false);
    expect(graph.order).toBe(2);
    expect(graph.size).toBe(2);
  });
});

describe("perf: 5k node snapshot load", () => {
  const file = resolve(import.meta.dirname, "../../../fixtures/perf/graph-5k.json");

  function syntheticSnapshot(n: number): GraphSnapshot {
    const nodes: GraphNode[] = [];
    const edges: GraphEdge[] = [];
    for (let i = 0; i < n; i++) {
      nodes.push(node(`n${i}`, Math.floor(Math.log2(i + 1))));
      if (i > 0) edges.push(edge(`e${i}`, `n${Math.floor((i - 1) / 2)}`, `n${i}`));
    }
    return { nodes, edges, evidence: [] };
  }

  it("loads quickly through the same path the store uses", () => {
    const snapshot = existsSync(file)
      ? GraphSnapshotSchema.parse(JSON.parse(readFileSync(file, "utf8")))
      : syntheticSnapshot(5000);
    expect(snapshot.nodes.length).toBeGreaterThanOrEqual(5000);
    const graph = createGraph();
    const t0 = performance.now();
    loadSnapshotIntoGraph(graph, snapshot.nodes, snapshot.edges, FALLBACK_PALETTE);
    const elapsed = performance.now() - t0;
    expect(graph.order).toBe(snapshot.nodes.length);
    expect(graph.size).toBeGreaterThan(0);
    expect(elapsed).toBeLessThan(1500);
  });
});
