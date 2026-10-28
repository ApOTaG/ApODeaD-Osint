// @part W08 Graph view | author: writer-08
import Graph from "graphology";
import type { EdgeType, GraphEdge, GraphNode, NodeType } from "@/server/core/types";
import type { Point } from "./geometry";
import type { GraphPalette } from "./palette";

export type NodeShape = "circle" | "square" | "triangle" | "diamond";

/**
 * Node type -> shape, so type is not carried by colour alone (WCAG 1.4.1). Grouped by role:
 * names are circles, network addresses squares, services diamonds, artifacts and owners triangles.
 */
export const NODE_SHAPES: Record<NodeType, NodeShape> = {
  domain: "circle",
  subdomain: "circle",
  url: "circle",
  ip: "square",
  netblock: "square",
  asn: "square",
  nameserver: "diamond",
  mailserver: "diamond",
  technology: "diamond",
  certificate: "triangle",
  repository: "triangle",
  organization: "triangle",
};

export interface NodeAttrs {
  /** Displayed position (what Sigma renders). */
  x: number;
  y: number;
  /** Layout target position (what the force layout computed). */
  tx: number;
  ty: number;
  size: number;
  color: string;
  label: string;
  type: NodeType;
  shape: NodeShape;
  confidence: number;
  hidden: boolean;
  /** 0..1 appearance progress; drives opacity and size ramp. */
  fade: number;
}

export interface EdgeAttrs {
  type: EdgeType;
  size: number;
  color: string;
  confidence: number;
  hidden: boolean;
  fade: number;
}

export type AppGraph = Graph<NodeAttrs, EdgeAttrs>;

export const createGraph = (): AppGraph => new Graph<NodeAttrs, EdgeAttrs>({ multi: true, type: "directed" });

/** Node radius from degree on a log scale, so hubs read as hubs without swallowing the canvas. */
export function nodeSize(degree: number): number {
  return Math.min(18, 3 + 2.6 * Math.log2(1 + Math.max(0, degree))); // @fix U-2 | author: fixer-01 smaller ceiling
}

export function edgeSize(confidence: number): number {
  return 0.6 + 0.9 * Math.min(1, Math.max(0, confidence));
}

/** Deterministic 0..1 hash (FNV-1a) so seeded positions are stable across reloads. */
export function hash01(input: string, salt = 0): number {
  let h = 2166136261 ^ salt;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  h ^= h >>> 15;
  h = Math.imul(h, 2246822519);
  h ^= h >>> 13;
  return (h >>> 0) / 4294967296;
}

/** Position near `origin`, at a deterministic angle/distance derived from the node id. */
export function jitterAround(origin: Point, id: string, radius = 28): Point {
  const a = hash01(id, 1) * Math.PI * 2;
  const r = radius * (0.55 + 0.9 * hash01(id, 2));
  return { x: origin.x + Math.cos(a) * r, y: origin.y + Math.sin(a) * r };
}

/**
 * Initial coordinates for a whole snapshot: breadth-first from the shallowest nodes, every node placed
 * next to the already-placed neighbour that reached it first. Gives the force layout a head start and
 * keeps related nodes together. Disconnected components get their own spot on a spiral.
 */
export function seedPositions(nodes: readonly GraphNode[], edges: readonly GraphEdge[]): Map<string, Point> {
  const adjacency = new Map<string, string[]>();
  for (const n of nodes) adjacency.set(n.id, []);
  for (const e of edges) {
    adjacency.get(e.source)?.push(e.target);
    adjacency.get(e.target)?.push(e.source);
  }
  const order = [...nodes].sort((a, b) => a.depth - b.depth || (a.id < b.id ? -1 : 1));
  const positions = new Map<string, Point>();
  let component = 0;
  for (const root of order) {
    if (positions.has(root.id)) continue;
    const ring = component === 0 ? 0 : 220 * Math.sqrt(component);
    const angle = component * 2.399963; // golden angle
    const start: Point = { x: Math.cos(angle) * ring, y: Math.sin(angle) * ring };
    component += 1;
    positions.set(root.id, start);
    const queue: string[] = [root.id];
    for (let head = 0; head < queue.length; head++) {
      const current = queue[head] as string;
      const origin = positions.get(current) as Point;
      for (const next of adjacency.get(current) ?? []) {
        if (positions.has(next)) continue;
        positions.set(next, jitterAround(origin, next));
        queue.push(next);
      }
    }
  }
  return positions;
}

export function makeNodeAttrs(
  node: GraphNode,
  pos: Point,
  palette: GraphPalette,
  degree: number,
  fade: number,
): NodeAttrs {
  return {
    x: pos.x,
    y: pos.y,
    tx: pos.x,
    ty: pos.y,
    size: nodeSize(degree),
    color: palette.nodes[node.type],
    label: node.label,
    type: node.type,
    shape: NODE_SHAPES[node.type],
    confidence: node.confidence,
    hidden: false,
    fade,
  };
}

export function makeEdgeAttrs(edge: GraphEdge, palette: GraphPalette, fade: number): EdgeAttrs {
  return {
    type: edge.type,
    size: edgeSize(edge.confidence),
    color: palette.fgFaint,
    confidence: edge.confidence,
    hidden: false,
    fade,
  };
}

/**
 * Replaces the graph content with a snapshot. This is the single bulk-load path (initial load, and the
 * perf test); incremental changes go through addNode/addEdge on the same long-lived instance.
 * Edges that reference unknown nodes are skipped.
 */
export function loadSnapshotIntoGraph(
  graph: AppGraph,
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  palette: GraphPalette,
): { seeded: Map<string, Point>; skippedEdges: number } {
  graph.clear();
  const known = new Set<string>();
  for (const n of nodes) known.add(n.id);
  const usable = edges.filter((e) => known.has(e.source) && known.has(e.target));
  const degree = new Map<string, number>();
  for (const e of usable) {
    degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
  }
  const seeded = seedPositions(nodes, usable);
  for (const n of nodes) {
    if (graph.hasNode(n.id)) continue;
    graph.addNode(
      n.id,
      makeNodeAttrs(n, seeded.get(n.id) ?? { x: 0, y: 0 }, palette, degree.get(n.id) ?? 0, 1),
    );
  }
  for (const e of usable) {
    if (graph.hasEdge(e.id)) continue;
    graph.addEdgeWithKey(e.id, e.source, e.target, makeEdgeAttrs(e, palette, 1));
  }
  return { seeded, skippedEdges: edges.length - usable.length };
}
