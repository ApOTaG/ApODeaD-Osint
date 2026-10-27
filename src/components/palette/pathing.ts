// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import type { GraphEdge, GraphNode } from "@/server/core/types";
import type { GraphFilters } from "@/lib/stores/graph-store.types";
import { shortestPath } from "@/shared/graph/pathfind";

/** Two-step picker state: choose the start node, then the end node. */
export type PathStep = { step: "idle" } | { step: "pickFrom" } | { step: "pickTo"; from: string };

export type PathOutcome =
  | { kind: "found"; path: string[]; hops: number }
  | { kind: "same" }
  /** `restricted` is true when hidden or filtered-out nodes were excluded from the search. */
  | { kind: "none"; restricted: boolean };

export type PathFinder = (
  nodes: { id: string }[],
  edges: { source: string; target: string }[],
  from: string,
  to: string,
) => string[] | null;

/** What the graph currently shows; a highlighted path must never run through invisible nodes. */
export interface Visibility {
  hiddenIds?: readonly string[];
  filters?: GraphFilters;
}

/** Mirrors the graph filters (type, source, minimum confidence, shared infrastructure) and manual hiding. */
export function isNodeVisible(node: GraphNode, visibility: Visibility, hidden: ReadonlySet<string>): boolean {
  if (hidden.has(node.id)) return false;
  const f = visibility.filters;
  if (!f) return true;
  if (f.types !== null && !f.types.includes(node.type)) return false;
  const sources = f.sources;
  if (sources !== null && !node.sources.some((s) => sources.includes(s))) return false;
  if (node.confidence < f.minConfidence) return false;
  if (f.hideShared && node.tags.includes("shared-infra")) return false;
  return true;
}

export function resolvePath(
  nodes: Readonly<Record<string, GraphNode>>,
  edges: Readonly<Record<string, GraphEdge>>,
  from: string,
  to: string,
  visibility: Visibility = {},
  find: PathFinder = shortestPath,
): PathOutcome {
  if (from === to) return { kind: "same" };
  const hidden = new Set(visibility.hiddenIds ?? []);
  const all = Object.values(nodes);
  // The two endpoints the user picked are always part of the search.
  const visible = all.filter((n) => n.id === from || n.id === to || isNodeVisible(n, visibility, hidden));
  const ids = new Set(visible.map((n) => n.id));
  const allEdges = Object.values(edges);
  const usable = allEdges.filter((e) => ids.has(e.source) && ids.has(e.target));
  const restricted = visible.length < all.length;
  const path = find(visible, usable, from, to);
  if (!path || path.length < 2) return { kind: "none", restricted };
  return { kind: "found", path, hops: path.length - 1 };
}

export function pathStatusText(outcome: PathOutcome): string {
  switch (outcome.kind) {
    case "found":
      return outcome.hops === 1 ? "1 hop" : `${outcome.hops} hops`;
    case "same":
      return "Start and end are the same node";
    case "none":
      return outcome.restricted ? "No path among visible nodes" : "No path";
  }
}

export function pathPrompt(step: PathStep, labelOf: (id: string) => string): string | null {
  switch (step.step) {
    case "idle":
      return null;
    case "pickFrom":
      return "Path finding: choose the start node";
    case "pickTo":
      return `Path finding: choose the end node (start: ${labelOf(step.from)})`;
  }
}
