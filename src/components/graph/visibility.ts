// @part W08 Graph view | author: writer-08
import type { GraphEdge, GraphNode } from "@/server/core/types";
import type { GraphFilters } from "@/lib/stores/graph-store.types";

export interface VisibilityInputs {
  filters: GraphFilters;
  hiddenIds: ReadonlySet<string>;
  /** Event seq the user scrubbed to; null = live. */
  replayCursor: number | null;
}

export const SHARED_INFRA_TAG = "shared-infra";

export function filtersAreDefault(f: GraphFilters): boolean {
  return f.types === null && f.sources === null && f.minConfidence <= 0 && !f.hideShared;
}

/** A node is shown when it passes every filter, is not user-hidden and already existed at the replay cursor. */
export function isNodeVisible(node: GraphNode, createdAtSeq: number, v: VisibilityInputs): boolean {
  if (v.hiddenIds.has(node.id)) return false;
  if (v.replayCursor !== null && createdAtSeq > v.replayCursor) return false;
  const f = v.filters;
  if (f.types !== null && !f.types.includes(node.type)) return false;
  if (f.sources !== null && !node.sources.some((s) => f.sources?.includes(s))) return false;
  if (node.confidence < f.minConfidence) return false;
  if (f.hideShared && node.tags.includes(SHARED_INFRA_TAG)) return false;
  return true;
}

/** An edge is shown when both endpoints are shown and it already existed at the replay cursor. */
export function isEdgeVisible(
  createdAtSeq: number,
  sourceVisible: boolean,
  targetVisible: boolean,
  v: VisibilityInputs,
): boolean {
  if (!sourceVisible || !targetVisible) return false;
  return v.replayCursor === null || createdAtSeq <= v.replayCursor;
}

export interface VisibilityResult {
  hiddenNodes: Set<string>;
  hiddenEdges: Set<string>;
}

/** Full recomputation. O(nodes + edges); called on filter/hide/replay changes, never per event. */
export function computeVisibility(
  nodes: Readonly<Record<string, GraphNode>>,
  edges: Readonly<Record<string, GraphEdge>>,
  nodeSeq: (id: string) => number,
  edgeSeq: (id: string) => number,
  v: VisibilityInputs,
): VisibilityResult {
  const hiddenNodes = new Set<string>();
  const hiddenEdges = new Set<string>();
  for (const id in nodes) {
    const n = nodes[id] as GraphNode;
    if (!isNodeVisible(n, nodeSeq(id), v)) hiddenNodes.add(id);
  }
  for (const id in edges) {
    const e = edges[id] as GraphEdge;
    if (!isEdgeVisible(edgeSeq(id), !hiddenNodes.has(e.source), !hiddenNodes.has(e.target), v))
      hiddenEdges.add(id);
  }
  return { hiddenNodes, hiddenEdges };
}
