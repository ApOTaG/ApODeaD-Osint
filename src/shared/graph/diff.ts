// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
// Isomorphic (browser + node): no node-only imports.
import type { GraphEdge, GraphNode, GraphSnapshot } from "@/server/core/types";
import { stableStringify } from "./snapshotUtils";

export type GraphDiff = {
  addedNodes: GraphNode[];
  removedNodes: GraphNode[];
  changedNodes: { before: GraphNode; after: GraphNode; fields: string[] }[];
  addedEdges: GraphEdge[];
  removedEdges: GraphEdge[];
  summary: { addedNodes: number; removedNodes: number; changedNodes: number; addedEdges: number; removedEdges: number };
};

/**
 * Node fields that count as a change. `id`/`key` identify the node; `firstSeen`, `lastSeen` and
 * `evidenceCount` are bookkeeping and are deliberately ignored, so re-observing an unchanged asset is not a diff.
 */
const COMPARED_FIELDS = ["type", "value", "label", "sources", "confidence", "attrs", "tags", "depth"] as const;

function fieldSignature(node: GraphNode, field: (typeof COMPARED_FIELDS)[number]): string {
  const v = node[field];
  return stableStringify(field === "sources" || field === "tags" ? [...(v as string[])].sort() : v);
}

function indexByKey<T extends { key: string }>(items: readonly T[]): Map<string, T> {
  const map = new Map<string, T>();
  for (const item of items) map.set(item.key, item);
  return map;
}

const byKey = (a: { key: string }, b: { key: string }) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

/** Compares two snapshots by node/edge `key` (not id). Every output list is sorted by key. */
export function diffSnapshots(a: GraphSnapshot, b: GraphSnapshot): GraphDiff {
  const beforeNodes = indexByKey(a.nodes);
  const afterNodes = indexByKey(b.nodes);
  const beforeEdges = indexByKey(a.edges);
  const afterEdges = indexByKey(b.edges);

  const addedNodes = [...afterNodes.values()].filter((n) => !beforeNodes.has(n.key)).sort(byKey);
  const removedNodes = [...beforeNodes.values()].filter((n) => !afterNodes.has(n.key)).sort(byKey);
  const changedNodes: GraphDiff["changedNodes"] = [];
  for (const before of [...beforeNodes.values()].sort(byKey)) {
    const after = afterNodes.get(before.key);
    if (!after) continue;
    const fields = COMPARED_FIELDS.filter((f) => fieldSignature(before, f) !== fieldSignature(after, f));
    if (fields.length > 0) changedNodes.push({ before, after, fields: [...fields] });
  }
  const addedEdges = [...afterEdges.values()].filter((e) => !beforeEdges.has(e.key)).sort(byKey);
  const removedEdges = [...beforeEdges.values()].filter((e) => !afterEdges.has(e.key)).sort(byKey);

  return {
    addedNodes,
    removedNodes,
    changedNodes,
    addedEdges,
    removedEdges,
    summary: {
      addedNodes: addedNodes.length,
      removedNodes: removedNodes.length,
      changedNodes: changedNodes.length,
      addedEdges: addedEdges.length,
      removedEdges: removedEdges.length,
    },
  };
}
