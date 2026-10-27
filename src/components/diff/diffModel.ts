// @part W10 export/report/diff/security headers | author: writer-10
import type { GraphEdge, GraphNode } from "@/server/core/types";
import type { GraphDiff } from "@/shared/graph/diff";

export function groupByType<T extends { type: string }>(items: readonly T[]): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const item of items) groups.set(item.type, [...(groups.get(item.type) ?? []), item]);
  return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
}

const short = (text: string, max = 60): string => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

/** Human-readable before/after for one changed field. Arrays show added/removed members. */
export function describeChange(before: GraphNode, after: GraphNode, field: string): string {
  const b = (before as unknown as Record<string, unknown>)[field];
  const a = (after as unknown as Record<string, unknown>)[field];
  if (Array.isArray(b) && Array.isArray(a)) {
    const added = a.filter((x) => !b.includes(x)).map(String);
    const removed = b.filter((x) => !a.includes(x)).map(String);
    return [...added.map((x) => `+${x}`), ...removed.map((x) => `−${x}`)].join(", ") || "reordered";
  }
  const fmt = (v: unknown): string => (v === undefined ? "—" : typeof v === "string" ? v : JSON.stringify(v));
  return `${short(fmt(b))} → ${short(fmt(a))}`;
}

export function edgeEnds(edge: GraphEdge, labels: ReadonlyMap<string, string>): { from: string; to: string } {
  return { from: labels.get(edge.source) ?? edge.source.slice(0, 8), to: labels.get(edge.target) ?? edge.target.slice(0, 8) };
}

export function labelsFromDiff(diff: GraphDiff): Map<string, string> {
  const map = new Map<string, string>();
  const nodes = [...diff.removedNodes, ...diff.addedNodes, ...diff.changedNodes.map((c) => c.after)];
  for (const n of nodes) map.set(n.id, n.label || n.value);
  return map;
}

export function totalChanges(s: GraphDiff["summary"]): number {
  return s.addedNodes + s.removedNodes + s.changedNodes + s.addedEdges + s.removedEdges;
}
