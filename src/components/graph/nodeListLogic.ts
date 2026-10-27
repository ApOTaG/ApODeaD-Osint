// @part W08 Graph view | author: writer-08
import type { GraphNode } from "@/server/core/types";

export interface NodeListResult {
  rows: GraphNode[];
  /** Nodes matching the query (before the row cap). */
  matched: number;
  total: number;
}

/**
 * Rows for the text alternative of the graph: filtered by a case-insensitive substring over label, value
 * and type, sorted by type and then label, and capped at `limit`.
 */
export function listNodes(
  nodes: Readonly<Record<string, GraphNode>>,
  query: string,
  limit: number,
): NodeListResult {
  const needle = query.trim().toLowerCase();
  const all = Object.values(nodes);
  const matching =
    needle === ""
      ? all
      : all.filter(
          (n) =>
            n.label.toLowerCase().includes(needle) ||
            n.value.toLowerCase().includes(needle) ||
            n.type.includes(needle),
        );
  const sorted = [...matching].sort(
    (a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label) || (a.id < b.id ? -1 : 1),
  );
  return { rows: sorted.slice(0, limit), matched: matching.length, total: all.length };
}
