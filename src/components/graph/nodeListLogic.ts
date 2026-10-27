// @part W08 Graph view | author: writer-08 | integrated: I2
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

/** One-line summary of what the table shows (visible text; announced to screen readers once the query settles). */
export function describeNodeList({ rows, matched, total }: NodeListResult): string {
  if (matched === 0) return "No nodes match this search.";
  if (matched > rows.length) {
    return `Showing the first ${rows.length} of ${matched}${matched < total ? ` matching (${total} in total)` : ""}. Narrow the search or use the Export menu for the full data.`;
  }
  return `Showing ${rows.length}${matched < total ? ` matching of ${total}` : ""} nodes.`;
}
