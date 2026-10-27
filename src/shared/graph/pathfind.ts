// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
// Isomorphic (browser + node), zero dependencies.

/**
 * Shortest path between two nodes by hop count (BFS, edges treated as undirected).
 * Returns the node ids from `from` to `to` inclusive, `[from]` when they are equal, or `null` when either
 * id is unknown or no path exists. Edges referencing unknown nodes are ignored. Ties resolve by edge order.
 */
export function shortestPath(
  nodes: readonly { id: string }[],
  edges: readonly { source: string; target: string }[],
  from: string,
  to: string,
): string[] | null {
  const known = new Set<string>();
  for (const n of nodes) known.add(n.id);
  if (!known.has(from) || !known.has(to)) return null;
  if (from === to) return [from];

  const adjacency = new Map<string, string[]>();
  const link = (a: string, b: string) => {
    const list = adjacency.get(a);
    if (list) list.push(b);
    else adjacency.set(a, [b]);
  };
  for (const e of edges) {
    if (e.source === e.target || !known.has(e.source) || !known.has(e.target)) continue;
    link(e.source, e.target);
    link(e.target, e.source);
  }

  const previous = new Map<string, string>([[from, from]]);
  const queue: string[] = [from];
  for (let head = 0; head < queue.length; head++) {
    const current = queue[head] as string;
    for (const next of adjacency.get(current) ?? []) {
      if (previous.has(next)) continue;
      previous.set(next, current);
      if (next === to) {
        const path: string[] = [to];
        let step = to;
        while (step !== from) {
          step = previous.get(step) as string;
          path.push(step);
        }
        return path.reverse();
      }
      queue.push(next);
    }
  }
  return null;
}
