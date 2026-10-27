// @part W08 Graph view | author: writer-08
import type { AppGraph } from "./builder";
import type { Point } from "./geometry";

export type KeyAction =
  | { type: "move"; dx: -1 | 0 | 1; dy: -1 | 0 | 1 }
  | { type: "activate" }
  | { type: "clear" }
  | { type: "zoom"; direction: 1 | -1 }
  | { type: "fit" };

/** Maps a KeyboardEvent.key to a canvas action; null for keys the canvas does not handle. */
export function keyToAction(
  key: string,
  mods: { ctrl: boolean; meta: boolean; alt: boolean },
): KeyAction | null {
  if (mods.ctrl || mods.meta || mods.alt) return null;
  switch (key) {
    case "ArrowRight":
      return { type: "move", dx: 1, dy: 0 };
    case "ArrowLeft":
      return { type: "move", dx: -1, dy: 0 };
    case "ArrowDown":
      return { type: "move", dx: 0, dy: 1 };
    case "ArrowUp":
      return { type: "move", dx: 0, dy: -1 };
    case "Enter":
    case " ":
      return { type: "activate" };
    case "Escape":
      return { type: "clear" };
    case "+":
    case "=":
      return { type: "zoom", direction: 1 };
    case "-":
    case "_":
      return { type: "zoom", direction: -1 };
    case "0":
      return { type: "fit" };
    default:
      return null;
  }
}

export interface Positioned {
  id: string;
  x: number;
  y: number;
}

const MAX_DIRECTION_ANGLE_COS = 0.5; // candidates must lie within 60 degrees of the arrow direction

/**
 * Spatial arrow-key navigation: the candidate (viewport coordinates) that lies in the pressed direction,
 * preferring near and well-aligned ones. Null when nothing lies within 60 degrees of that direction.
 */
export function pickDirectional(
  origin: Point,
  candidates: readonly Positioned[],
  dx: number,
  dy: number,
): string | null {
  const norm = Math.hypot(dx, dy) || 1;
  let best: string | null = null;
  let bestScore = Infinity;
  for (const c of candidates) {
    const vx = c.x - origin.x;
    const vy = c.y - origin.y;
    const dist = Math.hypot(vx, vy);
    if (dist === 0) continue;
    const cos = (vx * dx + vy * dy) / (dist * norm);
    if (cos < MAX_DIRECTION_ANGLE_COS) continue;
    const score = dist * (2 - cos);
    if (score < bestScore || (score === bestScore && best !== null && c.id < best)) {
      best = c.id;
      bestScore = score;
    }
  }
  return best;
}

/** Next/previous element in a ring. Starts at the first/last element when `current` is not in the list. */
export function cycleNeighbor(items: readonly string[], current: string | null, step: 1 | -1): string | null {
  if (items.length === 0) return null;
  const at = current === null ? -1 : items.indexOf(current);
  if (at === -1) return (step === 1 ? items[0] : items[items.length - 1]) ?? null;
  return items[(at + step + items.length) % items.length] ?? null;
}

/** Visible neighbours of a node, hubs first, ties broken by id so the order is stable. */
export function orderedNeighbors(graph: AppGraph, id: string): string[] {
  if (!graph.hasNode(id)) return [];
  const seen = new Set<string>();
  graph.forEachNeighbor(id, (n, attrs) => {
    if (n !== id && !attrs.hidden) seen.add(n);
  });
  return [...seen].sort((a, b) => graph.degree(b) - graph.degree(a) || (a < b ? -1 : 1));
}

/** Entry points for keyboard users when nothing is selected: the best-connected visible nodes. */
export function topNodes(graph: AppGraph, limit = 30): string[] {
  const all: string[] = [];
  graph.forEachNode((id, attrs) => {
    if (!attrs.hidden) all.push(id);
  });
  return all.sort((a, b) => graph.degree(b) - graph.degree(a) || (a < b ? -1 : 1)).slice(0, limit);
}
