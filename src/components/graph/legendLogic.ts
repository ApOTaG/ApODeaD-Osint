// @part W08 Graph view | author: writer-08
import type { NodeType } from "@/server/core/types";

/**
 * Next value of `filters.types` after toggling `type`. `null` means "all types shown"; the result is
 * normalised back to `null` whenever every type that exists in the graph is selected again.
 */
export function toggleTypeFilter(
  current: readonly NodeType[] | null,
  type: NodeType,
  present: readonly NodeType[],
): NodeType[] | null {
  const base = current ?? [...present];
  const next = base.includes(type) ? base.filter((t) => t !== type) : [...base, type];
  const coversAll = present.every((t) => next.includes(t));
  return coversAll ? null : next;
}

/** Shows only `type` (or restores all when it is already the only visible type). */
export function soloTypeFilter(current: readonly NodeType[] | null, type: NodeType): NodeType[] | null {
  return current !== null && current.length === 1 && current[0] === type ? null : [type];
}
