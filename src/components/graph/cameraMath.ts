// @part W08 Graph view | author: writer-08
import type { Point } from "./geometry";

export interface CameraTarget {
  x: number;
  y: number;
  ratio: number;
}

/** Whole-graph view in Sigma's framed coordinates. */
export const FIT_TARGET: CameraTarget = { x: 0.5, y: 0.5, ratio: 1 };

/** Graphs up to this size are followed by keeping everything in view. */
export const FOLLOW_FIT_MAX_NODES = 250;

/**
 * Where the camera should go to follow fresh activity. Small graphs: keep the whole graph framed.
 * Large graphs: drift toward the centroid of the most recent additions (framed coords) at a closer zoom.
 */
export function computeFollowTarget(recentFramed: readonly Point[], totalNodes: number): CameraTarget {
  if (totalNodes <= FOLLOW_FIT_MAX_NODES || recentFramed.length === 0) return FIT_TARGET;
  let x = 0;
  let y = 0;
  for (const p of recentFramed) {
    x += p.x;
    y += p.y;
  }
  const clamp = (v: number) => Math.min(0.9, Math.max(0.1, v));
  return { x: clamp(x / recentFramed.length), y: clamp(y / recentFramed.length), ratio: 0.6 };
}

/**
 * Minimum rendered node size (px) a label needs in order to be drawn, as a function of the camera ratio
 * (small ratio = zoomed in). Zoomed in shows nearly every label, zoomed out only the big hubs.
 * Quantised to 0.5px so the setting is not rewritten on every camera frame.
 */
export function labelThresholdForRatio(ratio: number): number {
  const r = Math.max(0.01, ratio);
  const raw = Math.min(18, Math.max(0, 7 + 3.5 * Math.log2(r)));
  return Math.round(raw * 2) / 2;
}

/** Pointer position -> graph-space point, using the same normalisation the minimap draws with. */
export function minimapToGraph(
  nx: number,
  ny: number,
  bounds: { minX: number; minY: number; width: number; height: number },
): { x: number; y: number } {
  const clamp = (v: number) => Math.min(1, Math.max(0, v));
  return { x: bounds.minX + clamp(nx) * bounds.width, y: bounds.minY + clamp(ny) * bounds.height };
}

/** True when a viewport-space point lies inside a width x height viewport, `margin` px from every edge. */
export function isInsideViewport(
  p: { x: number; y: number },
  width: number,
  height: number,
  margin: number,
): boolean {
  return p.x >= margin && p.x <= width - margin && p.y >= margin && p.y <= height - margin;
}

/**
 * @fix U-2 | author: fixer-01
 * Sigma scales a node's pixel size by 1 / zoomToSizeRatioFunction(cameraRatio). The default (a plain square root) made
 * nodes balloon when the camera was zoomed onto a compact young graph (ratio 0.02 gives 7x). Flooring the function at 0.5
 * caps the zoom-in growth at 2x; zooming out still shrinks them.
 */
export function zoomToSizeRatio(ratio: number): number {
  return Math.max(0.5, Math.sqrt(Math.max(ratio, 0)));
}

/** Hard ceiling (px at the default zoom) for any node, selection highlight included. */
export const MAX_NODE_PIXELS = 24;

/** Final drawn node size: the highlight/ramp-adjusted size, never above the ceiling and never invisible. */
export function clampNodeSize(size: number): number {
  return Math.min(MAX_NODE_PIXELS, Math.max(1.5, size));
}

/**
 * Node types whose label is noise unless the node is selected, hovered/focused or pinned: certificates are named by
 * serial or `crt.sh #id (...)` and used to cover the whole canvas with overlapping text.
 */
export function labelHiddenByDefault(type: string): boolean {
  return type === "certificate";
}
