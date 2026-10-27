// @part W08 Graph view | author: writer-08
import { convexHull, inflateHull, traceSmoothClosedPath, type Point } from "./geometry";
import { withAlpha } from "./palette";

export interface HullGroup {
  /** The ASN node id that anchors the cluster. */
  id: string;
  /** Hull polygon in graph coordinates (already inflated). */
  polygon: Point[];
}

/**
 * Computes soft hull polygons for ASN clusters. `groups` is the `groupByAsn` mapping (asn node id ->
 * member node ids); members whose position is unknown or hidden are skipped. Groups with fewer than
 * `minMembers` visible members produce no hull.
 */
export function computeHullGroups(
  groups: Readonly<Record<string, readonly string[]>>,
  position: (nodeId: string) => Point | undefined,
  padding: number,
  minMembers = 3,
): HullGroup[] {
  const out: HullGroup[] = [];
  for (const [id, members] of Object.entries(groups)) {
    const pts: Point[] = [];
    for (const m of members) {
      const p = position(m);
      if (p) pts.push(p);
    }
    if (pts.length < minMembers) continue;
    out.push({ id, polygon: inflateHull(convexHull(pts), padding) });
  }
  return out;
}

const HULL_ALPHAS = [0.1, 0.07, 0.085];

/** Draws hull polygons (graph coordinates) through `project` onto the overlay context. */
export function drawHulls(
  ctx: CanvasRenderingContext2D,
  hulls: readonly HullGroup[],
  project: (p: Point) => Point,
  baseColor: string,
  strokeColor: string,
  highlightId: string | null,
): void {
  ctx.save();
  ctx.lineWidth = 1;
  ctx.lineJoin = "round";
  hulls.forEach((h, i) => {
    const poly = h.polygon.map(project);
    traceSmoothClosedPath(ctx, poly);
    const emphasised = h.id === highlightId;
    ctx.fillStyle = withAlpha(baseColor, emphasised ? 0.2 : (HULL_ALPHAS[i % HULL_ALPHAS.length] as number));
    ctx.fill();
    ctx.strokeStyle = withAlpha(strokeColor, emphasised ? 0.6 : 0.28);
    ctx.setLineDash(emphasised ? [] : [4, 5]);
    ctx.stroke();
  });
  ctx.restore();
}
