// @part W08 Graph view | author: writer-08
export interface Point {
  x: number;
  y: number;
}

const cross = (o: Point, a: Point, b: Point) => (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);

/** Andrew's monotone chain. Returns the hull in counter-clockwise order without repeating the first point. */
export function convexHull(points: readonly Point[]): Point[] {
  const pts = points
    .filter((p) => Number.isFinite(p.x) && Number.isFinite(p.y))
    .map((p) => ({ x: p.x, y: p.y }))
    .sort((a, b) => a.x - b.x || a.y - b.y);
  if (pts.length <= 2) return pts;
  const lower: Point[] = [];
  for (const p of pts) {
    while (
      lower.length >= 2 &&
      cross(lower[lower.length - 2] as Point, lower[lower.length - 1] as Point, p) <= 0
    )
      lower.pop();
    lower.push(p);
  }
  const upper: Point[] = [];
  for (let i = pts.length - 1; i >= 0; i--) {
    const p = pts[i] as Point;
    while (
      upper.length >= 2 &&
      cross(upper[upper.length - 2] as Point, upper[upper.length - 1] as Point, p) <= 0
    )
      upper.pop();
    upper.push(p);
  }
  lower.pop();
  upper.pop();
  return lower.concat(upper);
}

export function centroid(points: readonly Point[]): Point {
  if (points.length === 0) return { x: 0, y: 0 };
  let x = 0;
  let y = 0;
  for (const p of points) {
    x += p.x;
    y += p.y;
  }
  return { x: x / points.length, y: y / points.length };
}

/**
 * Pushes every hull vertex `pad` units away from the centroid. Hulls with fewer than three vertices
 * (single node, pair) become a ring so they still read as a soft blob.
 */
export function inflateHull(hull: readonly Point[], pad: number): Point[] {
  if (hull.length === 0) return [];
  const c = centroid(hull);
  if (hull.length < 3) {
    const ring: Point[] = [];
    const base =
      hull.length === 2
        ? Math.hypot(
            (hull[0] as Point).x - (hull[1] as Point).x,
            (hull[0] as Point).y - (hull[1] as Point).y,
          ) / 2
        : 0;
    const r = base + pad;
    for (let i = 0; i < 12; i++) {
      const a = (i / 12) * Math.PI * 2;
      ring.push({ x: c.x + Math.cos(a) * r, y: c.y + Math.sin(a) * r });
    }
    return ring;
  }
  return hull.map((p) => {
    const dx = p.x - c.x;
    const dy = p.y - c.y;
    const len = Math.hypot(dx, dy) || 1;
    return { x: p.x + (dx / len) * pad, y: p.y + (dy / len) * pad };
  });
}

/** Traces a closed, smoothed path through the polygon using quadratic curves between edge midpoints. */
export function traceSmoothClosedPath(
  ctx: Pick<CanvasRenderingContext2D, "beginPath" | "moveTo" | "quadraticCurveTo" | "closePath">,
  poly: readonly Point[],
): void {
  const n = poly.length;
  if (n < 3) return;
  const mid = (a: Point, b: Point): Point => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
  const start = mid(poly[n - 1] as Point, poly[0] as Point);
  ctx.beginPath();
  ctx.moveTo(start.x, start.y);
  for (let i = 0; i < n; i++) {
    const p = poly[i] as Point;
    const m = mid(p, poly[(i + 1) % n] as Point);
    ctx.quadraticCurveTo(p.x, p.y, m.x, m.y);
  }
  ctx.closePath();
}

/** SVG path data equivalent of traceSmoothClosedPath (used by the SVG export). */
export function smoothClosedPathD(poly: readonly Point[]): string {
  const n = poly.length;
  if (n < 3) return "";
  const f = (v: number) => (Math.round(v * 10) / 10).toString();
  const mid = (a: Point, b: Point): Point => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
  const start = mid(poly[n - 1] as Point, poly[0] as Point);
  const parts = [`M${f(start.x)} ${f(start.y)}`];
  for (let i = 0; i < n; i++) {
    const p = poly[i] as Point;
    const m = mid(p, poly[(i + 1) % n] as Point);
    parts.push(`Q${f(p.x)} ${f(p.y)} ${f(m.x)} ${f(m.y)}`);
  }
  parts.push("Z");
  return parts.join("");
}
