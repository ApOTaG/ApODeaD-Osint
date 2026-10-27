// @part W08 Graph view | author: writer-08
import { graphController } from "./controller";
import type { AppGraph, NodeShape } from "./builder";
import { smoothClosedPathD } from "./geometry";
import type { HullGroup } from "./hulls";
import { FALLBACK_PALETTE, type GraphPalette } from "./palette";

const WIDTH = 1600;
const HEIGHT = 1000;
const MARGIN = 60;
const MAX_LABELS = 120;

export function escapeXml(text: string): string {
  return (
    text
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;")
      // strip characters that are not allowed in XML 1.0
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]/g, "")
  );
}

const num = (n: number) => (Math.round(n * 10) / 10).toString();

/** One node mark, matching the shape the canvas draws for its type. */
export function shapeSvg(shape: NodeShape, cx: number, cy: number, r: number, color: string): string {
  const fill = escapeXml(color);
  switch (shape) {
    case "square":
      return `<rect x="${num(cx - r * 0.85)}" y="${num(cy - r * 0.85)}" width="${num(r * 1.7)}" height="${num(r * 1.7)}" fill="${fill}"/>`;
    case "triangle":
      return `<polygon points="${num(cx)},${num(cy - r)} ${num(cx + r * 0.95)},${num(cy + r * 0.8)} ${num(cx - r * 0.95)},${num(cy + r * 0.8)}" fill="${fill}"/>`;
    case "diamond":
      return `<polygon points="${num(cx)},${num(cy - r * 1.1)} ${num(cx + r * 1.1)},${num(cy)} ${num(cx)},${num(cy + r * 1.1)} ${num(cx - r * 1.1)},${num(cy)}" fill="${fill}"/>`;
    default:
      return `<circle cx="${num(cx)}" cy="${num(cy)}" r="${num(r)}" fill="${fill}"/>`;
  }
}

/**
 * Static SVG of the visible graph: layout positions scaled into a fixed viewBox, edges first, then
 * nodes, then labels for the best-connected nodes. Self-contained (no external references), all text escaped.
 */
export function buildGraphSvg(
  graph: AppGraph,
  palette: GraphPalette = FALLBACK_PALETTE,
  hulls: readonly HullGroup[] = [],
): string {
  const nodes: {
    id: string;
    x: number;
    y: number;
    size: number;
    color: string;
    shape: NodeShape;
    label: string;
    degree: number;
  }[] = [];
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  graph.forEachNode((id, a) => {
    if (a.hidden) return;
    nodes.push({
      id,
      x: a.x,
      y: a.y,
      size: a.size,
      color: a.color,
      shape: a.shape,
      label: a.label,
      degree: graph.degree(id),
    });
    minX = Math.min(minX, a.x);
    maxX = Math.max(maxX, a.x);
    minY = Math.min(minY, a.y);
    maxY = Math.max(maxY, a.y);
  });
  if (nodes.length === 0) {
    minX = 0;
    minY = 0;
    maxX = 1;
    maxY = 1;
  }
  const spanX = Math.max(1e-6, maxX - minX);
  const spanY = Math.max(1e-6, maxY - minY);
  const scale = Math.min((WIDTH - 2 * MARGIN) / spanX, (HEIGHT - 2 * MARGIN) / spanY);
  const offsetX = (WIDTH - spanX * scale) / 2;
  const offsetY = (HEIGHT - spanY * scale) / 2;
  const project = (x: number, y: number) => ({
    x: offsetX + (x - minX) * scale,
    y: offsetY + (y - minY) * scale,
  });

  const position = new Map<string, { x: number; y: number }>();
  for (const n of nodes) position.set(n.id, project(n.x, n.y));

  const parts: string[] = [];
  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${WIDTH} ${HEIGHT}" width="${WIDTH}" height="${HEIGHT}" role="img" aria-labelledby="graph-title graph-desc">`,
    `<title id="graph-title">ApODeaD Osint infrastructure graph</title>`,
    `<desc id="graph-desc">${nodes.length} nodes shown. Colours and shapes follow the node type; labels are drawn for the ${Math.min(MAX_LABELS, nodes.length)} best connected nodes.</desc>`,
    `<rect width="${WIDTH}" height="${HEIGHT}" fill="${escapeXml(palette.bg)}"/>`,
    `<g fill="${escapeXml(palette.primary)}" fill-opacity="0.09" stroke="${escapeXml(palette.primaryHover)}" stroke-opacity="0.35" stroke-dasharray="4 5">`,
  );
  for (const hull of hulls) {
    const d = smoothClosedPathD(hull.polygon.map((p) => project(p.x, p.y)));
    if (d) parts.push(`<path d="${d}"/>`);
  }
  parts.push(
    "</g>",
    `<g stroke="${escapeXml(palette.fgFaint)}" stroke-opacity="0.35" stroke-width="1" fill="none">`,
  );
  graph.forEachEdge((_id, a, source, target) => {
    if (a.hidden) return;
    const s = position.get(source);
    const t = position.get(target);
    if (!s || !t) return;
    parts.push(`<line x1="${num(s.x)}" y1="${num(s.y)}" x2="${num(t.x)}" y2="${num(t.y)}"/>`);
  });
  parts.push("</g>", `<g stroke="${escapeXml(palette.bg)}" stroke-width="1">`);
  for (const n of nodes) {
    const p = position.get(n.id);
    if (!p) continue;
    parts.push(shapeSvg(n.shape, p.x, p.y, n.size, n.color));
  }
  parts.push(
    "</g>",
    `<g font-family="ui-sans-serif, system-ui, sans-serif" font-size="11" fill="${escapeXml(palette.fg)}">`,
  );
  const labelled = [...nodes]
    .sort((a, b) => b.degree - a.degree || (a.id < b.id ? -1 : 1))
    .slice(0, MAX_LABELS);
  for (const n of labelled) {
    const p = position.get(n.id);
    if (!p) continue;
    parts.push(`<text x="${num(p.x + n.size + 3)}" y="${num(p.y + 4)}">${escapeXml(n.label)}</text>`);
  }
  parts.push("</g>", "</svg>");
  return parts.join("");
}

/** SVG of the currently visible graph. Throws if no graph has been loaded. */
export function exportGraphSvg(): string {
  const graph = graphController.graph;
  if (graph.order === 0) throw new Error("There is no graph to export yet.");
  return buildGraphSvg(graph, graphController.getPalette(), graphController.getHulls());
}

/** PNG of the current viewport (WebGL stage plus hull overlay) on the theme background. */
export function exportGraphPng(): Promise<Blob> {
  return new Promise<Blob>((resolve, reject) => {
    try {
      const canvas = graphController.renderToCanvas();
      canvas.toBlob(
        (blob) => (blob ? resolve(blob) : reject(new Error("PNG encoding failed."))),
        "image/png",
      );
    } catch (err) {
      reject(err instanceof Error ? err : new Error("PNG export failed."));
    }
  });
}
