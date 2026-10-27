// @part W10 export/report/diff/security headers | author: writer-10
import {
  FileCode, FileJson, FileSpreadsheet, FileText, GitCompare, Image as ImageIcon, Share2, type LucideIcon,
} from "lucide-react";

export type ExportItem =
  | { id: string; label: string; hint: string; icon: LucideIcon; kind: "download"; query: string; path: "export" | "report" }
  | { id: string; label: string; hint: string; icon: LucideIcon; kind: "graph"; format: "png" | "svg" }
  | { id: string; label: string; hint: string; icon: LucideIcon; kind: "link" };

export const EXPORT_ITEMS: readonly ExportItem[] = [
  { id: "json", label: "JSON", hint: "Record, nodes, edges, evidence", icon: FileJson, kind: "download", path: "export", query: "json" },
  { id: "nodes-csv", label: "CSV - nodes", hint: "One row per asset", icon: FileSpreadsheet, kind: "download", path: "export", query: "nodes.csv" },
  { id: "edges-csv", label: "CSV - edges", hint: "One row per relationship", icon: FileSpreadsheet, kind: "download", path: "export", query: "edges.csv" },
  { id: "graphml", label: "GraphML", hint: "For Gephi, yEd, Cytoscape", icon: Share2, kind: "download", path: "export", query: "graphml" },
  { id: "png", label: "PNG snapshot", hint: "Current graph view", icon: ImageIcon, kind: "graph", format: "png" },
  { id: "svg", label: "SVG snapshot", hint: "Vector graph view", icon: FileCode, kind: "graph", format: "svg" },
  { id: "report-md", label: "Report (Markdown)", hint: "Findings and inventory", icon: FileText, kind: "download", path: "report", query: "md" },
  { id: "report-html", label: "Report (HTML)", hint: "Self-contained, no scripts", icon: FileText, kind: "download", path: "report", query: "html" },
  { id: "compare", label: "Compare with earlier run", hint: "See what changed", icon: GitCompare, kind: "link" },
];

/** Items after which a visual separator is drawn (groups: data, images, reports, compare). */
export const GROUP_ENDS = new Set(["graphml", "svg", "report-html"]);

export function downloadHref(investigationId: string, item: Extract<ExportItem, { kind: "download" }>): string {
  const base = `/api/investigations/${encodeURIComponent(investigationId)}/${item.path}`;
  return `${base}?format=${encodeURIComponent(item.query)}`;
}

export const diffHref = (investigationId: string): string => `/investigations/${encodeURIComponent(investigationId)}/diff`;

/** Roving focus: wraps at both ends. */
export function nextMenuIndex(current: number, key: "ArrowDown" | "ArrowUp" | "Home" | "End", count: number): number {
  if (count <= 0) return -1;
  switch (key) {
    case "Home": return 0;
    case "End": return count - 1;
    case "ArrowDown": return current < 0 ? 0 : (current + 1) % count;
    case "ArrowUp": return current < 0 ? count - 1 : (current - 1 + count) % count;
  }
}

/** Type-ahead: index of the next label (after `current`, wrapping) starting with `char`, or -1. */
export function typeaheadIndex(labels: readonly string[], current: number, char: string): number {
  const c = char.toLowerCase();
  for (let step = 1; step <= labels.length; step += 1) {
    const i = (current + step + labels.length) % labels.length;
    if (labels[i]?.toLowerCase().startsWith(c)) return i;
  }
  return -1;
}
