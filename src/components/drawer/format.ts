// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import type { GraphEdge, GraphNode } from "@/server/core/types";

/** Truncates to `max` characters (code units) with an ellipsis; never throws on odd input. */
export function truncate(value: string, max: number): string {
  if (max <= 0) return "";
  return value.length <= max ? value : `${value.slice(0, Math.max(0, max - 1))}…`;
}

/** Renders any attribute value as plain text (never HTML). Objects are JSON-encoded defensively. */
export function formatAttrValue(value: unknown, max = 240): string {
  let text: string;
  if (value === null) text = "null";
  else if (value === undefined) text = "";
  else if (typeof value === "string") text = value;
  else if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") text = String(value);
  else {
    try {
      text = JSON.stringify(value) ?? "";
    } catch {
      text = "[unserializable]";
    }
  }
  return truncate(text, max);
}

export interface AttrRow {
  key: string;
  value: string;
}

/** Sorted, size-limited rows for the attributes table. */
export function attrRows(attrs: Readonly<Record<string, unknown>>, maxValue = 240, maxRows = 60): { rows: AttrRow[]; hidden: number } {
  const keys = Object.keys(attrs).sort((a, b) => a.localeCompare(b));
  const rows = keys.slice(0, maxRows).map((key) => {
    return { key: truncate(key, 64), value: formatAttrValue(attrs[key], maxValue) };
  });
  return { rows, hidden: Math.max(0, keys.length - rows.length) };
}

export type ConfidenceLevel = "low" | "medium" | "high";

export function confidencePercent(confidence: number): number {
  if (!Number.isFinite(confidence)) return 0;
  return Math.round(Math.min(1, Math.max(0, confidence)) * 100);
}

export function confidenceLevel(confidence: number): ConfidenceLevel {
  if (confidence >= 0.8) return "high";
  if (confidence >= 0.5) return "medium";
  return "low";
}

const UNITS: readonly [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
  ["second", 1],
];
const RTF = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

/** "3 minutes ago"; returns "unknown" for unparsable input. */
export function relativeTime(iso: string, now: number = Date.now()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "unknown";
  const diffSec = Math.round((t - now) / 1000);
  const abs = Math.abs(diffSec);
  if (abs < 5) return "just now";
  for (const [unit, secs] of UNITS) {
    if (abs >= secs) return RTF.format(Math.round(diffSec / secs), unit);
  }
  return "just now";
}

/** "2026-10-26 12:03:11 UTC" (stable, timezone independent). */
export function absoluteTime(iso: string): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  return `${new Date(t).toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

/** Returns the URL string only when it is a plain http(s) URL; used to decide link vs text. */
export function safeHttpUrl(value: string): string | null {
  try {
    const u = new URL(value);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

export interface NeighborLink {
  edge: GraphEdge;
  node: GraphNode;
  /** "out" when the selected node is the edge source. */
  direction: "out" | "in";
}

const NO_EDGES: readonly GraphEdge[] = [];
const adjacencyCache = new WeakMap<object, Map<string, GraphEdge[]>>();

/** Builds the id -> incident edges index once per edge record (the store replaces the record on change). */
function adjacencyOf(edges: Readonly<Record<string, GraphEdge>>): Map<string, GraphEdge[]> {
  let index = adjacencyCache.get(edges);
  if (!index) {
    index = new Map();
    const add = (id: string, edge: GraphEdge) => {
      const list = index?.get(id);
      if (list) list.push(edge);
      else index?.set(id, [edge]);
    };
    for (const edge of Object.values(edges)) {
      add(edge.source, edge);
      if (edge.target !== edge.source) add(edge.target, edge);
    }
    adjacencyCache.set(edges, index);
  }
  return index;
}

/**
 * Edges touching `id`. The lookup is O(degree) after one O(E) index build per edge record, and the
 * returned array keeps its identity for an unchanged record, so shallow-compare selectors skip renders
 * (hover and selection updates never touch the edge record). The record must not be mutated in place.
 */
export function incidentEdges(edges: Readonly<Record<string, GraphEdge>>, id: string): readonly GraphEdge[] {
  return adjacencyOf(edges).get(id) ?? NO_EDGES;
}

function otherEnd(edge: GraphEdge, id: string): string {
  return edge.source === id ? edge.target : edge.source;
}

/** Distinct nodes at the other end of the given incident edges. */
export function neighborNodes(
  incident: readonly GraphEdge[],
  nodes: Readonly<Record<string, GraphNode>>,
  id: string,
): GraphNode[] {
  const seen = new Set<string>();
  const out: GraphNode[] = [];
  for (const edge of incident) {
    const otherId = otherEnd(edge, id);
    if (seen.has(otherId)) continue;
    seen.add(otherId);
    const node = nodes[otherId];
    if (node) out.push(node);
  }
  return out;
}

/** One entry per incident edge whose other end is known, sorted by neighbor label. */
export function buildLinks(id: string, incident: readonly GraphEdge[], neighbors: readonly GraphNode[]): NeighborLink[] {
  const byId = new Map(neighbors.map((n) => [n.id, n]));
  const out: NeighborLink[] = [];
  for (const edge of incident) {
    const node = byId.get(otherEnd(edge, id));
    if (node) out.push({ edge, node, direction: edge.source === id ? "out" : "in" });
  }
  return out.sort((a, b) => a.node.label.localeCompare(b.node.label) || a.edge.id.localeCompare(b.edge.id));
}

export function edgeTypeLabel(type: string): string {
  return type.replace(/_/g, " ");
}
