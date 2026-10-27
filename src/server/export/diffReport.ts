// @part W10 export/report/diff/security headers | author: writer-10
import type { GraphNode, GraphSnapshot, InvestigationRecord } from "@/server/core/types";
import type { GraphDiff } from "@/shared/graph/diff";
import { escapeMarkdown } from "@/server/export/text";

/** Runs of the same seed (type + case-insensitive value), newest first, excluding the current one. */
export function selectComparableRuns(
  current: InvestigationRecord,
  all: readonly InvestigationRecord[],
): InvestigationRecord[] {
  const seed = current.seed.trim().toLowerCase();
  return all
    .filter((r) => r.id !== current.id && r.seedType === current.seedType && r.seed.trim().toLowerCase() === seed)
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

/** id -> readable name for every node in the given snapshots (later snapshots win). */
export function buildNodeLabels(...snapshots: GraphSnapshot[]): Map<string, string> {
  const labels = new Map<string, string>();
  for (const s of snapshots) for (const n of s.nodes) labels.set(n.id, n.label || n.value);
  return labels;
}

export interface DiffReportOptions {
  baseLabel: string;
  targetLabel: string;
  nodeLabels?: ReadonlyMap<string, string>;
  now?: Date;
}

const MAX_LISTED = 200;

function groupBy<T>(items: readonly T[], key: (item: T) => string): [string, T[]][] {
  const map = new Map<string, T[]>();
  for (const item of items) {
    const k = key(item);
    map.set(k, [...(map.get(k) ?? []), item]);
  }
  return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
}

const display = (n: GraphNode): string => escapeMarkdown(n.label || n.value);

function fieldValue(node: GraphNode, field: string): string {
  const v = (node as unknown as Record<string, unknown>)[field];
  if (v === undefined) return "—";
  const text = typeof v === "string" ? v : JSON.stringify(v);
  return escapeMarkdown(text.length > 80 ? `${text.slice(0, 79)}…` : text);
}

/** Markdown summary of a GraphDiff (older -> newer). */
export function diffToMarkdown(diff: GraphDiff, opts: DiffReportOptions): string {
  const labels = opts.nodeLabels ?? new Map<string, string>();
  const nameOf = (id: string): string => escapeMarkdown(labels.get(id) ?? id.slice(0, 8));
  const s = diff.summary;
  const out: string[] = [
    "# ApODeaD Osint diff",
    "",
    `Comparing **${escapeMarkdown(opts.baseLabel)}** (earlier) with **${escapeMarkdown(opts.targetLabel)}** (later).`,
    `Generated ${(opts.now ?? new Date()).toISOString()}.`,
    "",
    "## Summary",
    "",
    "| Change | Nodes | Edges |",
    "| --- | ---: | ---: |",
    `| Added | ${s.addedNodes} | ${s.addedEdges} |`,
    `| Removed | ${s.removedNodes} | ${s.removedEdges} |`,
    `| Changed | ${s.changedNodes} | n/a |`,
    "",
  ];
  const total = s.addedNodes + s.removedNodes + s.changedNodes + s.addedEdges + s.removedEdges;
  if (total === 0) {
    out.push("No changes between these runs.", "");
    return out.join("\n");
  }

  const nodeSection = (title: string, nodes: readonly GraphNode[]) => {
    if (nodes.length === 0) return;
    out.push(`## ${title} (${nodes.length})`, "");
    for (const [type, group] of groupBy(nodes, (n) => n.type)) {
      out.push(`### ${type} (${group.length})`, "");
      for (const n of group.slice(0, MAX_LISTED)) out.push(`- ${display(n)}`);
      if (group.length > MAX_LISTED) out.push(`- ... and ${group.length - MAX_LISTED} more`);
      out.push("");
    }
  };
  nodeSection("Added nodes", diff.addedNodes);
  nodeSection("Removed nodes", diff.removedNodes);

  if (diff.changedNodes.length > 0) {
    out.push(`## Changed nodes (${diff.changedNodes.length})`, "");
    for (const c of diff.changedNodes.slice(0, MAX_LISTED)) {
      out.push(`- ${display(c.after)} (${c.after.type})`);
      for (const f of c.fields) out.push(`  - ${escapeMarkdown(f)}: ${fieldValue(c.before, f)} → ${fieldValue(c.after, f)}`);
    }
    if (diff.changedNodes.length > MAX_LISTED) out.push(`- ... and ${diff.changedNodes.length - MAX_LISTED} more`);
    out.push("");
  }

  const edgeSection = (title: string, edges: GraphDiff["addedEdges"]) => {
    if (edges.length === 0) return;
    out.push(`## ${title} (${edges.length})`, "");
    for (const [type, group] of groupBy(edges, (e) => e.type)) {
      out.push(`### ${type} (${group.length})`, "");
      for (const e of group.slice(0, MAX_LISTED)) out.push(`- ${nameOf(e.source)} → ${nameOf(e.target)}`);
      if (group.length > MAX_LISTED) out.push(`- ... and ${group.length - MAX_LISTED} more`);
      out.push("");
    }
  };
  edgeSection("Added edges", diff.addedEdges);
  edgeSection("Removed edges", diff.removedEdges);
  return out.join("\n");
}
