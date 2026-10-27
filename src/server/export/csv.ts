// @part W10 export/report/diff/security headers | author: writer-10
import type { GraphSnapshot } from "@/server/core/types";

export const NODE_CSV_COLUMNS = [
  "id", "type", "label", "value", "confidence", "firstSeen", "lastSeen", "sources", "tags", "depth", "evidenceCount",
] as const;
export const EDGE_CSV_COLUMNS = [
  "id", "type", "source", "target", "sourceValue", "targetValue", "confidence", "firstSeen", "lastSeen", "sources",
] as const;

/**
 * A spreadsheet may treat a cell as a formula after skipping leading whitespace and invisible characters, so the
 * guard looks past them: any whitespace, separator (\p{Z}: NBSP, U+2028/9), control (\p{Cc}: U+0085) or format
 * (\p{Cf}: zero-width, bidi controls, BOM, U+180E) character; then `= + - @`,
 * the DDE/pipe triggers `| %`, and the fullwidth look-alikes of `= + - @`.
 */
const FORMULA_TRIGGER = /^(?:[\t\r]|[\s\p{Z}\p{Cc}\p{Cf}]*[=+\-@|%＝＋－＠])/u;

/**
 * Neutralises spreadsheet formula injection: a text cell whose first visible character is a trigger (see above;
 * TAB and CR count as whitespace) is prefixed with a single quote so Excel/Sheets/LibreOffice treat it as literal text.
 */
export function neutralizeFormula(cell: string): string {
  return FORMULA_TRIGGER.test(cell) ? `'${cell}` : cell;
}

/** RFC 4180 field encoding (after formula neutralisation). */
export function csvField(cell: string): string {
  const safe = neutralizeFormula(cell);
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

function csvRow(cells: readonly string[]): string {
  return cells.map(csvField).join(",");
}

function iso(value: string): string {
  const t = Date.parse(value);
  return Number.isNaN(t) ? value : new Date(t).toISOString();
}

function toCsv(header: readonly string[], rows: readonly (readonly string[])[]): string {
  // RFC 4180: CRLF line endings, including after the last record.
  return [csvRow(header), ...rows.map(csvRow)].map((line) => `${line}\r\n`).join("");
}

export function nodesToCsv(snapshot: GraphSnapshot): string {
  const rows = snapshot.nodes.map((n) => [
    n.id, n.type, n.label, n.value, String(n.confidence), iso(n.firstSeen), iso(n.lastSeen),
    n.sources.join(";"), n.tags.join(";"), String(n.depth), String(n.evidenceCount),
  ]);
  return toCsv(NODE_CSV_COLUMNS, rows);
}

export function edgesToCsv(snapshot: GraphSnapshot): string {
  const values = new Map(snapshot.nodes.map((n) => [n.id, n.value] as const));
  const rows = snapshot.edges.map((e) => [
    e.id, e.type, e.source, e.target, values.get(e.source) ?? "", values.get(e.target) ?? "",
    String(e.confidence), iso(e.firstSeen), iso(e.lastSeen), e.sources.join(";"),
  ]);
  return toCsv(EDGE_CSV_COLUMNS, rows);
}
