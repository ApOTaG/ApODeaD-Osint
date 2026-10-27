// @part W10 export/report/diff/security headers | author: writer-10
import type { GraphSnapshot, InvestigationRecord } from "@/server/core/types";

/** Bump when the shape of the JSON export changes in a breaking way. */
export const EXPORT_SCHEMA_VERSION = 1;

export interface JsonExport {
  schemaVersion: number;
  generatedAt: string;
  investigation: InvestigationRecord;
  snapshot: GraphSnapshot;
}

/**
 * Full-fidelity export: investigation record + graph snapshot (nodes, edges, evidence).
 * Compact by default (pretty printing roughly doubles the size of large graphs); `pretty` indents by 2.
 */
export function toJson(
  record: InvestigationRecord,
  snapshot: GraphSnapshot,
  now: Date = new Date(),
  opts: { pretty?: boolean } = {},
): string {
  const payload: JsonExport = {
    schemaVersion: EXPORT_SCHEMA_VERSION,
    generatedAt: now.toISOString(),
    investigation: record,
    snapshot,
  };
  return `${JSON.stringify(payload, null, opts.pretty ? 2 : undefined)}\n`;
}
