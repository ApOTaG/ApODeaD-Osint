// @part W07 Design system, landing, scope gate, shell | author: writer-07
import type { InvestigationStatus } from "@/server/core/types";

/** Deterministic UTC timestamp ("2026-01-02 03:04Z"): identical on server and client, so no hydration drift. */
export function formatUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "unknown time";
  return `${d.toISOString().slice(0, 16).replace("T", " ")}Z`;
}

export function pluralize(n: number, singular: string, plural = `${singular}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? singular : plural}`;
}

export const STATUS_LABEL: Readonly<Record<InvestigationStatus, string>> = {
  pending: "Pending",
  running: "Running",
  finished: "Finished",
  failed: "Failed",
  cancelled: "Cancelled",
};
