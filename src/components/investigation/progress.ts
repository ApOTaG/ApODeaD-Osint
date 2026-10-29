// @part Q1 fixes | author: fixer-01
import type { GraphStoreState } from "@/lib/stores/graph-store.types";

/**
 * @fix U-12 | author: fixer-01
 * Overall progress of a run for the top bar: how many providers have settled out of those that have reported, and the
 * current wave. Determinate as soon as at least one provider is known (the number grows while providers start, so the
 * bar can step back a little when a new one appears; the text says "so far" to keep that honest).
 */
export interface OverallProgress {
  active: boolean;
  settled: number;
  total: number;
  wave: number;
  determinate: boolean;
  /** Visible and spoken text. */
  text: string;
}

const SETTLED = new Set(["done", "failed", "skipped"]);

export function overallProgress(s: Pick<GraphStoreState, "investigation" | "providers" | "wave" | "expansion">): OverallProgress {
  const providers = Object.values(s.providers);
  const total = providers.length;
  const settled = providers.filter((p) => SETTLED.has(p.status)).length;
  const runStatus = s.investigation?.status;
  const active = runStatus === "pending" || runStatus === "running" || s.expansion?.status === "running";
  const waveText = s.wave > 0 ? `, wave ${s.wave}` : "";
  return {
    active,
    settled,
    total,
    wave: s.wave,
    determinate: total > 0,
    text: total > 0 ? `${settled} of ${total} providers finished so far${waveText}` : `Starting data sources${waveText}`,
  };
}

/** Label and dot color of the connection badge. After the run is over, a closed stream is not an alarm. */
export function presentConnection(
  connection: GraphStoreState["connection"],
  runStatus: string | undefined,
  expanding: boolean,
): { label: string; tone: string; pulse: boolean } {
  if (expanding) return { label: "Expanding...", tone: "bg-warn", pulse: true };
  switch (connection) {
    case "idle":
      return { label: "Idle", tone: "bg-faint", pulse: false };
    case "connecting":
      return { label: "Connecting", tone: "bg-warn", pulse: false };
    case "live":
      return { label: "Live", tone: "bg-ok", pulse: true };
    case "error":
      return { label: "Disconnected", tone: "bg-danger", pulse: false };
    case "closed":
      if (runStatus === "finished") return { label: "Finished", tone: "bg-ok", pulse: false };
      if (runStatus === "failed") return { label: "Run failed", tone: "bg-danger", pulse: false };
      if (runStatus === "cancelled") return { label: "Cancelled", tone: "bg-faint", pulse: false };
      return { label: "Idle (run complete)", tone: "bg-faint", pulse: false };
  }
}
