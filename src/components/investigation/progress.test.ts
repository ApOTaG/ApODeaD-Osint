import { describe, expect, it } from "vitest";
import type { ProviderUiState } from "@/lib/stores/graph-store.types";
import { overallProgress, presentConnection } from "./progress";

// @fix U-12 | author: fixer-01
const p = (id: string, status: ProviderUiState["status"]): ProviderUiState => ({ id, status, done: 0, total: 0, found: 0 });
const running = { status: "running" } as never;

describe("overallProgress", () => {
  it("counts settled providers (done, failed, skipped) out of those that reported, with the wave", () => {
    const r = overallProgress({
      investigation: running,
      providers: { a: p("a", "done"), b: p("b", "failed"), c: p("c", "skipped"), d: p("d", "running"), e: p("e", "queued"), f: p("f", "rate_limited") },
      wave: 3,
      expansion: null,
    });
    expect(r).toMatchObject({ active: true, settled: 3, total: 6, wave: 3, determinate: true, text: "3 of 6 providers finished so far, wave 3" });
  });

  it("is indeterminate until the first provider reports, and inactive once the run is over", () => {
    expect(overallProgress({ investigation: running, providers: {}, wave: 0, expansion: null })).toMatchObject({ active: true, determinate: false, text: "Starting data sources" });
    expect(overallProgress({ investigation: { status: "finished" } as never, providers: { a: p("a", "done") }, wave: 2, expansion: null }).active).toBe(false);
  });

  it("is active again while an expansion runs, even though the investigation is finished", () => {
    const expansion = { status: "running" } as never;
    expect(overallProgress({ investigation: { status: "finished" } as never, providers: { a: p("a", "done") }, wave: 2, expansion }).active).toBe(true);
  });
});

describe("presentConnection", () => {
  it("never calls a finished run's closed stream an alarm", () => {
    expect(presentConnection("closed", "finished", false)).toMatchObject({ label: "Finished", tone: "bg-ok" });
    expect(presentConnection("closed", "cancelled", false).label).toBe("Cancelled");
    expect(presentConnection("closed", "failed", false).label).toBe("Run failed");
    expect(presentConnection("closed", undefined, false).label).toBe("Idle (run complete)");
    expect(JSON.stringify(["idle", "connecting", "live", "closed", "error"].map((c) => presentConnection(c as never, "finished", false)))).not.toContain("Stream closed");
  });

  it("says Expanding... during an expand run whatever the transport is doing", () => {
    for (const c of ["idle", "connecting", "live", "closed"] as const) expect(presentConnection(c, "finished", true)).toMatchObject({ label: "Expanding...", pulse: true });
  });
});
