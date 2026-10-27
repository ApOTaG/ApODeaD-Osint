// @part W08 Graph view | author: writer-08 | integrated: I2
"use client";
import { useEffect, useId, useRef, useState, useSyncExternalStore } from "react";
import { TriangleAlert } from "lucide-react";
import { useGraphStore } from "@/lib/stores/graph-store";
import { Skeleton } from "@/components/ui/skeleton";
import { graphController } from "./controller";
import { Controls } from "./Controls";
import { Legend } from "./Legend";
import { Minimap } from "./Minimap";
import { NodeListFallback } from "./NodeListFallback";

const INSTRUCTIONS =
  "Arrow keys move to the nearest connected node in that direction, Enter selects it and opens its details, plus and minus zoom, 0 fits the graph, Escape clears the selection.";

export default function SigmaCanvas() {
  const hostRef = useRef<HTMLDivElement>(null);
  const instructionsId = useId();
  const [hulls, setHulls] = useState(true);
  const stats = useSyncExternalStore(
    graphController.subscribeStats,
    graphController.getStats,
    graphController.getStats,
  );
  const connection = useGraphStore((s) => s.connection);
  const hasInvestigation = useGraphStore((s) => s.investigation !== null);
  const replay = useGraphStore((s) => s.replayCursor);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    void graphController.attach(host);
    return () => graphController.detach();
  }, []);

  useEffect(() => {
    graphController.setHullsEnabled(hulls);
  }, [hulls]);

  const empty = stats.nodes === 0;
  const loading = !stats.error && empty && (!hasInvestigation || connection === "connecting");

  return (
    <div className="relative h-full min-h-0 w-full overflow-hidden bg-bg">
      <div
        ref={hostRef}
        tabIndex={0}
        role="application"
        aria-label="Infrastructure graph"
        aria-describedby={instructionsId}
        onKeyDown={(e) => {
          if (graphController.handleKeyDown(e.nativeEvent)) {
            e.preventDefault();
            e.stopPropagation();
          }
        }}
        className="absolute inset-0 touch-none focus-own focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-primary-hover"
      />
      <p id={instructionsId} className="sr-only">
        {INSTRUCTIONS}
      </p>

      {stats.error ? (
        <div role="alert" className="absolute inset-0 z-20 flex flex-col overflow-hidden bg-bg p-4 sm:p-6">
          <div className="mx-auto w-full max-w-2xl rounded-xl border border-border-strong bg-surface p-5 text-center">
            <TriangleAlert className="mx-auto mb-3 size-6 text-warn" aria-hidden />
            <h2 className="text-base font-semibold text-fg">The graph cannot be displayed</h2>
            <p className="mt-2 text-sm text-muted">{stats.error} The nodes are listed below instead.</p>
          </div>
          <div className="mx-auto flex min-h-0 w-full max-w-2xl flex-1 flex-col">
            <NodeListFallback />
          </div>
        </div>
      ) : null}

      {loading ? (
        <div className="pointer-events-none absolute inset-0 z-10 grid place-items-center" aria-hidden>
          <div className="flex flex-col items-center gap-3">
            <Skeleton className="size-24 rounded-full" />
            <Skeleton className="h-3 w-40" />
          </div>
        </div>
      ) : null}

      {!loading && !stats.error && empty && connection !== "idle" ? (
        <p className="pointer-events-none absolute inset-x-0 top-1/2 z-10 -translate-y-1/2 px-4 text-center text-sm text-muted">
          {hasInvestigation ? "No nodes match the current view yet." : "Waiting for the first results."}
        </p>
      ) : null}

      {/* Top-left stack: counts, then the replay pill. Controls own the top-right corner. */}
      <div className="pointer-events-none absolute left-3 top-3 z-10 flex max-w-[calc(100%-4.5rem)] flex-col items-start gap-1.5">
        <div className="text-[11px] tabular-nums text-faint" aria-hidden>
          {stats.nodes} nodes · {stats.edges} links{stats.layout === "running" ? " · arranging" : ""}
        </div>
        {replay !== null ? (
          <div className="rounded-full border border-border-strong bg-surface/90 px-3 py-1 text-xs font-medium text-primary-hover backdrop-blur">
            Replay at event {replay}
          </div>
        ) : null}
      </div>

      <Legend />
      <Minimap />
      <Controls hulls={hulls} onToggleHulls={() => setHulls((v) => !v)} />

      {/* Milestones only (wave and investigation finished, filter results); never a running tally. */}
      <div role="status" aria-live="polite" aria-atomic="true" className="sr-only">
        {stats.announcement}
      </div>
      <div aria-live="polite" aria-atomic="true" className="sr-only">
        {stats.focusAnnouncement}
      </div>
    </div>
  );
}
