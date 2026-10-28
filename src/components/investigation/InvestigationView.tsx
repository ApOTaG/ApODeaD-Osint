// @part W08 Graph view | author: writer-08 | integrated: I2
"use client";
import { useCallback, useEffect, useState } from "react";
import { TriangleAlert } from "lucide-react";
import { graphController } from "@/components/graph/controller";
import SigmaCanvas from "@/components/graph/SigmaCanvas";
import { CommandPalette } from "@/components/palette/CommandPalette";
import { NodeDrawer } from "@/components/drawer/NodeDrawer";
import { ProviderRail } from "@/components/rail/ProviderRail";
import { Timeline } from "@/components/timeline/Timeline";
import { Button } from "@/components/ui/button";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import { cn } from "@/lib/utils";
import { TopBar } from "./TopBar";

export function InvestigationView({ investigationId }: { investigationId: string }) {
  const [railOpen, setRailOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    const store = useGraphStore.getState();
    store.load(investigationId).then(
      () => undefined,
      (err: unknown) => {
        if (!cancelled)
          setError(err instanceof Error ? err.message : "The investigation could not be loaded.");
      },
    );
    return () => {
      cancelled = true;
      // Leaving the view drops the event log, the node records and the graph, so nothing stays resident.
      resetGraphStore();
      graphController.reset();
    };
  }, [investigationId, attempt]);

  const seed = useGraphStore((s) => s.investigation?.seed);
  useEffect(() => {
    if (!seed) return;
    const previous = document.title;
    // Same shape as the root layout title template ("%s | ApODeaD Osint").
    document.title = `${seed} | ApODeaD Osint`;
    return () => {
      document.title = previous;
    };
  }, [seed]);

  const retry = useCallback(() => {
    setError(null);
    setAttempt((n) => n + 1);
  }, []);

  return (
    <div className="grid h-dvh min-h-0 grid-rows-[auto_minmax(0,1fr)_auto] overflow-hidden bg-bg text-fg" data-testid="investigation-shell">
      <TopBar
        investigationId={investigationId}
        railOpen={railOpen}
        onToggleRail={() => setRailOpen((v) => !v)}
      />

      <div className="relative flex min-h-0">
        <aside
          aria-label="Data providers"
          className={cn(
            "z-20 min-h-0 w-72 shrink-0 flex-col border-r border-border bg-surface",
            "max-lg:absolute max-lg:inset-y-0 max-lg:left-0 max-lg:shadow-[12px_0_32px_rgba(0,0,0,0.45)]",
            railOpen ? "flex" : "hidden lg:flex",
          )}
        >
          <ProviderRail />
        </aside>

        <main id="main" tabIndex={-1} className="relative min-h-0 min-w-0 flex-1 focus-own" aria-label="Graph workspace">
          <SigmaCanvas />
          <NodeDrawer />
          {error ? (
            <div role="alert" className="absolute inset-0 z-40 grid place-items-center bg-bg/95 p-6">
              <div className="max-w-md rounded-xl border border-border-strong bg-surface p-6 text-center">
                <TriangleAlert className="mx-auto mb-3 size-6 text-danger" aria-hidden />
                <h2 className="text-base font-semibold">Could not load this investigation</h2>
                <p className="mt-2 text-sm text-muted">{error}</p>
                <Button variant="secondary" size="sm" className="mt-4" onClick={retry}>
                  Try again
                </Button>
              </div>
            </div>
          ) : null}
        </main>
      </div>

      <Timeline />
      <CommandPalette />
    </div>
  );
}
