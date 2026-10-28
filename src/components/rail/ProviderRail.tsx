// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09 | integrated: I3
"use client";

import { useMemo, useState } from "react";
import { useGraphStore } from "@/lib/stores/graph-store";
import type { ProviderUiState } from "@/lib/stores/graph-store.types";
import { Skeleton } from "@/components/ui/skeleton";
import { ProviderCard } from "./ProviderCard";
import { sortProviders, statusAnnouncements } from "./format";

const SKELETON_COUNT = 4;

function SkeletonCard() {
  return (
    <li className="flex items-start gap-3 rounded-lg border border-border bg-surface-2 p-3" aria-hidden>
      <Skeleton className="h-11 w-11 shrink-0 rounded-full" />
      <div className="flex-1 space-y-2">
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-5 w-1/2" />
      </div>
    </li>
  );
}

/**
 * One polite live region that speaks real status transitions of the live feed only: the initial load
 * and timeline scrubbing (which rewrites `providers`) are never announced.
 */
function useStatusAnnouncement(providers: Readonly<Record<string, ProviderUiState>>, replaying: boolean): string {
  const [previous, setPrevious] = useState(providers);
  const [message, setMessage] = useState("");
  if (providers !== previous) {
    setPrevious(providers);
    if (!replaying) {
      const spoken = statusAnnouncements(previous, providers);
      if (spoken.length > 0) setMessage(spoken.join(". "));
    }
  }
  return message;
}

export function ProviderRail() {
  const providers = useGraphStore((s) => s.providers);
  const replaying = useGraphStore((s) => s.replayCursor !== null);
  const retryProvider = useGraphStore((s) => s.retryProvider);
  const list = useMemo(() => sortProviders(providers), [providers]);
  const settled = useMemo(
    () => list.filter((p) => p.status === "done" || p.status === "skipped" || p.status === "failed").length,
    [list],
  );
  const announcement = useStatusAnnouncement(providers, replaying);

  return (
    <section aria-labelledby="provider-rail-title" className="flex h-full min-h-0 flex-col bg-surface">
      <header className="flex items-baseline justify-between gap-2 border-b border-border px-3 py-2.5">
        <h2 id="provider-rail-title" className="text-xs font-semibold uppercase tracking-wider text-muted">
          Providers
        </h2>
        <span className="text-xs tabular-nums text-faint">
          {list.length > 0 ? `${settled}/${list.length} settled` : "Waiting"}
        </span>
      </header>
      <p role="status" aria-live="polite" className="sr-only">
        {announcement}
      </p>
      <ul
        aria-label="Provider status"
        // The list scrolls; keyboard users need a stop on it when no card holds a focusable control (WCAG 2.1.1).
        tabIndex={0}
        aria-busy={list.length === 0}
        className="scroll-themed m-0 flex min-h-0 flex-1 list-none flex-col gap-2 overflow-y-auto p-3"
      >
        {list.length === 0
          ? Array.from({ length: SKELETON_COUNT }, (_, i) => <SkeletonCard key={i} />)
          : list.map((p) => <ProviderCard key={p.id} provider={p} onRetry={retryProvider} />)}
      </ul>
    </section>
  );
}
