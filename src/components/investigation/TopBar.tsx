// @part W08 Graph view | author: writer-08 | integrated: I2, I3
"use client";
import Link from "next/link";
import { GitCompare, Search } from "lucide-react";
import { LogoGlyph } from "@/components/brand/Logo";
import { Badge } from "@/components/ui/badge";
import { Kbd } from "@/components/ui/kbd";
import { Skeleton } from "@/components/ui/skeleton";
import { ExportMenu } from "@/components/export/ExportMenu";
import { useModifierLabel } from "@/components/palette/useModifierLabel";
import { useShallow } from "zustand/react/shallow";
import { ProgressBar } from "@/components/ui/progress";
import { overallProgress, presentConnection } from "./progress";
import { useGraphStore } from "@/lib/stores/graph-store";
import type { GraphStoreState } from "@/lib/stores/graph-store.types";
import type { InvestigationStatus } from "@/server/core/types";
import { cn } from "@/lib/utils";

type BadgeVariant = "ok" | "warn" | "danger" | "outline" | "info";

export const STATUS_PRESENTATION: Record<InvestigationStatus, { label: string; variant: BadgeVariant }> = {
  pending: { label: "Pending", variant: "outline" },
  running: { label: "Running", variant: "warn" },
  finished: { label: "Finished", variant: "ok" },
  failed: { label: "Failed", variant: "danger" },
  cancelled: { label: "Cancelled", variant: "outline" },
};

export const CONNECTION_PRESENTATION: Record<GraphStoreState["connection"], { label: string; tone: string }> =
  {
    idle: { label: "Idle", tone: "bg-faint" },
    connecting: { label: "Connecting", tone: "bg-warn" },
    live: { label: "Live", tone: "bg-ok" },
    closed: { label: "Idle (run complete)", tone: "bg-faint" }, // @fix U-12 | author: fixer-01 not an alarm; see presentConnection
    error: { label: "Disconnected", tone: "bg-danger" },
  };

interface TopBarProps {
  investigationId: string;
  railOpen: boolean;
  onToggleRail: () => void;
}

export function TopBar({ investigationId, railOpen, onToggleRail }: TopBarProps) {
  const investigation = useGraphStore((s) => s.investigation);
  const connection = useGraphStore((s) => s.connection);
  const wave = useGraphStore((s) => s.wave);
  const setPaletteOpen = useGraphStore((s) => s.setPaletteOpen);
  const modifier = useModifierLabel();
  const status = investigation ? STATUS_PRESENTATION[investigation.status] : null;
  // @fix U-12 | author: fixer-01 Plain-language connection state, an "Expanding..." state, and a real progress bar.
  const expansion = useGraphStore((s) => s.expansion);
  const progress = useGraphStore(useShallow((s) => overallProgress(s)));
  const conn = presentConnection(connection, investigation?.status, expansion?.status === "running");

  return (
    <header className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-border bg-surface px-3 py-2">
      {/* @fix U-3 | author: fixer-01 The app's red mark links home. It replaces an icon-only arrow button that read as an
          unlabelled grey box next to the target name. */}
      <Link
        href="/"
        aria-label="Back to start"
        data-testid="topbar-home"
        className="inline-flex size-9 items-center justify-center rounded-md transition-colors hover:bg-primary-soft"
      >
        <LogoGlyph size={24} />
      </Link>
      <button
        type="button"
        onClick={onToggleRail}
        aria-pressed={railOpen}
        aria-label="Toggle provider panel"
        className={cn(
          "inline-flex h-9 items-center justify-center rounded-md border border-border-strong px-2 text-muted transition-colors hover:bg-primary-soft hover:text-fg lg:hidden",
          railOpen && "bg-primary-soft text-primary-hover",
        )}
      >
        {/* @fix U-3 | author: fixer-01 A text label instead of a bare square-in-square icon. */}
        <span className="px-1 text-xs font-semibold">Providers</span>
      </button>

      <div className="min-w-0 flex-1 basis-48">
        {investigation ? (
          <h1 className="flex min-w-0 items-center gap-2 text-sm font-semibold text-fg">
            <span className="truncate font-mono" title={investigation.seed}>
              {investigation.seed}
            </span>
            <Badge variant="mono">{investigation.seedType}</Badge>
          </h1>
        ) : (
          <Skeleton className="h-5 w-48" />
        )}
        <p className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[11px] text-faint">
          <span className="inline-flex items-center gap-1.5" role="status">
            <span
              aria-hidden
              className={cn("size-1.5 rounded-full", conn.tone, conn.pulse && "animate-pulse motion-reduce:animate-none")}
            />
            {conn.label}
          </span>
          {wave > 0 ? <span>Wave {wave}</span> : null}
          {investigation ? (
            <span className="tabular-nums">
              {investigation.nodeCount} nodes · {investigation.edgeCount} links
            </span>
          ) : null}
        </p>
      </div>

      {status ? <Badge variant={status.variant}>{status.label}</Badge> : null}
      {/* @fix U-6 | author: fixer-01 */}
      <Link href="/people" className="text-xs text-muted transition-colors hover:text-fg">
        People
      </Link>

      <div className="flex items-center gap-2">
        <Link
          href={`/investigations/${encodeURIComponent(investigationId)}/diff`}
          className="inline-flex h-9 items-center gap-2 rounded-md border border-border-strong px-3 text-xs font-semibold text-fg transition-colors hover:border-primary-hover hover:bg-primary-soft"
        >
          <GitCompare className="size-4" aria-hidden />
          <span className="hidden sm:inline">Compare</span>
        </Link>
        <ExportMenu investigationId={investigationId} />
        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          title="Open command palette"
          className="inline-flex h-9 items-center gap-2 rounded-md border border-border-strong bg-surface-2 px-3 text-xs text-muted transition-colors hover:border-primary-hover hover:text-fg"
        >
          <Search className="size-4" aria-hidden />
          {/* Visible text is the accessible name (WCAG 2.5.3): on phones only the icon shows, so the word stays for screen readers. */}
          <span className="sr-only sm:not-sr-only">Search</span>
          <Kbd className="hidden sm:inline-flex">{modifier} K</Kbd>
        </button>
      </div>
      {progress.active ? (
        <div className="basis-full" data-testid="overall-progress">
          <ProgressBar
            size="regular"
            label="Overall progress"
            valueText={progress.text}
            {...(progress.determinate ? { value: progress.settled, max: progress.total } : {})}
          />
        </div>
      ) : null}
    </header>
  );
}
