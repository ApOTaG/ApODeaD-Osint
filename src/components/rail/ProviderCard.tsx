// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
"use client";

import { memo, useCallback, useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { Check, ChevronRight, CircleMinus, Clock, Hourglass, LoaderCircle, RotateCw, TriangleAlert } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { ProviderStatus, ToolStatus } from "@/server/core/types";
import type { ProviderUiState } from "@/lib/stores/graph-store.types";
import { cn } from "@/lib/utils";
import { ProgressBar } from "@/components/ui/progress";
import { ProgressRing } from "./ProgressRing";
import { STATUS_META, TOOL_STATE_META, canOfferRetry, formatCount, formatDuration, providerLabel } from "./format";
import { attemptRetry } from "./retry";
import { browserScheduler, runTick } from "./tick";

const STATUS_ICON: Record<ProviderStatus, LucideIcon> = {
  queued: Clock,
  running: LoaderCircle,
  rate_limited: Hourglass,
  failed: TriangleAlert,
  done: Check,
  skipped: CircleMinus,
};

const TICK_MS = 600;

/**
 * Counts toward `target` when it changes. The first render shows the target immediately (cards that
 * mount mid-run do not count up from zero) and reduced motion always shows the target.
 */
function useTickUp(target: number): number {
  const reduced = useReducedMotion();
  const [shown, setShown] = useState(target);
  const fromRef = useRef(target);
  if (reduced && shown !== target) setShown(target);
  useEffect(() => {
    if (reduced) {
      fromRef.current = target;
      return;
    }
    return runTick({
      from: fromRef.current,
      to: target,
      durationMs: TICK_MS,
      scheduler: browserScheduler,
      onValue: (v) => {
        fromRef.current = v;
        setShown(v);
      },
    });
  }, [target, reduced]);
  return reduced ? target : shown;
}

function StatusChip({ status }: { status: ProviderStatus }) {
  const reduced = useReducedMotion();
  const meta = STATUS_META[status];
  const Icon = STATUS_ICON[status];
  return (
    <span
      className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium leading-4"
      style={{
        color: `var(${meta.colorVar})`,
        borderColor: `color-mix(in srgb, var(${meta.colorVar}) 45%, transparent)`,
        backgroundColor: `color-mix(in srgb, var(${meta.colorVar}) 12%, transparent)`,
      }}
    >
      <Icon size={12} aria-hidden className={cn(status === "running" && !reduced && "animate-spin")} />
      {meta.label}
    </span>
  );
}

/** @fix U-12 | author: fixer-01 Seconds elapsed since `startedAt`, refreshed every second while mounted. */
function useElapsedMs(startedAt: string | undefined, active: boolean): number {
  const startMs = startedAt ? Date.parse(startedAt) : Number.NaN;
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active || Number.isNaN(startMs)) return;
    setNow(Date.now());
    const handle = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(handle);
  }, [active, startMs]);
  return Number.isNaN(startMs) ? 0 : Math.max(0, now - startMs);
}

/** @fix U-11 | author: fixer-01 One row of the expandable per-tool list (local tools). */
function ToolRow({ tool }: { tool: ToolStatus }) {
  const running = tool.state === "running";
  const elapsed = useElapsedMs(tool.startedAt, running);
  const meta = TOOL_STATE_META[tool.state];
  const note =
    tool.redundant === true
      ? `mostly redundant (duplicateRatio ${tool.duplicateRatio?.toFixed(2) ?? "1.00"})`
      : tool.duplicateRatio !== undefined
        ? `duplicateRatio ${tool.duplicateRatio.toFixed(2)}`
        : null;
  return (
    <li data-tool={tool.id} data-state={tool.state} className="rounded-md border border-border bg-surface px-2.5 py-2">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-xs font-semibold text-fg">{tool.label ?? tool.id}</span>
        <span
          className="rounded-full border px-1.5 text-[11px] font-medium leading-4"
          style={{
            color: `var(${meta.colorVar})`,
            borderColor: `color-mix(in srgb, var(${meta.colorVar}) 45%, transparent)`,
            backgroundColor: `color-mix(in srgb, var(${meta.colorVar}) 12%, transparent)`,
          }}
        >
          {meta.label}
        </span>
        {tool.found !== undefined ? <span className="text-[11px] tabular-nums text-muted">{formatCount(tool.found)} found</span> : null}
        {tool.durationMs !== undefined ? <span className="text-[11px] tabular-nums text-faint">{formatDuration(tool.durationMs)}</span> : null}
      </div>
      {running ? (
        <div className="mt-1.5" data-testid={`tool-progress-${tool.id}`}>
          {tool.budgetMs ? (
            <>
              <p className="text-[11px] tabular-nums text-faint">
                {formatDuration(Math.min(elapsed, tool.budgetMs))} of {formatDuration(tool.budgetMs)} time budget
              </p>
              <ProgressBar className="mt-1" label={`${tool.label ?? tool.id} time used`} value={Math.min(elapsed, tool.budgetMs)} max={tool.budgetMs} valueText={`${Math.round(Math.min(elapsed, tool.budgetMs) / 1000)} of ${Math.round(tool.budgetMs / 1000)} seconds`} />
            </>
          ) : (
            <ProgressBar className="mt-1" label={`${tool.label ?? tool.id} running`} valueText="Running, time budget not known" />
          )}
        </div>
      ) : null}
      {note ? <p className={cn("mt-1 text-[11px] leading-4", tool.redundant ? "text-warn" : "text-muted")}>{note}</p> : null}
      {tool.reason ? <p className="mt-1 break-words text-[11px] leading-4 text-muted">{tool.reason}</p> : null}
    </li>
  );
}

interface ProviderCardProps {
  provider: ProviderUiState;
  onRetry: (providerId: string) => Promise<void>;
}

export const ProviderCard = memo(function ProviderCard({ provider, onRetry }: ProviderCardProps) {
  const { id, status, done, total, found, lastError, tools } = provider;
  const [expanded, setExpanded] = useState(false); // @fix U-11 | author: fixer-01
  const hasTools = tools !== undefined && tools.length > 0;
  const label = providerLabel(id);
  const shownFound = useTickUp(found);
  const [pending, setPending] = useState(false);
  const [retryFailed, setRetryFailed] = useState(false);
  const retryable = canOfferRetry(provider);

  const handleRetry = useCallback(() => {
    setPending(true);
    setRetryFailed(false);
    void attemptRetry(() => onRetry(id)).then((result) => {
      setRetryFailed(result === "failed");
      setPending(false);
    });
  }, [id, onRetry]);

  return (
    <li
      data-provider={id}
      data-status={status}
      className="rounded-lg border border-border bg-surface-2 p-3"
    >
      <div className="flex items-start gap-3">
      <ProgressRing label={label} status={status} done={done} total={total} />
      <div className="min-w-0 flex-1">
        <h3 className="truncate text-sm font-semibold text-fg" title={label}>
          {hasTools ? (
            // @fix U-11 | author: fixer-01 The title is the toggle of the per-tool list (button inside the heading).
            <button
              type="button"
              aria-expanded={expanded}
              aria-controls={`tools-${id}`}
              onClick={() => setExpanded((v) => !v)}
              className="inline-flex max-w-full items-center gap-1 rounded text-left hover:text-primary-hover focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-hover"
            >
              <ChevronRight size={14} aria-hidden className={cn("shrink-0", expanded && "rotate-90")} />
              <span className="truncate">{label}</span>
            </button>
          ) : (
            label
          )}
        </h3>
        {hasTools ? (
          <p className="text-[11px] text-faint">
            {tools.filter((t) => t.state === "done").length} of {tools.length} tools done
          </p>
        ) : null}
        <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1">
          <StatusChip status={status} />
          <span className="text-xs text-muted">
            <span className="inline-block min-w-[2ch] text-right font-semibold tabular-nums text-fg">
              {formatCount(shownFound)}
            </span>{" "}
            found
          </span>
        </div>
        {total > 0 && status === "running" ? (
          <div className="mt-1">
            <p className="text-xs tabular-nums text-faint">
              {done} / {total} lookups
            </p>
            {/* @fix U-12 | author: fixer-01 The same numbers as a determinate bar. */}
            <ProgressBar className="mt-1" label={`${label} lookups`} value={done} max={total} valueText={`${done} of ${total} lookups`} />
          </div>
        ) : status === "running" ? (
          <ProgressBar className="mt-2" label={`${label} lookups`} valueText="Working, number of lookups not known yet" />
        ) : null}
        {lastError && (status === "failed" || status === "rate_limited" || status === "skipped") ? ( // @fix U-9 | author: fixer-01 a skipped provider says why
          <p className="mt-1.5 line-clamp-2 break-words text-xs leading-4 text-muted" title={lastError}>
            {lastError}
          </p>
        ) : null}
        {retryFailed ? (
          <p className="mt-1 text-xs text-danger" role="alert">
            Retry could not be started.
          </p>
        ) : null}
      </div>
      <div className="h-10 w-10 shrink-0">
        {retryable ? (
          <button
            type="button"
            onClick={handleRetry}
            disabled={pending}
            aria-label={`Retry ${label}`}
            title={`Retry ${label}`}
            className="flex h-10 w-10 items-center justify-center rounded-md border border-border-strong text-fg transition-colors hover:bg-surface-3 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RotateCw size={16} aria-hidden className={cn(pending && "animate-spin")} />
          </button>
        ) : null}
      </div>
      </div>
      {hasTools && expanded ? (
        <ul id={`tools-${id}`} aria-label={`${label} details`} className="mt-3 flex flex-col gap-1.5">
          {tools.map((tool) => (
            <ToolRow key={tool.id} tool={tool} />
          ))}
        </ul>
      ) : null}
    </li>
  );
});
