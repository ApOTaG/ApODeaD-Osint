// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
"use client";

import { memo, useCallback, useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { Check, CircleMinus, Clock, Hourglass, LoaderCircle, RotateCw, TriangleAlert } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { ProviderStatus } from "@/server/core/types";
import type { ProviderUiState } from "@/lib/stores/graph-store.types";
import { cn } from "@/lib/utils";
import { ProgressRing } from "./ProgressRing";
import { STATUS_META, canOfferRetry, formatCount, providerLabel } from "./format";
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

interface ProviderCardProps {
  provider: ProviderUiState;
  onRetry: (providerId: string) => Promise<void>;
}

export const ProviderCard = memo(function ProviderCard({ provider, onRetry }: ProviderCardProps) {
  const { id, status, done, total, found, lastError } = provider;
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
      className="flex items-start gap-3 rounded-lg border border-border bg-surface-2 p-3"
    >
      <ProgressRing label={label} status={status} done={done} total={total} />
      <div className="min-w-0 flex-1">
        <h3 className="truncate text-sm font-semibold text-fg" title={label}>
          {label}
        </h3>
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
          <p className="mt-1 text-xs tabular-nums text-faint">
            {done} / {total} lookups
          </p>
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
    </li>
  );
});
