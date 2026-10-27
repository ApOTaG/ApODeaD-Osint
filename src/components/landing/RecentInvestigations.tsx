// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, History, RotateCw } from "lucide-react";
import { Badge, type BadgeProps } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { listInvestigations, queryKeys } from "@/lib/api-client";
import type { InvestigationStatus } from "@/server/core/types";
import { formatUtc, pluralize, STATUS_LABEL } from "./format";

const MAX_ROWS = 6;
const ROW_CLASS = "h-[4.25rem] sm:h-16";

const STATUS_VARIANT: Record<InvestigationStatus, NonNullable<BadgeProps["variant"]>> = {
  pending: "warn",
  running: "info",
  finished: "ok",
  failed: "danger",
  cancelled: "outline",
};

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <section aria-labelledby="recent-heading" className="w-full">
      <div className="mb-3 flex items-center gap-2">
        <History className="size-4 text-primary-hover" aria-hidden="true" />
        <h2 id="recent-heading" className="font-mono text-xs font-semibold uppercase tracking-[0.2em] text-muted">
          Recent investigations
        </h2>
      </div>
      <div className="min-h-[13.5rem]">{children}</div>
    </section>
  );
}

export function RecentInvestigations() {
  const query = useQuery({
    queryKey: queryKeys.investigations,
    queryFn: ({ signal }) => listInvestigations(signal),
  });

  if (query.isPending) {
    return (
      <Shell>
        <div className="flex flex-col gap-2" role="status" aria-label="Loading recent investigations">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className={`${ROW_CLASS} rounded-lg`} />
          ))}
        </div>
      </Shell>
    );
  }

  if (query.isError) {
    return (
      <Shell>
        <div role="alert" className="flex flex-col items-start gap-3 rounded-lg border border-danger/50 bg-danger/10 p-4 text-sm">
          <p className="text-danger">Recent investigations could not be loaded.</p>
          <Button size="sm" variant="outline" onClick={() => void query.refetch()}>
            <RotateCw aria-hidden="true" />
            Retry
          </Button>
        </div>
      </Shell>
    );
  }

  const items = query.data.slice(0, MAX_ROWS);
  if (items.length === 0) {
    return (
      <Shell>
        <div className="flex h-[13.5rem] flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border-strong px-6 text-center">
          <p className="font-mono text-sm text-fg">No investigations yet</p>
          <p className="max-w-sm text-sm text-muted">Enter a target above. Completed and running investigations will be listed here.</p>
        </div>
      </Shell>
    );
  }

  return (
    <Shell>
      <ul className="flex flex-col gap-2">
        {items.map((item, index) => (
          // CSS entrance (not framer): the rows stay visible even if the lazy animation chunk is slow or fails to load.
          <li key={item.id} className={`rise rise-d${Math.min(index + 1, 5)}`}>
            <Link
              href={`/investigations/${encodeURIComponent(item.id)}`}
              className={`group flex ${ROW_CLASS} items-center gap-3 rounded-lg border border-border-strong bg-surface/80 px-4 transition-colors hover:border-[var(--border-hover)] hover:bg-surface-2`}
            >
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <span className="truncate font-mono text-sm font-medium text-fg">{item.seed}</span>
                <span className="truncate font-mono text-xs text-muted">
                  {item.seedType} · {pluralize(item.nodeCount, "node")} · {pluralize(item.edgeCount, "edge")} · {formatUtc(item.createdAt)}
                </span>
              </div>
              <Badge variant={STATUS_VARIANT[item.status]}>{STATUS_LABEL[item.status]}</Badge>
              <ChevronRight
                className="size-4 shrink-0 text-faint transition-transform group-hover:translate-x-0.5 group-hover:text-primary-hover"
                aria-hidden="true"
              />
            </Link>
          </li>
        ))}
      </ul>
    </Shell>
  );
}
