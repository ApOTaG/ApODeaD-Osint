// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { Skeleton } from "@/components/ui/skeleton";
import { getProviders, queryKeys, type ProviderInfo } from "@/lib/api-client";
import { cn } from "@/lib/utils";

const STATUS_NOTE: Record<ProviderInfo["status"], string | null> = {
  available: null,
  needs_key: "API key needed",
  disabled: "Disabled",
};

const STATUS_DOT: Record<ProviderInfo["status"], string> = {
  available: "bg-ok",
  needs_key: "bg-warn",
  disabled: "bg-faint",
};

/** Credits every upstream dataset. Links are validated http(s) URLs (see ProviderInfoSchema). */
export function Attribution({ className }: { className?: string }) {
  const query = useQuery({ queryKey: queryKeys.providers, queryFn: ({ signal }) => getProviders(signal), staleTime: 5 * 60_000 });

  return (
    <section aria-labelledby="sources-heading" className={cn("w-full", className)}>
      <h2 id="sources-heading" className="mb-3 font-mono text-xs font-semibold uppercase tracking-[0.2em] text-muted">
        Data sources
      </h2>
      <div className="min-h-[4.5rem]">
        {query.isPending ? (
          <div className="flex flex-wrap gap-2" role="status" aria-label="Loading data sources">
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <Skeleton key={i} className="h-8 w-28 rounded-full" />
            ))}
          </div>
        ) : query.isError ? (
          <p className="text-sm text-muted">The list of data sources is unavailable right now.</p>
        ) : (
          <ul className="flex flex-wrap gap-2">
            {query.data.map((provider) => {
              const note = STATUS_NOTE[provider.status];
              return (
                <li key={provider.id}>
                  <a
                    href={provider.attribution.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex h-8 items-center gap-2 rounded-full border border-border-strong bg-surface/70 px-3 text-xs font-medium text-fg transition-colors hover:border-[var(--border-hover)] hover:bg-surface-2"
                  >
                    <span aria-hidden="true" className={cn("size-1.5 rounded-full", STATUS_DOT[provider.status])} />
                    {provider.attribution.name}
                    {note ? <span className="text-muted">({note})</span> : null}
                    <ExternalLink className="size-3 text-faint" aria-hidden="true" />
                    <span className="sr-only"> (opens in a new tab)</span>
                  </a>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}
