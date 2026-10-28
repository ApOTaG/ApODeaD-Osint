// @part W08 Graph view | author: writer-08
"use client";
import { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import { NODE_TYPES, type NodeType } from "@/server/core/types";
import { useGraphStore } from "@/lib/stores/graph-store";
import { cn } from "@/lib/utils";
import { graphController } from "./controller";
import { soloTypeFilter, toggleTypeFilter } from "./legendLogic";
import { SHAPE_GLYPHS } from "./legendShapes";

const LABELS: Record<NodeType, string> = {
  domain: "Domains",
  subdomain: "Subdomains",
  ip: "IP addresses",
  netblock: "Netblocks",
  asn: "ASNs",
  certificate: "Certificates",
  nameserver: "Nameservers",
  mailserver: "Mail servers",
  organization: "Organizations",
  technology: "Technologies",
  repository: "Repositories",
  url: "URLs",
};

/** Static class names so Tailwind can see them; the colour comes from the design tokens. */
const SWATCH: Record<NodeType, string> = {
  domain: "text-[var(--n-domain)]",
  subdomain: "text-[var(--n-subdomain)]",
  ip: "text-[var(--n-ip)]",
  netblock: "text-[var(--n-netblock)]",
  asn: "text-[var(--n-asn)]",
  certificate: "text-[var(--n-certificate)]",
  nameserver: "text-[var(--n-nameserver)]",
  mailserver: "text-[var(--n-mailserver)]",
  organization: "text-[var(--n-organization)]",
  technology: "text-[var(--n-technology)]",
  repository: "text-[var(--n-repository)]",
  url: "text-[var(--n-url)]",
};

export function Legend() {
  const typeCounts = useSyncExternalStore(
    graphController.subscribeStats,
    () => graphController.getStats().typeCounts,
    () => graphController.getStats().typeCounts,
  );
  const types = useGraphStore((s) => s.filters.types);
  const setFilters = useGraphStore((s) => s.setFilters);
  // Collapsed on narrow screens, where the legend would cover most of the canvas.
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (window.matchMedia("(min-width: 640px)").matches) setOpen(true);
  }, []);
  const present = useMemo(() => NODE_TYPES.filter((t) => typeCounts[t] > 0), [typeCounts]);
  if (present.length === 0) return null;

  return (
    <section
      aria-label="Node legend and type filters"
      className="pointer-events-auto absolute bottom-3 left-3 z-10 w-[min(13.5rem,calc(100%-1.5rem))] rounded-lg border border-border bg-surface/90 text-xs text-fg shadow-lg backdrop-blur"
    >
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 font-medium text-muted hover:text-fg"
      >
        <span>Legend</span>
        {open ? (
          <ChevronDown className="size-3.5" aria-hidden />
        ) : (
          <ChevronUp className="size-3.5" aria-hidden />
        )}
      </button>
      {open ? (
        <ul className="scroll-themed max-h-60 space-y-0.5 overflow-y-auto px-1.5 pb-2">
          {present.map((t) => {
            const active = types === null || types.includes(t);
            const Glyph = SHAPE_GLYPHS[t];
            return (
              <li key={t} className="flex items-center gap-0.5">
                <button
                  type="button"
                  aria-pressed={active}
                  title="Click to show or hide this type"
                  onClick={(e) =>
                    setFilters({
                      types: e.shiftKey ? soloTypeFilter(types, t) : toggleTypeFilter(types, t, present),
                    })
                  }
                  className={cn(
                    "flex min-w-0 flex-1 items-center gap-2 rounded-md px-1.5 py-1 text-left transition-colors hover:bg-surface-3",
                    active ? "text-fg" : "text-faint line-through decoration-faint/60",
                  )}
                >
                  <Glyph className={cn("size-3 shrink-0", SWATCH[t], !active && "opacity-40")} />
                  <span className="flex-1 truncate">{LABELS[t]}</span>
                  <span className="tabular-nums text-muted">{typeCounts[t]}</span>
                </button>
                <button
                  type="button"
                  aria-label={`Show only ${LABELS[t]}`}
                  title="Show only this type"
                  onClick={() => setFilters({ types: soloTypeFilter(types, t) })}
                  className="rounded-md px-1.5 py-1 text-[11px] text-muted transition-colors hover:bg-surface-3 hover:text-fg"
                >
                  only
                </button>
              </li>
            );
          })}
          {types !== null ? (
            <li>
              <button
                type="button"
                onClick={() => setFilters({ types: null })}
                className="mt-1 w-full rounded-md px-1.5 py-1 text-left text-primary-hover hover:bg-surface-3"
              >
                Show all types
              </button>
            </li>
          ) : null}
        </ul>
      ) : null}
    </section>
  );
}
