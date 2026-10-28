// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";
import { AnimatePresence, m } from "framer-motion";
import { ScanSearch, TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { SeedDetection } from "@/lib/seed-detect";
import type { SeedType } from "@/server/core/types";
import { cn } from "@/lib/utils";
import { announcementFor, EMPTY_PROMPT, INDIVIDUALS_NOTICE, INVALID_MESSAGE, ORG_SEED_NOTE, PERSON_HINT, TYPE_LABEL } from "./seed-copy";

export { INDIVIDUALS_NOTICE };

/** How long typing must pause before the screen-reader region is updated. */
const ANNOUNCE_DELAY_MS = 700;

// Full class names so Tailwind can see them statically.
const TYPE_DOT: Record<SeedType, string> = {
  domain: "bg-[var(--n-domain)]",
  ip: "bg-[var(--n-ip)]",
  cidr: "bg-[var(--n-netblock)]",
  asn: "bg-[var(--n-asn)]",
  organization: "bg-[var(--n-organization)]",
};

export interface SeedChipProps {
  detection: SeedDetection;
  /** True after the user tried to submit; reveals the "enter a target" prompt for empty input. */
  attempted?: boolean;
  className?: string;
}

function Content({ detection, attempted }: Pick<SeedChipProps, "detection" | "attempted">) {
  switch (detection.kind) {
    case "empty":
      return attempted ? (
        <p className="text-sm text-danger">{EMPTY_PROMPT}</p>
      ) : (
        <Badge variant="outline" className="text-faint">
          <ScanSearch aria-hidden="true" />
          Type is detected as you type
        </Badge>
      );
    case "email":
    case "person":
      return (
        <div className="flex flex-col gap-1.5">
          <Badge variant="danger" className="self-start">
            <TriangleAlert aria-hidden="true" />
            {detection.kind === "email" ? "Email address - not allowed" : "Person name - not allowed"}
          </Badge>
          <p className="text-sm text-danger">{INDIVIDUALS_NOTICE}</p>
          {detection.kind === "person" ? <p className="text-sm text-muted">{PERSON_HINT}</p> : null}
        </div>
      );
    case "invalid":
      return (
        <div className="flex flex-col gap-1.5">
          <Badge variant="outline" className="self-start">Not recognized</Badge>
          <p className={cn("text-sm", attempted ? "text-danger" : "text-muted")}>
            {INVALID_MESSAGE[detection.reason ?? "unrecognized"]}
          </p>
        </div>
      );
    default: {
      const type = detection.kind;
      return (
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="mono" className="text-fg">
            <span aria-hidden="true" className={cn("size-2 rounded-full", TYPE_DOT[type])} />
            {TYPE_LABEL[type]}
          </Badge>
          {detection.normalized ? (
            <span className="max-w-full truncate font-mono text-sm text-muted">
              <span aria-hidden="true">{"-> "}</span>
              {detection.normalized}
            </span>
          ) : null}
          {type === "organization" ? <p className="basis-full text-sm text-muted">{ORG_SEED_NOTE}</p> : null}
        </div>
      );
    }
  }
}

/** Publishes `text` after `delayMs` of stability (immediately when 0), so rapid changes collapse into one update. */
function useSettled(text: string, delayMs: number): string {
  const [settled, setSettled] = React.useState("");
  React.useEffect(() => {
    if (delayMs === 0) {
      setSettled(text);
      return;
    }
    const timer = window.setTimeout(() => setSettled(text), delayMs);
    return () => window.clearTimeout(timer);
  }, [text, delayMs]);
  return settled;
}

/**
 * Live seed-type indicator. The visual chip is NOT a live region: a separate visually hidden region repeats the
 * result once typing settles (immediately after a submit attempt). Reserves its height so messages never shift layout.
 */
export function SeedChip({ detection, attempted = false, className }: SeedChipProps) {
  const announcement = useSettled(announcementFor(detection, attempted), attempted ? 0 : ANNOUNCE_DELAY_MS);
  return (
    <div className={cn("min-h-[5.5rem] sm:min-h-[4rem]", className)}>
      <AnimatePresence mode="wait" initial={false}>
        <m.div
          key={`${detection.kind}:${detection.reason ?? ""}:${attempted}`}
          initial={{ y: 6 }}
          animate={{ y: 0 }}
          exit={{ opacity: 0, transition: { duration: 0.08 } }}
          transition={{ type: "spring", stiffness: 520, damping: 34 }}
        >
          <Content detection={detection} attempted={attempted} />
        </m.div>
      </AnimatePresence>
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>
    </div>
  );
}
