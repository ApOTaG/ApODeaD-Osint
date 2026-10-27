// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
"use client";
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { FlaskConical } from "lucide-react";
import { Kbd } from "@/components/ui/kbd";
import { Skeleton } from "@/components/ui/skeleton";
import { getHealth, queryKeys } from "@/lib/api-client";
import { detectSeed, isSeedType } from "@/lib/seed-detect";
import { CommandInput } from "./CommandInput";
import { DEMO_SEED, examplesFor } from "./examples";
import { ScopeDialog } from "./ScopeDialog";
import { SeedChip } from "./SeedChip";

const STATUS_ID = "seed-status";

/**
 * Shown when /api/health reports demo mode. The server forces demo data for every investigation in that mode, so this
 * is a status, not a switch: a control that could be turned off while changing nothing would be dishonest.
 */
function DemoNotice() {
  return (
    <p role="status" className="inline-flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
      <span className="inline-flex h-8 items-center gap-2 rounded-full border border-warn/60 bg-warn/10 px-3 font-medium text-warn">
        <FlaskConical className="size-3.5" aria-hidden="true" />
        Demo mode
        <span aria-hidden="true" className="relative h-4 w-8 rounded-full border border-warn bg-warn/30">
          <span className="absolute left-4 top-0.5 size-2.5 rounded-full bg-warn" />
        </span>
        <span className="sr-only">(on)</span>
      </span>
      <span>
        Demo mode is enforced by the server: bundled Acme Demo Corp data, no external requests. Demo data exists only for{" "}
        <span className="font-mono text-fg">{DEMO_SEED}</span>; any other target returns an empty graph.
      </span>
    </p>
  );
}

/** Interactive landing island: command line, live seed chip, examples, demo status and the scope gate. */
export function Landing() {
  const [value, setValue] = React.useState("");
  const [attempted, setAttempted] = React.useState(false);
  const [scopeOpen, setScopeOpen] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);

  const health = useQuery({ queryKey: queryKeys.health, queryFn: ({ signal }) => getHealth(signal), staleTime: 60_000, retry: false });
  const demoMode = health.data?.demo === true;
  const examples = examplesFor(demoMode);

  const detection = React.useMemo(() => detectSeed(value, { allowDocumentation: demoMode }), [value, demoMode]);
  const seedType = isSeedType(detection.kind) ? detection.kind : null;
  const refused = detection.kind === "email" || detection.kind === "person";
  const invalid = refused || (attempted && seedType === null);

  const submit = () => {
    setAttempted(true);
    if (seedType !== null) setScopeOpen(true);
  };

  return (
    <div className="flex w-full flex-col gap-2">
      <div className="rise rise-2">
        <CommandInput
          value={value}
          onChange={(next) => {
            setValue(next);
            setAttempted(false);
          }}
          onSubmit={submit}
          examples={examples}
          invalid={invalid}
          describedBy={STATUS_ID}
          inputRef={inputRef}
        />
      </div>

      <div id={STATUS_ID} className="px-1 pt-2">
        <SeedChip detection={detection} attempted={attempted} />
      </div>

      <div className="flex min-h-8 flex-wrap items-center justify-between gap-x-4 gap-y-2 px-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs uppercase tracking-widest text-muted">Try</span>
          {examples.map((example) => (
            <button
              key={example}
              type="button"
              onClick={() => {
                setValue(example);
                setAttempted(false);
                inputRef.current?.focus();
              }}
              className="h-8 rounded-md border border-border-strong bg-surface/70 px-2.5 font-mono text-xs text-fg transition-colors hover:border-[var(--border-hover)] hover:bg-primary-soft"
            >
              {example}
            </button>
          ))}
        </div>
        <span className="hidden items-center gap-1.5 text-xs text-muted sm:inline-flex">
          <Kbd aria-hidden="true">Enter</Kbd> to review scope
        </span>
      </div>

      {/* Reserved slot: the skeleton, the notice or nothing all occupy the same row, so health resolving never shifts the page. */}
      <div className="flex min-h-8 items-start px-1 pt-1">
        {health.isPending ? <Skeleton className="h-8 w-60 rounded-full" /> : demoMode ? <DemoNotice /> : null}
      </div>

      <ScopeDialog
        open={scopeOpen}
        onOpenChange={setScopeOpen}
        seed={value}
        seedType={seedType}
        demo={demoMode}
        returnFocusRef={inputRef}
      />
    </div>
  );
}
