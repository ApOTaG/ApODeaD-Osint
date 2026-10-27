// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
"use client";
import * as React from "react";
import { useRouter } from "next/navigation";
import { useMutation } from "@tanstack/react-query";
import { FlaskConical, LoaderCircle, ShieldCheck, TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/input";
import { createInvestigation } from "@/lib/api-client";
import type { SeedType } from "@/server/core/types";
import { cn } from "@/lib/utils";
import {
  describeCreateError,
  isScopeComplete,
  isTargetRefusal,
  MAX_STATEMENT_LENGTH,
  MIN_STATEMENT_LENGTH,
  remainingSeconds,
  retryBlockedUntil,
  SCOPE_OPTIONS,
  type ScopeBasis,
} from "./scope";

export interface ScopeDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The seed exactly as the user typed it (server re-validates). */
  seed: string;
  seedType: SeedType | null;
  /** Run against bundled fixtures (the server is in demo mode). */
  demo: boolean;
  /**
   * Where focus goes when the dialog closes. Radix returns it to a Trigger, and this dialog is opened from state
   * (Enter in the command field), so without this it would be dropped on <body>.
   */
  returnFocusRef?: React.RefObject<HTMLElement | null>;
}

export const PASSIVE_NOTICE = "Only public third-party datasets are queried. The target is never contacted.";
export const AUTHORIZATION_LABEL = "I am authorized to assess this target";

/** Re-renders once a second while a rate-limit window is open; returns the seconds left. */
function useCountdown(blockedUntil: number | null): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    if (blockedUntil === null) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [blockedUntil]);
  return blockedUntil === null ? 0 : remainingSeconds(blockedUntil, now);
}

function ScopeForm({ seed, seedType, demo, onCancel, busyRef }: Omit<ScopeDialogProps, "open" | "onOpenChange" | "returnFocusRef"> & {
  onCancel: () => void;
  busyRef: React.RefObject<boolean>;
}) {
  const router = useRouter();
  const ids = React.useId();
  const [basis, setBasis] = React.useState<ScopeBasis | null>(null);
  const [statement, setStatement] = React.useState("");
  const [confirmed, setConfirmed] = React.useState(false);
  const [blockedUntil, setBlockedUntil] = React.useState<number | null>(null);
  const errorRef = React.useRef<HTMLDivElement>(null);

  const mutation = useMutation({
    mutationFn: () => {
      if (basis === null) throw new Error("basis required");
      return createInvestigation({
        seed: seed.trim(),
        scope: { basis, statement: statement.trim(), confirmed: true },
        ...(demo ? { config: { demo: true } } : {}),
      });
    },
    onSuccess: (record) => router.push(`/investigations/${encodeURIComponent(record.id)}`),
    onError: (error) => setBlockedUntil(retryBlockedUntil(error, Date.now())),
  });
  const busy = mutation.isPending || mutation.isSuccess;
  React.useEffect(() => {
    busyRef.current = busy;
    return () => {
      busyRef.current = false;
    };
  }, [busy, busyRef]);
  // On short viewports the alert can sit below the fold of the scrolling body.
  React.useEffect(() => {
    if (mutation.isError) errorRef.current?.scrollIntoView({ block: "nearest" });
  }, [mutation.isError, mutation.error]);

  const waitSeconds = useCountdown(blockedUntil);
  const complete = isScopeComplete(basis, statement, confirmed);
  const selected = SCOPE_OPTIONS.find((o) => o.value === basis);
  const trimmedLength = statement.trim().length;

  return (
    <form
      className="flex min-h-0 flex-1 flex-col"
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        if (complete && !busy && waitSeconds === 0) mutation.mutate();
      }}
    >
      <DialogHeader>
        <DialogTitle data-autofocus tabIndex={-1} className="focus-own">
          Confirm scope
        </DialogTitle>
        <DialogDescription>
          Declare why you are authorized to assess this target. The declaration is written to the audit log before anything runs.
        </DialogDescription>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Badge variant="mono" className="max-w-full text-fg">
            <span className="truncate font-mono normal-case tracking-normal">{seed.trim()}</span>
          </Badge>
          {seedType ? <Badge variant="outline">{seedType}</Badge> : null}
          {demo ? (
            <Badge variant="warn">
              <FlaskConical aria-hidden="true" />
              Demo data
            </Badge>
          ) : null}
        </div>
      </DialogHeader>

      <div className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto p-5">
        <fieldset disabled={busy} className="flex flex-col gap-2.5">
          <legend className="mb-1 text-sm font-semibold text-fg">Authorization basis</legend>
          {SCOPE_OPTIONS.map((option) => (
            <label
              key={option.value}
              className={cn(
                "group relative flex cursor-pointer items-start gap-3 rounded-lg border border-border-strong bg-surface-2/60 p-3 transition-colors",
                "hover:border-[var(--border-hover)] has-[input:checked]:border-primary-hover has-[input:checked]:bg-primary-soft",
                "has-[input:focus-visible]:ring-2 has-[input:focus-visible]:ring-primary-hover/60",
              )}
            >
              <input
                type="radio"
                name={`${ids}-basis`}
                value={option.value}
                checked={basis === option.value}
                onChange={() => setBasis(option.value)}
                className="sr-only"
              />
              <span
                aria-hidden="true"
                className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border-2 border-border-strong group-has-[input:checked]:border-primary-hover"
              >
                <span className="size-2 scale-0 rounded-full bg-primary-hover transition-transform group-has-[input:checked]:scale-100" />
              </span>
              <span className="flex flex-col gap-0.5">
                <span className="text-sm font-semibold text-fg">{option.title}</span>
                <span className="text-sm text-muted">{option.description}</span>
              </span>
            </label>
          ))}
        </fieldset>

        <div className="flex flex-col gap-2">
          <label htmlFor={`${ids}-statement`} className="text-sm font-semibold text-fg">
            Authorization reference <span className="font-normal text-muted">(required)</span>
          </label>
          <Textarea
            id={`${ids}-statement`}
            value={statement}
            onChange={(event) => setStatement(event.target.value)}
            placeholder={selected?.placeholder ?? "Ticket, contract, program URL or proof of ownership"}
            maxLength={MAX_STATEMENT_LENGTH}
            disabled={busy}
            aria-describedby={`${ids}-statement-help`}
            rows={3}
          />
          <p id={`${ids}-statement-help`} className="flex justify-between gap-3 text-xs text-muted">
            <span>Point to the ticket, contract, program page or proof of ownership. Minimum {MIN_STATEMENT_LENGTH} characters.</span>
            <span className="font-mono tabular-nums">{trimmedLength}/{MAX_STATEMENT_LENGTH}</span>
          </p>
        </div>

        <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-border-strong p-3 hover:border-[var(--border-hover)]">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(event) => setConfirmed(event.target.checked)}
            disabled={busy}
            className="mt-0.5 size-5 shrink-0 cursor-pointer accent-[var(--primary)]"
          />
          <span className="text-sm font-semibold text-fg">{AUTHORIZATION_LABEL}</span>
        </label>

        <div className="flex items-start gap-3 rounded-lg border border-info/30 bg-info/10 p-3 text-sm text-fg">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-info" aria-hidden="true" />
          <p>{PASSIVE_NOTICE}</p>
        </div>

        {mutation.isError ? (
          <div
            ref={errorRef}
            role="alert"
            className="flex flex-col items-start gap-3 rounded-lg border border-danger/60 bg-danger/10 p-3 text-sm text-danger"
          >
            <div className="flex items-start gap-3">
              <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <p>{describeCreateError(mutation.error)}</p>
            </div>
            {isTargetRefusal(mutation.error) ? (
              <Button size="sm" variant="outline" onClick={onCancel}>
                Edit target
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>

      <DialogFooter>
        {busy ? (
          <p role="status" className="text-xs text-muted sm:mr-auto">
            Starting investigation...
          </p>
        ) : !complete ? (
          <p className="text-xs text-muted sm:mr-auto sm:max-w-[16rem]">
            Choose a basis, add a reference and confirm authorization to continue.
          </p>
        ) : null}
        <Button variant="ghost" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
        <Button type="submit" disabled={!complete || busy || waitSeconds > 0}>
          {busy ? <LoaderCircle className="animate-spin" aria-hidden="true" /> : <ShieldCheck aria-hidden="true" />}
          {busy ? "Starting..." : waitSeconds > 0 ? `Retry in ${waitSeconds}s` : "Authorize and start"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** Scope gate: nothing runs until a basis, a written reference and the explicit confirmation are provided. */
export function ScopeDialog({ open, onOpenChange, seed, seedType, demo, returnFocusRef }: ScopeDialogProps) {
  const busyRef = React.useRef(false);
  const contentRef = React.useRef<HTMLDivElement>(null);
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (next || !busyRef.current) onOpenChange(next);
      }}
    >
      <DialogContent
        ref={contentRef}
        onOpenAutoFocus={(event) => {
          // Start at the heading so the dialog is announced from its title instead of dropping onto the first radio.
          event.preventDefault();
          contentRef.current?.querySelector<HTMLElement>("[data-autofocus]")?.focus();
        }}
        onCloseAutoFocus={(event) => {
          event.preventDefault();
          returnFocusRef?.current?.focus({ preventScroll: true });
        }}
        onEscapeKeyDown={(event) => {
          if (busyRef.current) event.preventDefault();
        }}
        onInteractOutside={(event) => {
          if (busyRef.current) event.preventDefault();
        }}
      >
        <ScopeForm seed={seed} seedType={seedType} demo={demo} onCancel={() => onOpenChange(false)} busyRef={busyRef} />
      </DialogContent>
    </Dialog>
  );
}
