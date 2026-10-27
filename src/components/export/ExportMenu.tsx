// @part W10 export/report/diff/security headers | author: writer-10
"use client";

import Link from "next/link";
import * as React from "react";
import { ChevronDown, CircleAlert, Download, LoaderCircle, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { diffHref, downloadHref, EXPORT_ITEMS, GROUP_ENDS, nextMenuIndex, typeaheadIndex } from "./menuModel";

function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Give the browser time to start the download before releasing the blob.
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

const itemClass =
  "flex min-h-11 w-full cursor-pointer items-center gap-3 rounded-md px-3 py-2 text-left text-sm text-fg no-underline " +
  "outline-none transition-colors duration-150 hover:bg-primary/15 focus-visible:bg-primary/15 " +
  "focus-visible:ring-2 focus-visible:ring-primary-hover disabled:pointer-events-none disabled:opacity-50 motion-reduce:transition-none";

export function ExportMenu({ investigationId }: { investigationId: string }) {
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState<"png" | "svg" | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const rootRef = React.useRef<HTMLDivElement>(null);
  const triggerRef = React.useRef<HTMLButtonElement>(null);
  const itemRefs = React.useRef<(HTMLElement | null)[]>([]);
  const menuId = React.useId();
  const triggerId = React.useId();
  const [focusRequest, setFocusRequest] = React.useState<{ index: number } | null>(null);

  const close = React.useCallback((returnFocus: boolean) => {
    setOpen(false);
    if (returnFocus) triggerRef.current?.focus();
  }, []);

  const openAt = (index: number) => {
    setError(null);
    setOpen(true);
    setFocusRequest({ index });
  };

  // Move focus into the menu after it becomes visible.
  React.useEffect(() => {
    if (open && focusRequest) {
      const index = focusRequest.index < 0 ? EXPORT_ITEMS.length - 1 : focusRequest.index;
      itemRefs.current[index]?.focus();
      setFocusRequest(null);
    }
  }, [open, focusRequest]);

  // Close on outside pointer press.
  React.useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    return () => document.removeEventListener("pointerdown", onDown);
  }, [open]);

  const onTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      openAt(0);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      openAt(-1);
    }
  };

  const onMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      close(true);
    } else if (e.key === "Tab") {
      // APG menu pattern: Tab closes the menu and leaves focus on the trigger, so the next Tab continues from it.
      e.preventDefault();
      close(true);
    } else if (e.key === " ") {
      // Links activate on Enter only; menu items must also activate on Space.
      const target = document.activeElement;
      if (target instanceof HTMLAnchorElement) {
        e.preventDefault();
        target.click();
      }
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const current = itemRefs.current.findIndex((el) => el === document.activeElement);
      const match = typeaheadIndex(EXPORT_ITEMS.map((i) => i.label), current, e.key);
      if (match >= 0) itemRefs.current[match]?.focus();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
      e.preventDefault();
      const current = itemRefs.current.findIndex((el) => el === document.activeElement);
      itemRefs.current[nextMenuIndex(current, e.key, EXPORT_ITEMS.length)]?.focus();
    }
  };

  const exportGraph = async (format: "png" | "svg") => {
    setBusy(format);
    setError(null);
    close(true);
    try {
      const snapshot = await import("@/components/graph/snapshot");
      const stem = `apodead-${investigationId.slice(0, 12)}-graph`;
      if (format === "png") saveBlob(await snapshot.exportGraphPng(), `${stem}.png`);
      else saveBlob(new Blob([snapshot.exportGraphSvg()], { type: "image/svg+xml" }), `${stem}.svg`);
    } catch {
      setError(`Could not create the ${format.toUpperCase()} snapshot. Wait for the graph to finish rendering and try again.`);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div ref={rootRef} className="relative inline-block text-left">
      <Button
        ref={triggerRef}
        id={triggerId}
        variant="outline"
        size="sm"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        aria-busy={busy !== null}
        onClick={() => (open ? close(false) : openAt(0))}
        onKeyDown={onTriggerKeyDown}
      >
        {busy ? <LoaderCircle className="animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <Download aria-hidden="true" />}
        <span>{busy ? `Preparing ${busy.toUpperCase()}...` : "Export"}</span>
        <ChevronDown aria-hidden="true" className={cn("transition-transform duration-150 motion-reduce:transition-none", open && "rotate-180")} />
      </Button>

      <div
        id={menuId}
        role="menu"
        aria-labelledby={triggerId}
        aria-orientation="vertical"
        hidden={!open}
        onKeyDown={onMenuKeyDown}
        className="absolute right-0 z-50 mt-2 w-72 max-w-[calc(100vw-1.5rem)] rounded-lg border border-border-strong bg-surface-2 p-1 shadow-[0_18px_48px_-12px_rgba(0,0,0,0.8)]"
      >
        {EXPORT_ITEMS.map((item, index) => {
          const Icon = item.icon;
          const content = (
            <>
              <Icon aria-hidden="true" className="size-4 shrink-0 text-primary-hover" />
              <span className="flex min-w-0 flex-col">
                <span className="font-medium">{item.label}</span>
                <span className="text-xs text-muted">{item.hint}</span>
              </span>
            </>
          );
          const ref = (el: HTMLElement | null) => {
            itemRefs.current[index] = el;
          };
          return (
            <React.Fragment key={item.id}>
              {item.kind === "download" && (
                <a
                  ref={ref}
                  role="menuitem"
                  tabIndex={-1}
                  className={itemClass}
                  href={downloadHref(investigationId, item)}
                  download
                  onClick={() => close(true)}
                >
                  {content}
                </a>
              )}
              {item.kind === "graph" && (
                <button
                  ref={ref}
                  type="button"
                  role="menuitem"
                  tabIndex={-1}
                  className={itemClass}
                  disabled={busy !== null}
                  onClick={() => void exportGraph(item.format)}
                >
                  {content}
                </button>
              )}
              {item.kind === "link" && (
                <Link ref={ref} role="menuitem" tabIndex={-1} className={itemClass} href={diffHref(investigationId)} onClick={() => close(false)}>
                  {content}
                </Link>
              )}
              {GROUP_ENDS.has(item.id) && <div role="separator" className="mx-2 my-1 h-px bg-border" />}
            </React.Fragment>
          );
        })}
      </div>

      <div role="status" aria-live="polite" className="sr-only">
        {busy ? `Preparing ${busy.toUpperCase()} snapshot` : ""}
      </div>
      {error && (
        <div
          role="alert"
          className="absolute right-0 z-40 mt-2 flex w-72 max-w-[calc(100vw-1.5rem)] items-start gap-2 rounded-lg border border-danger/60 bg-surface-2 p-3 text-sm text-fg"
        >
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-danger" />
          <p className="min-w-0 flex-1">{error}</p>
          <button
            type="button"
            aria-label="Dismiss error"
            className="rounded-sm p-1 text-muted hover:text-fg focus-visible:ring-2 focus-visible:ring-primary-hover"
            onClick={() => setError(null)}
          >
            <X aria-hidden="true" className="size-4" />
          </button>
        </div>
      )}
    </div>
  );
}
