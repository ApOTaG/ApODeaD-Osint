// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09 | integrated: I2
"use client";

import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { ReactNode, RefObject } from "react";
import { AnimatePresence, m, useReducedMotion } from "framer-motion";
import { useShallow } from "zustand/react/shallow";
import {
  ArrowDownLeft, ArrowUpRight, Check, ChevronRight, Copy, Crosshair, Eye, EyeOff, LoaderCircle, Network, Pin, PinOff, X,
} from "lucide-react";
import type { EvidenceRecord, GraphNode } from "@/server/core/types";
import { useGraphStore } from "@/lib/stores/graph-store";
import { describeExpand } from "@/lib/expand-help";
import { providerLabel } from "@/components/rail/format";
import { cn } from "@/lib/utils";
import { ProgressBar } from "@/components/ui/progress";
import { browserClipboardEnv, copyText } from "./clipboard";
import { ConfidenceMeter } from "./ConfidenceMeter";
import { Evidence } from "./Evidence";
import { consumeDrawerFocusRequest, subscribeDrawerFocusRequests } from "./focusChannel";
import {
  DRAWER_FOCUS_SHORTCUT_LABEL, ESCAPE_IGNORED_SELECTOR, initialFocusMemory, isDrawerFocusShortcut, reduceFocus,
  selectionAnnouncement, shouldCloseOnEscape,
} from "./focusPolicy";
import type { FocusEvent } from "./focusPolicy";
import { NODE_TYPE_META } from "./nodeMeta";
import {
  absoluteTime, attrRows, buildLinks, edgeTypeLabel, incidentEdges, neighborNodes, relativeTime,
} from "./format";
import { useNow } from "./ticker";
import { useNodeEvidence } from "./useNodeEvidence";

const EMPTY_EVIDENCE: readonly EvidenceRecord[] = [];
const NEIGHBOR_PREVIEW = 30;
const COPY_FEEDBACK_MS = 2400;
/** Radix restores focus to the palette's opener on the next task after it closes; wait it out. */
const FOCUS_DELAY_MS = 30;

type CopyState = "idle" | "copied" | "failed";

function useCopy(): { state: CopyState; copy: (text: string) => void } {
  const [state, setState] = useState<CopyState>("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);
  const copy = useCallback((text: string) => {
    // Called straight from the click handler so the legacy fallback stays inside the user gesture.
    void copyText(text, browserClipboardEnv()).then((ok) => {
      setState(ok ? "copied" : "failed");
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => setState("idle"), COPY_FEEDBACK_MS);
    });
  }, []);
  return { state, copy };
}

function ActionButton(props: {
  onClick: () => void;
  icon: ReactNode;
  children: ReactNode;
  disabled?: boolean;
  /** @fix U-12 | author: fixer-01 Work is in progress: announced as busy and not clickable again. */
  busy?: boolean;
  pressed?: boolean;
  primary?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={props.onClick}
      disabled={props.disabled || props.busy}
      aria-busy={props.busy ? true : undefined}
      aria-pressed={props.pressed}
      className={cn(
        "inline-flex h-10 items-center gap-1.5 rounded-md border px-3 text-sm font-medium transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-50",
        props.primary
          ? "border-primary bg-primary text-primary-fg hover:ring-2 hover:ring-primary-hover/60"
          : "border-border-strong bg-surface-2 text-fg hover:bg-surface-3",
        props.pressed && !props.primary && "border-primary-hover bg-surface-3",
      )}
    >
      {props.icon}
      {props.children}
    </button>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t border-border px-4 py-3">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted">{title}</h3>
      {children}
    </section>
  );
}

function Chip({ children }: { children: ReactNode }) {
  return (
    <span className="inline-flex items-center rounded-full border border-border-strong bg-surface-2 px-2 py-0.5 text-xs text-fg">
      {children}
    </span>
  );
}

function AttributesTable({ attrs }: { attrs: Readonly<Record<string, unknown>> }) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const { rows, hidden } = useMemo(() => attrRows(attrs), [attrs]);
  return (
    <section className="border-t border-border px-4 py-3">
      <h3 className="text-xs font-semibold uppercase tracking-wider text-muted">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={panelId}
          onClick={() => setOpen((v) => !v)}
          className="flex min-h-8 w-full items-center gap-1.5 rounded py-0.5 text-left uppercase tracking-wider"
        >
          <ChevronRight size={14} aria-hidden className={cn("transition-transform", open && "rotate-90")} />
          Attributes
          <span className="font-normal normal-case tracking-normal text-muted">({rows.length + hidden})</span>
        </button>
      </h3>
      <div id={panelId} hidden={!open}>
        {rows.length === 0 ? (
          <p className="mt-2 text-xs text-muted">No attributes.</p>
        ) : (
          <table className="mt-2 w-full table-fixed border-collapse text-xs">
            <tbody>
              {rows.map((r) => (
                <tr key={r.key} className="border-b border-border align-top last:border-b-0">
                  <th scope="row" className="w-2/5 break-all py-1.5 pr-2 text-left font-mono font-normal text-muted">
                    {r.key}
                  </th>
                  <td className="break-all py-1.5 font-mono text-fg">{r.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {hidden > 0 ? <p className="mt-1 text-xs text-muted">{hidden} more attributes not shown.</p> : null}
      </div>
    </section>
  );
}

function Neighbors({ node, onNavigate }: { node: GraphNode; onNavigate: (id: string) => void }) {
  const incident = useGraphStore(useShallow((s) => incidentEdges(s.edges, node.id)));
  const neighbors = useGraphStore(useShallow((s) => neighborNodes(incidentEdges(s.edges, node.id), s.nodes, node.id)));
  const links = useMemo(() => buildLinks(node.id, incident, neighbors), [node.id, incident, neighbors]);
  const [all, setAll] = useState(false);
  const shown = all ? links : links.slice(0, NEIGHBOR_PREVIEW);

  if (links.length === 0) return <p className="text-xs text-muted">No connected nodes yet.</p>;
  return (
    <div>
      <ul className="m-0 flex list-none flex-col gap-1 p-0">
        {shown.map(({ edge, node: other, direction }) => {
          const meta = NODE_TYPE_META[other.type];
          return (
            <li key={edge.id}>
              <button
                type="button"
                onClick={() => onNavigate(other.id)}
                className="flex min-h-10 w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-fg hover:bg-surface-3"
              >
                <meta.Icon size={14} aria-hidden style={{ color: meta.color }} className="shrink-0" />
                <span className="min-w-0 flex-1 truncate font-mono" title={other.label}>
                  {other.label}
                </span>
                <span className="inline-flex shrink-0 items-center gap-1 text-muted">
                  {direction === "out" ? <ArrowUpRight size={12} aria-hidden /> : <ArrowDownLeft size={12} aria-hidden />}
                  <span className="sr-only">{direction === "out" ? "outgoing" : "incoming"}</span>
                  {edgeTypeLabel(edge.type)}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      {links.length > NEIGHBOR_PREVIEW ? (
        <button
          type="button"
          onClick={() => setAll((v) => !v)}
          className="mt-1.5 rounded px-1 py-1 text-xs font-medium text-primary-hover hover:underline"
        >
          {all ? "Show fewer" : `Show all ${links.length}`}
        </button>
      ) : null}
    </div>
  );
}

function DrawerBody({ node, onClose, onNavigate, headingRef }: {
  node: GraphNode;
  onClose: () => void;
  onNavigate: (id: string) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const now = useNow();
  const evidence = useGraphStore((s) => s.evidence[node.id]) ?? EMPTY_EVIDENCE;
  const { status: evidenceStatus, retry: retryEvidence } = useNodeEvidence(node.id, node.evidenceCount);
  const pinned = useGraphStore((s) => s.pinnedIds.includes(node.id));
  const hidden = useGraphStore((s) => s.hiddenIds.includes(node.id));
  const expandNode = useGraphStore((s) => s.expandNode);
  const togglePin = useGraphStore((s) => s.togglePin);
  const toggleHide = useGraphStore((s) => s.toggleHide);
  const requestFocus = useGraphStore((s) => s.requestFocus);
  const { state: copyState, copy } = useCopy();
  const [expanding, setExpanding] = useState(false);
  const [expandError, setExpandError] = useState<string | null>(null);
  const meta = NODE_TYPE_META[node.type];
  // @fix U-12 | author: fixer-01 The outcome of the last expand of THIS node, and whether its run is still going.
  const expansion = useGraphStore((s) => (s.expansion?.nodeId === node.id ? s.expansion : null));
  const expandBusy = expanding || expansion?.status === "running";

  const handleExpand = useCallback(() => {
    setExpanding(true);
    setExpandError(null);
    expandNode(node.id)
      .catch((error: unknown) =>
        setExpandError(
          error instanceof Error && /\s/.test(error.message)
            ? error.message // the server's own sentence (limit reached, still running, ...)
            : `Could not start the expansion${error instanceof Error && error.message ? ` (${error.message})` : ""}. Try again.`,
        ),
      )
      .finally(() => setExpanding(false));
  }, [expandNode, node.id]);

  const copyIcon = copyState === "copied" ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />;
  const copyLabel = copyState === "copied" ? "Copied" : copyState === "failed" ? "Copy failed" : "Copy value";

  return (
    <>
      <header className="flex items-start gap-3 px-4 pb-3 pt-4">
        <span
          className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border"
          style={{
            color: meta.color,
            borderColor: `color-mix(in srgb, ${meta.color} 50%, transparent)`,
            backgroundColor: `color-mix(in srgb, ${meta.color} 14%, transparent)`,
          }}
        >
          <meta.Icon size={20} aria-hidden />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-xs font-semibold uppercase tracking-wider" style={{ color: meta.color }}>
            {meta.label}
          </p>
          <h2
            ref={headingRef}
            tabIndex={-1}
            className="break-all text-base font-semibold leading-snug text-fg focus-own focus-visible:underline"
          >
            {node.label}
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close details"
          className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md text-muted transition-colors hover:bg-surface-3 hover:text-fg"
        >
          <X size={16} aria-hidden />
        </button>
      </header>

      <div className="scroll-themed min-h-0 flex-1 overflow-y-auto">
        <div className="px-4 pb-3">
          <div className="flex items-start gap-2 rounded-md border border-border bg-bg p-2">
            <code className="min-w-0 flex-1 select-all break-all font-mono text-xs leading-5 text-fg">{node.value}</code>
            <button
              type="button"
              onClick={() => copy(node.value)}
              aria-label={`Copy ${meta.label.toLowerCase()} value`}
              className="flex h-10 w-10 shrink-0 items-center justify-center rounded text-muted hover:bg-surface-3 hover:text-fg"
            >
              {copyIcon}
            </button>
          </div>
          <p
            role="status"
            aria-live="polite"
            className={cn("mt-1.5 min-h-4 text-xs", copyState === "failed" ? "text-danger" : "text-ok")}
          >
            {copyState === "copied" ? "Copied to clipboard." : null}
            {copyState === "failed" ? "Copy failed. Select the value above and copy it manually." : null}
          </p>
          {node.tags.length > 0 || pinned || hidden ? (
            <ul className="m-0 mt-2 flex list-none flex-wrap gap-1.5 p-0" aria-label="Tags">
              {pinned && !node.tags.includes("pinned") ? <li><Chip>pinned</Chip></li> : null}
              {hidden && !node.tags.includes("hidden") ? <li><Chip>hidden</Chip></li> : null}
              {node.tags.map((t) => (
                <li key={t}><Chip>{t}</Chip></li>
              ))}
            </ul>
          ) : null}
          <div className="mt-3 flex flex-wrap gap-1.5">
            <ActionButton primary onClick={handleExpand} busy={expandBusy} icon={
              expandBusy ? <LoaderCircle size={14} aria-hidden className="animate-spin motion-reduce:animate-none" /> : <Network size={14} aria-hidden />
            }>
              {expandBusy ? "Expanding..." : "Expand further"}
            </ActionButton>
            <ActionButton onClick={() => requestFocus(node.id)} icon={<Crosshair size={14} aria-hidden />}>
              Focus
            </ActionButton>
            <ActionButton
              onClick={() => togglePin(node.id)}
              pressed={pinned}
              icon={pinned ? <PinOff size={14} aria-hidden /> : <Pin size={14} aria-hidden />}
            >
              Pin
            </ActionButton>
            <ActionButton
              onClick={() => toggleHide(node.id)}
              pressed={hidden}
              icon={hidden ? <Eye size={14} aria-hidden /> : <EyeOff size={14} aria-hidden />}
            >
              Hide
            </ActionButton>
            <ActionButton onClick={() => copy(node.value)} icon={copyIcon}>
              {copyLabel}
            </ActionButton>
          </div>
          <p className="mt-2 text-xs leading-4 text-muted" data-testid="expand-help">
            {describeExpand(node.type, providerLabel)}
          </p>
          {expandBusy ? (
            <div className="mt-2" data-testid="expand-progress">
              <ProgressBar label={`Expanding ${node.label}`} valueText="Waiting for the data sources" />
            </div>
          ) : null}
          {expandError ? (
            <p role="alert" className="mt-2 text-xs text-danger">{expandError}</p>
          ) : null}
          <p
            role="status"
            aria-live="polite"
            data-testid="expand-result"
            className={cn("mt-2 min-h-4 text-xs leading-4", expansion?.status === "failed" ? "text-danger" : expansion?.status === "done" ? "text-ok" : "text-muted")}
          >
            {expansion ? expansion.message : null}
          </p>
        </div>

        <Section title="Confidence">
          <ConfidenceMeter value={node.confidence} />
        </Section>

        <Section title="Sources">
          {node.sources.length > 0 ? (
            <ul className="m-0 flex list-none flex-wrap gap-1.5 p-0">
              {node.sources.map((s) => (
                <li key={s}><Chip>{s}</Chip></li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-muted">No sources recorded.</p>
          )}
        </Section>

        <Section title="Timeline">
          <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
            <dt className="text-muted">First seen</dt>
            <dd className="m-0 text-fg">
              <time dateTime={node.firstSeen} title={absoluteTime(node.firstSeen)}>{relativeTime(node.firstSeen, now)}</time>
              <span className="ml-2 text-muted">{absoluteTime(node.firstSeen)}</span>
            </dd>
            <dt className="text-muted">Last seen</dt>
            <dd className="m-0 text-fg">
              <time dateTime={node.lastSeen} title={absoluteTime(node.lastSeen)}>{relativeTime(node.lastSeen, now)}</time>
              <span className="ml-2 text-muted">{absoluteTime(node.lastSeen)}</span>
            </dd>
            <dt className="text-muted">Depth</dt>
            <dd className="m-0 tabular-nums text-fg">{node.depth}</dd>
          </dl>
        </Section>

        <AttributesTable attrs={node.attrs} />

        <Section title={evidenceStatus === "loading" && evidence.length === 0 ? "Evidence" : `Evidence (${evidence.length})`}>
          {evidenceStatus === "loading" && evidence.length === 0 ? (
            <p role="status" className="text-xs text-muted">Loading evidence...</p>
          ) : (
            <Evidence records={evidence} />
          )}
          {evidenceStatus === "error" ? (
            <p role="alert" className="mt-2 flex flex-wrap items-center gap-2 text-xs text-danger">
              Evidence could not be loaded.
              <button
                type="button"
                onClick={retryEvidence}
                className="min-h-8 rounded px-2 font-medium text-fg underline underline-offset-2 hover:bg-surface-3"
              >
                Retry
              </button>
            </p>
          ) : null}
        </Section>

        <Section title="Connected nodes">
          <Neighbors node={node} onNavigate={onNavigate} />
        </Section>
      </div>
    </>
  );
}

/** Wires the pure focus policy to the DOM: when to take focus, and when to give it back. */
function useDrawerFocus(args: {
  open: boolean;
  nodeId: string | null;
  container: RefObject<HTMLElement | null>;
  heading: RefObject<HTMLElement | null>;
  internalNav: RefObject<boolean>;
}) {
  const { open, nodeId, container, heading, internalNav } = args;
  const memory = useRef(initialFocusMemory<HTMLElement>());
  const wasOpen = useRef(false);
  const openRef = useRef(open);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const dispatch = useCallback(
    (event: FocusEvent<HTMLElement>) => {
      const { memory: next, effect } = reduceFocus(memory.current, event);
      const returnTo = memory.current.returnTo;
      memory.current = next;
      if (effect === "focus-heading") heading.current?.focus({ preventScroll: true });
      else if (effect === "restore") returnTo?.focus({ preventScroll: true });
    },
    [heading],
  );

  const explicitRequest = useCallback(() => {
    const active = document.activeElement;
    dispatch({ type: "explicit-request", active: active instanceof HTMLElement ? active : null });
  }, [dispatch]);

  const scheduleExplicit = useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      timer.current = null;
      if (openRef.current) explicitRequest();
    }, FOCUS_DELAY_MS);
  }, [explicitRequest]);

  useEffect(() => {
    openRef.current = open;
    if (open) {
      const opened = !wasOpen.current;
      wasOpen.current = true;
      const internal = internalNav.current;
      internalNav.current = false;
      if (consumeDrawerFocusRequest()) scheduleExplicit();
      else if (!opened) dispatch({ type: "selection-changed", internal });
    } else if (wasOpen.current) {
      wasOpen.current = false;
      const active = document.activeElement;
      dispatch({
        type: "closed",
        focusInsideOrLost: active === null || active === document.body || (container.current?.contains(active) ?? false),
        returnToConnected: memory.current.returnTo?.isConnected ?? false,
      });
    }
  }, [open, nodeId, container, internalNav, dispatch, scheduleExplicit]);

  // Another component (the palette) asks for focus after an explicit user action on an open drawer.
  useEffect(
    () =>
      subscribeDrawerFocusRequests(() => {
        if (openRef.current && consumeDrawerFocusRequest()) scheduleExplicit();
      }),
    [scheduleExplicit],
  );

  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  // Keyboard route into the drawer; nothing else moves focus on its own.
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (!isDrawerFocusShortcut(e)) return;
      e.preventDefault();
      explicitRequest();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, explicitRequest]);
}

export function NodeDrawer() {
  const node = useGraphStore((s) => (s.selectedId ? s.nodes[s.selectedId] : undefined));
  const select = useGraphStore((s) => s.select);
  const reduced = useReducedMotion();
  const containerRef = useRef<HTMLElement | null>(null);
  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const internalNav = useRef(false);
  const open = node !== undefined;

  useDrawerFocus({ open, nodeId: node?.id ?? null, container: containerRef, heading: headingRef, internalNav });

  const close = useCallback(() => select(null), [select]);
  const navigate = useCallback(
    (id: string) => {
      internalNav.current = true;
      select(id);
    },
    [select],
  );

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target;
      const insideIgnored = target instanceof Element && target.closest(ESCAPE_IGNORED_SELECTOR) !== null;
      const paletteOpen = useGraphStore.getState().paletteOpen;
      if (shouldCloseOnEscape({ key: e.key, defaultPrevented: e.defaultPrevented, insideIgnored, paletteOpen, isComposing: e.isComposing })) {
        close();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, close]);

  const announcement = selectionAnnouncement(node ? { typeLabel: NODE_TYPE_META[node.type].label, label: node.label } : null);

  return (
    <>
      <p role="status" aria-live="polite" className="sr-only">
        {announcement}
      </p>
      <AnimatePresence>
        {node ? (
          <m.aside
            key="node-drawer"
            ref={containerRef}
            aria-label="Node details"
            aria-keyshortcuts={DRAWER_FOCUS_SHORTCUT_LABEL}
            initial={reduced ? { opacity: 0 } : { x: 32, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={reduced ? { opacity: 0 } : { x: 32, opacity: 0 }}
            transition={{ duration: reduced ? 0 : 0.24, ease: [0.16, 1, 0.3, 1] }}
            className="absolute inset-y-0 right-0 z-30 flex w-[380px] max-w-full flex-col border-l border-border-strong bg-surface shadow-[-12px_0_32px_rgba(0,0,0,0.45)]"
          >
            <DrawerBody key={node.id} node={node} onClose={close} onNavigate={navigate} headingRef={headingRef} />
          </m.aside>
        ) : null}
      </AnimatePresence>
    </>
  );
}
