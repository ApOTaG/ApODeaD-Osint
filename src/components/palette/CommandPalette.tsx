// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09 | integrated: I2, I3
"use client";

import { useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Command } from "cmdk";
import { m, useReducedMotion } from "framer-motion";
import { useShallow } from "zustand/react/shallow";
import { Check, Crosshair, Route, Search, X } from "lucide-react";
import { nodeCountOf, useGraphStore } from "@/lib/stores/graph-store";
import { Kbd } from "@/components/ui/kbd";
import { NODE_TYPE_META } from "@/components/drawer/nodeMeta";
import { confidencePercent } from "@/components/drawer/format";
import { requestDrawerFocus } from "@/components/drawer/focusChannel";
import {
  NODE_RESULT_LIMIT, buildCommands, groupOrder, rankCommands, searchNodes,
} from "./commands";
import type { CommandGroup, PaletteCommand } from "./commands";
import { applyEffects, attachPaletteShortcut, planCommand, planNodePick } from "./flow";
import type { FlowActions, FlowSnapshot, Notice, Plan } from "./flow";
import { pathPrompt } from "./pathing";
import { useModifierLabel } from "./useModifierLabel";
import type { PathStep } from "./pathing";

const GROUP_LABEL: Record<CommandGroup, string> = { filters: "Filters", actions: "Actions", path: "Path finding" };
const GROUP_ORDER: readonly CommandGroup[] = ["actions", "path", "filters"];
const NOTICE_MS = 6000;

const ITEM_CLASS =
  "flex min-h-10 cursor-pointer select-none items-center gap-3 rounded-md px-3 py-2 text-sm text-fg outline-none " +
  "data-[selected=true]:bg-surface-3 data-[selected=true]:ring-1 data-[selected=true]:ring-border-strong " +
  "data-[disabled=true]:cursor-not-allowed data-[disabled=true]:opacity-50";
const GROUP_CLASS =
  "[&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:pb-1 [&_[cmdk-group-heading]]:pt-2 " +
  "[&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:font-semibold [&_[cmdk-group-heading]]:uppercase " +
  "[&_[cmdk-group-heading]]:tracking-wider [&_[cmdk-group-heading]]:text-muted";

function Hint({ keys, label }: { keys: ReactNode; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {keys}
      <span>{label}</span>
    </span>
  );
}

/** Fresh snapshot for the pure planners; read at event time so it is never stale. */
function readSnapshot(): FlowSnapshot {
  const s = useGraphStore.getState();
  return {
    selectedId: s.selectedId,
    filters: s.filters,
    hiddenIds: s.hiddenIds,
    providerIds: Object.keys(s.providers),
    followCamera: s.followCamera,
    nodes: s.nodes,
    edges: s.edges,
  };
}

function readActions(): FlowActions {
  const s = useGraphStore.getState();
  return {
    setFilters: s.setFilters,
    requestFit: s.requestFit,
    setFollowCamera: s.setFollowCamera,
    expandNode: s.expandNode,
    togglePin: s.togglePin,
    toggleHide: s.toggleHide,
    setPathHighlight: s.setPathHighlight,
    select: s.select,
    requestFocus: s.requestFocus,
    focusDrawer: requestDrawerFocus,
  };
}

const labelOfNode = (id: string): string => useGraphStore.getState().nodes[id]?.label ?? id;

function PaletteBody({ onClose, onNotice }: { onClose: () => void; onNotice: (n: Notice | null) => void }) {
  // Not `s.nodes`: that record is replaced on every flush, which would re-render (and re-search) the open palette at
  // up to 10 Hz while a run is streaming. The node count changes only when nodes arrive; the record is read lazily.
  const nodeCount = useGraphStore((s) => nodeCountOf(s.nodes));
  const selectedId = useGraphStore((s) => s.selectedId);
  const selectedNode = useGraphStore((s) => (s.selectedId ? s.nodes[s.selectedId] : undefined));
  const filters = useGraphStore((s) => s.filters);
  const pinnedIds = useGraphStore((s) => s.pinnedIds);
  const hiddenIds = useGraphStore((s) => s.hiddenIds);
  const followCamera = useGraphStore((s) => s.followCamera);
  const pathActive = useGraphStore((s) => s.pathHighlight !== null);
  const providerIds = useGraphStore(useShallow((s) => Object.keys(s.providers).sort()));
  const modifier = useModifierLabel();

  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const deferredNodeCount = useDeferredValue(nodeCount);
  const [step, setStep] = useState<PathStep>({ step: "idle" });
  const picking = step.step !== "idle";

  // Only built while the palette is mounted (i.e. open); search is bounded by NODE_RESULT_LIMIT.
  // eslint-disable-next-line react-hooks/exhaustive-deps -- the count is the cache key; the record itself is read lazily
  const allNodes = useMemo(() => Object.values(useGraphStore.getState().nodes), [deferredNodeCount]);
  const hits = useMemo(() => searchNodes(allNodes, deferredQuery, NODE_RESULT_LIMIT), [allNodes, deferredQuery]);

  const commands = useMemo(
    () => buildCommands({ selectedId, filters, pinnedIds, hiddenIds, providerIds, followCamera, pathActive }),
    [selectedId, filters, pinnedIds, hiddenIds, providerIds, followCamera, pathActive],
  );
  const ranked = useMemo(() => (picking ? [] : rankCommands(commands, deferredQuery)), [commands, deferredQuery, picking]);
  const byGroup = useMemo(
    () =>
      GROUP_ORDER.map((group) => ({ group, items: ranked.filter((r) => r.cmd.group === group).map((r) => r.cmd) })).filter(
        (g) => g.items.length > 0,
      ),
    [ranked],
  );
  const order = groupOrder(deferredQuery, hits[0]?.score ?? null, ranked[0]?.score ?? null);

  const prompt = pathPrompt(step, labelOfNode);

  // While picking a path, Escape cancels the pick first instead of closing the whole palette.
  useEffect(() => {
    if (!picking) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      e.preventDefault();
      setStep({ step: "idle" });
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [picking]);

  const execute = (plan: Plan) => {
    applyEffects(plan.effects, readActions(), () =>
      onNotice({ kind: "message", tone: "error", text: "Could not expand the node. Try again.", clearable: false }),
    );
    if (plan.nextStep) setStep(plan.nextStep);
    if (plan.resetQuery) setQuery("");
    if (plan.notice !== undefined) onNotice(plan.notice);
    if (plan.close) onClose();
  };

  const runCommand = (cmd: PaletteCommand) => execute(planCommand(cmd.action, readSnapshot()));
  const pickNode = (id: string) => execute(planNodePick(step, id, readSnapshot()));

  const commandGroups = byGroup.map(({ group, items }) => (
    <Command.Group key={group} heading={GROUP_LABEL[group]} className={GROUP_CLASS}>
      {items.map((cmd) => (
        <Command.Item
          key={cmd.id}
          value={`cmd:${cmd.id}`}
          disabled={cmd.disabled}
          onSelect={() => runCommand(cmd)}
          className={ITEM_CLASS}
        >
          <span className="flex h-4 w-4 shrink-0 items-center justify-center" aria-hidden>
            {cmd.checked ? <Check size={14} className="text-ok" /> : null}
          </span>
          <span className="min-w-0 flex-1 truncate">{cmd.title}</span>
          {cmd.checked !== undefined ? (
            <span className="shrink-0 text-xs text-muted">{cmd.checked ? "On" : "Off"}</span>
          ) : null}
        </Command.Item>
      ))}
    </Command.Group>
  ));

  const nodeGroup = (
    <Command.Group key="nodes" heading={picking ? "Choose a node" : "Nodes"} className={GROUP_CLASS}>
      {step.step === "pickFrom" && selectedNode ? (
        <Command.Item value="use-selected" onSelect={() => pickNode(selectedNode.id)} className={ITEM_CLASS}>
          <Crosshair size={14} aria-hidden className="shrink-0 text-primary-hover" />
          <span className="min-w-0 flex-1 truncate">
            Use selected node as start: <span className="font-mono text-[13px]">{selectedNode.label}</span>
          </span>
        </Command.Item>
      ) : null}
      {hits.map(({ node }) => {
        const meta = NODE_TYPE_META[node.type];
        return (
          <Command.Item key={node.id} value={`node:${node.id}`} onSelect={() => pickNode(node.id)} className={ITEM_CLASS}>
            <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: meta.color }} aria-hidden />
            <span className="min-w-0 flex-1 truncate font-mono text-[13px]" title={node.value}>
              {node.label}
            </span>
            <span className="shrink-0 text-xs text-muted">{meta.label}</span>
            <span className="w-10 shrink-0 text-right text-xs tabular-nums text-muted">{confidencePercent(node.confidence)}%</span>
          </Command.Item>
        );
      })}
    </Command.Group>
  );

  return (
    <>
      <div className="flex items-center gap-2 border-b border-border px-3 focus-within:border-primary-hover">
        <Search size={16} aria-hidden className="shrink-0 text-muted" />
        <Command.Input
          value={query}
          onValueChange={setQuery}
          placeholder={picking ? "Search for a node…" : "Search nodes, filters and actions…"}
          className="focus-own h-12 flex-1 bg-transparent text-sm text-fg placeholder:text-muted"
        />
        <button
          type="button"
          onClick={onClose}
          aria-label="Close command palette"
          className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md text-muted hover:bg-surface-3 hover:text-fg"
        >
          <X size={15} aria-hidden />
        </button>
      </div>

      {prompt ? (
        <div className="flex items-center justify-between gap-2 border-b border-border bg-primary-soft px-3 py-2 text-xs text-fg" role="status">
          <span className="inline-flex min-w-0 items-center gap-2">
            <Route size={14} aria-hidden className="shrink-0" />
            <span className="truncate">{prompt}</span>
          </span>
          <button
            type="button"
            onClick={() => setStep({ step: "idle" })}
            className="min-h-8 shrink-0 rounded px-2 font-medium text-fg underline underline-offset-2 hover:bg-surface-3"
          >
            Cancel
          </button>
        </div>
      ) : null}

      <Command.List className="scroll-themed min-h-0 flex-1 overflow-y-auto overscroll-contain p-2">
        <Command.Empty className="px-3 py-8 text-center text-sm text-muted">No matching nodes or commands.</Command.Empty>
        {order === "nodes-first" ? [nodeGroup, ...commandGroups] : [...commandGroups, nodeGroup]}
      </Command.List>

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-border px-3 py-2 text-xs text-muted">
        <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
          <Hint keys={<><Kbd>{"↑"}</Kbd><Kbd>{"↓"}</Kbd></>} label="navigate" />
          <Hint keys={<Kbd>{"↵"}</Kbd>} label="select" />
          <Hint keys={<Kbd>Esc</Kbd>} label={picking ? "cancel path finding" : "close"} />
        </span>
        <span className="inline-flex items-center gap-1.5">
          <Kbd>{modifier}</Kbd>
          <Kbd>K</Kbd>
          <span>toggles</span>
        </span>
      </div>
    </>
  );
}

function NoticeBar({ notice, onDismiss }: { notice: Notice; onDismiss: () => void }) {
  const setPathHighlight = useGraphStore((s) => s.setPathHighlight);
  const error = notice.tone === "error";
  return (
    <div
      role={error ? "alert" : "status"}
      className="fixed bottom-20 left-1/2 z-40 flex max-w-[min(32rem,calc(100vw-2rem))] -translate-x-1/2 items-center gap-3 rounded-lg border border-border-strong bg-surface-2 px-3 py-2 text-sm text-fg shadow-[0_8px_32px_rgba(0,0,0,0.5)]"
    >
      <Route size={16} aria-hidden className={error ? "shrink-0 text-danger" : "shrink-0 text-primary-hover"} />
      <span className="min-w-0 truncate font-medium">{notice.text}</span>
      {notice.clearable ? (
        <button
          type="button"
          onClick={() => {
            setPathHighlight(null);
            onDismiss();
          }}
          className="min-h-8 shrink-0 rounded px-2 text-xs font-medium text-fg underline underline-offset-2 hover:bg-surface-3"
        >
          Clear path
        </button>
      ) : null}
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss notice"
        className="flex h-8 w-8 shrink-0 items-center justify-center rounded text-muted hover:bg-surface-3 hover:text-fg"
      >
        <X size={14} aria-hidden />
      </button>
    </div>
  );
}

export function CommandPalette() {
  const open = useGraphStore((s) => s.paletteOpen);
  const setPaletteOpen = useGraphStore((s) => s.setPaletteOpen);
  const pathHighlight = useGraphStore((s) => s.pathHighlight);
  const reduced = useReducedMotion();
  const [notice, setNotice] = useState<Notice | null>(null);

  // The shortcut is the only key handled globally, so it also works while typing in an input.
  useEffect(
    () =>
      attachPaletteShortcut(window, () => {
        const s = useGraphStore.getState();
        s.setPaletteOpen(!s.paletteOpen);
      }),
    [],
  );

  // Notices that are not tied to a highlighted path dismiss themselves.
  const transient = notice !== null && !(notice.kind === "path" && notice.clearable);
  useEffect(() => {
    if (!transient) return;
    const timer = setTimeout(() => setNotice(null), NOTICE_MS);
    return () => clearTimeout(timer);
  }, [transient, notice]);

  const close = useCallback(() => setPaletteOpen(false), [setPaletteOpen]);
  const showNotice = notice !== null && (!(notice.kind === "path" && notice.clearable) || pathHighlight !== null);

  return (
    <>
      <Command.Dialog
        open={open}
        onOpenChange={setPaletteOpen}
        label="Command palette"
        shouldFilter={false}
        loop
        overlayClassName="fixed inset-0 z-50 bg-black/60"
        contentClassName="fixed left-1/2 top-[12vh] z-50 w-[min(640px,calc(100vw-2rem))] -translate-x-1/2 overflow-hidden rounded-xl border border-border-strong bg-surface shadow-[0_24px_64px_rgba(0,0,0,0.65)]"
      >
        <m.div
          className="flex max-h-[min(70vh,560px)] flex-col"
          initial={reduced ? false : { opacity: 0, scale: 0.98, y: -6 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          transition={{ duration: reduced ? 0 : 0.18, ease: [0.16, 1, 0.3, 1] }}
        >
          <PaletteBody onClose={close} onNotice={setNotice} />
        </m.div>
      </Command.Dialog>
      {showNotice && notice ? <NoticeBar notice={notice} onDismiss={() => setNotice(null)} /> : null}
    </>
  );
}
