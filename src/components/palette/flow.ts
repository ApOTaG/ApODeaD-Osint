// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import type { GraphEdge, GraphNode } from "@/server/core/types";
import type { GraphFilters, GraphStoreState } from "@/lib/stores/graph-store.types";
import { filterPatch, isPaletteShortcut, keepsPaletteOpen } from "./commands";
import type { KeyLike, PaletteAction } from "./commands";
import { pathStatusText, resolvePath } from "./pathing";
import type { PathStep } from "./pathing";

/**
 * The palette's decisions as data. `planCommand` / `planNodePick` are pure: they turn a user choice plus
 * a snapshot of the store into a list of effects, which `applyEffects` then performs. That keeps the
 * whole flow (filters, two-step path picker, jump to node) testable without React or the store.
 */
export interface FlowSnapshot {
  selectedId: string | null;
  filters: GraphFilters;
  hiddenIds: readonly string[];
  providerIds: readonly string[];
  followCamera: boolean;
  nodes: Readonly<Record<string, GraphNode>>;
  edges: Readonly<Record<string, GraphEdge>>;
}

export type Effect =
  | { type: "setFilters"; patch: Partial<GraphFilters> }
  | { type: "fit" }
  | { type: "setFollowCamera"; value: boolean }
  | { type: "expand"; id: string }
  | { type: "togglePin"; id: string }
  | { type: "toggleHide"; id: string }
  | { type: "setPathHighlight"; path: string[] | null }
  | { type: "select"; id: string }
  | { type: "focusNode"; id: string }
  | { type: "focusDrawer" };

export interface Notice {
  /** "path" notices stay while a path is highlighted; "message" notices expire. */
  kind: "path" | "message";
  tone: "info" | "error";
  text: string;
  /** Offer a "Clear path" button. */
  clearable: boolean;
}

export interface Plan {
  effects: Effect[];
  close: boolean;
  nextStep?: PathStep;
  resetQuery?: boolean;
  /** undefined = leave as is, null = dismiss. */
  notice?: Notice | null;
}

export function planCommand(action: PaletteAction, snap: FlowSnapshot): Plan {
  const patch = filterPatch(action, snap.filters, snap.providerIds);
  if (patch) return { effects: [{ type: "setFilters", patch }], close: !keepsPaletteOpen(action) };
  const id = snap.selectedId;
  switch (action.kind) {
    case "fit":
      return { effects: [{ type: "fit" }], close: true };
    case "toggleFollow":
      return { effects: [{ type: "setFollowCamera", value: !snap.followCamera }], close: true };
    case "expandSelected":
      return { effects: id ? [{ type: "expand", id }] : [], close: true };
    case "togglePinSelected":
      return { effects: id ? [{ type: "togglePin", id }] : [], close: true };
    case "toggleHideSelected":
      return { effects: id ? [{ type: "toggleHide", id }] : [], close: true };
    case "startPath":
      return { effects: [], close: false, nextStep: { step: "pickFrom" }, resetQuery: true };
    case "clearPath":
      return { effects: [{ type: "setPathHighlight", path: null }], close: true, notice: null };
    default:
      return { effects: [], close: true };
  }
}

export function planNodePick(step: PathStep, nodeId: string, snap: FlowSnapshot): Plan {
  switch (step.step) {
    case "idle":
      // Jumping to a node is an explicit action, so keyboard focus may follow it into the drawer.
      return {
        effects: [{ type: "select", id: nodeId }, { type: "focusNode", id: nodeId }, { type: "focusDrawer" }],
        close: true,
      };
    case "pickFrom":
      return { effects: [], close: false, nextStep: { step: "pickTo", from: nodeId }, resetQuery: true };
    case "pickTo": {
      const outcome = resolvePath(snap.nodes, snap.edges, step.from, nodeId, { hiddenIds: snap.hiddenIds, filters: snap.filters });
      const from = snap.nodes[step.from]?.label ?? step.from;
      const to = snap.nodes[nodeId]?.label ?? nodeId;
      const found = outcome.kind === "found";
      return {
        effects: [{ type: "setPathHighlight", path: found ? outcome.path : null }],
        close: true,
        nextStep: { step: "idle" },
        notice: {
          kind: "path",
          tone: "info",
          text: found ? `${pathStatusText(outcome)} between ${from} and ${to}` : pathStatusText(outcome),
          clearable: found,
        },
      };
    }
  }
}

/** The subset of the store (plus the drawer focus hook) the palette drives. */
export type FlowActions = Pick<
  GraphStoreState,
  "setFilters" | "requestFit" | "setFollowCamera" | "expandNode" | "togglePin" | "toggleHide" | "setPathHighlight" | "select" | "requestFocus"
> & { focusDrawer: () => void };

export function applyEffects(effects: readonly Effect[], actions: FlowActions, onExpandError: () => void): void {
  for (const effect of effects) {
    switch (effect.type) {
      case "setFilters":
        actions.setFilters(effect.patch);
        break;
      case "fit":
        actions.requestFit();
        break;
      case "setFollowCamera":
        actions.setFollowCamera(effect.value);
        break;
      case "expand":
        try {
          actions.expandNode(effect.id).catch(onExpandError);
        } catch {
          onExpandError();
        }
        break;
      case "togglePin":
        actions.togglePin(effect.id);
        break;
      case "toggleHide":
        actions.toggleHide(effect.id);
        break;
      case "setPathHighlight":
        actions.setPathHighlight(effect.path);
        break;
      case "select":
        actions.select(effect.id);
        break;
      case "focusNode":
        actions.requestFocus(effect.id);
        break;
      case "focusDrawer":
        actions.focusDrawer();
        break;
    }
  }
}

export interface ShortcutTarget {
  addEventListener(type: "keydown", listener: (e: KeyLike & { preventDefault(): void }) => void): void;
  removeEventListener(type: "keydown", listener: (e: KeyLike & { preventDefault(): void }) => void): void;
}

/** Registers the global Ctrl/Cmd+K toggle; returns the detach function. Only that one key is handled. */
export function attachPaletteShortcut(target: ShortcutTarget, toggle: () => void): () => void {
  const listener = (e: KeyLike & { preventDefault(): void }) => {
    if (!isPaletteShortcut(e)) return;
    e.preventDefault();
    toggle();
  };
  target.addEventListener("keydown", listener);
  return () => target.removeEventListener("keydown", listener);
}
