// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { NODE_TYPES } from "@/server/core/types";
import type { GraphNode, NodeType } from "@/server/core/types";
import type { GraphFilters } from "@/lib/stores/graph-store.types";
import { NODE_TYPE_META } from "@/components/drawer/nodeMeta";
import { providerLabel } from "@/components/rail/format";

export const NODE_RESULT_LIMIT = 50;
export const CONFIDENCE_PRESETS = [0, 0.5, 0.8] as const;

// ---------------------------------------------------------------------------------------------
// Fuzzy matching
// ---------------------------------------------------------------------------------------------

/**
 * Scores `text` against `query` (both already lowercased). Higher is better, -1 means no match.
 * exact > prefix > substring > in-order subsequence.
 */
export function scoreText(query: string, text: string, subsequence = true): number {
  if (query.length === 0) return 0;
  if (text === query) return 1000;
  if (text.startsWith(query)) return 800 - Math.min(200, text.length - query.length);
  const at = text.indexOf(query);
  if (at >= 0) return 600 - Math.min(200, at);
  if (!subsequence) return -1;
  let ti = 0;
  let first = -1;
  for (const ch of query) {
    ti = text.indexOf(ch, ti);
    if (ti < 0) return -1;
    if (first < 0) first = ti;
    ti++;
  }
  return 300 - Math.min(250, ti - first - query.length);
}

/** Every whitespace-separated token must match; scores add up. -1 when any token fails. */
export function scoreTokens(tokens: readonly string[], fields: readonly string[], subsequence = true): number {
  let total = 0;
  for (const token of tokens) {
    let best = -1;
    for (let i = 0; i < fields.length; i++) {
      const s = scoreText(token, fields[i] ?? "", subsequence);
      // Earlier fields (label) win ties against later ones (value).
      if (s >= 0 && s - i * 5 > best) best = s - i * 5;
    }
    if (best < 0) return -1;
    total += best;
  }
  return total;
}

export function tokenize(query: string): string[] {
  return query.toLowerCase().split(/\s+/).filter(Boolean);
}

// ---------------------------------------------------------------------------------------------
// Node search (bounded, only used while the palette is open)
// ---------------------------------------------------------------------------------------------

interface SearchKey {
  label: string;
  value: string;
}
const keyCache = new WeakMap<GraphNode, SearchKey>();

function searchKey(node: GraphNode): SearchKey {
  let key = keyCache.get(node);
  if (!key) {
    key = { label: node.label.toLowerCase(), value: node.value.toLowerCase() };
    keyCache.set(node, key);
  }
  return key;
}

export interface NodeHit {
  node: GraphNode;
  score: number;
}

const better = (a: NodeHit, b: NodeHit): boolean =>
  a.score !== b.score
    ? a.score > b.score
    : a.node.confidence !== b.node.confidence
      ? a.node.confidence > b.node.confidence
      : a.node.label.localeCompare(b.node.label) < 0;

/** Top `limit` matches in O(n * limit) without sorting the whole graph. Empty query lists the most confident nodes. */
export function searchNodes(nodes: readonly GraphNode[], query: string, limit = NODE_RESULT_LIMIT): NodeHit[] {
  const tokens = tokenize(query);
  const top: NodeHit[] = [];
  for (const node of nodes) {
    let score = 0;
    if (tokens.length > 0) {
      const key = searchKey(node);
      score = scoreTokens(tokens, [key.label, key.value]);
      if (score < 0) continue;
    }
    const hit: NodeHit = { node, score };
    if (top.length === limit) {
      const worst = top[top.length - 1];
      if (worst && !better(hit, worst)) continue;
    }
    let i = top.length;
    while (i > 0 && better(hit, top[i - 1] as NodeHit)) i--;
    top.splice(i, 0, hit);
    if (top.length > limit) top.pop();
  }
  return top;
}

// ---------------------------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------------------------

/** Toggles `item` in a "null = everything" selection; collapses back to null when everything is selected. */
export function toggleInSelection<T>(current: readonly T[] | null, all: readonly T[], item: T): T[] | null {
  const base = current ?? [...all];
  const next = base.includes(item) ? base.filter((x) => x !== item) : [...base, item];
  return all.every((a) => next.includes(a)) ? null : next;
}

export const isSelected = <T>(current: readonly T[] | null, item: T): boolean => current === null || current.includes(item);

export function hasActiveFilters(f: GraphFilters): boolean {
  return f.types !== null || f.sources !== null || f.minConfidence > 0 || f.hideShared;
}

export const CLEARED_FILTERS: GraphFilters = { types: null, sources: null, minConfidence: 0, hideShared: false };

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

export type PaletteAction =
  | { kind: "toggleType"; type: NodeType }
  | { kind: "setMinConfidence"; value: number }
  | { kind: "toggleHideShared" }
  | { kind: "toggleSource"; source: string }
  | { kind: "clearFilters" }
  | { kind: "fit" }
  | { kind: "toggleFollow" }
  | { kind: "expandSelected" }
  | { kind: "togglePinSelected" }
  | { kind: "toggleHideSelected" }
  | { kind: "startPath" }
  | { kind: "clearPath" };

export type CommandGroup = "filters" | "actions" | "path";

export interface PaletteCommand {
  id: string;
  group: CommandGroup;
  title: string;
  keywords: string[];
  /** Tri-state checkmark for toggles: undefined = not a toggle. */
  checked?: boolean;
  disabled?: boolean;
  action: PaletteAction;
}

export interface PaletteContext {
  selectedId: string | null;
  filters: GraphFilters;
  pinnedIds: readonly string[];
  hiddenIds: readonly string[];
  providerIds: readonly string[];
  followCamera: boolean;
  pathActive: boolean;
}

export function buildCommands(ctx: PaletteContext): PaletteCommand[] {
  const { filters, selectedId } = ctx;
  const hasSelection = selectedId !== null;
  const pinned = hasSelection && ctx.pinnedIds.includes(selectedId);
  const hidden = hasSelection && ctx.hiddenIds.includes(selectedId);
  const cmds: PaletteCommand[] = [];

  for (const type of NODE_TYPES) {
    const label = NODE_TYPE_META[type].label;
    cmds.push({
      id: `filter:type:${type}`, group: "filters", title: `Show ${label} nodes`,
      keywords: ["filter", "type", "toggle", type], checked: isSelected(filters.types, type),
      action: { kind: "toggleType", type },
    });
  }
  for (const value of CONFIDENCE_PRESETS) {
    const text = value === 0 ? "any" : `${Math.round(value * 100)}% or higher`;
    cmds.push({
      id: `filter:confidence:${value}`, group: "filters", title: `Minimum confidence: ${text}`,
      keywords: ["filter", "confidence", "threshold", String(Math.round(value * 100))],
      checked: filters.minConfidence === value, action: { kind: "setMinConfidence", value },
    });
  }
  cmds.push({
    id: "filter:hide-shared", group: "filters", title: "Hide shared infrastructure",
    keywords: ["filter", "cdn", "cloud", "shared", "toggle"], checked: filters.hideShared,
    action: { kind: "toggleHideShared" },
  });
  for (const source of ctx.providerIds) {
    cmds.push({
      id: `filter:source:${source}`, group: "filters", title: `Source: ${providerLabel(source)}`,
      keywords: ["filter", "source", "provider", source], checked: isSelected(filters.sources, source),
      action: { kind: "toggleSource", source },
    });
  }

  cmds.push(
    { id: "action:fit", group: "actions", title: "Fit graph to view", keywords: ["zoom", "camera", "reset"], action: { kind: "fit" } },
    {
      id: "action:follow", group: "actions", title: "Toggle follow camera", keywords: ["camera", "auto", "track"],
      checked: ctx.followCamera, action: { kind: "toggleFollow" },
    },
    {
      id: "action:expand", group: "actions", title: "Expand selected node", keywords: ["discover", "enrich", "more"],
      disabled: !hasSelection, action: { kind: "expandSelected" },
    },
    {
      id: "action:pin", group: "actions", title: pinned ? "Unpin selected node" : "Pin selected node", keywords: ["keep", "lock"],
      disabled: !hasSelection, action: { kind: "togglePinSelected" },
    },
    {
      id: "action:hide", group: "actions", title: hidden ? "Unhide selected node" : "Hide selected node", keywords: ["remove", "mute"],
      disabled: !hasSelection, action: { kind: "toggleHideSelected" },
    },
    {
      id: "action:clear-filters", group: "actions", title: "Clear filters", keywords: ["reset", "show all"],
      disabled: !hasActiveFilters(filters), action: { kind: "clearFilters" },
    },
    {
      id: "path:start", group: "path", title: "Find shortest path between two nodes", keywords: ["route", "connect", "link", "trace"],
      action: { kind: "startPath" },
    },
    {
      id: "path:clear", group: "path", title: "Clear path", keywords: ["route", "highlight", "reset"],
      disabled: !ctx.pathActive, action: { kind: "clearPath" },
    },
  );
  return cmds;
}

export interface ScoredCommand {
  cmd: PaletteCommand;
  score: number;
}

/**
 * Commands match words by prefix or substring only (no loose subsequence matching), so short queries
 * such as "ip" or "mail" do not drag unrelated commands in front of node hits.
 */
export function rankCommands(commands: readonly PaletteCommand[], query: string): ScoredCommand[] {
  const tokens = tokenize(query);
  if (tokens.length === 0) return commands.map((cmd) => ({ cmd, score: 0 }));
  return commands
    .map((cmd) => ({ cmd, score: scoreTokens(tokens, [cmd.title.toLowerCase(), cmd.keywords.join(" ").toLowerCase()], false) }))
    .filter((x) => x.score >= 0)
    .sort((a, b) => b.score - a.score);
}

export type GroupOrder = "commands-first" | "nodes-first";

/** One scale for both kinds: whichever side has the better best match leads, so Enter does what was typed. */
export function groupOrder(query: string, bestNode: number | null, bestCommand: number | null): GroupOrder {
  if (tokenize(query).length === 0 || bestNode === null) return "commands-first";
  if (bestCommand === null) return "nodes-first";
  return bestNode >= bestCommand ? "nodes-first" : "commands-first";
}

/** Store patch for filter actions, or null when the action is not a filter change. */
export function filterPatch(action: PaletteAction, filters: GraphFilters, allSources: readonly string[]): Partial<GraphFilters> | null {
  switch (action.kind) {
    case "toggleType":
      return { types: toggleInSelection(filters.types, NODE_TYPES, action.type) };
    case "toggleSource":
      return { sources: toggleInSelection(filters.sources, allSources, action.source) };
    case "setMinConfidence":
      return { minConfidence: action.value };
    case "toggleHideShared":
      return { hideShared: !filters.hideShared };
    case "clearFilters":
      return { ...CLEARED_FILTERS };
    default:
      return null;
  }
}

/** Filter toggles keep the palette open so several can be flipped in a row. */
export function keepsPaletteOpen(action: PaletteAction): boolean {
  return action.kind === "toggleType" || action.kind === "toggleSource" || action.kind === "setMinConfidence" || action.kind === "toggleHideShared";
}

export interface KeyLike {
  /** Can be undefined: browser autofill dispatches key-less keydown events. */
  key?: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  repeat?: boolean;
  isComposing?: boolean;
}

/** Ctrl+K / Cmd+K (no other modifiers, not auto-repeat, not during IME composition). */
export function isPaletteShortcut(e: KeyLike): boolean {
  return (
    e.key?.toLowerCase() === "k" && (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && !e.repeat && !e.isComposing
  );
}

export function isApplePlatform(platform: string): boolean {
  return /mac|iphone|ipad|ipod/i.test(platform);
}
