// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it } from "vitest";
import { NODE_TYPES } from "@/server/core/types";
import type { GraphNode, NodeType } from "@/server/core/types";
import type { GraphFilters } from "@/lib/stores/graph-store.types";
import {
  CLEARED_FILTERS, NODE_RESULT_LIMIT, buildCommands, filterPatch, groupOrder, hasActiveFilters,
  isApplePlatform, isPaletteShortcut, keepsPaletteOpen, rankCommands, scoreText, scoreTokens, searchNodes,
  toggleInSelection,
} from "./commands";
import type { PaletteCommand, PaletteContext } from "./commands";

const node = (id: string, label: string, over: Partial<GraphNode> = {}): GraphNode => ({
  id, key: `domain:${label}`, type: "domain", value: label, label,
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {}, tags: [], depth: 0, evidenceCount: 0, ...over,
});
const filterCommands = (commands: PaletteCommand[], query: string) => rankCommands(commands, query).map((x) => x.cmd);
const filters = (over: Partial<GraphFilters> = {}): GraphFilters => ({ ...CLEARED_FILTERS, ...over });
const ctx = (over: Partial<PaletteContext> = {}): PaletteContext => ({
  selectedId: null, filters: filters(), pinnedIds: [], hiddenIds: [], providerIds: ["crtsh", "doh"],
  followCamera: true, pathActive: false, ...over,
});

describe("scoreText", () => {
  it("ranks exact > prefix > substring > subsequence > none", () => {
    const exact = scoreText("acme", "acme");
    const prefix = scoreText("acme", "acme.example");
    const sub = scoreText("acme", "mail.acme.example");
    const subseq = scoreText("acme", "a-c-m-e");
    expect(exact).toBeGreaterThan(prefix);
    expect(prefix).toBeGreaterThan(sub);
    expect(sub).toBeGreaterThan(subseq);
    expect(subseq).toBeGreaterThan(-1);
    expect(scoreText("zzz", "acme")).toBe(-1);
  });
  it("requires subsequence characters in order", () => {
    expect(scoreText("ba", "ab")).toBe(-1);
  });
  it("can disable loose subsequence matching", () => {
    expect(scoreText("sn", "show mail server nodes", false)).toBe(-1);
    expect(scoreText("sn", "show mail server nodes", true)).toBeGreaterThan(-1);
    expect(scoreText("mail", "show mail server nodes", false)).toBeGreaterThan(0);
  });
  it("scores an empty query as a match", () => {
    expect(scoreText("", "anything")).toBe(0);
  });
});

describe("scoreTokens", () => {
  it("requires every token to match some field", () => {
    expect(scoreTokens(["mail", "acme"], ["mail.acme.example", "1.2.3.4"])).toBeGreaterThan(0);
    expect(scoreTokens(["mail", "zzz"], ["mail.acme.example", "1.2.3.4"])).toBe(-1);
  });
  it("matches against later fields too", () => {
    expect(scoreTokens(["1.2.3"], ["host", "1.2.3.4"])).toBeGreaterThan(0);
  });
});

describe("searchNodes", () => {
  const nodes = [
    node("1", "www.acme.example", { confidence: 0.9 }),
    node("2", "mail.acme.example", { confidence: 0.4 }),
    node("3", "acme.example", { confidence: 0.6 }),
    node("4", "other.test", { confidence: 0.99, value: "203.0.113.9" }),
  ];
  it("ranks by match quality then confidence", () => {
    const hits = searchNodes(nodes, "acme.example");
    expect(hits.map((h) => h.node.id)).toEqual(["3", "1", "2"]);
  });
  it("searches the value as well as the label", () => {
    expect(searchNodes(nodes, "203.0.113").map((h) => h.node.id)).toEqual(["4"]);
  });
  it("lists the most confident nodes for an empty query", () => {
    expect(searchNodes(nodes, "  ").map((h) => h.node.id)).toEqual(["4", "1", "3", "2"]);
  });
  it("returns nothing when no node matches", () => {
    expect(searchNodes(nodes, "nomatch-xyz")).toEqual([]);
  });
  it("caps results at the limit and keeps the best ones", () => {
    const many = Array.from({ length: 5000 }, (_, i) => node(`n${i}`, `host-${i}.big.example`, { confidence: (i % 100) / 100 }));
    many.push(node("best", "host.big.example", { confidence: 0.1 }));
    const hits = searchNodes(many, "host.big.example");
    expect(hits).toHaveLength(NODE_RESULT_LIMIT);
    expect(hits[0]?.node.id).toBe("best");
    const scores = hits.map((h) => h.score);
    expect([...scores].sort((a, b) => b - a)).toEqual(scores);
  });
  it("honours a custom limit", () => {
    expect(searchNodes(nodes, "", 2)).toHaveLength(2);
  });
});

describe("toggleInSelection", () => {
  const all = ["a", "b", "c"];
  it("excludes an item when everything is selected", () => {
    expect(toggleInSelection(null, all, "b")).toEqual(["a", "c"]);
  });
  it("re-adds an item and collapses to null when complete", () => {
    expect(toggleInSelection(["a", "c"], all, "b")).toBeNull();
    expect(toggleInSelection(["a"], all, "b")).toEqual(["a", "b"]);
  });
  it("can empty the selection", () => {
    expect(toggleInSelection(["a"], all, "a")).toEqual([]);
  });
});

describe("filterPatch", () => {
  it("toggles types", () => {
    expect(filterPatch({ kind: "toggleType", type: "ip" }, filters(), [])).toEqual({
      types: NODE_TYPES.filter((t) => t !== "ip"),
    });
    const only: NodeType[] = ["domain"];
    expect(filterPatch({ kind: "toggleType", type: "domain" }, filters({ types: only }), [])).toEqual({ types: [] });
  });
  it("toggles sources against the known providers", () => {
    expect(filterPatch({ kind: "toggleSource", source: "doh" }, filters(), ["crtsh", "doh"])).toEqual({ sources: ["crtsh"] });
  });
  it("sets presets and toggles shared hiding", () => {
    expect(filterPatch({ kind: "setMinConfidence", value: 0.8 }, filters(), [])).toEqual({ minConfidence: 0.8 });
    expect(filterPatch({ kind: "toggleHideShared" }, filters({ hideShared: true }), [])).toEqual({ hideShared: false });
  });
  it("clears everything", () => {
    expect(filterPatch({ kind: "clearFilters" }, filters({ minConfidence: 0.5 }), [])).toEqual(CLEARED_FILTERS);
  });
  it("returns null for non-filter actions", () => {
    expect(filterPatch({ kind: "fit" }, filters(), [])).toBeNull();
    expect(filterPatch({ kind: "startPath" }, filters(), [])).toBeNull();
  });
  it("detects active filters", () => {
    expect(hasActiveFilters(filters())).toBe(false);
    expect(hasActiveFilters(filters({ hideShared: true }))).toBe(true);
    expect(hasActiveFilters(filters({ sources: [] }))).toBe(true);
  });
  it("keeps the palette open only for filter toggles", () => {
    expect(keepsPaletteOpen({ kind: "toggleType", type: "ip" })).toBe(true);
    expect(keepsPaletteOpen({ kind: "clearFilters" })).toBe(false);
    expect(keepsPaletteOpen({ kind: "fit" })).toBe(false);
  });
});

describe("buildCommands", () => {
  it("creates a command per type, preset, provider and fixed action", () => {
    const cmds = buildCommands(ctx());
    expect(cmds.filter((c) => c.id.startsWith("filter:type:"))).toHaveLength(NODE_TYPES.length);
    expect(cmds.filter((c) => c.id.startsWith("filter:confidence:"))).toHaveLength(3);
    expect(cmds.filter((c) => c.id.startsWith("filter:source:")).map((c) => c.title)).toEqual(["Source: crt.sh", "Source: DNS over HTTPS"]);
    expect(new Set(cmds.map((c) => c.id)).size).toBe(cmds.length);
    for (const id of ["action:fit", "action:follow", "action:expand", "action:pin", "action:hide", "action:clear-filters", "path:start", "path:clear"]) {
      expect(cmds.some((c) => c.id === id)).toBe(true);
    }
  });
  it("disables selection-bound and state-bound actions", () => {
    const byId = (c: PaletteContext) => Object.fromEntries(buildCommands(c).map((x) => [x.id, x]));
    const none = byId(ctx());
    expect(none["action:expand"]?.disabled).toBe(true);
    expect(none["action:clear-filters"]?.disabled).toBe(true);
    expect(none["path:clear"]?.disabled).toBe(true);
    const some = byId(ctx({ selectedId: "x", filters: filters({ hideShared: true }), pathActive: true }));
    expect(some["action:expand"]?.disabled).toBe(false);
    expect(some["action:clear-filters"]?.disabled).toBe(false);
    expect(some["path:clear"]?.disabled).toBe(false);
  });
  it("reflects pinned/hidden state and toggle checkmarks", () => {
    const cmds = Object.fromEntries(
      buildCommands(ctx({ selectedId: "x", pinnedIds: ["x"], hiddenIds: ["x"], filters: filters({ types: ["ip"], minConfidence: 0.5 }) })).map((c) => [c.id, c]),
    );
    expect(cmds["action:pin"]?.title).toBe("Unpin selected node");
    expect(cmds["action:hide"]?.title).toBe("Unhide selected node");
    expect(cmds["filter:type:ip"]?.checked).toBe(true);
    expect(cmds["filter:type:domain"]?.checked).toBe(false);
    expect(cmds["filter:confidence:0.5"]?.checked).toBe(true);
    expect(cmds["filter:confidence:0"]?.checked).toBe(false);
  });
});

describe("filterCommands", () => {
  const cmds = buildCommands(ctx());
  it("returns everything for an empty query", () => {
    expect(filterCommands(cmds, "")).toHaveLength(cmds.length);
  });
  it("matches titles and keywords", () => {
    expect(filterCommands(cmds, "fit")[0]?.id).toBe("action:fit");
    expect(filterCommands(cmds, "route").map((c) => c.id)).toEqual(expect.arrayContaining(["path:start", "path:clear"]));
    expect(filterCommands(cmds, "cdn").map((c) => c.id)).toContain("filter:hide-shared");
  });
  it("returns nothing for gibberish", () => {
    expect(filterCommands(cmds, "qqqqzzzz")).toEqual([]);
  });
});

describe("isPaletteShortcut", () => {
  const key = (over: Partial<Parameters<typeof isPaletteShortcut>[0]>) =>
    ({ key: "k", ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, ...over });
  it("accepts Ctrl+K and Cmd+K", () => {
    expect(isPaletteShortcut(key({ ctrlKey: true }))).toBe(true);
    expect(isPaletteShortcut(key({ metaKey: true, key: "K" }))).toBe(true);
  });
  it("rejects other combinations", () => {
    expect(isPaletteShortcut(key({}))).toBe(false);
    expect(isPaletteShortcut(key({ ctrlKey: true, shiftKey: true }))).toBe(false);
    expect(isPaletteShortcut(key({ ctrlKey: true, altKey: true }))).toBe(false);
    expect(isPaletteShortcut(key({ ctrlKey: true, repeat: true }))).toBe(false);
    expect(isPaletteShortcut(key({ ctrlKey: true, key: "j" }))).toBe(false);
    expect(isPaletteShortcut(key({ ctrlKey: true, isComposing: true }))).toBe(false);
  });
  it("does not throw for key-less events (browser autofill)", () => {
    expect(isPaletteShortcut({ ctrlKey: true, metaKey: false, altKey: false, shiftKey: false })).toBe(false);
  });
  it("detects Apple platforms for the shortcut hint", () => {
    expect(isApplePlatform("MacIntel")).toBe(true);
    expect(isApplePlatform("iPhone")).toBe(true);
    expect(isApplePlatform("Win32")).toBe(false);
    expect(isApplePlatform("")).toBe(false);
  });
});

describe("command vs node ranking", () => {
  const cmds = buildCommands(ctx());
  const mailNode = node("m", "mail.acme.example");
  it("does not let loose subsequence matches pull unrelated commands in for short queries", () => {
    expect(filterCommands(cmds, "ipx")).toEqual([]);
    const ip = filterCommands(cmds, "ip").map((c) => c.id);
    expect(ip).toContain("filter:type:ip");
    // "sdn" is a loose subsequence of several "Show ... nodes" titles but a substring of none of them
    expect(filterCommands(cmds, "sdn")).toEqual([]);
  });
  it("puts nodes first when a node matches at least as well as any command", () => {
    const best = rankCommands(cmds, "mail")[0]?.score ?? null;
    const bestNode = searchNodes([mailNode], "mail")[0]?.score ?? null;
    expect(groupOrder("mail", bestNode, best)).toBe("nodes-first");
  });
  it("puts commands first for an empty query, no node hits, or a clearly better command", () => {
    expect(groupOrder("", 900, 800)).toBe("commands-first");
    expect(groupOrder("fit", null, 790)).toBe("commands-first");
    expect(groupOrder("fit", 300, 790)).toBe("commands-first");
    expect(groupOrder("zzz", 300, null)).toBe("nodes-first");
  });
});
