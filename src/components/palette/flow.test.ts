// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it, vi } from "vitest";
import { NODE_TYPES } from "@/server/core/types";
import type { GraphEdge, GraphNode } from "@/server/core/types";
import { CLEARED_FILTERS } from "./commands";
import { applyEffects, attachPaletteShortcut, planCommand, planNodePick } from "./flow";
import type { Effect, FlowActions, FlowSnapshot } from "./flow";

const node = (id: string, over: Partial<GraphNode> = {}): GraphNode => ({
  id, key: id, type: "domain", value: id, label: id.toUpperCase(),
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {}, tags: [], depth: 0, evidenceCount: 0, ...over,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id, key: id, type: "resolves_to", source, target,
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {},
});
const snap = (over: Partial<FlowSnapshot> = {}): FlowSnapshot => ({
  selectedId: null, filters: { ...CLEARED_FILTERS }, hiddenIds: [], providerIds: ["crtsh", "doh"], followCamera: true,
  nodes: Object.fromEntries(["a", "b", "c", "x"].map((id) => [id, node(id)])),
  edges: { e1: edge("e1", "a", "b"), e2: edge("e2", "b", "c") },
  ...over,
});

describe("planCommand", () => {
  it("filter toggles patch the store and keep the palette open", () => {
    const plan = planCommand({ kind: "toggleType", type: "ip" }, snap());
    expect(plan.close).toBe(false);
    expect(plan.effects).toEqual([{ type: "setFilters", patch: { types: NODE_TYPES.filter((t) => t !== "ip") } }]);
    expect(planCommand({ kind: "toggleSource", source: "doh" }, snap()).effects).toEqual([
      { type: "setFilters", patch: { sources: ["crtsh"] } },
    ]);
    expect(planCommand({ kind: "setMinConfidence", value: 0.8 }, snap()).effects).toEqual([
      { type: "setFilters", patch: { minConfidence: 0.8 } },
    ]);
  });
  it("clearing filters closes the palette", () => {
    const plan = planCommand({ kind: "clearFilters" }, snap({ filters: { ...CLEARED_FILTERS, hideShared: true } }));
    expect(plan.close).toBe(true);
    expect(plan.effects).toEqual([{ type: "setFilters", patch: CLEARED_FILTERS }]);
  });
  it("camera actions", () => {
    expect(planCommand({ kind: "fit" }, snap())).toEqual({ effects: [{ type: "fit" }], close: true });
    expect(planCommand({ kind: "toggleFollow" }, snap({ followCamera: true })).effects).toEqual([{ type: "setFollowCamera", value: false }]);
    expect(planCommand({ kind: "toggleFollow" }, snap({ followCamera: false })).effects).toEqual([{ type: "setFollowCamera", value: true }]);
  });
  it("selection actions act on the selected node and do nothing without one", () => {
    expect(planCommand({ kind: "expandSelected" }, snap({ selectedId: "a" })).effects).toEqual([{ type: "expand", id: "a" }]);
    expect(planCommand({ kind: "togglePinSelected" }, snap({ selectedId: "a" })).effects).toEqual([{ type: "togglePin", id: "a" }]);
    expect(planCommand({ kind: "toggleHideSelected" }, snap({ selectedId: "a" })).effects).toEqual([{ type: "toggleHide", id: "a" }]);
    for (const kind of ["expandSelected", "togglePinSelected", "toggleHideSelected"] as const) {
      expect(planCommand({ kind }, snap()).effects).toEqual([]);
    }
  });
  it("starting path finding stays open and resets the query; clearing removes the highlight and notice", () => {
    expect(planCommand({ kind: "startPath" }, snap())).toEqual({
      effects: [], close: false, nextStep: { step: "pickFrom" }, resetQuery: true,
    });
    expect(planCommand({ kind: "clearPath" }, snap())).toEqual({
      effects: [{ type: "setPathHighlight", path: null }], close: true, notice: null,
    });
  });
});

describe("planNodePick", () => {
  it("jumping to a node selects, focuses the camera and asks for drawer focus", () => {
    expect(planNodePick({ step: "idle" }, "b", snap())).toEqual({
      effects: [{ type: "select", id: "b" }, { type: "focusNode", id: "b" }, { type: "focusDrawer" }],
      close: true,
    });
  });
  it("path picker: first pick remembers the start and keeps the palette open", () => {
    expect(planNodePick({ step: "pickFrom" }, "a", snap())).toEqual({
      effects: [], close: false, nextStep: { step: "pickTo", from: "a" }, resetQuery: true,
    });
  });
  it("path picker: second pick highlights the shortest path and reports hops", () => {
    const plan = planNodePick({ step: "pickTo", from: "a" }, "c", snap());
    expect(plan.effects).toEqual([{ type: "setPathHighlight", path: ["a", "b", "c"] }]);
    expect(plan.close).toBe(true);
    expect(plan.nextStep).toEqual({ step: "idle" });
    expect(plan.notice).toEqual({ kind: "path", tone: "info", text: "2 hops between A and C", clearable: true });
  });
  it("reports 'No path' and clears any previous highlight", () => {
    const plan = planNodePick({ step: "pickTo", from: "a" }, "x", snap());
    expect(plan.effects).toEqual([{ type: "setPathHighlight", path: null }]);
    expect(plan.notice).toEqual({ kind: "path", tone: "info", text: "No path", clearable: false });
  });
  it("does not route through hidden nodes", () => {
    const plan = planNodePick({ step: "pickTo", from: "a" }, "c", snap({ hiddenIds: ["b"] }));
    expect(plan.effects).toEqual([{ type: "setPathHighlight", path: null }]);
    expect(plan.notice?.text).toBe("No path among visible nodes");
  });
  it("picking the same node twice is reported, not highlighted", () => {
    const plan = planNodePick({ step: "pickTo", from: "a" }, "a", snap());
    expect(plan.notice?.text).toBe("Start and end are the same node");
    expect(plan.effects).toEqual([{ type: "setPathHighlight", path: null }]);
  });
});

describe("applyEffects", () => {
  function actions(over: Partial<FlowActions> = {}) {
    const a = {
      setFilters: vi.fn(), requestFit: vi.fn(), setFollowCamera: vi.fn(), expandNode: vi.fn(() => Promise.resolve()),
      togglePin: vi.fn(), toggleHide: vi.fn(), setPathHighlight: vi.fn(), select: vi.fn(), requestFocus: vi.fn(),
      focusDrawer: vi.fn(), ...over,
    };
    return { a, flow: a as unknown as FlowActions };
  }

  it("performs every effect against the matching action, in order", () => {
    const { a, flow } = actions();
    const effects: Effect[] = [
      { type: "setFilters", patch: { hideShared: true } }, { type: "fit" }, { type: "setFollowCamera", value: false },
      { type: "expand", id: "a" }, { type: "togglePin", id: "a" }, { type: "toggleHide", id: "a" },
      { type: "setPathHighlight", path: ["a", "b"] }, { type: "select", id: "b" }, { type: "focusNode", id: "b" },
      { type: "focusDrawer" },
    ];
    applyEffects(effects, flow, vi.fn());
    expect(a.setFilters).toHaveBeenCalledWith({ hideShared: true });
    expect(a.requestFit).toHaveBeenCalledTimes(1);
    expect(a.setFollowCamera).toHaveBeenCalledWith(false);
    expect(a.expandNode).toHaveBeenCalledWith("a");
    expect(a.togglePin).toHaveBeenCalledWith("a");
    expect(a.toggleHide).toHaveBeenCalledWith("a");
    expect(a.setPathHighlight).toHaveBeenCalledWith(["a", "b"]);
    expect(a.select).toHaveBeenCalledWith("b");
    expect(a.requestFocus).toHaveBeenCalledWith("b");
    expect(a.focusDrawer).toHaveBeenCalledTimes(1);
  });

  it("surfaces expand failures instead of swallowing them", async () => {
    const onError = vi.fn();
    applyEffects([{ type: "expand", id: "a" }], actions({ expandNode: () => Promise.reject(new Error("boom")) }).flow, onError);
    await Promise.resolve();
    await Promise.resolve();
    expect(onError).toHaveBeenCalledTimes(1);
    const sync = vi.fn();
    applyEffects([{ type: "expand", id: "a" }], actions({ expandNode: () => { throw new Error("sync"); } }).flow, sync);
    expect(sync).toHaveBeenCalledTimes(1);
  });
});

describe("attachPaletteShortcut", () => {
  function fakeTarget() {
    const listeners = new Set<(e: never) => void>();
    const target = {
      addEventListener: (_t: "keydown", l: (e: never) => void) => { listeners.add(l); },
      removeEventListener: (_t: "keydown", l: (e: never) => void) => { listeners.delete(l); },
    };
    const fire = (e: object) => listeners.forEach((l) => l(e as never));
    return { target, fire, count: () => listeners.size };
  }
  const press = (over: object = {}) => ({
    key: "k", ctrlKey: true, metaKey: false, altKey: false, shiftKey: false, preventDefault: vi.fn(), ...over,
  });

  it("toggles on Ctrl/Cmd+K and prevents the browser default, even while typing in an input", () => {
    const { target, fire } = fakeTarget();
    const toggle = vi.fn();
    attachPaletteShortcut(target, toggle);
    const ctrl = press();
    fire(ctrl);
    const cmd = press({ ctrlKey: false, metaKey: true, key: "K" });
    fire(cmd);
    expect(toggle).toHaveBeenCalledTimes(2);
    expect(ctrl.preventDefault).toHaveBeenCalled();
    expect(cmd.preventDefault).toHaveBeenCalled();
  });
  it("ignores every other key, including key-less events", () => {
    const { target, fire } = fakeTarget();
    const toggle = vi.fn();
    attachPaletteShortcut(target, toggle);
    fire(press({ key: "j" }));
    fire(press({ ctrlKey: false }));
    fire(press({ key: undefined }));
    fire(press({ repeat: true }));
    expect(toggle).not.toHaveBeenCalled();
  });
  it("detaches cleanly", () => {
    const { target, count } = fakeTarget();
    const off = attachPaletteShortcut(target, vi.fn());
    expect(count()).toBe(1);
    off();
    expect(count()).toBe(0);
  });
});
