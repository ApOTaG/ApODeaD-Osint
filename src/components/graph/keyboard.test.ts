// @part W08 Graph view | author: writer-08
import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode, NodeType } from "@/server/core/types";
import { createGraph, loadSnapshotIntoGraph } from "./builder";
import { cycleNeighbor, keyToAction, orderedNeighbors, pickDirectional, topNodes } from "./keyboard";
import { soloTypeFilter, toggleTypeFilter } from "./legendLogic";
import { FALLBACK_PALETTE } from "./palette";
import { buildGraphSvg, escapeXml, shapeSvg } from "./snapshot";

const TS = "2026-01-01T00:00:00.000Z";
const node = (id: string, type: NodeType = "domain", label = id): GraphNode => ({
  id,
  key: `${type}:${id}`,
  type,
  value: id,
  label,
  firstSeen: TS,
  lastSeen: TS,
  sources: [],
  confidence: 1,
  attrs: {},
  tags: [],
  depth: 0,
  evidenceCount: 0,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id,
  key: id,
  type: "resolves_to",
  source,
  target,
  firstSeen: TS,
  lastSeen: TS,
  sources: [],
  confidence: 1,
  attrs: {},
});
const none = { ctrl: false, meta: false, alt: false };

describe("keyToAction", () => {
  it("maps navigation, activation and zoom keys", () => {
    expect(keyToAction("ArrowRight", none)).toEqual({ type: "move", dx: 1, dy: 0 });
    expect(keyToAction("ArrowUp", none)).toEqual({ type: "move", dx: 0, dy: -1 });
    expect(keyToAction("ArrowDown", none)).toEqual({ type: "move", dx: 0, dy: 1 });
    expect(keyToAction("ArrowLeft", none)).toEqual({ type: "move", dx: -1, dy: 0 });
    expect(keyToAction("Enter", none)).toEqual({ type: "activate" });
    expect(keyToAction("Escape", none)).toEqual({ type: "clear" });
    expect(keyToAction("+", none)).toEqual({ type: "zoom", direction: 1 });
    expect(keyToAction("-", none)).toEqual({ type: "zoom", direction: -1 });
    expect(keyToAction("0", none)).toEqual({ type: "fit" });
    expect(keyToAction("a", none)).toBeNull();
  });
  it("leaves shortcuts with modifiers to the browser and the palette", () => {
    expect(keyToAction("0", { ...none, ctrl: true })).toBeNull();
    expect(keyToAction("-", { ...none, meta: true })).toBeNull();
    expect(keyToAction("ArrowLeft", { ...none, alt: true })).toBeNull();
  });
});

describe("cycleNeighbor / orderedNeighbors", () => {
  it("wraps around in both directions and starts at the ends", () => {
    const items = ["a", "b", "c"];
    expect(cycleNeighbor(items, null, 1)).toBe("a");
    expect(cycleNeighbor(items, null, -1)).toBe("c");
    expect(cycleNeighbor(items, "c", 1)).toBe("a");
    expect(cycleNeighbor(items, "a", -1)).toBe("c");
    expect(cycleNeighbor(items, "zzz", 1)).toBe("a");
    expect(cycleNeighbor([], "a", 1)).toBeNull();
  });

  it("orders neighbours hubs-first and skips hidden ones", () => {
    const graph = createGraph();
    loadSnapshotIntoGraph(
      graph,
      [node("sel"), node("leaf"), node("hub"), node("x"), node("y"), node("gone")],
      [
        edge("1", "sel", "leaf"),
        edge("2", "sel", "hub"),
        edge("3", "hub", "x"),
        edge("4", "hub", "y"),
        edge("5", "sel", "gone"),
      ],
      FALLBACK_PALETTE,
    );
    graph.setNodeAttribute("gone", "hidden", true);
    expect(orderedNeighbors(graph, "sel")).toEqual(["hub", "leaf"]);
    expect(orderedNeighbors(graph, "missing")).toEqual([]);
    expect(topNodes(graph, 2)).toEqual(["hub", "sel"]);
  });
});

describe("pickDirectional", () => {
  const origin = { x: 100, y: 100 };
  const around = [
    { id: "right-near", x: 140, y: 105 },
    { id: "right-far", x: 400, y: 100 },
    { id: "left", x: 40, y: 100 },
    { id: "up", x: 100, y: 30 },
    { id: "down-right", x: 160, y: 170 },
  ];
  it("picks the nearest well-aligned candidate in the pressed direction", () => {
    expect(pickDirectional(origin, around, 1, 0)).toBe("right-near");
    expect(pickDirectional(origin, around, -1, 0)).toBe("left");
    expect(pickDirectional(origin, around, 0, -1)).toBe("up");
    expect(pickDirectional(origin, around, 0, 1)).toBe("down-right");
  });
  it("returns null when nothing lies within the cone, and ignores the origin itself", () => {
    expect(
      pickDirectional(
        origin,
        [
          { id: "self", x: 100, y: 100 },
          { id: "up", x: 100, y: 10 },
        ],
        0,
        1,
      ),
    ).toBeNull();
    expect(pickDirectional(origin, [], 1, 0)).toBeNull();
  });
});

describe("legend logic", () => {
  const present: NodeType[] = ["domain", "ip", "asn"];
  it("toggles types and normalises back to null", () => {
    expect(toggleTypeFilter(null, "ip", present)).toEqual(["domain", "asn"]);
    expect(toggleTypeFilter(["domain", "asn"], "ip", present)).toBeNull();
    expect(toggleTypeFilter(["domain", "asn"], "asn", present)).toEqual(["domain"]);
  });
  it("solos a type and restores on second solo", () => {
    expect(soloTypeFilter(null, "ip")).toEqual(["ip"]);
    expect(soloTypeFilter(["ip"], "ip")).toBeNull();
  });
});

describe("SVG export", () => {
  it("escapes XML metacharacters and control characters", () => {
    expect(escapeXml(`<a href="x">&'</a>\u0001`)).toBe("&lt;a href=&quot;x&quot;&gt;&amp;&apos;&lt;/a&gt;");
  });

  it("renders visible nodes and edges only, with escaped labels", () => {
    const graph = createGraph();
    loadSnapshotIntoGraph(
      graph,
      [node("a", "domain", `evil"><script>`), node("b", "ip"), node("c", "ip")],
      [edge("e1", "a", "b"), edge("e2", "b", "c")],
      FALLBACK_PALETTE,
    );
    graph.setNodeAttribute("c", "hidden", true);
    graph.setEdgeAttribute("e2", "hidden", true);
    const svg = buildGraphSvg(graph, FALLBACK_PALETTE);
    expect(svg.startsWith("<svg ")).toBe(true);
    expect(svg.endsWith("</svg>")).toBe(true);
    expect((svg.match(/<circle /g) ?? []).length + (svg.match(/<rect x=/g) ?? []).length).toBe(2); // domain circle + ip square
    expect(svg.match(/<line /g)).toHaveLength(1);
    expect(svg).not.toContain("<script>");
    expect(svg).toContain("evil&quot;&gt;&lt;script&gt;");
    expect(svg).not.toContain("http://www.w3.org/1999/xlink");
  });

  it("draws one mark per type shape, plus hull outlines, a title and a description", () => {
    const graph = createGraph();
    loadSnapshotIntoGraph(
      graph,
      [node("a", "domain"), node("b", "ip"), node("c", "certificate"), node("d", "nameserver")],
      [edge("e1", "a", "b")],
      FALLBACK_PALETTE,
    );
    const hulls = [
      {
        id: "asn",
        polygon: [
          { x: 0, y: 0 },
          { x: 50, y: 0 },
          { x: 25, y: 40 },
        ],
      },
    ];
    const svg = buildGraphSvg(graph, FALLBACK_PALETTE, hulls);
    expect(svg).toContain("<title");
    expect(svg).toContain("<desc");
    expect(svg).toContain("<circle");
    expect(svg).toContain("<rect x=");
    expect(svg.match(/<polygon /g)).toHaveLength(2); // triangle + diamond
    expect(svg).toContain('<path d="M');
    expect(buildGraphSvg(graph, FALLBACK_PALETTE)).not.toContain("<path d=");
  });

  it("shapeSvg falls back to a circle and escapes the colour", () => {
    expect(shapeSvg("circle", 1, 2, 3, `"><x`)).toBe('<circle cx="1" cy="2" r="3" fill="&quot;&gt;&lt;x"/>');
  });

  it("handles an empty visible set", () => {
    const svg = buildGraphSvg(createGraph(), FALLBACK_PALETTE);
    expect(svg).toContain("viewBox");
    expect(svg).not.toContain("NaN");
  });
});
