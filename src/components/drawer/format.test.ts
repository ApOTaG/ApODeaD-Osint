// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphNode } from "@/server/core/types";
import {
  absoluteTime, attrRows, buildLinks, confidenceLevel, confidencePercent, formatAttrValue, incidentEdges,
  neighborNodes, relativeTime, safeHttpUrl, truncate,
} from "./format";

const node = (id: string, label = id): GraphNode => ({
  id, key: `domain:${id}`, type: "domain", value: id, label,
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {}, tags: [], depth: 0, evidenceCount: 0,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id, key: id, type: "resolves_to", source, target,
  firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [], confidence: 0.5, attrs: {},
});

describe("truncate / formatAttrValue", () => {
  it("truncates with an ellipsis", () => {
    expect(truncate("abcdef", 4)).toBe("abc…");
    expect(truncate("abc", 4)).toBe("abc");
    expect(truncate("abc", 0)).toBe("");
  });
  it("formats primitives and objects as text", () => {
    expect(formatAttrValue(null)).toBe("null");
    expect(formatAttrValue(undefined)).toBe("");
    expect(formatAttrValue(42)).toBe("42");
    expect(formatAttrValue(true)).toBe("true");
    expect(formatAttrValue({ a: 1 })).toBe('{"a":1}');
  });
  it("keeps markup inert (returned as plain text) and survives cycles", () => {
    expect(formatAttrValue("<img src=x onerror=alert(1)>")).toBe("<img src=x onerror=alert(1)>");
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(formatAttrValue(cyclic)).toBe("[unserializable]");
  });
  it("truncates long values", () => {
    expect(formatAttrValue("x".repeat(500), 10)).toHaveLength(10);
  });
});

describe("attrRows", () => {
  it("sorts keys, truncates and reports hidden rows", () => {
    const attrs = { b: "2", a: "x".repeat(300), c: 3 };
    const { rows, hidden } = attrRows(attrs, 20, 2);
    expect(rows.map((r) => r.key)).toEqual(["a", "b"]);
    expect(rows[0]?.value).toHaveLength(20);
    expect(rows[1]?.value).toBe("2");
    expect(hidden).toBe(1);
  });
});

describe("confidence", () => {
  it("rounds and clamps", () => {
    expect(confidencePercent(0.876)).toBe(88);
    expect(confidencePercent(2)).toBe(100);
    expect(confidencePercent(-1)).toBe(0);
    expect(confidencePercent(Number.NaN)).toBe(0);
  });
  it("buckets levels", () => {
    expect(confidenceLevel(0.9)).toBe("high");
    expect(confidenceLevel(0.8)).toBe("high");
    expect(confidenceLevel(0.5)).toBe("medium");
    expect(confidenceLevel(0.49)).toBe("low");
  });
});

describe("time", () => {
  const now = Date.parse("2026-10-26T12:00:00.000Z");
  it("formats relative time", () => {
    expect(relativeTime("2026-10-26T11:57:00.000Z", now)).toBe("3 minutes ago");
    expect(relativeTime("2026-10-26T11:59:59.000Z", now)).toBe("just now");
    expect(relativeTime("2026-10-24T12:00:00.000Z", now)).toBe("2 days ago");
    expect(relativeTime("not a date", now)).toBe("unknown");
  });
  it("formats absolute time in UTC", () => {
    expect(absoluteTime("2026-10-26T12:03:11.456Z")).toBe("2026-10-26 12:03:11 UTC");
    expect(absoluteTime("garbage")).toBe("garbage");
  });
});

describe("safeHttpUrl", () => {
  it("accepts only http(s)", () => {
    expect(safeHttpUrl("https://crt.sh/?q=a")).toBe("https://crt.sh/?q=a");
    expect(safeHttpUrl("javascript:alert(1)")).toBeNull();
    expect(safeHttpUrl("data:text/html,x")).toBeNull();
    expect(safeHttpUrl("nope")).toBeNull();
  });
});

describe("neighbors", () => {
  const nodes = { a: node("a", "alpha"), b: node("b", "beta"), c: node("c", "charlie") };
  const edges = { e1: edge("e1", "a", "b"), e2: edge("e2", "c", "a"), e3: edge("e3", "b", "c"), e4: edge("e4", "a", "ghost") };

  it("finds incident edges and distinct neighbor nodes", () => {
    const incident = incidentEdges(edges, "a");
    expect(incident.map((e) => e.id).sort()).toEqual(["e1", "e2", "e4"]);
    const neighbors = neighborNodes(incident, nodes, "a");
    expect(neighbors.map((n) => n.id).sort()).toEqual(["b", "c"]);
  });
  it("keeps the incident array identity for an unchanged edge record and rebuilds for a new one", () => {
    const first = incidentEdges(edges, "a");
    expect(incidentEdges(edges, "a")).toBe(first);
    const next = { ...edges, e5: edge("e5", "b", "a") };
    expect(incidentEdges(next, "a")).toHaveLength(4);
    expect(incidentEdges(edges, "a")).toHaveLength(3);
    expect(incidentEdges(edges, "nobody")).toEqual([]);
  });
  it("counts a self-loop once", () => {
    expect(incidentEdges({ s: edge("s", "a", "a") }, "a")).toHaveLength(1);
  });
  it("builds sorted links with direction and drops unknown endpoints", () => {
    const incident = incidentEdges(edges, "a");
    const links = buildLinks("a", incident, neighborNodes(incident, nodes, "a"));
    expect(links.map((l) => [l.node.id, l.direction])).toEqual([["b", "out"], ["c", "in"]]);
  });
});
