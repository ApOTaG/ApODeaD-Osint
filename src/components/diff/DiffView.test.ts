// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { makeEdge, makeNode } from "@/server/export/__fixtures__/snapshot";
import { describeChange, edgeEnds, groupByType, totalChanges } from "./diffModel";

describe("DiffView helpers", () => {
  it("groups by type alphabetically", () => {
    const g = groupByType([{ type: "ip" }, { type: "asn" }, { type: "ip" }]);
    expect(g.map(([t, items]) => [t, items.length])).toEqual([["asn", 1], ["ip", 2]]);
  });

  it("describes scalar and array changes", () => {
    const a = makeNode({ id: "1", type: "ip", value: "1.1.1.1", confidence: 0.4, sources: ["doh"], tags: [] });
    const b = { ...a, confidence: 0.9, sources: ["doh", "rdap"], tags: ["cdn"] };
    expect(describeChange(a, b, "confidence")).toBe("0.4 \u2192 0.9");
    expect(describeChange(a, b, "sources")).toBe("+rdap");
    expect(describeChange({ ...a, tags: ["x"] }, { ...a, tags: [] }, "tags")).toBe("\u2212x");
  });

  it("resolves edge labels with an id fallback", () => {
    const e = makeEdge({ id: "e", type: "resolves_to", source: "abcdefghij", target: "t1" });
    expect(edgeEnds(e, new Map([["t1", "1.1.1.1"]]))).toEqual({ from: "abcdefgh", to: "1.1.1.1" });
  });

  it("totals changes", () => {
    expect(totalChanges({ addedNodes: 1, removedNodes: 2, changedNodes: 3, addedEdges: 4, removedEdges: 5 })).toBe(15);
  });
});
