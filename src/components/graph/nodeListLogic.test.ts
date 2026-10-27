// @part W08 Graph view | author: writer-08
import { describe, expect, it } from "vitest";
import type { GraphNode, NodeType } from "@/server/core/types";
import { describeNodeList, listNodes } from "./nodeListLogic";

const TS = "2026-01-01T00:00:00.000Z";
const node = (id: string, type: NodeType, label: string, value = label): GraphNode => ({
  id,
  key: `${type}:${id}`,
  type,
  value,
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

const nodes = Object.fromEntries(
  [
    node("3", "subdomain", "www.acme.example"),
    node("1", "domain", "acme.example"),
    node("4", "ip", "203.0.113.7"),
    node("2", "subdomain", "api.acme.example"),
  ].map((n) => [n.id, n]),
);

describe("listNodes", () => {
  it("sorts by type and then label", () => {
    const { rows, matched, total } = listNodes(nodes, "", 10);
    expect(rows.map((n) => n.label)).toEqual([
      "acme.example",
      "203.0.113.7",
      "api.acme.example",
      "www.acme.example",
    ]);
    expect(matched).toBe(4);
    expect(total).toBe(4);
  });

  it("filters case-insensitively over label, value and type", () => {
    expect(listNodes(nodes, "  API ", 10).rows.map((n) => n.id)).toEqual(["2"]);
    expect(listNodes(nodes, "subdomain", 10).matched).toBe(2);
    expect(listNodes({ x: node("x", "url", "Landing", "https://x.example/Path") }, "path", 10).matched).toBe(
      1,
    );
    expect(listNodes(nodes, "nothing like it", 10)).toEqual({ rows: [], matched: 0, total: 4 });
  });

  it("caps the rows but reports how many matched", () => {
    const r = listNodes(nodes, "acme", 2);
    expect(r.rows).toHaveLength(2);
    expect(r.matched).toBe(3);
    expect(r.total).toBe(4);
  });
});

describe("describeNodeList", () => {
  const rows = (n: number) => Array.from({ length: n }, (_, i) => node(`n${i}`, "domain", `h${i}.example`));
  it("describes the empty, partial and capped cases", () => {
    expect(describeNodeList({ rows: [], matched: 0, total: 5 })).toBe("No nodes match this search.");
    expect(describeNodeList({ rows: rows(3), matched: 3, total: 3 })).toBe("Showing 3 nodes.");
    expect(describeNodeList({ rows: rows(3), matched: 3, total: 9 })).toBe("Showing 3 matching of 9 nodes.");
    expect(describeNodeList({ rows: rows(2), matched: 5, total: 5 })).toContain("Showing the first 2 of 5.");
    expect(describeNodeList({ rows: rows(2), matched: 5, total: 8 })).toContain("of 5 matching (8 in total)");
  });
});
