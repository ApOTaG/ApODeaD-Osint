// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import type { GraphDiff } from "@/shared/graph/diff";
import { buildNodeLabels, diffToMarkdown, selectComparableRuns } from "./diffReport";
import { makeEdge, makeNode, makeRecord, makeSnapshot } from "./__fixtures__/snapshot";

const added = makeNode({ id: "n1", type: "subdomain", value: "new.acme-demo.example" });
const gone = makeNode({ id: "n2", type: "ip", value: "203.0.113.99" });
const before = makeNode({ id: "n3", type: "ip", value: "203.0.113.5", confidence: 0.4 });
const after = { ...before, confidence: 0.9 };

const diff: GraphDiff = {
  addedNodes: [added],
  removedNodes: [gone],
  changedNodes: [{ before, after, fields: ["confidence"] }],
  addedEdges: [makeEdge({ id: "e1", type: "resolves_to", source: "n1", target: "n3" })],
  removedEdges: [],
  summary: { addedNodes: 1, removedNodes: 1, changedNodes: 1, addedEdges: 1, removedEdges: 0 },
};

describe("diffToMarkdown", () => {
  it("summarises counts and lists grouped items with resolved edge labels", () => {
    const md = diffToMarkdown(diff, {
      baseLabel: "run A",
      targetLabel: "run B",
      now: new Date("2026-01-01T00:00:00.000Z"),
      nodeLabels: buildNodeLabels({ nodes: [added, before], edges: [], evidence: [] }),
    });
    expect(md).toContain("| Added | 1 | 1 |");
    expect(md).toContain("### subdomain (1)");
    expect(md).toContain("new.acme-demo.example");
    expect(md).toContain("confidence: 0.4 → 0.9");
    expect(md).toContain("new.acme-demo.example → 203.0.113.5");
  });
  it("says so when nothing changed", () => {
    const empty: GraphDiff = {
      addedNodes: [], removedNodes: [], changedNodes: [], addedEdges: [], removedEdges: [],
      summary: { addedNodes: 0, removedNodes: 0, changedNodes: 0, addedEdges: 0, removedEdges: 0 },
    };
    expect(diffToMarkdown(empty, { baseLabel: "a", targetLabel: "b" })).toContain("No changes between these runs.");
  });
  it("escapes hostile labels", () => {
    const evil: GraphDiff = { ...diff, addedNodes: [makeNode({ id: "x", type: "url", value: "v", label: "<script>1</script>" })] };
    expect(diffToMarkdown(evil, { baseLabel: "<b>", targetLabel: "t" })).not.toMatch(/<(script|b)>/);
  });
});

describe("selectComparableRuns", () => {
  const cur = makeRecord({ id: "c", seed: "Acme-Demo.example" });
  const runs = [
    cur,
    makeRecord({ id: "old", seed: "acme-demo.example ", createdAt: "2025-12-01T00:00:00.000Z" }),
    makeRecord({ id: "older", seed: "acme-demo.example", createdAt: "2025-11-01T00:00:00.000Z" }),
    makeRecord({ id: "other", seed: "other.example" }),
    makeRecord({ id: "org", seed: "acme-demo.example", seedType: "organization" }),
  ];
  it("keeps same-seed runs, excludes the current one and sorts newest first", () => {
    expect(selectComparableRuns(cur, runs).map((r) => r.id)).toEqual(["old", "older"]);
  });
});

describe("buildNodeLabels", () => {
  it("maps ids to labels", () => {
    expect(buildNodeLabels(makeSnapshot()).get("d1")).toBe("acme-demo.example");
  });
});
