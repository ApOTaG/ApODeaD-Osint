// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import type { GraphDiff } from "@/shared/graph/diff";
import { makeEdge, makeNode } from "@/server/export/__fixtures__/snapshot";
import { GraphDiffSchema, parseGraphDiff } from "./diffSchema";

const n = makeNode({ id: "n1", type: "ip", value: "1.1.1.1" });
const diff: GraphDiff = {
  addedNodes: [n],
  removedNodes: [],
  changedNodes: [{ before: n, after: { ...n, confidence: 0.1 }, fields: ["confidence"] }],
  addedEdges: [makeEdge({ id: "e1", type: "resolves_to", source: "n1", target: "n1" })],
  removedEdges: [],
  summary: { addedNodes: 1, removedNodes: 0, changedNodes: 1, addedEdges: 1, removedEdges: 0 },
};

describe("GraphDiffSchema", () => {
  it("accepts a valid diff and rejects garbage", () => {
    expect(parseGraphDiff(JSON.parse(JSON.stringify(diff)))).toEqual(diff);
    expect(GraphDiffSchema.safeParse({ addedNodes: 1 }).success).toBe(false);
  });
});

