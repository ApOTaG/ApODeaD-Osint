// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { GraphSnapshotSchema } from "@/server/core/types";
import { edgesToCsv, nodesToCsv } from "./csv";
import { toGraphML } from "./graphml";
import { toJson } from "./json";
import { buildReport } from "./report";
import { makeEdge, makeNode, makeRecord } from "./__fixtures__/snapshot";

const N = 5000;
const big = GraphSnapshotSchema.parse({
  nodes: Array.from({ length: N }, (_, i) =>
    makeNode({ id: `n${i}`, type: i % 7 === 0 ? "ip" : "subdomain", value: i % 7 === 0 ? `10.${i >> 8}.${i & 255}.1` : `h${i}.example.test` }),
  ),
  edges: Array.from({ length: N * 2 }, (_, i) => makeEdge({ id: `e${i}`, type: "resolves_to", source: `n${i % N}`, target: `n${(i * 7 + 1) % N}` })),
  evidence: [],
});

describe("5k-node snapshots", () => {
  it("every export completes quickly and stays bounded in size", () => {
    const record = makeRecord({ nodeCount: N, edgeCount: N * 2 });
    const t0 = performance.now();
    const outputs = [
      toJson(record, big),
      nodesToCsv(big),
      edgesToCsv(big),
      toGraphML(big),
      buildReport(record, big, new Date("2026-01-01T00:00:00.000Z")).html,
    ];
    expect(performance.now() - t0).toBeLessThan(5000);
    for (const out of outputs) expect(out.length).toBeLessThan(20_000_000);
    expect(nodesToCsv(big).split("\r\n")).toHaveLength(N + 2);
    expect(toGraphML(big).match(/<node /g)).toHaveLength(N);
  });

  it("JSON is compact by default and indented only on request", () => {
    const record = makeRecord();
    const compact = toJson(record, big);
    const pretty = toJson(record, big, new Date(), { pretty: true });
    expect(compact.trimEnd()).not.toContain("\n");
    expect(pretty.split("\n").length).toBeGreaterThan(100);
    expect(pretty.length).toBeGreaterThan(compact.length * 1.2);
    expect(JSON.parse(compact)).toMatchObject({ snapshot: { nodes: expect.any(Array) } });
  });
});
