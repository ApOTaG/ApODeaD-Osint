// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { describe, expect, it, vi } from "vitest";

// Force 64-bit id collisions: every domain node shares one id, and so do two specific edges.
vi.mock("./ids", async (importOriginal) => {
  const original = await importOriginal<typeof import("./ids")>();
  return {
    ...original,
    stableId: (key: string) => (key.startsWith("domain:") ? "collide-node" : key.startsWith("subdomain_of|") ? "collide-edge" : original.stableId(key)),
  };
});

import { GraphStore } from "./merge";

const meta = { provider: "doh", parent: null, depth: 1 };

describe("id collisions", () => {
  it("never lets a colliding node overwrite an existing one", () => {
    const s = new GraphStore({ now: () => new Date("2026-01-01T00:00:00.000Z") });
    s.ingest({ entities: [{ type: "domain", value: "first.example" }] }, meta);
    const r = s.ingest({ entities: [{ type: "domain", value: "second.example" }, { type: "ip", value: "192.0.2.1" }] }, meta);
    expect(r.addedNodes.map((n) => n.key)).toEqual(["ip:192.0.2.1"]);
    expect(s.getNode("collide-node")!.key).toBe("domain:first.example");
    expect(s.getNodeByKey("domain:second.example")).toBeUndefined();
    expect(s.nodeCount()).toBe(2);
  });

  it("skips edges that touch a colliding node, without stubs", () => {
    const s = new GraphStore();
    s.ingest({ entities: [{ type: "domain", value: "first.example" }] }, meta);
    const r = s.ingest({ edges: [{ type: "resolves_to", from: { type: "domain", value: "second.example" }, to: { type: "ip", value: "192.0.2.1" } }] }, meta);
    expect(r).toEqual({ addedNodes: [], updatedNodes: [], addedEdges: [], updatedEdges: [] });
    expect(s.nodeCount()).toBe(1);
  });

  it("never lets a colliding edge id overwrite an existing edge", () => {
    const s = new GraphStore();
    const sub = (v: string) => ({ type: "subdomain" as const, value: v });
    s.ingest({ edges: [{ type: "subdomain_of", from: sub("a.x.example"), to: sub("x.example") }] }, meta);
    const r = s.ingest({ edges: [{ type: "subdomain_of", from: sub("b.x.example"), to: sub("x.example") }] }, meta);
    expect(r.addedEdges).toEqual([]);
    expect(s.edgeCount()).toBe(1);
    expect(s.edges()[0]!.key).toBe("subdomain_of|subdomain:a.x.example|subdomain:x.example");
  });
});
