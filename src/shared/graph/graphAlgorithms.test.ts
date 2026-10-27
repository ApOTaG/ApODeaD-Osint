// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { describe, expect, it } from "vitest";
import type { EdgeType, GraphEdge, GraphNode, GraphSnapshot, NodeType } from "@/server/core/types";
import { diffSnapshots } from "./diff";
import { shortestPath } from "./pathfind";
import { degreeMap, groupByAsn, stableStringify } from "./snapshotUtils";

const TS = "2026-01-01T00:00:00.000Z";
const n = (type: NodeType, value: string, extra: Partial<GraphNode> = {}): GraphNode => ({
  id: `${type}-${value}`,
  key: `${type}:${value}`,
  type,
  value,
  label: value,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.7,
  attrs: {},
  tags: [],
  depth: 1,
  evidenceCount: 0,
  ...extra,
});
const e = (type: EdgeType, a: GraphNode, b: GraphNode, extra: Partial<GraphEdge> = {}): GraphEdge => ({
  id: `${type}-${a.value}-${b.value}`,
  key: `${type}|${a.key}|${b.key}`,
  type,
  source: a.id,
  target: b.id,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.7,
  attrs: {},
  ...extra,
});
const snap = (nodes: GraphNode[], edges: GraphEdge[] = []): GraphSnapshot => ({ nodes, edges, evidence: [] });

describe("shortestPath", () => {
  const ids = ["a", "b", "c", "d", "x"].map((id) => ({ id }));
  const edges = [
    { source: "a", target: "b" },
    { source: "c", target: "b" },
    { source: "c", target: "d" },
    { source: "a", target: "d" },
  ];
  it("finds the shortest path ignoring edge direction", () => {
    expect(shortestPath(ids, edges, "a", "d")).toEqual(["a", "d"]);
    expect(shortestPath(ids, edges, "b", "d")).toHaveLength(3);
    expect(shortestPath(ids, edges, "d", "b")).toHaveLength(3);
  });
  it("handles identity, unknown ids and disconnected nodes", () => {
    expect(shortestPath(ids, edges, "a", "a")).toEqual(["a"]);
    expect(shortestPath(ids, edges, "a", "x")).toBeNull();
    expect(shortestPath(ids, edges, "a", "nope")).toBeNull();
    expect(shortestPath(ids, edges, "nope", "a")).toBeNull();
  });
  it("ignores dangling edges and self loops", () => {
    expect(shortestPath(ids, [{ source: "a", target: "ghost" }, { source: "ghost", target: "x" }, { source: "a", target: "a" }], "a", "x")).toBeNull();
  });
  it("is fast on a long chain", () => {
    const many = Array.from({ length: 20000 }, (_, i) => ({ id: String(i) }));
    const chain = many.slice(1).map((_, i) => ({ source: String(i), target: String(i + 1) }));
    const path = shortestPath(many, chain, "0", "19999");
    expect(path).toHaveLength(20000);
  });
});

describe("diffSnapshots", () => {
  const a = n("domain", "a.example");
  const b = n("subdomain", "www.a.example");
  const c = n("ip", "192.0.2.1");
  const before = snap([a, b], [e("subdomain_of", b, a)]);

  it("reports added and removed nodes/edges by key", () => {
    const after = snap([a, c], [e("resolves_to", a, c)]);
    const d = diffSnapshots(before, after);
    expect(d.addedNodes.map((x) => x.key)).toEqual([c.key]);
    expect(d.removedNodes.map((x) => x.key)).toEqual([b.key]);
    expect(d.addedEdges).toHaveLength(1);
    expect(d.removedEdges).toHaveLength(1);
    expect(d.summary).toEqual({ addedNodes: 1, removedNodes: 1, changedNodes: 0, addedEdges: 1, removedEdges: 1 });
  });

  it("matches by key even when ids differ", () => {
    const after = snap([{ ...a, id: "other" }, { ...b, id: "other2" }], [e("subdomain_of", b, a, { id: "zzz" })]);
    expect(diffSnapshots(before, after).summary).toEqual({ addedNodes: 0, removedNodes: 0, changedNodes: 0, addedEdges: 0, removedEdges: 0 });
  });

  it("ignores lastSeen, firstSeen and evidenceCount-only changes", () => {
    const after = snap([{ ...a, lastSeen: "2027-01-01T00:00:00.000Z", firstSeen: "2025-01-01T00:00:00.000Z", evidenceCount: 9 }, b], [e("subdomain_of", b, a)]);
    expect(diffSnapshots(before, after).changedNodes).toEqual([]);
  });

  it("ignores ordering of sources and tags and of attr keys", () => {
    const x = n("ip", "192.0.2.9", { sources: ["a", "b"], tags: ["t1", "t2"], attrs: { p: 1, q: { r: 1, s: 2 } } });
    const y = n("ip", "192.0.2.9", { sources: ["b", "a"], tags: ["t2", "t1"], attrs: { q: { s: 2, r: 1 }, p: 1 } });
    expect(diffSnapshots(snap([x]), snap([y])).changedNodes).toEqual([]);
  });

  it("lists the changed fields", () => {
    const after = snap([a, { ...b, confidence: 0.9, sources: ["doh", "otx"], attrs: { k: 1 }, tags: ["wildcard"], depth: 2, label: "web" }]);
    const d = diffSnapshots(before, after);
    expect(d.changedNodes).toHaveLength(1);
    expect(d.changedNodes[0]!.fields).toEqual(["label", "sources", "confidence", "attrs", "tags", "depth"]);
    expect(d.changedNodes[0]!.before).toBe(b);
  });

  it("sorts results by key", () => {
    const after = snap([a, b, n("ip", "192.0.2.3"), n("ip", "192.0.2.2")]);
    expect(diffSnapshots(before, after).addedNodes.map((x) => x.value)).toEqual(["192.0.2.2", "192.0.2.3"]);
  });
});

describe("snapshotUtils", () => {
  it("stableStringify sorts keys deeply", () => {
    expect(stableStringify({ b: 1, a: { d: [{ y: 1, x: 2 }], c: null } })).toBe('{"a":{"c":null,"d":[{"x":2,"y":1}]},"b":1}');
  });

  const asn1 = n("asn", "AS64496");
  const asn2 = n("asn", "AS13335");
  const emptyAsn = n("asn", "AS64511");
  const nb1 = n("netblock", "203.0.113.0/26");
  const nb2 = n("netblock", "192.0.2.0/25");
  const ip1 = n("ip", "203.0.113.10");
  const ip2 = n("ip", "192.0.2.10");
  const ip3 = n("ip", "192.0.2.11");
  const orphanIp = n("ip", "198.51.100.1", { attrs: { asn: "AS64496" } });
  const lonelyIp = n("ip", "198.51.100.2");
  const web = n("subdomain", "web.x.example");
  const split = n("subdomain", "split.x.example");
  const nodes = [asn1, asn2, emptyAsn, nb1, nb2, ip1, ip2, ip3, orphanIp, lonelyIp, web, split];
  const edges = [
    e("announced_by", nb1, asn1),
    e("announced_by", nb2, asn2),
    e("within_netblock", ip1, nb1),
    e("within_netblock", ip2, nb2),
    e("within_netblock", ip3, nb2),
    e("resolves_to", web, ip2),
    e("resolves_to", split, ip1),
    e("resolves_to", split, ip2),
  ];
  const s = snap(nodes, edges);

  it("degreeMap counts incident edges and includes isolated nodes", () => {
    const d = degreeMap(s);
    expect(d[nb2.id]).toBe(3);
    expect(d[ip2.id]).toBe(3);
    expect(d[lonelyIp.id]).toBe(0);
    expect(Object.keys(d)).toHaveLength(nodes.length);
  });

  it("groupByAsn clusters netblocks, ips and single-ASN hosts under the ASN node id", () => {
    const g = groupByAsn(s);
    expect(g[asn1.id]).toEqual([nb1.id, ip1.id, orphanIp.id]);
    expect(g[asn2.id]).toEqual([nb2.id, ip2.id, ip3.id, web.id]);
    expect(g[emptyAsn.id]).toBeUndefined();
    const members = Object.values(g).flat();
    expect(members).not.toContain(split.id);
    expect(members).not.toContain(lonelyIp.id);
    expect(members).not.toContain(asn1.id);
    expect(new Set(members).size).toBe(members.length);
  });

  it("groupByAsn tolerates hostile ids such as __proto__", () => {
    const evil = n("asn", "AS64496", { id: "__proto__" });
    const blk = n("netblock", "203.0.113.0/26");
    const g = groupByAsn(snap([evil, blk], [e("announced_by", blk, evil)]));
    expect(Object.keys(g)).toEqual(["__proto__"]);
    expect(g["__proto__"]).toEqual([blk.id]);
    expect(Object.getPrototypeOf(g)).toBeNull();
  });
});
