// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { describe, expect, it } from "vitest";
import { GraphSnapshotSchema, edgeKey, nodeKey, type ProviderOutput } from "../core/types";
import { stableId } from "./ids";
import { GraphStore, MAX_EVIDENCE_PER_ITEM, STUB_CONFIDENCE } from "./merge";

const T0 = new Date("2026-01-01T00:00:00.000Z");
const T1 = new Date("2026-01-02T00:00:00.000Z");

function makeStore() {
  let current = T0;
  const store = new GraphStore({ now: () => current });
  return { store, setNow: (d: Date) => (current = d) };
}

const dom = { type: "domain", value: "example.com" } as const;
const sub = { type: "subdomain", value: "www.example.com" } as const;
const ip = { type: "ip", value: "192.0.2.1" } as const;
const meta = (provider: string, depth = 1, parent: typeof dom | null = dom) => ({ provider, parent, depth });

describe("GraphStore.ingest", () => {
  it("creates nodes with stable ids, normalized values and clock timestamps", () => {
    const { store } = makeStore();
    const r = store.ingest({ entities: [{ type: "subdomain", value: "WWW.Example.COM.", label: "web", confidence: 0.8 }] }, meta("doh"));
    expect(r.addedNodes).toHaveLength(1);
    const n = r.addedNodes[0]!;
    expect(n.key).toBe(nodeKey(sub));
    expect(n.id).toBe(stableId(nodeKey(sub)));
    expect(n.value).toBe("www.example.com");
    expect(n.label).toBe("web");
    expect(n.firstSeen).toBe(T0.toISOString());
    expect(n.lastSeen).toBe(T0.toISOString());
    expect(n.sources).toEqual(["doh"]);
    expect(n.confidence).toBe(0.8);
    expect(n.depth).toBe(1);
    expect(r.updatedNodes).toEqual([]);
  });

  it("dedupes across providers and combines confidence with noisy-OR", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...sub, confidence: 0.5 }] }, meta("crtsh"));
    const r = store.ingest({ entities: [{ ...sub, confidence: 0.6 }] }, meta("otx"));
    expect(r.addedNodes).toEqual([]);
    expect(r.updatedNodes).toHaveLength(1);
    expect(r.updatedNodes[0]!.confidence).toBe(0.8);
    expect(r.updatedNodes[0]!.sources).toEqual(["crtsh", "otx"]);
    expect(store.nodes()).toHaveLength(1);
  });

  it("never double counts one provider and takes its max confidence", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...sub, confidence: 0.5 }] }, meta("doh"));
    store.ingest({ entities: [{ ...sub, confidence: 0.5 }, { ...sub, confidence: 0.7 }] }, meta("doh"));
    expect(store.getNodeByKey(nodeKey(sub))!.confidence).toBe(0.7);
  });

  it("clamps combined confidence to 0.99", () => {
    const { store } = makeStore();
    for (const p of ["a", "b", "c"]) store.ingest({ entities: [{ ...sub, confidence: 0.95 }] }, meta(p));
    expect(store.getNodeByKey(nodeKey(sub))!.confidence).toBe(0.99);
  });

  it("reports an unchanged re-ingest as no update at all, even when the clock moved", () => {
    const { store, setNow } = makeStore();
    const out: ProviderOutput = {
      entities: [{ ...sub, attrs: { a: 1 }, confidence: 0.7 }, { ...ip, confidence: 0.7 }],
      edges: [{ type: "resolves_to", from: sub, to: ip, confidence: 0.7 }],
      evidence: [{ about: [nodeKey(sub)], source: "doh", observedAt: T0.toISOString(), snippet: "A 192.0.2.1" }],
    };
    store.ingest(out, meta("doh"));
    setNow(T1);
    const again = store.ingest(out, meta("doh"));
    expect(again).toEqual({ addedNodes: [], updatedNodes: [], addedEdges: [], updatedEdges: [] });
    const node = store.getNodeByKey(nodeKey(sub))!;
    expect(node.firstSeen).toBe(T0.toISOString());
    expect(node.lastSeen).toBe(T1.toISOString());
  });

  it("reports a real change as updated and only once per node per ingest", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...sub, attrs: { a: 1 } }] }, meta("doh"));
    const r = store.ingest({ entities: [{ ...sub, attrs: { b: 2 } }, { ...sub, attrs: { c: 3 } }] }, meta("otx"));
    expect(r.updatedNodes).toHaveLength(1);
    expect(r.updatedNodes[0]!.attrs).toEqual({ a: 1, b: 2, c: 3 });
  });

  it("merges attrs: first scalar wins, arrays are unioned", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...ip, attrs: { ports: [80], org: "first" } }] }, meta("internetdb"));
    store.ingest({ entities: [{ ...ip, attrs: { ports: [80, 443], org: "second" } }] }, meta("otx"));
    expect(store.getNodeByKey(nodeKey(ip))!.attrs).toEqual({ ports: [80, 443], org: "first" });
  });

  it("ignores prototype-polluting attr keys", () => {
    const { store } = makeStore();
    const attrs = JSON.parse('{"__proto__":{"polluted":true},"ok":1}') as Record<string, unknown>;
    store.ingest({ entities: [{ ...ip, attrs }] }, meta("doh"));
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(store.getNodeByKey(nodeKey(ip))!.attrs).toEqual({ ok: 1 });
  });

  it("creates low-confidence stubs for edge endpoints and upgrades them when seen", () => {
    const { store } = makeStore();
    const r = store.ingest({ edges: [{ type: "resolves_to", from: sub, to: ip, confidence: 0.9 }] }, meta("doh", 2));
    expect(r.addedNodes).toHaveLength(2);
    expect(r.addedNodes.every((n) => n.confidence === STUB_CONFIDENCE)).toBe(true);
    expect(r.addedEdges).toHaveLength(1);
    expect(r.addedEdges[0]!.key).toBe(edgeKey("resolves_to", sub, ip));

    const up = store.ingest({ entities: [{ ...ip, confidence: 0.8, label: "edge ip" }] }, meta("internetdb", 2));
    expect(up.updatedNodes).toHaveLength(1);
    expect(up.updatedNodes[0]!.confidence).toBe(0.8);
    expect(up.updatedNodes[0]!.label).toBe("edge ip");
    expect(store.getNodeByKey(nodeKey(sub))!.confidence).toBe(STUB_CONFIDENCE);
  });

  it("does not let a stub weaken or add to a real observation", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...ip, confidence: 0.8 }] }, meta("doh"));
    store.ingest({ edges: [{ type: "resolves_to", from: sub, to: ip }] }, meta("otx"));
    expect(store.getNodeByKey(nodeKey(ip))!.confidence).toBe(0.8);
  });

  it("merges edge sources and confidence, and drops self loops", () => {
    const { store } = makeStore();
    store.ingest({ edges: [{ type: "resolves_to", from: sub, to: ip, confidence: 0.5 }] }, meta("doh"));
    const r = store.ingest({ edges: [{ type: "resolves_to", from: sub, to: ip, confidence: 0.5 }, { type: "subdomain_of", from: sub, to: sub }] }, meta("otx"));
    expect(r.addedEdges).toEqual([]);
    expect(r.updatedEdges).toHaveLength(1);
    expect(r.updatedEdges[0]!.confidence).toBe(0.75);
    expect(r.updatedEdges[0]!.sources).toEqual(["doh", "otx"]);
    expect(store.edges()).toHaveLength(1);
  });

  it("takes depth as the minimum over observations and falls back to parent depth + 1", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...dom }] }, { provider: "seed", parent: null, depth: 0 });
    store.ingest({ entities: [{ ...sub }] }, meta("doh", 3));
    store.ingest({ entities: [{ ...sub }] }, meta("otx", 2));
    store.ingest({ entities: [{ ...sub }] }, meta("crtsh", 5));
    expect(store.getNodeByKey(nodeKey(sub))!.depth).toBe(2);
    store.ingest({ entities: [{ ...ip }] }, { provider: "doh", parent: dom, depth: Number.NaN });
    expect(store.getNodeByKey(nodeKey(ip))!.depth).toBe(1);
    store.ingest({ entities: [{ type: "asn", value: "64496" }] }, { provider: "doh", parent: null, depth: -1 });
    expect(store.getNodeByKey("asn:AS64496")!.depth).toBe(0);
  });

  it("never mutates its input or returns aliases of internal state", () => {
    const { store } = makeStore();
    const out: ProviderOutput = {
      entities: [{ ...ip, attrs: { ports: [80], nested: { a: 1 } } }],
      evidence: [{ about: [nodeKey(ip)], source: "doh", observedAt: T0.toISOString(), snippet: "s" }],
    };
    const before = JSON.stringify(out);
    const r = store.ingest(out, meta("doh"));
    expect(JSON.stringify(out)).toBe(before);
    (r.addedNodes[0]!.attrs["ports"] as number[]).push(9999);
    r.addedNodes[0]!.sources.push("evil");
    store.getNodeByKey(nodeKey(ip))!.tags.push("evil");
    expect(store.getNodeByKey(nodeKey(ip))!.attrs["ports"]).toEqual([80]);
    expect(store.getNodeByKey(nodeKey(ip))!.sources).toEqual(["doh"]);
    expect(store.getNodeByKey(nodeKey(ip))!.tags).toEqual([]);
    // input arrays are not shared with the store either
    (out.entities![0]!.attrs!["ports"] as number[]).push(1);
    expect(store.getNodeByKey(nodeKey(ip))!.attrs["ports"]).toEqual([80]);
  });

  it("skips malformed rows instead of throwing", () => {
    const { store } = makeStore();
    const bad = { entities: [{ type: "nope", value: "x" }, { ...ip, confidence: 7 }, { ...sub }] } as unknown as ProviderOutput;
    const r = store.ingest(bad, meta("doh"));
    expect(r.addedNodes.map((n) => n.key)).toEqual([nodeKey(sub)]);
  });

  it("rejects an empty provider id", () => {
    expect(() => makeStore().store.ingest({}, { provider: " ", parent: null, depth: 0 })).toThrow();
  });
});

describe("GraphStore evidence", () => {
  const ev = (about: string[], snippet: string, source = "doh") => ({ about, source, observedAt: T0.toISOString(), snippet });

  it("attaches evidence to nodes and edges with stable ids and dedupes identical snippets", () => {
    const { store } = makeStore();
    const ek = edgeKey("resolves_to", sub, ip);
    const out: ProviderOutput = {
      entities: [{ ...sub }, { ...ip }],
      edges: [{ type: "resolves_to", from: sub, to: ip }],
      evidence: [ev([nodeKey(sub)], "same"), ev([nodeKey(sub)], "same"), ev([ek], "edge proof")],
    };
    const r = store.ingest(out, meta("doh"));
    const node = r.addedNodes.find((n) => n.key === nodeKey(sub))!;
    expect(node.evidenceCount).toBe(1);
    const recs = store.evidenceFor(node.id);
    expect(recs).toHaveLength(1);
    expect(recs[0]!.id).toBe(store.evidenceFor(node.id)[0]!.id);
    expect(store.evidenceFor(stableId(ek))).toHaveLength(1);
    // re-ingesting changes nothing
    expect(store.ingest(out, meta("doh"))).toEqual({ addedNodes: [], updatedNodes: [], addedEdges: [], updatedEdges: [] });
  });

  it("drops evidence about unknown keys", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...ip }], evidence: [ev(["ip:203.0.113.9"], "ghost")] }, meta("doh"));
    expect(store.snapshot().evidence).toEqual([]);
  });

  it("caps evidence at 50 per node", () => {
    const { store } = makeStore();
    const evidence = Array.from({ length: 80 }, (_, i) => ev([nodeKey(ip)], `snippet ${i}`));
    const r = store.ingest({ entities: [{ ...ip }], evidence }, meta("doh"));
    expect(r.addedNodes[0]!.evidenceCount).toBe(MAX_EVIDENCE_PER_ITEM);
    expect(store.evidenceFor(r.addedNodes[0]!.id)).toHaveLength(MAX_EVIDENCE_PER_ITEM);
    expect(store.snapshot().evidence).toHaveLength(MAX_EVIDENCE_PER_ITEM);
  });

  it("returns an empty list for unknown ids", () => {
    expect(makeStore().store.evidenceFor("nope")).toEqual([]);
  });
});

describe("GraphStore accessors", () => {
  it("tracks neighbors, tags and lookups", () => {
    const { store } = makeStore();
    store.ingest({ edges: [{ type: "resolves_to", from: sub, to: ip }, { type: "subdomain_of", from: sub, to: dom }] }, meta("doh"));
    const subId = stableId(nodeKey(sub));
    expect(store.neighbors(subId).sort()).toEqual([stableId(nodeKey(ip)), stableId(nodeKey(dom))].sort());
    expect(store.neighbors(stableId(nodeKey(ip)))).toEqual([subId]);
    expect(store.neighbors("missing")).toEqual([]);
    expect(store.getNode(subId)!.key).toBe(nodeKey(sub));
    expect(store.getNode("missing")).toBeUndefined();
    const tagged = store.addTag(subId, " shared-infra ");
    expect(tagged!.tags).toEqual(["shared-infra"]);
    store.addTag(subId, "shared-infra");
    store.addTag(subId, "cdn");
    expect(store.getNode(subId)!.tags).toEqual(["cdn", "shared-infra"]);
    expect(store.addTag("missing", "x")).toBeUndefined();
    expect(store.nodeCount()).toBe(3);
    expect(store.edgeCount()).toBe(2);
  });

  it("round-trips through snapshot()/fromSnapshot()", () => {
    const { store } = makeStore();
    store.ingest({ entities: [{ ...sub, confidence: 0.5 }, { ...ip, attrs: { ports: [22] } }], edges: [{ type: "resolves_to", from: sub, to: ip }, { type: "subdomain_of", from: sub, to: dom }], evidence: [{ about: [nodeKey(sub)], source: "doh", observedAt: T0.toISOString(), snippet: "x" }] }, meta("doh"));
    store.ingest({ entities: [{ ...sub, confidence: 0.6 }] }, meta("otx"));
    const snap = store.snapshot();
    expect(GraphSnapshotSchema.safeParse(snap).success).toBe(true);
    const copy = GraphStore.fromSnapshot(snap);
    expect(copy.snapshot()).toEqual(snap);
    // reconstructed provider confidences keep noisy-OR semantics for a later observation
    copy.ingest({ entities: [{ ...sub, confidence: 0.5 }] }, meta("crtsh"));
    expect(copy.getNodeByKey(nodeKey(sub))!.confidence).toBeCloseTo(1 - 0.5 * 0.4 * 0.5, 3);
    // stubs stay stubs and upgrade
    const stubbed = GraphStore.fromSnapshot(snap);
    expect(stubbed.getNodeByKey(nodeKey(dom))!.confidence).toBe(STUB_CONFIDENCE);
    stubbed.ingest({ entities: [{ ...dom, confidence: 0.9 }] }, meta("rdap"));
    expect(stubbed.getNodeByKey(nodeKey(dom))!.confidence).toBe(0.9);
  });

  it("rejects an invalid snapshot", () => {
    expect(() => GraphStore.fromSnapshot({ nodes: [{}], edges: [], evidence: [] } as never)).toThrow();
  });
});
