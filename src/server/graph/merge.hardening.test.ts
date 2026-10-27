// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { describe, expect, it } from "vitest";
import { edgeKey, nodeKey, type GraphSnapshot, type ProviderOutput } from "../core/types";
import { MAX_ATTR_ARRAY_ITEMS, MAX_ATTR_KEYS, MAX_ATTR_VALUE_CHARS, GraphStore, STUB_CONFIDENCE } from "./merge";

const T0 = new Date("2026-01-01T00:00:00.000Z");
const store = () => new GraphStore({ now: () => T0 });
const meta = { provider: "doh", parent: null, depth: 1 };

describe("empty normalized values", () => {
  it("skips entities that normalize to nothing instead of creating a blank node", () => {
    const s = store();
    const r = s.ingest(
      {
        entities: [
          { type: "subdomain", value: "." },
          { type: "subdomain", value: "*." },
          { type: "domain", value: "   " },
          { type: "ip", value: "192.0.2.1" },
        ],
      },
      meta,
    );
    expect(r.addedNodes.map((n) => n.key)).toEqual(["ip:192.0.2.1"]);
    expect(s.nodeCount()).toBe(1);
  });

  it("skips edges with a blank endpoint without creating stubs", () => {
    const s = store();
    const r = s.ingest(
      {
        edges: [
          { type: "resolves_to", from: { type: "subdomain", value: "." }, to: { type: "ip", value: "192.0.2.1" } },
          { type: "resolves_to", from: { type: "subdomain", value: "www.x.example" }, to: { type: "ip", value: " " } },
        ],
      },
      meta,
    );
    expect(r).toEqual({ addedNodes: [], updatedNodes: [], addedEdges: [], updatedEdges: [] });
    expect(s.nodeCount()).toBe(0);
  });
});

describe("edge key ambiguity", () => {
  // The frozen key format joins parts with an unescaped "|", so these two different edges share one key.
  const a = "https://h.example/a";
  const b = "https://h.example/b";
  const c = "https://h.example/c";
  const first = { type: "references" as const, from: { type: "url" as const, value: `${a}|url:${b}` }, to: { type: "url" as const, value: c } };
  const second = { type: "references" as const, from: { type: "url" as const, value: a }, to: { type: "url" as const, value: `${b}|url:${c}` } };

  it("really collides in the key format (premise of the guard)", () => {
    expect(edgeKey(first.type, first.from, first.to)).toBe(edgeKey(second.type, second.from, second.to));
  });

  it("keeps the first edge and ignores the colliding one, creating no stray nodes", () => {
    const s = store();
    s.ingest({ edges: [first] }, meta);
    const r = s.ingest({ edges: [second] }, { provider: "otx", parent: null, depth: 1 });
    expect(r).toEqual({ addedNodes: [], updatedNodes: [], addedEdges: [], updatedEdges: [] });
    expect(s.edgeCount()).toBe(1);
    expect(s.nodeCount()).toBe(2);
    const edge = s.edges()[0]!;
    expect(edge.sources).toEqual(["doh"]);
    expect(s.getNode(edge.source)!.key).toBe(nodeKey(first.from));
  });

  it("still merges the genuinely identical edge", () => {
    const s = store();
    s.ingest({ edges: [first] }, meta);
    const r = s.ingest({ edges: [first] }, { provider: "otx", parent: null, depth: 1 });
    expect(r.updatedEdges).toHaveLength(1);
    expect(s.edgeCount()).toBe(1);
  });
});

describe("attrs limits", () => {
  const ip = { type: "ip" as const, value: "192.0.2.1" };

  it("caps keys per node", () => {
    const s = store();
    const attrs = Object.fromEntries(Array.from({ length: MAX_ATTR_KEYS + 30 }, (_, i) => [`k${i}`, i]));
    s.ingest({ entities: [{ ...ip, attrs }] }, meta);
    expect(Object.keys(s.getNodeByKey(nodeKey(ip))!.attrs)).toHaveLength(MAX_ATTR_KEYS);
  });

  it("drops oversized values and truncates huge arrays", () => {
    const s = store();
    s.ingest({ entities: [{ ...ip, attrs: { blob: "x".repeat(MAX_ATTR_VALUE_CHARS + 1), ok: "y", many: Array.from({ length: 1000 }, (_, i) => i) } }] }, meta);
    const attrs = s.getNodeByKey(nodeKey(ip))!.attrs;
    expect(attrs["blob"]).toBeUndefined();
    expect(attrs["ok"]).toBe("y");
    expect(attrs["many"] as number[]).toHaveLength(MAX_ATTR_ARRAY_ITEMS);
  });

  it("caps array growth across merges and stays fast on a hub", () => {
    const s = store();
    const started = Date.now();
    for (let i = 0; i < 400; i++) {
      s.ingest({ entities: [{ ...ip, attrs: { hostnames: [`h${i}a.example`, `h${i}b.example`, `h${i}c.example`] } }] }, { provider: `p${i % 7}`, parent: null, depth: 1 });
    }
    const hostnames = s.getNodeByKey(nodeKey(ip))!.attrs["hostnames"] as string[];
    expect(hostnames).toHaveLength(MAX_ATTR_ARRAY_ITEMS);
    expect(new Set(hostnames).size).toBe(MAX_ATTR_ARRAY_ITEMS);
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it("still unions arrays without duplicates and re-ingest stays a no-op", () => {
    const s = store();
    const out: ProviderOutput = { entities: [{ ...ip, attrs: { ports: [80, 443] } }] };
    s.ingest(out, meta);
    s.ingest({ entities: [{ ...ip, attrs: { ports: [443, 8080] } }] }, { provider: "otx", parent: null, depth: 1 });
    expect(s.getNodeByKey(nodeKey(ip))!.attrs["ports"]).toEqual([80, 443, 8080]);
    expect(s.ingest(out, meta)).toEqual({ addedNodes: [], updatedNodes: [], addedEdges: [], updatedEdges: [] });
  });
});

describe("fromSnapshot stub recognition", () => {
  const build = (): GraphSnapshot => {
    const s = store();
    s.ingest({ edges: [{ type: "resolves_to", from: { type: "subdomain", value: "www.x.example" }, to: { type: "ip", value: "192.0.2.1" } }] }, meta);
    s.ingest({ entities: [{ type: "ip", value: "192.0.2.9", confidence: STUB_CONFIDENCE, attrs: { ports: [22] } }] }, meta);
    return s.snapshot();
  };

  it("treats shape-identical nodes as stubs and real observations with attrs as real", () => {
    const restored = GraphStore.fromSnapshot(build());
    restored.ingest({ entities: [{ type: "ip", value: "192.0.2.1", confidence: 0.9 }, { type: "ip", value: "192.0.2.9", confidence: 0.9 }] }, { provider: "otx", parent: null, depth: 1 });
    // stub: replaced by the direct observation
    expect(restored.getNodeByKey("ip:192.0.2.1")!.confidence).toBe(0.9);
    // real 0.3 observation (has attrs): combined noisy-OR with the new one
    expect(restored.getNodeByKey("ip:192.0.2.9")!.confidence).toBeCloseTo(1 - 0.7 * 0.1, 3);
  });
});
