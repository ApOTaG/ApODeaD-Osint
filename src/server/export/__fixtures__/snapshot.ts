// @part W10 export/report/diff/security headers | author: writer-10
// Test-only builders (no dependency on other parts). Every snapshot is validated with the frozen contract schema.
import {
  GraphSnapshotSchema,
  InvestigationRecordSchema,
  type GraphEdge,
  type GraphNode,
  type GraphSnapshot,
  type InvestigationRecord,
} from "@/server/core/types";

const T0 = "2026-01-01T00:00:00.000Z";
const T1 = "2026-01-02T12:30:00.000Z";

export function makeNode(over: Partial<GraphNode> & Pick<GraphNode, "id" | "type" | "value">): GraphNode {
  return {
    key: `${over.type}:${over.value}`,
    label: over.value,
    firstSeen: T0,
    lastSeen: T1,
    sources: ["crtsh"],
    confidence: 0.8,
    attrs: {},
    tags: [],
    depth: 1,
    evidenceCount: 0,
    ...over,
  };
}

export function makeEdge(over: Partial<GraphEdge> & Pick<GraphEdge, "id" | "type" | "source" | "target">): GraphEdge {
  return {
    key: `${over.type}|${over.source}|${over.target}`,
    firstSeen: T0,
    lastSeen: T1,
    sources: ["doh"],
    confidence: 0.7,
    attrs: {},
    ...over,
  };
}

export function makeSnapshot(over: Partial<GraphSnapshot> = {}): GraphSnapshot {
  const nodes: GraphNode[] = [
    makeNode({ id: "d1", type: "domain", value: "acme-demo.example", depth: 0, sources: ["doh", "rdap"] }),
    makeNode({ id: "s1", type: "subdomain", value: "www.acme-demo.example" }),
    makeNode({ id: "s2", type: "subdomain", value: "mail.acme-demo.example", sources: ["crtsh", "doh"] }),
    makeNode({ id: "i1", type: "ip", value: "203.0.113.10", sources: ["doh", "internetdb"] }),
    makeNode({ id: "i2", type: "ip", value: "203.0.113.11" }),
    makeNode({ id: "a1", type: "asn", value: "AS64500", label: "AS64500", attrs: { holder: "Example Net" }, sources: ["ripestat"] }),
    makeNode({ id: "c1", type: "certificate", value: "abcd1234", sources: ["certspotter"] }),
  ];
  const edges: GraphEdge[] = [
    makeEdge({ id: "e1", type: "subdomain_of", source: "s1", target: "d1" }),
    makeEdge({ id: "e2", type: "subdomain_of", source: "s2", target: "d1" }),
    makeEdge({ id: "e3", type: "resolves_to", source: "s1", target: "i1" }),
    makeEdge({ id: "e4", type: "announced_by", source: "i1", target: "a1", sources: ["ripestat", "bgpview"] }),
  ];
  const evidence = [
    { id: "ev1", about: ["dangling"], source: "doh", observedAt: T1, snippet: "CNAME gone.acme-demo.example -> NXDOMAIN" },
    { id: "ev2", about: ["x"], source: "crtsh", observedAt: T1, snippet: "not_after 2026-01-10" },
  ];
  return GraphSnapshotSchema.parse({ nodes, edges, evidence, ...over });
}

export function makeRecord(over: Partial<InvestigationRecord> = {}): InvestigationRecord {
  return InvestigationRecordSchema.parse({
    id: "inv_1",
    seed: "acme-demo.example",
    seedType: "domain",
    status: "finished",
    config: { maxDepth: 3, maxNodes: 1500, perWaveBudget: 200, demo: true },
    createdAt: T0,
    finishedAt: T1,
    nodeCount: 7,
    edgeCount: 4,
    lastSeq: 42,
    ...over,
  });
}
