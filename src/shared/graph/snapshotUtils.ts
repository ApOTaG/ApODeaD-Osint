// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
// Isomorphic helpers (browser + node): no node-only imports.
import type { GraphEdge, GraphNode, GraphSnapshot } from "@/server/core/types";

/** JSON stringify with object keys sorted, so equal values always serialize identically. */
export function stableStringify(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => {
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      const sorted: Record<string, unknown> = {};
      for (const k of Object.keys(v).sort()) sorted[k] = (v as Record<string, unknown>)[k];
      return sorted;
    }
    return v;
  });
}

/** Number of edges incident to each node id (every node is present, isolated ones with 0). */
export function degreeMap(snapshot: Pick<GraphSnapshot, "nodes" | "edges">): Record<string, number> {
  const degrees: Record<string, number> = Object.create(null) as Record<string, number>;
  for (const n of snapshot.nodes) degrees[n.id] = 0;
  for (const e of snapshot.edges) {
    if (e.source in degrees) degrees[e.source] = (degrees[e.source] ?? 0) + 1;
    if (e.target !== e.source && e.target in degrees) degrees[e.target] = (degrees[e.target] ?? 0) + 1;
  }
  return degrees;
}

function asnValueOf(v: unknown): string | undefined {
  if (typeof v === "number" && Number.isInteger(v) && v >= 0) return `AS${v}`;
  if (typeof v === "string") {
    const m = /^(?:as)?(\d{1,10})$/i.exec(v.trim());
    if (m) return `AS${m[1]}`;
  }
  return undefined;
}

/**
 * Clusters nodes by the ASN that announces them. Result: `asnNodeId -> member node ids`.
 * Members are netblocks announced by the ASN, IPs inside those netblocks (or carrying a matching
 * `attrs.asn`), and hosts whose resolved IPs all belong to that single ASN. The ASN node itself is NOT
 * a member. ASNs without members are omitted; every node lands in at most one group (lowest ASN id wins
 * for multi-origin IPs). Member order follows snapshot node order, so the result is deterministic.
 */
export function groupByAsn(snapshot: Pick<GraphSnapshot, "nodes" | "edges">): Record<string, string[]> {
  const nodeById = new Map<string, GraphNode>();
  const asnIdByValue = new Map<string, string>();
  for (const n of snapshot.nodes) {
    nodeById.set(n.id, n);
    if (n.type === "asn") asnIdByValue.set(n.value.toUpperCase(), n.id);
  }
  const pushTo = (map: Map<string, string[]>, k: string, v: string) => {
    const list = map.get(k);
    if (list) list.push(v);
    else map.set(k, [v]);
  };
  const blockAsns = new Map<string, string[]>();
  const ipBlocks = new Map<string, string[]>();
  const hostIps = new Map<string, string[]>();
  for (const e of snapshot.edges as readonly GraphEdge[]) {
    const s = nodeById.get(e.source);
    const t = nodeById.get(e.target);
    if (!s || !t) continue;
    if (e.type === "announced_by" && s.type === "netblock" && t.type === "asn") pushTo(blockAsns, s.id, t.id);
    else if (e.type === "within_netblock" && s.type === "ip" && t.type === "netblock") pushTo(ipBlocks, s.id, t.id);
    else if (e.type === "resolves_to" && t.type === "ip") pushTo(hostIps, s.id, t.id);
  }
  const asnOfNode = (n: GraphNode): string | undefined => {
    const candidates: string[] = [];
    if (n.type === "netblock") candidates.push(...(blockAsns.get(n.id) ?? []));
    if (n.type === "ip") for (const b of ipBlocks.get(n.id) ?? []) candidates.push(...(blockAsns.get(b) ?? []));
    if (candidates.length === 0 && (n.type === "ip" || n.type === "netblock")) {
      const viaAttr = asnValueOf(n.attrs["asn"]);
      const id = viaAttr ? asnIdByValue.get(viaAttr) : undefined;
      if (id) candidates.push(id);
    }
    return candidates.sort()[0];
  };
  const memberAsn = new Map<string, string>();
  for (const n of snapshot.nodes) {
    if (n.type !== "netblock" && n.type !== "ip") continue;
    const a = asnOfNode(n);
    if (a) memberAsn.set(n.id, a);
  }
  for (const n of snapshot.nodes) {
    const ips = hostIps.get(n.id);
    if (!ips || n.type === "ip") continue;
    const asns = new Set<string | undefined>(ips.map((ip) => memberAsn.get(ip)));
    const only = asns.size === 1 ? [...asns][0] : undefined;
    if (only) memberAsn.set(n.id, only);
  }
  const groups = Object.create(null) as Record<string, string[]>;
  for (const n of snapshot.nodes) {
    const a = memberAsn.get(n.id);
    if (!a) continue;
    (groups[a] ??= []).push(n.id);
  }
  return groups;
}
