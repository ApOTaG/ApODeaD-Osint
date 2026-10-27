// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import type { EdgeType, GraphEdge, GraphNode, GraphSnapshot } from "../core/types";
import { stableId } from "./ids";
import { classifySharedAsn, classifySharedInfra, detectWildcard } from "./sharedInfra";

export type ObservationKind =
  | "dangling_cname"
  | "expiring_cert"
  | "shared_infra"
  | "wildcard"
  | "unusual_hosting"
  | "open_ports"
  | "stale_asset";
export type ObservationSeverity = "info" | "low" | "medium" | "high";

export type Observation = {
  id: string;
  kind: ObservationKind;
  severity: ObservationSeverity;
  title: string;
  detail: string;
  nodeIds: string[];
  confidence: number;
  evidenceIds: string[];
};

const DAY_MS = 86_400_000;
const CERT_WARN_DAYS = 30;
const STALE_DAYS = 90;
const UNUSUAL_HOSTING_MIN_ASNS = 4;
const RISKY_PORTS: ReadonlySet<number> = new Set([21, 23, 445, 3389, 5900, 6379, 9200, 27017]);
const MAX_NODE_IDS = 100;
const MAX_EVIDENCE_IDS = 25;
const MAX_STALE = 50;
const SEVERITY_RANK: Record<ObservationSeverity, number> = { high: 3, medium: 2, low: 1, info: 0 };
const STALE_TYPES: ReadonlySet<GraphNode["type"]> = new Set(["domain", "subdomain", "ip", "url", "repository"]);

const KIND_LABEL: Record<string, string> = {
  cdn: "CDN",
  cloud: "cloud platform",
  "dns-provider": "DNS provider",
  parking: "parking service",
};

const round2 = (n: number) => Math.round(n * 100) / 100;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function asnLabel(v: unknown): string | undefined {
  if (typeof v === "number" && Number.isInteger(v) && v > 0) return `AS${v}`;
  if (typeof v === "string") {
    const m = /^(?:as)?(\d{1,10})$/i.exec(v.trim());
    if (m) return `AS${m[1]}`;
  }
  return undefined;
}

function parseTime(v: unknown): number | undefined {
  if (typeof v !== "string") return undefined;
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? undefined : ms;
}

function portsOf(node: GraphNode): number[] {
  const raw = node.attrs["ports"];
  if (!Array.isArray(raw)) return [];
  const out = new Set<number>();
  for (const p of raw) {
    const n = typeof p === "string" ? Number(p) : p;
    if (typeof n === "number" && Number.isInteger(n) && n > 0 && n < 65536) out.add(n);
  }
  return [...out].sort((a, b) => a - b);
}

/** Read-only indexes over a snapshot. */
class Index {
  readonly nodeById = new Map<string, GraphNode>();
  private readonly out = new Map<string, GraphEdge[]>();
  private readonly inn = new Map<string, GraphEdge[]>();
  private readonly evidenceByKey = new Map<string, string[]>();
  private readonly asnCache = new Map<string, string | undefined>();
  private readonly asnNodes = new Map<string, GraphNode>();

  constructor(readonly snapshot: GraphSnapshot) {
    for (const n of snapshot.nodes) {
      this.nodeById.set(n.id, n);
      if (n.type === "asn") this.asnNodes.set(n.value.toUpperCase(), n);
    }
    for (const e of snapshot.edges) {
      this.push(this.out, `${e.type}|${e.source}`, e);
      this.push(this.inn, `${e.type}|${e.target}`, e);
    }
    for (const ev of snapshot.evidence) {
      for (const about of ev.about) this.push(this.evidenceByKey, about, ev.id);
    }
  }

  private push<T>(map: Map<string, T[]>, k: string, v: T): void {
    const list = map.get(k);
    if (list) list.push(v);
    else map.set(k, [v]);
  }

  outs(type: EdgeType, id: string): GraphEdge[] {
    return this.out.get(`${type}|${id}`) ?? [];
  }

  ins(type: EdgeType, id: string): GraphEdge[] {
    return this.inn.get(`${type}|${id}`) ?? [];
  }

  targets(type: EdgeType, id: string): GraphNode[] {
    return this.outs(type, id).flatMap((e) => this.nodeById.get(e.target) ?? []);
  }

  sources(type: EdgeType, id: string): GraphNode[] {
    return this.ins(type, id).flatMap((e) => this.nodeById.get(e.source) ?? []);
  }

  evidence(items: readonly { key: string }[]): string[] {
    const ids = new Set<string>();
    for (const item of items) for (const id of this.evidenceByKey.get(item.key) ?? []) ids.add(id);
    return [...ids].sort().slice(0, MAX_EVIDENCE_IDS);
  }

  /** ASN label for an IP: via ip -> netblock -> asn edges, else the ip's / netblock's `attrs.asn`. */
  asnOfIp(ip: GraphNode): { label: string; node?: GraphNode } | undefined {
    const cached = this.asnCache.get(ip.id);
    if (cached !== undefined || this.asnCache.has(ip.id)) {
      return cached === undefined ? undefined : { label: cached, node: this.asnNode(cached) };
    }
    let label: string | undefined;
    for (const block of this.targets("within_netblock", ip.id)) {
      const asn = this.targets("announced_by", block.id).find((n) => n.type === "asn");
      if (asn) {
        label = asn.value.toUpperCase();
        break;
      }
      label ??= asnLabel(block.attrs["asn"]);
    }
    label ??= asnLabel(ip.attrs["asn"]);
    this.asnCache.set(ip.id, label);
    return label === undefined ? undefined : { label, node: this.asnNode(label) };
  }

  private asnNode(label: string): GraphNode | undefined {
    return this.asnNodes.get(label);
  }

  /** IPs a host resolves to, following up to 4 CNAME hops. */
  ipsOf(host: GraphNode): GraphNode[] {
    const seen = new Set<string>();
    const ips: GraphNode[] = [];
    let frontier = [host];
    for (let hop = 0; hop < 5 && frontier.length > 0; hop++) {
      const next: GraphNode[] = [];
      for (const h of frontier) {
        if (seen.has(h.id)) continue;
        seen.add(h.id);
        for (const ip of this.targets("resolves_to", h.id)) if (ip.type === "ip") ips.push(ip);
        next.push(...this.targets("cname_to", h.id));
      }
      frontier = next;
    }
    return ips;
  }

  /** Registered domain: follow subdomain_of upwards until a node of type domain. */
  rootOf(node: GraphNode): GraphNode | undefined {
    let current: GraphNode | undefined = node;
    for (let i = 0; i < 12 && current; i++) {
      if (current.type === "domain") return current;
      current = this.targets("subdomain_of", current.id)[0];
    }
    return undefined;
  }
}

function make(
  kind: ObservationKind,
  idParts: string,
  severity: ObservationSeverity,
  title: string,
  detail: string,
  nodeIds: readonly string[],
  confidenceItems: readonly { confidence: number }[],
  evidenceIds: string[],
): Observation {
  const confidence = confidenceItems.length === 0 ? 0 : round2(Math.min(...confidenceItems.map((i) => i.confidence)));
  return {
    id: stableId(`${kind}|${idParts}`),
    kind,
    severity,
    title,
    detail,
    nodeIds: [...new Set(nodeIds)].slice(0, MAX_NODE_IDS),
    confidence,
    evidenceIds,
  };
}

function danglingCnames(ix: Index): Observation[] {
  const found: Observation[] = [];
  for (const edge of ix.snapshot.edges) {
    if (edge.type !== "cname_to") continue;
    const src = ix.nodeById.get(edge.source);
    const tgt = ix.nodeById.get(edge.target);
    if (!src || !tgt) continue;
    const flagged = tgt.attrs["dangling"] === true || tgt.tags.includes("dangling");
    const unresolvable =
      tgt.attrs["nxdomain"] === true && ix.outs("resolves_to", tgt.id).length === 0 && ix.outs("cname_to", tgt.id).length === 0;
    if (!flagged && !unresolvable) continue;
    found.push(
      make(
        "dangling_cname",
        edge.key,
        flagged ? "high" : "medium",
        `Dangling CNAME: ${src.value} points to ${tgt.value}`,
        `${src.value} is an alias for ${tgt.value}, which ${flagged ? "is flagged as dangling" : "does not resolve (NXDOMAIN)"}. ` +
          "If the target service can be claimed by a third party, the subdomain could be taken over; remove the record or reclaim the target.",
        [src.id, tgt.id],
        [edge, src, tgt],
        ix.evidence([edge, src, tgt]),
      ),
    );
  }
  return found;
}

/** Human duration for a non-negative millisecond span, rounded down so the number is never overstated. */
function spanText(ms: number): string {
  const days = Math.floor(ms / DAY_MS);
  return days < 1 ? "less than a day" : plural(days, "day");
}

/**
 * Certificate findings. CT logs return the whole issuance history, so a certificate is only reported when it is the
 * newest one for the hosts it covers: if every covered host has another certificate that outlives it, the
 * certificate was rotated and nothing is reported (only the newest generation can alarm). Remaining certificates that expire within
 * 30 days are "medium"; ones that expired within the last 30 days with no replacement are "high" (a live host may be
 * serving an invalid certificate); older uncovered expiries are "low" (the asset is probably retired).
 */
function certificates(ix: Index, now: Date): Observation[] {
  const nowMs = now.getTime();
  const certs: { node: GraphNode; notAfter: number; hosts: GraphNode[] }[] = [];
  const byHost = new Map<string, { id: string; notAfter: number }[]>();
  for (const node of ix.snapshot.nodes) {
    if (node.type !== "certificate") continue;
    const notAfter = parseTime(node.attrs["notAfter"]);
    if (notAfter === undefined) continue;
    const hosts = ix.targets("issued_for", node.id);
    certs.push({ node, notAfter, hosts });
    for (const h of hosts) {
      const list = byHost.get(h.id);
      if (list) list.push({ id: node.id, notAfter });
      else byHost.set(h.id, [{ id: node.id, notAfter }]);
    }
  }
  const found: Observation[] = [];
  for (const { node: cert, notAfter, hosts } of certs) {
    const remaining = notAfter - nowMs;
    if (remaining > CERT_WARN_DAYS * DAY_MS) continue;
    const superseded =
      hosts.length > 0 &&
      hosts.every((h) => (byHost.get(h.id) ?? []).some((o) => o.id !== cert.id && o.notAfter > notAfter));
    if (superseded) continue;
    const covers =
      hosts.length > 0 ? ` It covers ${hosts.slice(0, 3).map((h) => h.value).join(", ")}${hosts.length > 3 ? ` and ${hosts.length - 3} more` : ""}.` : "";
    const date = new Date(notAfter).toISOString().slice(0, 10);
    let severity: ObservationSeverity;
    let title: string;
    let detail: string;
    if (remaining >= 0) {
      severity = "medium";
      title = `Certificate expires in ${spanText(remaining)}`;
      detail = `${cert.label} is about to expire (notAfter ${date}) and no newer certificate covers its hosts.${covers}`;
    } else if (-remaining <= CERT_WARN_DAYS * DAY_MS) {
      severity = "high";
      title = `Certificate expired ${spanText(-remaining)} ago`;
      detail = `${cert.label} expired on ${date} and no valid certificate has been observed for its hosts.${covers}`;
    } else {
      severity = "low";
      title = `Old certificate expired ${spanText(-remaining)} ago`;
      detail = `${cert.label} expired on ${date}; no current certificate was observed, so the host may be retired.${covers}`;
    }
    found.push(make("expiring_cert", cert.key, severity, title, detail, [cert.id, ...hosts.map((h) => h.id)], [cert], ix.evidence([cert])));
  }
  return found;
}

function sharedInfra(ix: Index): Observation[] {
  interface Group {
    kind: string;
    provider: string;
    anchors: GraphNode[];
    hosts: Map<string, GraphNode>;
  }
  const groups = new Map<string, Group>();
  const groupFor = (kind: string, provider: string): Group => {
    const key = `${kind}|${provider}`;
    let g = groups.get(key);
    if (!g) {
      g = { kind, provider, anchors: [], hosts: new Map() };
      groups.set(key, g);
    }
    return g;
  };
  for (const node of ix.snapshot.nodes) {
    let probe = node;
    if (node.type === "ip") {
      const asn = ix.asnOfIp(node);
      if (asn && node.attrs["asn"] === undefined) probe = { ...node, attrs: { ...node.attrs, asn: asn.label } };
    }
    const verdict = classifySharedInfra(probe);
    const tagged = node.tags.includes("shared-infra");
    if (!verdict.shared && !tagged) continue;
    if (node.type === "netblock" || node.type === "asn") continue;
    const g = groupFor(verdict.kind ?? "shared", verdict.provider ?? "unspecified provider");
    g.anchors.push(node);
    if (node.type === "ip") for (const h of ix.sources("resolves_to", node.id)) g.hosts.set(h.id, h);
  }
  const found: Observation[] = [];
  for (const [key, g] of [...groups].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const label = KIND_LABEL[g.kind] ?? "shared infrastructure";
    const asnNodes = new Map<string, GraphNode>();
    for (const a of g.anchors) {
      const asn = a.type === "ip" ? ix.asnOfIp(a)?.node : undefined;
      if (asn) asnNodes.set(asn.id, asn);
    }
    const hostText = g.hosts.size > 0 ? ` ${plural(g.hosts.size, "hostname")} resolve to it.` : "";
    found.push(
      make(
        "shared_infra",
        key,
        "info",
        `Shared infrastructure: ${g.provider} (${label})`,
        `${plural(g.anchors.length, "asset")} sit on ${g.provider}, a multi-tenant ${label} used by many unrelated organizations.${hostText} ` +
          "Co-hosted neighbours are not evidence of ownership, so expansion stops here.",
        [...asnNodes.keys(), ...g.anchors.map((n) => n.id), ...[...g.hosts.keys()]],
        [...g.anchors],
        ix.evidence([...g.anchors, ...asnNodes.values()]),
      ),
    );
  }
  return found;
}

function wildcards(ix: Index): Observation[] {
  const found: Observation[] = [];
  for (const parent of ix.snapshot.nodes) {
    if (parent.type !== "domain" && parent.type !== "subdomain") continue;
    const children = ix.sources("subdomain_of", parent.id);
    const childIps = children.map((c) => ({ node: c, ips: ix.targets("resolves_to", c.id).filter((n) => n.type === "ip") }));
    const verdict = detectWildcard(childIps.map((c) => ({ name: c.node.value, ips: c.ips.map((i) => i.value) })));
    // Explicit markers: crt.sh flags the base of a wildcard certificate name. The "wildcard" TAG is put on the generated
    // children by the engine, so it only counts as a parent signal on a node that actually has subdomain children.
    const flagged =
      parent.attrs["wildcard"] === true || parent.attrs["wildcardOnly"] === true || (children.length > 0 && parent.tags.includes("wildcard"));
    if (!verdict.wildcard && !flagged) continue;
    const matching = verdict.wildcard ? childIps.filter((c) => c.ips.length === 1 && c.ips[0]?.value === verdict.ip) : [];
    const ipNode = verdict.wildcard ? matching[0]?.ips[0] : undefined;
    const detail = verdict.wildcard
      ? `${plural(matching.length, "subdomain")} of ${parent.value} resolve only to ${verdict.ip}, which is typical of a wildcard DNS record. Enumerated names under it may not be real assets.`
      : `${parent.value} is covered by a wildcard record or certificate, so arbitrary names under it may resolve.`;
    found.push(
      make(
        "wildcard",
        parent.key,
        "low",
        `Wildcard behaviour under ${parent.value}`,
        detail,
        [parent.id, ...(ipNode ? [ipNode.id] : []), ...matching.map((m) => m.node.id)],
        [parent],
        ix.evidence([parent, ...(ipNode ? [ipNode] : []), ...matching.slice(0, 5).map((m) => m.node)]),
      ),
    );
  }
  return found;
}

function unusualHosting(ix: Index): Observation[] {
  const byRoot = new Map<string, { root: GraphNode; asns: Map<string, GraphNode | undefined>; hosts: Set<string> }>();
  for (const host of ix.snapshot.nodes) {
    if (host.type !== "subdomain" && host.type !== "domain") continue;
    const root = ix.rootOf(host);
    if (!root) continue;
    for (const ip of ix.ipsOf(host)) {
      const asn = ix.asnOfIp(ip);
      // Shared networks (CDN, big cloud) are used by everyone and say nothing about unusual spread.
      if (!asn || classifySharedAsn(asn.label).shared) continue;
      let g = byRoot.get(root.id);
      if (!g) {
        g = { root, asns: new Map(), hosts: new Set() };
        byRoot.set(root.id, g);
      }
      g.asns.set(asn.label, asn.node);
      g.hosts.add(host.id);
    }
  }
  const found: Observation[] = [];
  for (const g of byRoot.values()) {
    if (g.asns.size < UNUSUAL_HOSTING_MIN_ASNS) continue;
    const labels = [...g.asns.keys()].sort();
    const asnNodes = [...g.asns.values()].flatMap((n) => n ?? []);
    found.push(
      make(
        "unusual_hosting",
        g.root.key,
        "low",
        `${g.root.value} is spread across ${labels.length} networks`,
        `Hosts under ${g.root.value} resolve into ${labels.length} different ASNs, not counting shared CDN or cloud networks (${labels.slice(0, 6).join(", ")}${labels.length > 6 ? ", ..." : ""}). ` +
          "A footprint this scattered often means shadow IT, acquisitions or forgotten legacy hosting worth reviewing.",
        [g.root.id, ...asnNodes.map((n) => n.id)],
        [g.root],
        ix.evidence([g.root, ...asnNodes]),
      ),
    );
  }
  return found;
}

function openPorts(ix: Index): Observation[] {
  const found: Observation[] = [];
  for (const ip of ix.snapshot.nodes) {
    if (ip.type !== "ip") continue;
    const risky = portsOf(ip).filter((p) => RISKY_PORTS.has(p));
    if (risky.length === 0) continue;
    const vulns = Array.isArray(ip.attrs["vulns"]) ? ip.attrs["vulns"].filter((v): v is string => typeof v === "string") : [];
    const hosts = ix.sources("resolves_to", ip.id).slice(0, 10);
    found.push(
      make(
        "open_ports",
        ip.key,
        vulns.length > 0 ? "high" : "medium",
        `Risky ports exposed on ${ip.value}: ${risky.join(", ")}`,
        `Passive scan data lists ${plural(risky.length, "service")} that should rarely face the internet (${risky.join(", ")}) on ${ip.value}.` +
          (vulns.length > 0 ? ` Known vulnerabilities reported: ${vulns.slice(0, 5).join(", ")}${vulns.length > 5 ? ", ..." : ""}.` : "") +
          (hosts.length > 0 ? ` Hostnames: ${hosts.map((h) => h.value).join(", ")}.` : ""),
        [ip.id, ...hosts.map((h) => h.id)],
        [ip],
        ix.evidence([ip]),
      ),
    );
  }
  return found;
}

function staleAssets(ix: Index, now: Date): Observation[] {
  const stale: { node: GraphNode; ageDays: number }[] = [];
  for (const node of ix.snapshot.nodes) {
    if (!STALE_TYPES.has(node.type)) continue;
    const last = parseTime(node.attrs["lastObserved"]) ?? parseTime(node.lastSeen);
    if (last === undefined) continue;
    const ageDays = Math.floor((now.getTime() - last) / DAY_MS);
    if (ageDays > STALE_DAYS) stale.push({ node, ageDays });
  }
  stale.sort((a, b) => b.ageDays - a.ageDays || (a.node.id < b.node.id ? -1 : 1));
  return stale.slice(0, MAX_STALE).map(({ node, ageDays }) =>
    make(
      "stale_asset",
      node.key,
      "info",
      `Stale ${node.type}: ${node.value}`,
      `${node.value} was last observed ${plural(ageDays, "day")} ago. It may be decommissioned, or reachable only through old references.`,
      [node.id],
      [node],
      ix.evidence([node]),
    ),
  );
}

/**
 * Derives findings from a snapshot. Pure and deterministic: the same snapshot and `now` always yield the same list
 * (ids hash the finding's kind and subject). Ordered by severity, then kind, then id.
 */
export function buildObservations(snapshot: GraphSnapshot, now: Date = new Date()): Observation[] {
  const ix = new Index(snapshot);
  const all = [
    ...danglingCnames(ix),
    ...certificates(ix, now),
    ...sharedInfra(ix),
    ...wildcards(ix),
    ...unusualHosting(ix),
    ...openPorts(ix),
    ...staleAssets(ix, now),
  ];
  return all.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );
}
