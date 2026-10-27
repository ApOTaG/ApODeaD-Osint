// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { describe, expect, it } from "vitest";
import { edgeKey, nodeKey, type EntityRef, type GraphSnapshot, type ProviderOutput } from "../core/types";
import { GraphStore } from "./merge";
import { buildObservations, type Observation } from "./observations";

const NOW = new Date("2026-06-01T00:00:00.000Z");
const day = (n: number) => new Date(NOW.getTime() + n * 86_400_000).toISOString();

function build(...outputs: ProviderOutput[]): GraphSnapshot {
  const store = new GraphStore({ now: () => NOW });
  for (const o of outputs) store.ingest(o, { provider: "doh", parent: null, depth: 1 });
  return store.snapshot();
}
const ev = (about: string, snippet = "proof") => ({ about: [about], source: "doh", observedAt: NOW.toISOString(), snippet });
const kind = (obs: Observation[], k: Observation["kind"]) => obs.filter((o) => o.kind === k);
const d = (type: EntityRef["type"], value: string): EntityRef => ({ type, value });

describe("buildObservations", () => {
  it("returns nothing for an empty snapshot", () => {
    expect(buildObservations({ nodes: [], edges: [], evidence: [] }, NOW)).toEqual([]);
  });

  describe("dangling_cname", () => {
    const from = d("subdomain", "old.x.example");
    const to = d("subdomain", "gone.vendor.example");
    it("flags a cname target carrying the dangling attr (high) with evidence", () => {
      const snap = build({
        entities: [{ ...to, attrs: { dangling: true } }],
        edges: [{ type: "cname_to", from, to }],
        evidence: [ev(edgeKey("cname_to", from, to), "CNAME gone"), ev(nodeKey(to), "NXDOMAIN")],
      });
      const found = kind(buildObservations(snap, NOW), "dangling_cname");
      expect(found).toHaveLength(1);
      expect(found[0]).toMatchObject({ severity: "high" });
      expect(found[0]!.nodeIds).toHaveLength(2);
      expect(found[0]!.evidenceIds).toHaveLength(2);
      expect(found[0]!.title).toContain("old.x.example");
    });
    it("flags nxdomain targets without resolution (medium) and ignores resolving ones", () => {
      const nx = build({ entities: [{ ...to, attrs: { nxdomain: true } }], edges: [{ type: "cname_to", from, to }] });
      expect(kind(buildObservations(nx, NOW), "dangling_cname")[0]).toMatchObject({ severity: "medium" });
      const resolves = build({
        entities: [{ ...to, attrs: { nxdomain: true } }],
        edges: [{ type: "cname_to", from, to }, { type: "resolves_to", from: to, to: d("ip", "192.0.2.1") }],
      });
      expect(kind(buildObservations(resolves, NOW), "dangling_cname")).toEqual([]);
      const plain = build({ edges: [{ type: "cname_to", from, to }] });
      expect(kind(buildObservations(plain, NOW), "dangling_cname")).toEqual([]);
    });
  });

  describe("expiring_cert", () => {
    const fp = (n: number) => String(n).repeat(64).slice(0, 64);
    const cert = (n: number, notAfter: string, hosts: string[] = ["vpn.x.example"]) => ({
      entities: [{ type: "certificate" as const, value: fp(n), attrs: { notAfter } }],
      edges: hosts.map((h) => ({ type: "issued_for" as const, from: d("certificate", fp(n)), to: d("subdomain", h) })),
    });
    const only = (notAfter: string) => build(cert(1, notAfter));
    const certObs = (snap: GraphSnapshot, now = NOW) => kind(buildObservations(snap, now), "expiring_cert");

    it("is medium within 30 days and absent beyond", () => {
      expect(certObs(only(day(18)))[0]).toMatchObject({ severity: "medium", title: "Certificate expires in 18 days" });
      expect(certObs(only(day(30)))).toHaveLength(1);
      expect(certObs(only(new Date(NOW.getTime() + 30 * 86_400_000 + 1).toISOString()))).toEqual([]);
      expect(certObs(only(day(45)))).toEqual([]);
      expect(certObs(only("not a date"))).toEqual([]);
    });

    it("counts days exactly, rounding down and never overstating", () => {
      const at = (days: number) => new Date(NOW.getTime() + days * 86_400_000).toISOString();
      expect(certObs(only(at(12.5)))[0]!.title).toBe("Certificate expires in 12 days");
      expect(certObs(only(at(-12.5)))[0]!.title).toBe("Certificate expired 12 days ago");
      expect(certObs(only(at(-1.9)))[0]!.title).toBe("Certificate expired 1 day ago");
      expect(certObs(only(at(0.4)))[0]!.title).toBe("Certificate expires in less than a day");
      expect(certObs(only(at(-0.4)))[0]!.title).toBe("Certificate expired less than a day ago");
    });

    it("is high only when recently expired with no replacement, low once old", () => {
      expect(certObs(only(day(-12)))[0]).toMatchObject({ severity: "high" });
      expect(certObs(only(day(-30)))[0]).toMatchObject({ severity: "high" });
      const old = certObs(only(day(-2344)))[0]!;
      expect(old.severity).toBe("low");
      expect(old.title).toBe("Old certificate expired 2344 days ago");
    });

    it("ignores certificates superseded by a longer-lived valid certificate for the same hosts (rotation chain)", () => {
      const chain = build(cert(1, day(-400)), cert(2, day(-35)), cert(3, day(80)));
      expect(certObs(chain)).toEqual([]);
      // newest generation about to expire: only it alarms, the expired ancestors stay quiet
      const aging = build(cert(1, day(-400)), cert(2, day(-35)), cert(3, day(12)));
      const found = certObs(aging);
      expect(found).toHaveLength(1);
      expect(found[0]).toMatchObject({ severity: "medium", title: "Certificate expires in 12 days" });
    });

    it("keeps alarming when the replacement does not cover every host; only the newest generation alarms", () => {
      const partial = build(cert(1, day(-5), ["a.x.example", "b.x.example"]), cert(2, day(90), ["a.x.example"]));
      expect(certObs(partial)).toHaveLength(1);
      expect(certObs(partial)[0]).toMatchObject({ severity: "high" });
      const bothExpired = build(cert(1, day(-5)), cert(2, day(-2)));
      expect(certObs(bothExpired)).toHaveLength(1);
      expect(certObs(bothExpired)[0]!.title).toBe("Certificate expired 2 days ago");
    });

    it("includes the covered hosts", () => {
      const o = certObs(only(day(5)))[0]!;
      expect(o.nodeIds).toHaveLength(2);
      expect(o.detail).toContain("vpn.x.example");
    });
  });

  describe("shared_infra", () => {
    const snap = build({
      entities: [{ type: "asn", value: "AS13335" }],
      edges: [
        { type: "resolves_to", from: d("subdomain", "www.x.example"), to: d("ip", "192.0.2.10") },
        { type: "resolves_to", from: d("subdomain", "cdn.x.example"), to: d("ip", "192.0.2.10") },
        { type: "within_netblock", from: d("ip", "192.0.2.10"), to: d("netblock", "192.0.2.0/25") },
        { type: "announced_by", from: d("netblock", "192.0.2.0/25"), to: d("asn", "AS13335") },
        { type: "resolves_to", from: d("subdomain", "app.x.example"), to: d("ip", "203.0.113.5") },
      ],
    });
    it("groups IPs on a shared ASN (resolved through the netblock) and their hosts", () => {
      const found = kind(buildObservations(snap, NOW), "shared_infra");
      expect(found).toHaveLength(1);
      expect(found[0]).toMatchObject({ severity: "info" });
      expect(found[0]!.title).toContain("Cloudflare");
      const nodeValues = found[0]!.nodeIds.map((id) => snap.nodes.find((n) => n.id === id)!.value).sort();
      expect(nodeValues).toEqual(["192.0.2.10", "AS13335", "cdn.x.example", "www.x.example"]);
    });
    it("honours the shared-infra tag", () => {
      const store = new GraphStore({ now: () => NOW });
      store.ingest({ entities: [{ type: "ip", value: "203.0.113.5" }] }, { provider: "doh", parent: null, depth: 1 });
      store.addTag(store.nodes()[0]!.id, "shared-infra");
      expect(kind(buildObservations(store.snapshot(), NOW), "shared_infra")).toHaveLength(1);
    });
  });

  describe("wildcard", () => {
    const parent = d("subdomain", "preview.x.example");
    const labels = ["r4n7q1k8", "b8x2k9m3", "c3m5z7p6", "d9p1w4t2", "e2t6y8v5"];
    const kids = labels.map((l) => d("subdomain", `${l}.preview.x.example`));
    const family = (names: EntityRef[], ip: string) =>
      names.flatMap((k) => [
        { type: "subdomain_of" as const, from: k, to: parent },
        { type: "resolves_to" as const, from: k, to: d("ip", ip) },
      ]);

    it("detects generated names on one IP", () => {
      const snap = build({ entities: [{ ...parent, attrs: {} }], edges: family(kids, "198.51.100.77") });
      const found = kind(buildObservations(snap, NOW), "wildcard");
      expect(found).toHaveLength(1);
      expect(found[0]!.nodeIds).toHaveLength(1 + 1 + 5);
    });

    it("honours explicit markers (wildcard attr, wildcardOnly attr) but not a bare parent", () => {
      for (const attrs of [{ wildcard: true }, { wildcardOnly: true }]) {
        expect(kind(buildObservations(build({ entities: [{ ...parent, attrs }] }), NOW), "wildcard")).toHaveLength(1);
      }
      expect(kind(buildObservations(build({ entities: [{ ...parent }] }), NOW), "wildcard")).toEqual([]);
    });

    it("does not flag a single-server organization with ordinary hostnames", () => {
      const apex = d("domain", "x.example");
      const hosts = ["www", "mail", "api", "git", "wiki", "vpn", "ci", "db", "docs", "blog", "shop", "status", "web01prod"].map((l) => d("subdomain", `${l}.x.example`));
      const edges = hosts.flatMap((h) => [
        { type: "subdomain_of" as const, from: h, to: apex },
        { type: "resolves_to" as const, from: h, to: d("ip", "192.0.2.5") },
      ]);
      expect(kind(buildObservations(build({ edges }), NOW), "wildcard")).toEqual([]);
    });

    it("reports a wildcard once: tagged children are not parents of their own", () => {
      const store = new GraphStore({ now: () => NOW });
      store.ingest({ entities: [{ ...parent, attrs: { wildcard: true } }], edges: family(kids, "198.51.100.77") }, { provider: "doh", parent: null, depth: 1 });
      for (const k of kids) store.addTag(store.getNodeByKey(nodeKey(k))!.id, "wildcard");
      const found = kind(buildObservations(store.snapshot(), NOW), "wildcard");
      expect(found).toHaveLength(1);
      expect(found[0]!.title).toContain("preview.x.example");
      // a childless node carrying only the engine tag is not a parent signal
      const lone = new GraphStore({ now: () => NOW });
      lone.ingest({ entities: [{ ...kids[0]! }] }, { provider: "doh", parent: null, depth: 1 });
      lone.addTag(lone.nodes()[0]!.id, "wildcard");
      expect(kind(buildObservations(lone.snapshot(), NOW), "wildcard")).toEqual([]);
    });
  });

  describe("unusual_hosting", () => {
    const hosting = (asns: number) => {
      const edges: NonNullable<ProviderOutput["edges"]> = [];
      for (let i = 0; i < asns; i++) {
        const host = d("subdomain", `h${i}.x.example`);
        const ip = d("ip", `192.0.2.${i + 1}`);
        edges.push({ type: "subdomain_of", from: host, to: d("domain", "x.example") });
        edges.push({ type: "resolves_to", from: host, to: ip });
        edges.push({ type: "within_netblock", from: ip, to: d("netblock", `192.0.2.${i + 1}/32`) });
        edges.push({ type: "announced_by", from: d("netblock", `192.0.2.${i + 1}/32`), to: d("asn", `AS${64496 + i}`) });
      }
      return build({ edges });
    };
    it("fires at four or more distinct ASNs only", () => {
      expect(kind(buildObservations(hosting(3), NOW), "unusual_hosting")).toEqual([]);
      const found = kind(buildObservations(hosting(4), NOW), "unusual_hosting");
      expect(found).toHaveLength(1);
      expect(found[0]!.title).toContain("4 networks");
    });
    it("does not count shared CDN or cloud networks", () => {
      const edges: NonNullable<ProviderOutput["edges"]> = [];
      const entities: NonNullable<ProviderOutput["entities"]> = [];
      ["AS13335", "AS16509", "AS15169", "AS64496"].forEach((asn, i) => {
        const host = d("subdomain", `h${i}.x.example`);
        entities.push({ ...d("ip", `192.0.2.${i + 1}`), attrs: { asn } });
        edges.push({ type: "subdomain_of", from: host, to: d("domain", "x.example") });
        edges.push({ type: "resolves_to", from: host, to: d("ip", `192.0.2.${i + 1}`) });
      });
      expect(kind(buildObservations(build({ entities, edges }), NOW), "unusual_hosting")).toEqual([]);
    });

    it("uses attrs.asn when there is no netblock path", () => {
      const edges: NonNullable<ProviderOutput["edges"]> = [];
      const entities: NonNullable<ProviderOutput["entities"]> = [];
      for (let i = 0; i < 4; i++) {
        const host = d("subdomain", `h${i}.x.example`);
        entities.push({ ...d("ip", `192.0.2.${i + 1}`), attrs: { asn: `AS${64507 + i}` } });
        edges.push({ type: "subdomain_of", from: host, to: d("domain", "x.example") });
        edges.push({ type: "resolves_to", from: host, to: d("ip", `192.0.2.${i + 1}`) });
      }
      expect(kind(buildObservations(build({ entities, edges }), NOW), "unusual_hosting")).toHaveLength(1);
    });
  });

  describe("open_ports", () => {
    const ipWith = (attrs: Record<string, unknown>) => build({ entities: [{ ...d("ip", "198.51.100.44"), attrs }] });
    it("is medium for risky ports, high with vulns, absent for benign ports", () => {
      expect(kind(buildObservations(ipWith({ ports: [22, 80, 443] }), NOW), "open_ports")).toEqual([]);
      const medium = kind(buildObservations(ipWith({ ports: [80, 3389, 21] }), NOW), "open_ports");
      expect(medium[0]).toMatchObject({ severity: "medium" });
      expect(medium[0]!.title).toContain("21, 3389");
      expect(kind(buildObservations(ipWith({ ports: [445], vulns: ["CVE-2017-0144"] }), NOW), "open_ports")[0]).toMatchObject({ severity: "high" });
      expect(kind(buildObservations(ipWith({ ports: "nonsense" }), NOW), "open_ports")).toEqual([]);
    });
  });

  describe("stale_asset", () => {
    it("flags assets not confirmed for more than 90 days, by lastObserved or lastSeen", () => {
      const snap = build({
        entities: [
          { ...d("url", "https://x.example/old"), attrs: { lastObserved: day(-200) } },
          { ...d("url", "https://x.example/new"), attrs: { lastObserved: day(-10) } },
        ],
      });
      const found = kind(buildObservations(snap, NOW), "stale_asset");
      expect(found).toHaveLength(1);
      expect(found[0]!.title).toContain("/old");
      expect(kind(buildObservations(snap, new Date(NOW.getTime() + 200 * 86_400_000)), "stale_asset").length).toBe(2);
    });
  });

  it("is deterministic, pure and ordered by severity", () => {
    const snap = build({
      entities: [
        { ...d("ip", "198.51.100.44"), attrs: { ports: [3389], vulns: ["CVE-1"] } },
        { type: "certificate", value: "cd".repeat(32), attrs: { notAfter: day(10) } },
        { ...d("url", "https://x.example/old"), attrs: { lastObserved: day(-200) } },
      ],
    });
    const frozen = JSON.stringify(snap);
    const a = buildObservations(snap, NOW);
    expect(JSON.stringify(snap)).toBe(frozen);
    expect(buildObservations(snap, NOW)).toEqual(a);
    expect(a.map((o) => o.severity)).toEqual(["high", "medium", "info"]);
    expect(new Set(a.map((o) => o.id)).size).toBe(a.length);
    for (const o of a) expect(o.confidence).toBeGreaterThan(0);
  });
});
