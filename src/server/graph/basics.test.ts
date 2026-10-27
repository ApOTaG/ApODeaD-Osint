// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { describe, expect, it } from "vitest";
import type { GraphNode } from "../core/types";
import { combineConfidence } from "./confidence";
import { evidenceId, stableId } from "./ids";
import { DEMO_CDN_ASN, classifySharedAsn, classifySharedInfra, detectWildcard } from "./sharedInfra";

const node = (type: GraphNode["type"], value: string, attrs: Record<string, unknown> = {}): GraphNode => ({
  id: stableId(`${type}:${value}`),
  key: `${type}:${value}`,
  type,
  value,
  label: value,
  firstSeen: "2026-01-01T00:00:00.000Z",
  lastSeen: "2026-01-01T00:00:00.000Z",
  sources: [],
  confidence: 0.7,
  attrs,
  tags: [],
  depth: 1,
  evidenceCount: 0,
});

describe("ids", () => {
  it("stableId is a deterministic 16-char hex prefix of sha256", () => {
    expect(stableId("domain:example.com")).toMatch(/^[a-f0-9]{16}$/);
    expect(stableId("domain:example.com")).toBe(stableId("domain:example.com"));
    expect(stableId("domain:example.com")).not.toBe(stableId("domain:example.org"));
    // sha256("abc") starts with ba7816bf8f01cfea
    expect(stableId("abc")).toBe("ba7816bf8f01cfea");
  });

  it("evidenceId ignores about order and duplicates but not source or snippet", () => {
    const a = evidenceId(["x", "y"], "doh", "s");
    expect(evidenceId(["y", "x", "x"], "doh", "s")).toBe(a);
    expect(evidenceId(["x", "y"], "otx", "s")).not.toBe(a);
    expect(evidenceId(["x", "y"], "doh", "t")).not.toBe(a);
    expect(evidenceId(["x"], "y", "s")).not.toBe(evidenceId(["x", "y"], "", "s"));
  });
});

describe("combineConfidence", () => {
  it("applies noisy-OR", () => {
    expect(combineConfidence([])).toBe(0);
    expect(combineConfidence([0.5])).toBe(0.5);
    expect(combineConfidence([0.5, 0.5])).toBe(0.75);
    expect(combineConfidence([0.6, 0.7, 0.8])).toBeCloseTo(0.976, 4);
  });
  it("clamps to 0.99 and sanitizes inputs", () => {
    expect(combineConfidence([1])).toBe(0.99);
    expect(combineConfidence([0.99, 0.99, 0.99])).toBe(0.99);
    expect(combineConfidence([-1, Number.NaN, Number.POSITIVE_INFINITY, 2])).toBe(0.99);
    expect(combineConfidence([-0.5])).toBe(0);
  });
  it("is order independent", () => {
    expect(combineConfidence([0.2, 0.9, 0.4])).toBe(combineConfidence([0.9, 0.4, 0.2]));
  });
});

describe("classifySharedInfra", () => {
  it.each([
    ["AS13335", "Cloudflare", "cdn"],
    ["AS20940", "Akamai", "cdn"],
    ["AS16625", "Akamai", "cdn"],
    ["AS54113", "Fastly", "cdn"],
    ["AS19551", "Incapsula (Imperva)", "cdn"],
    ["AS16509", "Amazon Web Services", "cloud"],
    ["AS14618", "Amazon Web Services", "cloud"],
    ["AS15169", "Google", "cloud"],
    ["AS396982", "Google Cloud", "cloud"],
    ["AS8075", "Microsoft Azure", "cloud"],
    ["AS14061", "DigitalOcean", "cloud"],
    ["AS16276", "OVH", "cloud"],
    ["AS24940", "Hetzner", "cloud"],
  ])("recognizes %s", (asn, provider, kind) => {
    const v = classifySharedInfra(node("asn", asn));
    expect(v).toMatchObject({ shared: true, provider, kind });
    expect(v.reason).toContain(asn);
  });

  it("classifies IPs by attrs.asn in several spellings and by holder name", () => {
    expect(classifySharedInfra(node("ip", "192.0.2.1", { asn: 13335 })).provider).toBe("Cloudflare");
    expect(classifySharedInfra(node("ip", "192.0.2.1", { asn: "AS13335" })).provider).toBe("Cloudflare");
    expect(classifySharedInfra(node("netblock", "192.0.2.0/24", { asn: "13335" })).shared).toBe(true);
    expect(classifySharedInfra(node("netblock", "192.0.2.0/24", { holder: "Fastly, Inc." }))).toMatchObject({ shared: true, provider: "Fastly" });
    expect(classifySharedInfra(node("asn", "AS64999", { holder: "AMAZON-02 - Amazon Web Services, Inc." }))).toMatchObject({ shared: true, provider: "Amazon Web Services" });
    expect(classifySharedInfra(node("ip", "192.0.2.1", { asn: 64496 })).shared).toBe(false);
    expect(classifySharedInfra(node("ip", "192.0.2.1")).shared).toBe(false);
  });

  it("does not match look-alike holders, nor free-form org strings on IPs", () => {
    expect(classifySharedInfra(node("asn", "AS64999", { holder: "Google Fiber Inc." })).shared).toBe(false);
    expect(classifySharedInfra(node("asn", "AS64999", { holder: "Amazon Logistics Ltd" })).shared).toBe(false);
    expect(classifySharedInfra(node("netblock", "192.0.2.0/24", { holder: "Akamaiko Bakery" })).shared).toBe(false);
    expect(classifySharedInfra(node("ip", "192.0.2.1", { org: "Cloudflare, Inc.", isp: "Fastly" })).shared).toBe(false);
    expect(classifySharedInfra(node("netblock", "192.0.2.0/24", { name: "Cloudflare", org: "Fastly" })).shared).toBe(false);
  });

  // @fix Q1-1 | author: fixer-01
  it("treats InternetDB cdn/cloud tags on an IP as shared infrastructure without any ASN", () => {
    expect(classifySharedInfra(node("ip", "104.18.26.120", { tags: ["cdn"] }))).toMatchObject({ shared: true, kind: "cdn" });
    expect(classifySharedInfra(node("ip", "104.18.26.120", { tags: ["Cloud", "self-signed"] }))).toMatchObject({ shared: true, kind: "cloud" });
    expect(classifySharedInfra({ ...node("ip", "104.18.26.121"), tags: ["cdn"] })).toMatchObject({ shared: true, kind: "cdn" });
    expect(classifySharedInfra(node("ip", "192.0.2.1", { tags: ["self-signed", "eol-os"] })).shared).toBe(false);
    expect(classifySharedInfra(node("ip", "192.0.2.1", { tags: "cdn" })).shared).toBe(false);
  });

  it("knows the fictional Demo CDN stand-in (demo data only, private-use ASN 64502)", () => {
    const v = classifySharedInfra(node("asn", "AS64502"));
    expect(v).toMatchObject({ shared: true, kind: "cdn", provider: "Demo CDN (fictional stand-in)" });
    expect(DEMO_CDN_ASN).toBe(64502);
    expect(DEMO_CDN_ASN).toBeGreaterThanOrEqual(64496);
    expect(DEMO_CDN_ASN).toBeLessThanOrEqual(64511);
    expect(classifySharedAsn("AS64502").shared).toBe(true);
    expect(classifySharedAsn(64503).shared).toBe(false);
    expect(classifySharedAsn("nonsense").shared).toBe(false);
    expect(classifySharedAsn(undefined).shared).toBe(false);
  });

  it("classifies hostnames by suffix on label boundaries only", () => {
    expect(classifySharedInfra(node("subdomain", "d111.cloudfront.net"))).toMatchObject({ shared: true, kind: "cdn" });
    expect(classifySharedInfra(node("subdomain", "x.edgekey.net")).provider).toBe("Akamai");
    expect(classifySharedInfra(node("subdomain", "app.herokuapp.com"))).toMatchObject({ shared: true, kind: "cloud" });
    expect(classifySharedInfra(node("subdomain", "notcloudfront.net")).shared).toBe(false);
    expect(classifySharedInfra(node("subdomain", "www.acme-demo.example")).shared).toBe(false);
    expect(classifySharedInfra(node("domain", "sedoparking.com"))).toMatchObject({ shared: true, kind: "parking" });
  });

  it("classifies managed DNS only for nameservers", () => {
    expect(classifySharedInfra(node("nameserver", "ns-123.awsdns-45.com"))).toMatchObject({ shared: true, kind: "dns-provider", provider: "Amazon Route 53" });
    expect(classifySharedInfra(node("nameserver", "ns-1.awsdns-02.co.uk")).shared).toBe(true);
    expect(classifySharedInfra(node("nameserver", "anna.ns.cloudflare.com")).kind).toBe("dns-provider");
    expect(classifySharedInfra(node("subdomain", "anna.ns.cloudflare.com")).kind).not.toBe("dns-provider");
    expect(classifySharedInfra(node("mailserver", "alt1.aspmx.l.google.com")).shared).toBe(true);
    expect(classifySharedInfra(node("nameserver", "ns1.acme-demo.example")).shared).toBe(false);
  });

  it("does not classify unrelated node types and does not mutate the node", () => {
    const n = node("organization", "Cloudflare Fan Club");
    const copy = JSON.stringify(n);
    expect(classifySharedInfra(n).shared).toBe(false);
    expect(JSON.stringify(n)).toBe(copy);
  });
});

describe("detectWildcard", () => {
  const same = (names: string[], ip: string) => names.map((name) => ({ name, ips: [ip] }));
  const generated = ["r4n7q1k8", "b8x2k9m3", "c3m5z7p6", "d9p1w4t2", "e2t6y8v5"].map((l) => `${l}.preview.x.example`);

  it("flags a sole IP shared by generated-looking names", () => {
    expect(detectWildcard(same(generated, "198.51.100.77"))).toEqual({ wildcard: true, ip: "198.51.100.77" });
  });

  it("flags hex-style generated labels", () => {
    const hex = ["9f3a1c77", "a1b2c3d4", "0d4e5f6a", "7b8c9d0e"].map((l) => `${l}.x.example`);
    expect(detectWildcard(same(hex, "192.0.2.5")).wildcard).toBe(true);
  });

  it("does NOT flag a single-server organization with many ordinary hostnames", () => {
    const names = ["www", "mail", "api", "git", "wiki", "vpn", "ci", "db", "docs", "blog", "shop", "status", "intranet", "web01prod", "app1node2", "staging2", "db2023prod"];
    expect(detectWildcard(same(names.map((n) => `${n}.x.example`), "192.0.2.5"))).toEqual({ wildcard: false });
    // twelve, then a hundred: size alone is never evidence
    expect(detectWildcard(same(Array.from({ length: 100 }, (_, i) => `host${i}.x.example`), "192.0.2.5")).wildcard).toBe(false);
    expect(detectWildcard(same(Array.from({ length: 12 }, (_, i) => `server${String.fromCharCode(97 + i)}.x.example`), "192.0.2.5")).wildcard).toBe(false);
  });

  it("does not flag small, diverse or multi-IP sets", () => {
    expect(detectWildcard([])).toEqual({ wildcard: false });
    expect(detectWildcard(same(generated.slice(0, 3), "192.0.2.5")).wildcard).toBe(false);
    const multi = generated.map((name) => ({ name, ips: ["192.0.2.5", "192.0.2.6"] }));
    expect(detectWildcard(multi).wildcard).toBe(false);
    const diverse = generated.map((name, i) => ({ name, ips: [`192.0.2.${i}`] }));
    expect(detectWildcard(diverse).wildcard).toBe(false);
  });

  it("requires the generated group to be at least half of the set", () => {
    const others = ["www", "api", "mail", "vpn", "git", "ci", "db", "docs"].map((l, i) => ({ name: `${l}.x.example`, ips: [`192.0.2.${100 + i}`] }));
    expect(detectWildcard([...same(generated, "192.0.2.5"), ...others]).wildcard).toBe(false);
    expect(detectWildcard([...same(generated, "192.0.2.5"), ...others.slice(0, 3)]).wildcard).toBe(true);
  });
});
