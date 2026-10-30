// @part A2 Net primitives and findings types | author: writer-A2
import { describe, expect, it } from "vitest";
import type { GraphNode } from "../../core/types";
import { classifyExposure, COHOSTED_MIN_DOMAINS, EXPOSURE_CLASSES, type ExposureClass, type ExposureInput } from "./exposure";
import { classifyPlatformName, INSTANCE_PTR_RULES, looksLikeInstancePtr, matchInstancePtr, PLATFORM_RULES } from "./platforms";

const IP = "93.184.216.34";

function ipNode(over: Partial<GraphNode> & { attrs?: Record<string, unknown> } = {}): GraphNode {
  const t = "2026-01-01T00:00:00.000Z";
  return { id: "n", key: `ip:${IP}`, type: "ip", value: IP, label: IP, firstSeen: t, lastSeen: t, sources: [], confidence: 0.9, attrs: {}, tags: [], depth: 1, evidenceCount: 0, ...over };
}

describe("platform tables", () => {
  it.each(PLATFORM_RULES.flatMap((r) => r.examples.map((e) => [r.id, r.class, e] as const)))("rule %s (%s) matches example %s", (id, cls, example) => {
    const m = classifyPlatformName(example);
    expect(m).not.toBeNull();
    expect(m?.class).toBe(cls);
    expect(m?.via).toBe("table");
    expect(m?.rule).toBe(id);
  });

  it("every rule has at least one example and a unique id", () => {
    expect(new Set(PLATFORM_RULES.map((r) => r.id)).size).toBe(PLATFORM_RULES.length);
    for (const r of PLATFORM_RULES) expect(r.examples.length).toBeGreaterThan(0);
    expect(new Set(INSTANCE_PTR_RULES.map((r) => r.id)).size).toBe(INSTANCE_PTR_RULES.length);
  });

  it("falls back to graph/sharedInfra and then to the public-suffix platform list", () => {
    expect(classifyPlatformName("d111111abcdef8.cloudfront.net")).toMatchObject({ class: "cdn", via: "sharedInfra" });
    expect(classifyPlatformName("example.herokuapp.com")).toMatchObject({ class: "paas", via: "sharedInfra" });
    expect(classifyPlatformName("site.github.io.")).toMatchObject({ class: "paas" });
    expect(classifyPlatformName("shop.myshopify.com")).toMatchObject({ class: "paas", via: "publicSuffix", provider: "myshopify.com" });
    expect(classifyPlatformName("x.onrender.com")).toMatchObject({ class: "paas", via: "publicSuffix" });
  });

  it("does not classify ordinary names, partial matches or look-alike domains", () => {
    for (const n of ["www.example.com", "mail.example.org", "elb.amazonaws.com.evil.example", "notherokuapp.com", "herokuapp.com.evil.example", "my-elb.example.net", "", "x".repeat(300)]) {
      expect(classifyPlatformName(n)).toBeNull();
    }
  });

  it("instance-style names are not platforms; they match only with the encoded IP", () => {
    for (const rule of INSTANCE_PTR_RULES) {
      for (const ex of rule.examples) {
        expect(looksLikeInstancePtr(ex.name)).toBe(true);
        expect(classifyPlatformName(ex.name)).toBeNull();
        expect(matchInstancePtr(ex.name, ex.ip)).toMatchObject({ id: rule.id, provider: rule.provider });
        expect(matchInstancePtr(ex.name, "93.184.216.34")).toBeNull();
        expect(matchInstancePtr(ex.name.toUpperCase() + ".", ex.ip)).not.toBeNull();
      }
    }
    expect(matchInstancePtr("ec2-1-2-3-999.compute-1.amazonaws.com", "1.2.3.999")).toBeNull();
    expect(matchInstancePtr("ec2-1-2-3-4.compute-1.amazonaws.com.evil.example", "1.2.3.4")).toBeNull();
  });
});

/** Evidence defaults mean "looked up, nothing found"; cases override what they are about. */
const full = (i: Partial<ExposureInput> & { ip: string }): ExposureInput => ({ ptr: [], cnameTargets: [], foreignDomainCount: 0, holderIsOwner: false, ...i });

type Case = { name: string; input: Partial<ExposureInput> & { ip: string }; expected: ExposureClass; provider?: string; eligible?: boolean };

const CASES: Case[] = [
  // CDN / edge
  { name: "Cloudflare ASN", input: { ip: IP, asn: "AS13335" }, expected: "cdn", provider: "Cloudflare" },
  { name: "Akamai ASN as number", input: { ip: IP, asn: 20940 }, expected: "cdn", provider: "Akamai" },
  { name: "node with cdn tag from InternetDB", input: { ip: IP, node: ipNode({ attrs: { tags: ["CDN"] } }) }, expected: "cdn" },
  { name: "host CNAME into CloudFront", input: { ip: IP, cnameTargets: ["d1234.cloudfront.net"] }, expected: "cdn" },
  { name: "CNAME to Imperva wins over a VPS ASN", input: { ip: IP, asn: 24940, cnameTargets: ["x.impervadns.net"] }, expected: "cdn" },
  // PaaS / shared platforms
  { name: "ELB CNAME", input: { ip: IP, asn: 16509, cnameTargets: ["lb-1.eu-west-1.elb.amazonaws.com"] }, expected: "paas", provider: "AWS Elastic Load Balancing" },
  { name: "Heroku CNAME", input: { ip: IP, cnameTargets: ["foo.herokuapp.com"] }, expected: "paas" },
  { name: "GitHub Pages CNAME", input: { ip: IP, cnameTargets: ["org.github.io"] }, expected: "paas" },
  { name: "PTR on a load balancer", input: { ip: IP, ptr: ["lb-in-f1.1e100.net"] }, expected: "paas" },
  { name: "parking CNAME", input: { ip: IP, cnameTargets: ["x.sedoparking.com"] }, expected: "paas" },
  { name: "CNAME wins over cohosting and over VPS ASN", input: { ip: IP, asn: 24940, foreignDomainCount: 50, cnameTargets: ["x.vercel-dns.com"] }, expected: "paas" },
  // Co-hosted
  { name: "12 foreign domains on a Hetzner VPS", input: { ip: IP, asn: 24940, foreignDomainCount: 12 }, expected: "cohosted" },
  { name: "exactly at the threshold", input: { ip: IP, foreignDomainCount: COHOSTED_MIN_DOMAINS }, expected: "cohosted" },
  { name: "one below the threshold, with an instance PTR", input: { ip: IP, foreignDomainCount: COHOSTED_MIN_DOMAINS - 1, ptr: ["static.34.216.184.93.clients.your-server.de"] }, expected: "iaas", provider: "Hetzner", eligible: true },
  // IaaS
  { name: "Hetzner VPS (ASN only)", input: { ip: IP, asn: "AS24940" }, expected: "unknown" },
  { name: "DigitalOcean droplet", input: { ip: IP, asn: 14061 }, expected: "unknown" },
  { name: "OVH", input: { ip: IP, asn: 16276 }, expected: "unknown" },
  { name: "Vultr", input: { ip: IP, asn: 20473 }, expected: "unknown" },
  { name: "Linode", input: { ip: IP, asn: 63949 }, expected: "unknown" },
  { name: "AWS EC2 with matching instance PTR", input: { ip: IP, asn: 16509, ptr: ["ec2-93-184-216-34.compute-1.amazonaws.com"] }, expected: "iaas", provider: "Amazon Web Services", eligible: true },
  { name: "GCP VM with matching bc.googleusercontent PTR", input: { ip: IP, asn: 396982, ptr: ["34.216.184.93.bc.googleusercontent.com"] }, expected: "iaas", eligible: true },
  { name: "instance PTR without any ASN", input: { ip: IP, ptr: ["static.34.216.184.93.clients.your-server.de"] }, expected: "iaas", provider: "Hetzner", eligible: true },
  // Unknown (fail closed)
  { name: "AWS ASN without instance evidence", input: { ip: IP, asn: 16509 }, expected: "unknown", provider: "Amazon Web Services" },
  { name: "AWS ASN with a PTR that encodes another IP", input: { ip: IP, asn: 16509, ptr: ["ec2-1-2-3-4.compute-1.amazonaws.com"] }, expected: "unknown" },
  { name: "Azure ASN", input: { ip: IP, asn: 8075 }, expected: "unknown" },
  { name: "Google ASN", input: { ip: IP, asn: 15169 }, expected: "unknown" },
  { name: "Oracle ASN", input: { ip: IP, asn: 31898 }, expected: "unknown" },
  { name: "Alibaba ASN", input: { ip: IP, asn: 45102 }, expected: "unknown" },
  { name: "cloud tag only", input: { ip: IP, tags: ["cloud"] }, expected: "unknown" },
  { name: "asn-unknown tag blocks an instance PTR", input: { ip: IP, tags: ["asn-unknown"], ptr: ["ec2-93-184-216-34.compute-1.amazonaws.com"] }, expected: "unknown" },
  { name: "asn-unknown tag blocks a VPS ASN", input: { ip: IP, asn: 24940, tags: ["asn-unknown"] }, expected: "unknown" },
  { name: "nothing known", input: { ip: IP }, expected: "unknown" },
  { name: "unknown ASN without owner match", input: { ip: IP, asn: 64999 }, expected: "unknown" },
  { name: "owner match but no ASN", input: { ip: IP, holderIsOwner: true }, expected: "unknown" },
  { name: "private address", input: { ip: "10.0.0.1", asn: 24940 }, expected: "unknown" },
  { name: "metadata address", input: { ip: "169.254.169.254" }, expected: "unknown" },
  { name: "invalid literal", input: { ip: "0x7f.1" }, expected: "unknown" },
  { name: "documentation range", input: { ip: "192.0.2.1", asn: 24940 }, expected: "unknown" },
  // Dedicated
  { name: "unshared ASN whose holder is the investigated org", input: { ip: IP, asn: 64999, holderIsOwner: true }, expected: "dedicated", eligible: true },
  { name: "dedicated via node attrs", input: { ip: IP, node: ipNode({ attrs: { asn: "AS64999" } }), holderIsOwner: true }, expected: "dedicated", eligible: true },
  { name: "owner match cannot override a CDN", input: { ip: IP, asn: 13335, holderIsOwner: true }, expected: "cdn" },
  { name: "owner match cannot override cohosting", input: { ip: IP, asn: 64999, holderIsOwner: true, foreignDomainCount: 40 }, expected: "cohosted" },
];

describe("classifyExposure", () => {
  it.each(CASES)("$name -> $expected", ({ input, expected, provider, eligible }) => {
    const v = classifyExposure(full(input));
    expect(v.exposure).toBe(expected);
    if (provider) expect(v.provider).toBe(provider);
    expect(v.portScanEligible).toBe(eligible ?? false);
    expect(v.reasons.length).toBeGreaterThan(0);
    expect(EXPOSURE_CLASSES).toContain(v.exposure);
  });

  it("only dedicated and iaas are ever port scan eligible", () => {
    for (const c of CASES) {
      const v = classifyExposure(full(c.input));
      expect(v.portScanEligible).toBe(v.exposure === "dedicated" || v.exposure === "iaas");
    }
  });

  it("every ASN of the shared-infrastructure table classifies to something other than dedicated", () => {
    const table: [number, ExposureClass][] = [
      [13335, "cdn"], [20940, "cdn"], [16625, "cdn"], [54113, "cdn"], [19551, "cdn"], [30148, "cdn"], [15133, "cdn"], [60068, "cdn"], [64502, "cdn"],
      [16509, "unknown"], [14618, "unknown"], [15169, "unknown"], [396982, "unknown"], [8075, "unknown"], [31898, "unknown"], [45102, "unknown"],
      [14061, "unknown"], [16276, "unknown"], [24940, "unknown"], [63949, "unknown"], [20473, "unknown"],
    ];
    for (const [asn, expected] of table) {
      expect(classifyExposure(full({ ip: IP, asn, holderIsOwner: true })).exposure, `AS${asn}`).toBe(expected);
    }
  });

  it("the A2 forgery scenario: an attacker CNAME to a platform can only make the target stricter", () => {
    // An attacker domain pointing at a victim IP cannot turn it into a scannable class by adding names.
    const victim = classifyExposure(full({ ip: IP, asn: 16509 }));
    expect(victim.portScanEligible).toBe(false);
    const withForgedPtr = classifyExposure(full({ ip: IP, asn: 16509, ptr: ["ec2-10-0-0-1.compute-1.amazonaws.com"] }));
    expect(withForgedPtr.portScanEligible).toBe(false);
  });

  it("is pure: the input node is not modified", () => {
    const node = ipNode({ attrs: { asn: 24940, tags: ["x"] } });
    const copy = structuredClone(node);
    classifyExposure(full({ ip: IP, node }));
    expect(node).toEqual(copy);
  });

  it("reads provider tags from node attrs and node tags", () => {
    expect(classifyExposure(full({ ip: IP, node: ipNode({ tags: ["cdn"] }) })).exposure).toBe("cdn");
    expect(classifyExposure(full({ ip: IP, node: ipNode({ attrs: { tags: ["asn-unknown", 5] } }), asn: 24940 })).exposure).toBe("unknown");
  });

  // @fix RA-M7 | author: writer-A2
  describe("missing evidence fails closed", () => {
    const iaasInput = { ip: IP, asn: 16509, ptr: ["ec2-93-184-216-34.compute-1.amazonaws.com"] };
    const cleanDedicated = { ip: IP, asn: 64999, holderIsOwner: true };

    it("the fully supplied baselines classify as iaas and dedicated", () => {
      expect(classifyExposure(full(iaasInput)).exposure).toBe("iaas");
      expect(classifyExposure(full(cleanDedicated)).exposure).toBe("dedicated");
    });

    it.each([
      ["ptr undefined", { ptr: undefined }],
      ["ptr null", { ptr: null }],
      ["ptr not an array", { ptr: "ec2-93-184-216-34.compute-1.amazonaws.com" }],
      ["ptr with a non-string", { ptr: [5] }],
      ["cnameTargets undefined", { cnameTargets: undefined }],
      ["cnameTargets not an array", { cnameTargets: {} }],
      ["foreignDomainCount undefined", { foreignDomainCount: undefined }],
      ["foreignDomainCount NaN", { foreignDomainCount: Number.NaN }],
      ["foreignDomainCount Infinity", { foreignDomainCount: Number.POSITIVE_INFINITY }],
      ["foreignDomainCount negative", { foreignDomainCount: -1 }],
      ["foreignDomainCount a string", { foreignDomainCount: "0" }],
      ["holderIsOwner undefined", { holderIsOwner: undefined }],
      ["holderIsOwner a string", { holderIsOwner: "true" }],
    ])("%s gives unknown and never port scan eligible, for iaas and dedicated evidence alike", (_label, patch) => {
      for (const base of [iaasInput, cleanDedicated]) {
        const v = classifyExposure({ ...full(base), ...patch } as unknown as ExposureInput);
        expect(v.exposure).toBe("unknown");
        expect(v.portScanEligible).toBe(false);
        expect(v.reasons[0]).toMatch(/missing or invalid evidence/);
      }
    });

    it("a field absent from the object (not just undefined) is also refused", () => {
      const partial = { ip: IP, asn: 16509, ptr: ["ec2-93-184-216-34.compute-1.amazonaws.com"], foreignDomainCount: 0, holderIsOwner: false };
      expect(classifyExposure(partial as unknown as ExposureInput).exposure).toBe("unknown");
    });

    it("an ec2 PTR without CNAME evidence is unknown; with an ELB CNAME it is paas", () => {
      const noCname: Partial<ExposureInput> = full(iaasInput);
      delete noCname.cnameTargets;
      expect(classifyExposure(noCname as ExposureInput).exposure).toBe("unknown");
      expect(classifyExposure(full({ ...iaasInput, cnameTargets: ["lb-1.eu-west-1.elb.amazonaws.com"] })).exposure).toBe("paas");
    });

    it("a VPS-provider ASN alone is never iaas (OVH, Hetzner, DigitalOcean, Linode, Vultr)", () => {
      for (const asn of [16276, 24940, 14061, 63949, 20473]) {
        const v = classifyExposure(full({ ip: IP, asn }));
        expect(v.exposure, "AS" + asn).toBe("unknown");
        expect(v.portScanEligible).toBe(false);
      }
    });

    it("an instance PTR that encodes another address does not make iaas", () => {
      expect(classifyExposure(full({ ip: IP, asn: 24940, ptr: ["static.1.2.3.4.clients.your-server.de"] })).exposure).toBe("unknown");
    });

    it("malformed evidence on a CDN address is still not port scan eligible", () => {
      const v = classifyExposure({ ...full({ ip: IP, asn: 13335 }), foreignDomainCount: Number.NaN });
      expect(v.portScanEligible).toBe(false);
    });
  });
});
