// @part W04 Providers C: AlienVault OTX | author: writer-04 | integrated: I1
import { describe, expect, it } from "vitest";
import type { HttpClient, HttpResponse } from "../core/http";
import { edgeKey, nodeKey, type ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import passiveDns from "./__fixtures__/otx/passive_dns.json";
import urlList from "./__fixtures__/otx/url_list.json";
import ipPassiveDns from "./__fixtures__/otx/ip_passive_dns.json";
import { isBlockedIp } from "../core/ssrf";
import { buildOtxEndpoints, createOtxProvider, otxProvider, parseOtxPassiveDns, parseOtxUrlList } from "./otx";
import { classifyHost as hostType, type AddressPolicy } from "./shared";

/** Fixtures use reserved documentation addresses, which the strict policy blocks: tests lift exactly those ranges. */
const DOC_RANGES = [/^192\.0\.2\./, /^198\.51\.100\./, /^203\.0\.113\./, /^2001:db8:/];
const docsOpen: AddressPolicy = { isBlockedIp: (ip) => !DOC_RANGES.some((r) => r.test(ip)) && isBlockedIp(ip) };
const otx = createOtxProvider({ policy: docsOpen });

const NOW = new Date("2026-04-01T12:00:00.000Z");
const META = { observedAt: NOW.toISOString(), apiUrl: "https://otx.alienvault.com/api/v1/indicators/domain/acme-demo.example/passive_dns" };
const DOMAIN = { type: "domain", value: "acme-demo.example" } as const;

interface Call { url: string; headers: Record<string, string> }
function stubHttp(respond: (url: string) => { status: number; body: unknown }, calls: Call[] = []): HttpClient {
  return {
    async get(url, opts) {
      calls.push({ url, headers: opts?.headers ?? {} });
      const { status, body } = respond(url);
      const res: HttpResponse = { status, headers: {}, text: async () => JSON.stringify(body), json: async () => body };
      return res;
    },
  };
}
function ctxFor(http: HttpClient, apiKey?: string): ProviderContext {
  return { http, signal: new AbortController().signal, now: () => NOW, apiKey, log: () => undefined };
}
async function collect(iter: AsyncIterable<ProviderOutput>): Promise<ProviderOutput[]> {
  const all: ProviderOutput[] = [];
  for await (const o of iter) all.push(o);
  return all;
}

describe("parseOtxPassiveDns (domain seed)", () => {
  const out = parseOtxPassiveDns(passiveDns, DOMAIN, META, docsOpen);
  const entities = out?.entities ?? [];
  const edges = out?.edges ?? [];
  const hasEdge = (type: string, from: string, to: string) => edges.some((e) => e.type === type && e.from.value === from && e.to.value === to);

  it("maps A and AAAA records to resolves_to with first/last seen", () => {
    expect(hasEdge("resolves_to", "acme-demo.example", "192.0.2.10")).toBe(true);
    expect(hasEdge("resolves_to", "www.acme-demo.example", "192.0.2.11")).toBe(true);
    expect(hasEdge("resolves_to", "www.acme-demo.example", "2001:db8::10")).toBe(true);
    const edge = edges.find((e) => e.type === "resolves_to" && e.to.value === "192.0.2.11");
    expect(edge?.attrs).toMatchObject({ firstSeen: "2025-03-10T00:00:00.000Z", lastSeen: "2026-01-15T00:00:00.000Z", recordType: "A" });
  });

  it("maps CNAME records to cname_to, including third-party targets", () => {
    expect(hasEdge("cname_to", "assets.acme-demo.example", "acme-demo.example.edge-cdn.example.net")).toBe(true);
    expect(hasEdge("cname_to", "shop.acme-demo.example", "old-shop.vendor-demo.example")).toBe(true);
  });

  it("emits in-scope hostnames as subdomains with subdomain_of edges", () => {
    for (const h of ["www.acme-demo.example", "assets.acme-demo.example", "shop.acme-demo.example"]) {
      expect(entities.some((e) => e.type === "subdomain" && e.value === h), h).toBe(true);
      expect(hasEdge("subdomain_of", h, "acme-demo.example")).toBe(true);
    }
  });

  it("ignores NS records, out-of-scope hostnames, invalid hosts, loopback IPs and malformed rows", () => {
    expect(entities.some((e) => e.value === "ns1.acme-demo.example")).toBe(false);
    expect(entities.some((e) => e.value.includes("example.org"))).toBe(false);
    expect(entities.some((e) => e.value === "192.0.2.50" || e.value === "192.0.2.60")).toBe(false);
    expect(entities.some((e) => e.value === "127.0.0.1")).toBe(false);
    expect(entities.some((e) => e.value === "api.acme-demo.example")).toBe(false);
  });

  it("has evidence for every entity and edge and stores no pulse/attribution fields", () => {
    const about = new Set((out?.evidence ?? []).flatMap((ev) => ev.about));
    for (const e of entities) expect(about.has(nodeKey(e)), nodeKey(e)).toBe(true);
    for (const e of edges) expect(about.has(edgeKey(e.type, e.from, e.to)), e.type).toBe(true);
    expect(JSON.stringify(out)).not.toMatch(/pulse|adversar|actor|flag_title|Zedland/i);
    for (const ev of out?.evidence ?? []) expect(ev.source).toBe("otx");
  });

  it("returns null on a bad envelope", () => {
    expect(parseOtxPassiveDns({ passive_dns: "x" }, DOMAIN, META, docsOpen)).toBeNull();
  });

  it("caps at 500 entities", () => {
    const rows = Array.from({ length: 800 }, (_, i) => ({ address: `198.51.${Math.floor(i / 250)}.${(i % 250) + 1}`, hostname: `h${i}.acme-demo.example`, record_type: "A" }));
    expect(parseOtxPassiveDns({ passive_dns: rows }, DOMAIN, META, docsOpen)?.entities?.length).toBeLessThanOrEqual(500);
  });
});

describe("otx IP validation (core/ssrf policy)", () => {
  const ipsFor = (addrs: Array<[string, string]>, policy?: AddressPolicy) => {
    const rows = addrs.map(([address, record_type], i) => ({ address, hostname: `h${i}.acme-demo.example`, record_type }));
    return (parseOtxPassiveDns({ passive_dns: rows }, DOMAIN, META, policy)?.entities ?? []).filter((e) => e.type === "ip").map((e) => e.value);
  };

  it("drops malformed, non-canonical and blocked addresses", () => {
    const bad = ["1:2:3", "a::b::c", "0:0:0:0:0:0:0:1", "::1", "fe80::1", "fc00::1", "192.0.0.9", "198.18.5.5", "198.19.0.1", "10.0.0.1", "172.16.0.1", "100.100.100.100", "0x7f.1", "1.2.3", "300.1.1.1"];
    expect(ipsFor(bad.map((a) => [a, a.includes(":") ? "AAAA" : "A"]))).toEqual([]);
  });

  it("canonicalizes IPv6", () => {
    expect(ipsFor([["2001:0db8:0000:0000:0000:0000:0000:0010", "AAAA"], ["2001:DB8::10", "AAAA"]], docsOpen)).toEqual(["2001:db8::10"]);
    expect(ipsFor([["2606:4700:0000:0000:0000:0000:0000:1111", "AAAA"]])).toEqual(["2606:4700::1111"]);
  });
});

describe("otx address policy", () => {
  it("is strict by default: documentation ranges are blocked, public addresses kept, a lifted policy admits the ranges", () => {
    const rows = [["192.0.2.7", "A"], ["198.51.100.7", "A"], ["2001:db8::7", "AAAA"], ["93.184.216.34", "A"]] as Array<[string, string]>;
    const run = (policy?: AddressPolicy) => {
      const body = { passive_dns: rows.map(([address, record_type], i) => ({ address, hostname: `h${i}.acme-demo.example`, record_type })) };
      return (parseOtxPassiveDns(body, DOMAIN, META, policy)?.entities ?? []).filter((e) => e.type === "ip").map((e) => e.value).sort();
    };
    expect(run()).toEqual(["93.184.216.34"]);
    expect(run(docsOpen)).toEqual(["192.0.2.7", "198.51.100.7", "2001:db8::7", "93.184.216.34"]);
  });

  it("the default provider does not request or accept blocked seeds", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: { passive_dns: [] } }), calls);
    expect(await collect(otxProvider.run({ type: "ip", value: "192.0.2.10" }, ctxFor(http)))).toEqual([]);
    expect(calls).toHaveLength(0);
    expect(await collect(otx.run({ type: "ip", value: "192.0.2.10" }, ctxFor(http)))).toHaveLength(1);
  });

  it("canonicalizes a non-canonical IPv6 seed even when the parser is called directly", () => {
    const rows = [{ address: "2001:db8::1", hostname: "v6.acme-demo.example", record_type: "AAAA", last: "2026-03-01T00:00:00" }];
    for (const seed of ["2001:0DB8:0:0:0:0:0:1", "2001:db8:0000::1", "2001:DB8::1"]) {
      const out = parseOtxPassiveDns({ passive_dns: rows }, { type: "ip", value: seed }, META, docsOpen);
      expect(out?.entities?.map((e) => e.value), seed).toEqual(["v6.acme-demo.example"]);
      expect(out?.edges?.[0]?.to).toEqual({ type: "ip", value: "2001:db8::1" });
    }
    expect(parseOtxPassiveDns({ passive_dns: rows }, { type: "ip", value: "not-an-ip" }, META, docsOpen)?.entities).toEqual([]);
  });
});

describe("parseOtxPassiveDns (ip seed)", () => {
  const out = parseOtxPassiveDns(ipPassiveDns, { type: "ip", value: "192.0.2.10" }, META, docsOpen);

  it("emits only recent hostnames that resolved to the IP, flagged as reverse hints", () => {
    const edges = out?.edges ?? [];
    expect(edges.filter((e) => e.type === "resolves_to")).toHaveLength(2);
    expect(out?.entities?.some((e) => e.value === "other-tenant.example.net")).toBe(false); // last seen > 12 months before NOW
    expect(out?.entities?.every((e) => (e.attrs as { viaReverse?: boolean }).viaReverse === true && (e.confidence ?? 1) <= 0.4)).toBe(true);
    expect(edges.every((e) => (e.attrs as { viaReverse?: boolean }).viaReverse === true && (e.confidence ?? 1) <= 0.4)).toBe(true);
    expect(edges.every((e) => e.to.type === "ip" && e.to.value === "192.0.2.10")).toBe(true);
    expect(out?.entities?.find((e) => e.value === "acme-demo.example")?.type).toBe("domain");
    expect(out?.entities?.find((e) => e.value === "mail.acme-demo.example")?.type).toBe("subdomain");
  });
});

describe("parseOtxPassiveDns reverse cap and window", () => {
  const ip = { type: "ip", value: "192.0.2.10" } as const;

  it("caps reverse hostnames at 25, keeping the most recent", () => {
    const rows = Array.from({ length: 600 }, (_, i) => ({
      address: "192.0.2.10",
      hostname: `tenant${i}.example.net`,
      record_type: "A",
      last: new Date(Date.UTC(2026, 0, 1) + i * 3_600_000).toISOString(),
    }));
    const out = parseOtxPassiveDns({ passive_dns: rows }, ip, META, docsOpen);
    expect(out?.entities).toHaveLength(25);
    expect(out?.edges).toHaveLength(25);
    const hosts = (out?.entities ?? []).map((e) => e.value);
    expect(hosts).toContain("tenant599.example.net");
    expect(hosts).not.toContain("tenant0.example.net");
  });

  it("uses the run time for the 12 month window and drops rows without a last-seen date", () => {
    const rows = [
      { address: "192.0.2.10", hostname: "fresh.example.net", record_type: "A", last: "2025-06-01T00:00:00" },
      { address: "192.0.2.10", hostname: "stale.example.net", record_type: "A", last: "2025-03-31T00:00:00" },
      { address: "192.0.2.10", hostname: "undated.example.net", record_type: "A" },
    ];
    const out = parseOtxPassiveDns({ passive_dns: rows }, ip, META, docsOpen);
    expect((out?.entities ?? []).map((e) => e.value)).toEqual(["fresh.example.net"]);
    const later = parseOtxPassiveDns({ passive_dns: rows }, ip, { ...META, observedAt: "2027-01-01T00:00:00.000Z" }, docsOpen);
    expect(later?.entities).toEqual([]);
  });

  it("types hostnames with a small multi-label suffix list", () => {
    expect(hostType("example.com")).toBe("domain");
    expect(hostType("www.example.com")).toBe("subdomain");
    expect(hostType("example.co.uk")).toBe("domain");
    expect(hostType("www.example.co.uk")).toBe("subdomain");
  });
});

describe("parseOtxUrlList", () => {
  const out = parseOtxUrlList(urlList, DOMAIN, { ...META, apiUrl: "https://otx.alienvault.com/api/v1/indicators/domain/acme-demo.example/url_list?limit=100&page=1" });

  it("extracts only in-scope hostnames and never stores URLs", () => {
    const values = (out?.entities ?? []).map((e) => e.value).sort();
    expect(values).toEqual(["portal.acme-demo.example", "vpn.acme-demo.example"]);
    expect(out?.entities?.every((e) => e.type === "subdomain")).toBe(true);
    expect(JSON.stringify(out)).not.toContain("session=abc123");
    expect((out?.entities ?? []).some((e) => e.type === "url")).toBe(false);
  });

  it("returns null for bad envelopes and nothing for ip seeds", () => {
    expect(parseOtxUrlList([], DOMAIN, META)).toBeNull();
    expect(parseOtxUrlList(urlList, { type: "ip", value: "192.0.2.10" }, META)?.entities).toEqual([]);
  });
});

describe("buildOtxEndpoints", () => {
  it("builds the documented indicator URLs", () => {
    expect(buildOtxEndpoints(DOMAIN).map((e) => e.url)).toEqual([
      "https://otx.alienvault.com/api/v1/indicators/domain/acme-demo.example/passive_dns",
      "https://otx.alienvault.com/api/v1/indicators/domain/acme-demo.example/url_list?limit=100&page=1",
    ]);
    expect(buildOtxEndpoints({ type: "subdomain", value: "www.acme-demo.example" })[0]?.url).toContain("/hostname/www.acme-demo.example/");
    expect(buildOtxEndpoints({ type: "ip", value: "192.0.2.10" }).map((e) => e.url)).toEqual(["https://otx.alienvault.com/api/v1/indicators/IPv4/192.0.2.10/passive_dns"]);
    expect(buildOtxEndpoints({ type: "ip", value: "2001:db8::10" })[0]?.url).toContain("/IPv6/2001%3Adb8%3A%3A10/");
  });
});

describe("otxProvider", () => {
  it("declares a precise contract", () => {
    expect(otxProvider.id).toBe("otx");
    expect(otxProvider.allowedHosts).toEqual(["otx.alienvault.com"]);
    expect(otxProvider.keyEnv).toBe("OTX_API_KEY");
    expect(otxProvider.keyRequired).toBe(false);
    for (const t of ["domain", "subdomain", "ip"] as const) expect(otxProvider.supports(t)).toBe(true);
    for (const t of ["asn", "organization", "url", "netblock"] as const) expect(otxProvider.supports(t)).toBe(false);
  });

  it("queries passive_dns then url_list with the key header only", async () => {
    const calls: Call[] = [];
    const http = stubHttp((url) => ({ status: 200, body: url.includes("passive_dns") ? passiveDns : urlList }), calls);
    const outputs = await collect(otx.run(DOMAIN, ctxFor(http, "otx-secret-key")));
    expect(outputs).toHaveLength(2);
    expect(calls.map((c) => c.url.includes("passive_dns"))).toEqual([true, false]);
    expect(calls.every((c) => c.headers["X-OTX-API-KEY"] === "otx-secret-key")).toBe(true);
    expect(JSON.stringify(outputs)).not.toContain("otx-secret-key");
    expect(calls.every((c) => !c.url.includes("otx-secret-key"))).toBe(true);
  });

  it("sends no key header when none is configured", async () => {
    const calls: Call[] = [];
    await collect(otx.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 200, body: { passive_dns: [], url_list: [] } }), calls))));
    expect(calls.every((c) => !("X-OTX-API-KEY" in c.headers))).toBe(true);
  });

  it("treats 404 as no data and surfaces 429/5xx as retryable", async () => {
    expect(await collect(otx.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 404, body: {} })))))).toEqual([]);
    await expect(collect(otx.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 429, body: {} })))))).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    await expect(collect(otx.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 503, body: {} })))))).rejects.toMatchObject({ retryable: true });
    await expect(collect(otx.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 403, body: {} })))))).rejects.toMatchObject({ retryable: false });
  });

  it("skips private IP seeds and unsupported types without any request", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: {} }), calls);
    expect(await collect(otx.run({ type: "ip", value: "10.1.2.3" }, ctxFor(http)))).toEqual([]);
    expect(await collect(otx.run({ type: "asn", value: "AS64496" }, ctxFor(http)))).toEqual([]);
    expect(calls).toHaveLength(0);
  });
});
