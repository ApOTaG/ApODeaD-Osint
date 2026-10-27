// @part W04 Providers C: URLScan.io | author: writer-04 | integrated: I1
import { describe, expect, it } from "vitest";
import { HttpError, type HttpClient, type HttpResponse } from "../core/http";
import { edgeKey, nodeKey, type ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import searchFixture from "./__fixtures__/urlscan/search.json";
import { isBlockedIp } from "../core/ssrf";
import { buildUrlscanQuery, createUrlscanProvider, parseUrlscanSearch, urlscanProvider } from "./urlscan";
import type { AddressPolicy } from "./shared";

/** Fixtures use reserved documentation addresses, which the strict policy blocks: tests lift exactly those ranges. */
const DOC_RANGES = [/^192\.0\.2\./, /^198\.51\.100\./, /^203\.0\.113\./, /^2001:db8:/];
const docsOpen: AddressPolicy = { isBlockedIp: (ip) => !DOC_RANGES.some((r) => r.test(ip)) && isBlockedIp(ip) };
const urlscan = createUrlscanProvider({ policy: docsOpen });

const NOW = new Date("2026-04-01T12:00:00.000Z");
const META = { observedAt: NOW.toISOString(), apiUrl: buildUrlscanQuery("acme-demo.example") };

interface Call { url: string; headers: Record<string, string> }
function stubHttp(respond: (url: string) => { status: number; body: unknown }, calls: Call[] = []): HttpClient {
  return {
    async get(url, opts) {
      calls.push({ url, headers: opts?.headers ?? {} });
      const { status, body } = respond(url);
      const res: HttpResponse = {
        status,
        headers: {},
        text: async () => JSON.stringify(body),
        json: async () => body,
      };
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

describe("parseUrlscanSearch", () => {
  const out = parseUrlscanSearch(searchFixture, "acme-demo.example", META, docsOpen);
  const entities = out?.entities ?? [];
  const edges = out?.edges ?? [];
  const find = (type: string, value: string) => entities.find((e) => e.type === type && e.value === value);

  it("extracts in-scope subdomains with subdomain_of edges to the seed", () => {
    for (const host of ["www.acme-demo.example", "shop.acme-demo.example", "staging.acme-demo.example", "api.acme-demo.example"]) {
      expect(find("subdomain", host), host).toBeDefined();
      expect(edges.some((e) => e.type === "subdomain_of" && e.from.value === host && e.to.value === "acme-demo.example")).toBe(true);
    }
  });

  it("maps page.ip to resolves_to and attaches asn data to the ip entity", () => {
    const ip = find("ip", "192.0.2.10");
    expect(ip?.attrs).toMatchObject({ asn: "AS64496", asnName: "EXAMPLE-NET, ZZ" });
    expect(edges.some((e) => e.type === "resolves_to" && e.from.value === "acme-demo.example" && e.to.value === "192.0.2.10")).toBe(true);
    expect(edges.some((e) => e.type === "resolves_to" && e.from.value === "www.acme-demo.example" && e.to.value === "192.0.2.10")).toBe(true);
    expect(entities.some((e) => e.type === "asn")).toBe(false);
  });

  it("drops non-public IPs but keeps the host", () => {
    expect(find("ip", "10.0.0.5")).toBeUndefined();
    expect(find("subdomain", "api.acme-demo.example")).toBeDefined();
  });

  it("emits technologies from page.server and wappa processors", () => {
    for (const t of ["nginx", "Apache/2.4.58", "WordPress", "PHP"]) expect(find("technology", t), t).toBeDefined();
    expect(edges.some((e) => e.type === "runs_technology" && e.from.value === "shop.acme-demo.example" && e.to.value === "WordPress")).toBe(true);
  });

  it("does not create nodes for out-of-scope hosts (including suffix look-alikes); lists them on the seed", () => {
    expect(entities.some((e) => e.value.includes("partner-site"))).toBe(false);
    expect(entities.some((e) => e.value === "notacme-demo.example")).toBe(false);
    expect(entities.some((e) => e.value === "203.0.113.44")).toBe(false);
    expect(find("domain", "acme-demo.example")?.attrs).toMatchObject({ relatedDomains: ["cdn.partner-site.example", "notacme-demo.example"] });
  });

  it("drops malformed rows without failing", () => {
    expect(entities.some((e) => e.value === "192.0.2.99")).toBe(false);
  });

  it("gives every entity and edge matching evidence with no secrets", () => {
    const about = new Set((out?.evidence ?? []).flatMap((ev) => ev.about));
    for (const e of entities) expect(about.has(nodeKey(e)), nodeKey(e)).toBe(true);
    for (const e of edges) expect(about.has(edgeKey(e.type, e.from, e.to)), e.type).toBe(true);
    for (const ev of out?.evidence ?? []) {
      expect(ev.source).toBe("urlscan");
      expect(ev.observedAt).toBe(NOW.toISOString());
      expect(ev.apiUrl).toBe(META.apiUrl);
    }
  });

  it("returns null for an unusable envelope", () => {
    expect(parseUrlscanSearch({ nope: true }, "acme-demo.example", META)).toBeNull();
    expect(parseUrlscanSearch(null, "acme-demo.example", META)).toBeNull();
  });

  it("caps output at 500 entities", () => {
    const results = Array.from({ length: 700 }, (_, i) => ({
      task: { domain: `h${i}.acme-demo.example` },
      page: { domain: `h${i}.acme-demo.example`, ip: `198.51.${Math.floor(i / 250)}.${(i % 250) + 1}` },
    }));
    const big = parseUrlscanSearch({ results }, "acme-demo.example", META, docsOpen);
    expect(big?.entities?.length).toBeLessThanOrEqual(500);
  });
});

describe("urlscan IP validation (core/ssrf policy)", () => {
  const ipsFor = (ips: string[], policy?: AddressPolicy) => {
    const results = ips.map((ip, i) => ({ task: { domain: `h${i}.acme-demo.example` }, page: { domain: `h${i}.acme-demo.example`, ip } }));
    return (parseUrlscanSearch({ results }, "acme-demo.example", META, policy)?.entities ?? []).filter((e) => e.type === "ip").map((e) => e.value);
  };

  it("drops malformed, non-canonical and blocked addresses", () => {
    const bad = ["1:2:3", "a::b::c", "0:0:0:0:0:0:0:1", "::1", "::", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "192.0.0.5", "198.18.0.1", "198.19.255.1", "10.1.2.3", "100.64.0.1",
      "127.0.0.1", "169.254.169.254", "224.0.0.1", "255.255.255.255", "0177.0.0.1", "2130706433", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "2001:db8::1%eth0", "[2001:db8::1]"];
    expect(ipsFor(bad)).toEqual([]);
    expect(ipsFor(bad, docsOpen)).toEqual([]);
  });

  it("canonicalizes IPv6 so equal addresses merge", () => {
    expect(ipsFor(["2001:0DB8:0:0:0:0:0:0010", "2001:db8::10"], docsOpen)).toEqual(["2001:db8::10"]);
    expect(ipsFor(["2606:4700:4700::1111"])).toEqual(["2606:4700:4700::1111"]);
  });

  it("strict by default: documentation ranges are blocked, public addresses kept; a lifted policy admits the ranges", () => {
    const all = ["192.0.2.7", "198.51.100.7", "203.0.113.7", "2001:db8::7", "93.184.216.34"];
    expect(ipsFor(all)).toEqual(["93.184.216.34"]);
    expect(ipsFor(all, docsOpen).sort()).toEqual([...all].sort());
  });

  it("the default provider applies the strict policy end to end", async () => {
    const http = stubHttp(() => ({ status: 200, body: searchFixture }));
    const [strictOut] = await collect(urlscanProvider.run({ type: "domain", value: "acme-demo.example" }, ctxFor(http)));
    expect(strictOut?.entities?.some((e) => e.type === "ip")).toBe(false);
    const [openOut] = await collect(urlscan.run({ type: "domain", value: "acme-demo.example" }, ctxFor(http)));
    expect(openOut?.entities?.some((e) => e.type === "ip" && e.value === "192.0.2.10")).toBe(true);
  });
});

describe("urlscanProvider", () => {
  it("declares a precise contract", () => {
    expect(urlscanProvider.id).toBe("urlscan");
    expect(urlscanProvider.allowedHosts).toEqual(["urlscan.io"]);
    expect(urlscanProvider.keyEnv).toBe("URLSCAN_API_KEY");
    expect(urlscanProvider.keyRequired).toBe(false);
    expect(urlscanProvider.supports("domain")).toBe(true);
    for (const t of ["subdomain", "ip", "asn", "organization", "url"] as const) expect(urlscanProvider.supports(t)).toBe(false);
  });

  it("queries only the search API with GET and never leaks the key into evidence", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: searchFixture }), calls);
    const outputs = await collect(urlscan.run({ type: "domain", value: "Acme-Demo.example." }, ctxFor(http, "sk-secret-123")));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://urlscan.io/api/v1/search/?q=domain%3Aacme-demo.example&size=100");
    expect(calls[0]?.url).not.toMatch(/scan\/?$|\/scan\//);
    expect(calls[0]?.headers["API-Key"]).toBe("sk-secret-123");
    expect(JSON.stringify(outputs)).not.toContain("sk-secret-123");
    expect(outputs).toHaveLength(1);
    expect(outputs[0]?.entities?.length).toBeGreaterThan(0);
  });

  it("sends no API-Key header without a key", async () => {
    const calls: Call[] = [];
    await collect(urlscan.run({ type: "domain", value: "acme-demo.example" }, ctxFor(stubHttp(() => ({ status: 200, body: { results: [] } }), calls))));
    expect(calls[0]?.headers).not.toHaveProperty("API-Key");
  });

  it("does nothing for unsupported entity types or invalid domains", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: { results: [] } }), calls);
    expect(await collect(urlscan.run({ type: "ip", value: "192.0.2.1" }, ctxFor(http)))).toEqual([]);
    expect(await collect(urlscan.run({ type: "domain", value: "bad domain&q=x" }, ctxFor(http)))).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  it("surfaces 429 as a retryable rate_limited error and 4xx as non-retryable", async () => {
    const limited = collect(urlscan.run({ type: "domain", value: "acme-demo.example" }, ctxFor(stubHttp(() => ({ status: 429, body: {} })))));
    await expect(limited).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    const denied = collect(urlscan.run({ type: "domain", value: "acme-demo.example" }, ctxFor(stubHttp(() => ({ status: 400, body: {} })))));
    await expect(denied).rejects.toBeInstanceOf(HttpError);
    await expect(denied).rejects.toMatchObject({ retryable: false });
  });

  it("fails clearly on an unexpected response shape", async () => {
    const run = collect(urlscan.run({ type: "domain", value: "acme-demo.example" }, ctxFor(stubHttp(() => ({ status: 200, body: "oops" })))));
    await expect(run).rejects.toMatchObject({ retryable: false });
  });
});
