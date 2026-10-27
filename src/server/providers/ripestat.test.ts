// @part W03 Providers B: RIPEstat | author: writer-03 | integrated: I1
import { describe, expect, it, vi } from "vitest";
import { HttpError } from "../core/http";
import type { HttpClient, HttpResponse } from "../core/http";
import { EvidenceSchema, ProviderOutputSchema, edgeKey, nodeKey } from "../core/types";
import type { ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import networkInfo from "./__fixtures__/ripestat/network-info.json";
import prefixOverview from "./__fixtures__/ripestat/prefix-overview.json";
import geoloc from "./__fixtures__/ripestat/geoloc.json";
import asOverview from "./__fixtures__/ripestat/as-overview.json";
import announcedPrefixes from "./__fixtures__/ripestat/announced-prefixes.json";
import errorBody from "./__fixtures__/ripestat/error.json";
import {
  createRipestatProvider,
  parseAnnouncedPrefixes,
  parseAsOverview,
  parseGeolocCountries,
  parseNetworkInfo,
  parsePrefixOverview,
  ripestatProvider,
} from "./ripestat";
import {
  OutputBuilder,
  canonicalIp,
  canonicalPrefix,
  getJson,
  isCidr,
  isIpAddress,
  organizationFromHolder,
  parseAsn,
  parseCidr,
  strictAddressPolicy,
} from "./shared";

type Route = { match: string; reply: unknown | (() => Promise<HttpResponse>) };

/** The documentation ranges used by the fixtures are (correctly) non-public, so run tests lift the policy. */
const provider = createRipestatProvider({
  policy: { isBlockedIp: () => false, isBlockedPrefix: () => false },
});

function response(status: number, body: unknown): HttpResponse {
  return { status, headers: {}, text: async () => JSON.stringify(body), json: async () => body };
}

function stubHttp(routes: Route[]): { http: HttpClient; urls: string[] } {
  const urls: string[] = [];
  const http: HttpClient = {
    async get(url) {
      urls.push(url);
      const route = routes.find((r) => url.includes(r.match));
      if (!route) throw new HttpError(`no stub for ${url}`, "network");
      return typeof route.reply === "function"
        ? (route.reply as () => Promise<HttpResponse>)()
        : response(200, route.reply);
    },
  };
  return { http, urls };
}

function makeCtx(http: HttpClient, signal: AbortSignal = new AbortController().signal): ProviderContext {
  return { http, signal, now: () => new Date("2026-10-26T12:00:00.000Z"), log: vi.fn() };
}

async function collect(iter: AsyncIterable<ProviderOutput>): Promise<ProviderOutput> {
  const merged: Required<ProviderOutput> = { entities: [], edges: [], evidence: [] };
  for await (const o of iter) {
    merged.entities.push(...(o.entities ?? []));
    merged.edges.push(...(o.edges ?? []));
    merged.evidence.push(...(o.evidence ?? []));
  }
  return merged;
}

function expectEvidenceCoversOutput(out: ProviderOutput): void {
  const about = new Set((out.evidence ?? []).flatMap((e) => e.about));
  for (const e of out.entities ?? []) expect(about.has(nodeKey(e))).toBe(true);
  for (const e of out.edges ?? []) expect(about.has(edgeKey(e.type, e.from, e.to))).toBe(true);
  for (const ev of out.evidence ?? []) {
    expect(EvidenceSchema.safeParse(ev).success).toBe(true);
    expect(ev.source).toBe("ripestat");
    expect(ev.observedAt).toBe("2026-10-26T12:00:00.000Z");
    expect(ev.apiUrl ?? "").not.toMatch(/key|token|secret/i);
  }
  expect(ProviderOutputSchema.safeParse(out).success).toBe(true);
}

describe("helpers", () => {
  it("validates addresses and CIDRs", () => {
    expect(isIpAddress("192.0.2.10")).toBe(true);
    expect(isIpAddress("2001:db8::1")).toBe(true);
    expect(isIpAddress("999.0.0.1")).toBe(false);
    expect(isIpAddress("192.0.2.10/24")).toBe(false);
    expect(isIpAddress("not-an-ip")).toBe(false);
    expect(isCidr("192.0.2.0/24")).toBe(true);
    expect(isCidr("2001:db8::/32")).toBe(true);
    expect(isCidr("192.0.2.0/33")).toBe(false);
    expect(isCidr("192.0.2.0")).toBe(false);
    expect(isCidr("192.0.2.0/ab")).toBe(false);
  });

  it("normalizes ASNs", () => {
    expect(parseAsn(64496)).toBe("AS64496");
    expect(parseAsn("as64496")).toBe("AS64496");
    expect(parseAsn("AS0")).toBeNull();
    expect(parseAsn("AS99999999999")).toBeNull();
    expect(parseAsn({})).toBeNull();
  });

  it("extracts the organization from an RIR holder string", () => {
    expect(organizationFromHolder("EXAMPLE-AS - Example Network Inc")).toBe("Example Network Inc");
    expect(organizationFromHolder("Example Network Inc")).toBe("Example Network Inc");
    expect(organizationFromHolder("")).toBeNull();
    expect(organizationFromHolder(undefined)).toBeNull();
  });
});

describe("parsers", () => {
  it("parses network-info and drops bad ASNs", () => {
    expect(parseNetworkInfo(networkInfo)).toEqual({ prefix: "192.0.2.0/24", asns: ["AS64496"] });
    expect(parseNetworkInfo({ status: "ok", data: { asns: ["x", 64500], prefix: "bogus" } })).toEqual({
      prefix: null,
      asns: ["AS64500"],
    });
  });

  it("returns null for error envelopes and garbage", () => {
    expect(parseNetworkInfo(errorBody)).toBeNull();
    expect(parseNetworkInfo("nope")).toBeNull();
    expect(parseAsOverview(null)).toBeNull();
  });

  it("parses prefix-overview rows and drops malformed ones", () => {
    const parsed = parsePrefixOverview(prefixOverview);
    expect(parsed?.announced).toBe(true);
    expect(parsed?.asns).toEqual([
      { asn: "AS64496", holder: "EXAMPLE-AS - Example Network Inc" },
      { asn: "AS64497", holder: "SECOND-AS - Second Example Carrier Ltd" },
    ]);
  });

  it("parses as-overview", () => {
    expect(parseAsOverview(asOverview)).toEqual({
      holder: "EXAMPLE-AS - Example Network Inc",
      organization: "Example Network Inc",
      announced: true,
    });
  });

  it("parses announced-prefixes and drops invalid prefixes", () => {
    expect(parseAnnouncedPrefixes(announcedPrefixes)).toEqual([
      "192.0.2.0/24",
      "198.51.100.0/24",
      "2001:db8::/32",
    ]);
  });

  it("keeps only valid distinct country codes from geoloc", () => {
    expect(parseGeolocCountries(geoloc)).toEqual(["QQ", "ZZ"]);
  });
});

describe("ripestatProvider metadata", () => {
  it("is precise about supported types and hosts", () => {
    expect(ripestatProvider.id).toBe("ripestat");
    expect(ripestatProvider.allowedHosts).toEqual(["stat.ripe.net"]);
    expect(ripestatProvider.supports("ip")).toBe(true);
    expect(ripestatProvider.supports("netblock")).toBe(true);
    expect(ripestatProvider.supports("asn")).toBe(true);
    expect(ripestatProvider.supports("domain")).toBe(false);
    expect(ripestatProvider.supports("organization")).toBe(false);
    expect(ripestatProvider.keyRequired).toBeFalsy();
  });
});

describe("ripestatProvider.run", () => {
  it("maps an IP to netblock and ASN with evidence", async () => {
    const { http, urls } = stubHttp([{ match: "/network-info/", reply: networkInfo }]);
    const out = await collect(provider.run({ type: "ip", value: "192.0.2.10" }, makeCtx(http)));
    expect(urls).toHaveLength(1);
    expect(urls[0]).toBe(
      "https://stat.ripe.net/data/network-info/data.json?resource=192.0.2.10&sourceapp=apodead-osint",
    );
    expect(out.entities?.map((e) => nodeKey(e))).toEqual(["netblock:192.0.2.0/24", "asn:AS64496"]);
    expect(out.edges?.map((e) => edgeKey(e.type, e.from, e.to))).toEqual([
      "within_netblock|ip:192.0.2.10|netblock:192.0.2.0/24",
      "announced_by|netblock:192.0.2.0/24|asn:AS64496",
    ]);
    expectEvidenceCoversOutput(out);
  });

  it("maps a netblock to ASNs with country attribute and holder", async () => {
    const { http, urls } = stubHttp([
      { match: "/prefix-overview/", reply: prefixOverview },
      { match: "/geoloc/", reply: geoloc },
    ]);
    const out = await collect(provider.run({ type: "netblock", value: "198.51.100.0/24" }, makeCtx(http)));
    expect(urls[0]).toContain("resource=198.51.100.0%2F24");
    const nb = out.entities?.find((e) => e.type === "netblock");
    expect(nb?.attrs).toEqual({ announced: true, countries: ["QQ", "ZZ"] });
    expect(out.entities?.filter((e) => e.type === "asn").map((e) => e.value)).toEqual(["AS64496", "AS64497"]);
    expect(out.edges?.every((e) => e.type === "announced_by")).toBe(true);
    expectEvidenceCoversOutput(out);
  });

  it("still returns routing data when geoloc fails", async () => {
    const { http } = stubHttp([
      { match: "/prefix-overview/", reply: prefixOverview },
      { match: "/geoloc/", reply: async () => response(503, {}) },
    ]);
    const ctx = makeCtx(http);
    const out = await collect(provider.run({ type: "netblock", value: "198.51.100.0/24" }, ctx));
    expect(out.edges).toHaveLength(2);
    expect(out.entities?.find((e) => e.type === "netblock")?.attrs).toEqual({ announced: true });
    expect(ctx.log).toHaveBeenCalled();
  });

  it("maps an ASN to its organization and announced netblocks", async () => {
    const { http } = stubHttp([
      { match: "/as-overview/", reply: asOverview },
      { match: "/announced-prefixes/", reply: announcedPrefixes },
    ]);
    const chunks: ProviderOutput[] = [];
    for await (const o of provider.run({ type: "asn", value: "AS64496" }, makeCtx(http))) chunks.push(o);
    expect(chunks).toHaveLength(2);
    const out = await collect(provider.run({ type: "asn", value: "AS64496" }, makeCtx(http)));
    expect(out.entities?.find((e) => e.type === "organization")?.value).toBe("Example Network Inc");
    expect(out.edges?.map((e) => e.type).sort()).toEqual([
      "announced_by",
      "announced_by",
      "announced_by",
      "registered_by",
    ]);
    const registered = out.edges?.find((e) => e.type === "registered_by");
    expect(registered?.from).toEqual({ type: "asn", value: "AS64496" });
    expect(registered?.to).toEqual({ type: "organization", value: "Example Network Inc" });
    expect(out.entities?.filter((e) => e.type === "netblock")).toHaveLength(3);
    expectEvidenceCoversOutput(out);
  });

  it("accepts a numeric ASN value", async () => {
    const { http, urls } = stubHttp([
      { match: "/as-overview/", reply: asOverview },
      { match: "/announced-prefixes/", reply: announcedPrefixes },
    ]);
    await collect(provider.run({ type: "asn", value: "64496" }, makeCtx(http)));
    expect(urls[0]).toContain("resource=AS64496");
  });

  it("does nothing and never calls the network for invalid input", async () => {
    const { http, urls } = stubHttp([]);
    expect(await collect(provider.run({ type: "ip", value: "not-an-ip" }, makeCtx(http)))).toEqual({
      entities: [],
      edges: [],
      evidence: [],
    });
    expect(await collect(provider.run({ type: "netblock", value: "192.0.2.0/99" }, makeCtx(http)))).toEqual({
      entities: [],
      edges: [],
      evidence: [],
    });
    expect(await collect(provider.run({ type: "asn", value: "banana" }, makeCtx(http)))).toEqual({
      entities: [],
      edges: [],
      evidence: [],
    });
    expect(await collect(provider.run({ type: "domain", value: "example.com" }, makeCtx(http)))).toEqual({
      entities: [],
      edges: [],
      evidence: [],
    });
    expect(urls).toHaveLength(0);
  });

  it("throws a typed error on an unusable primary response", async () => {
    const { http } = stubHttp([{ match: "/network-info/", reply: errorBody }]);
    await expect(
      collect(provider.run({ type: "ip", value: "192.0.2.10" }, makeCtx(http))),
    ).rejects.toMatchObject({
      name: "HttpError",
      retryable: false,
    });
  });

  it("propagates typed errors thrown by the HTTP client unchanged", async () => {
    const limited = new HttpError("rate limited", "rate_limited", 429, true);
    const http: HttpClient = { get: async () => Promise.reject(limited) };
    await expect(collect(provider.run({ type: "ip", value: "192.0.2.10" }, makeCtx(http)))).rejects.toBe(
      limited,
    );
  });

  it("treats other non-2xx responses as final status errors", async () => {
    const { http } = stubHttp([{ match: "/network-info/", reply: async () => response(403, {}) }]);
    await expect(
      collect(provider.run({ type: "ip", value: "192.0.2.10" }, makeCtx(http))),
    ).rejects.toMatchObject({
      kind: "status",
      status: 403,
      retryable: false,
    });
  });

  it("caps the number of entities per run", async () => {
    const prefixes = Array.from({ length: 450 }, (_, i) => ({
      prefix: `10.${Math.floor(i / 256)}.${i % 256}.0/24`,
    }));
    const { http } = stubHttp([
      { match: "/as-overview/", reply: asOverview },
      { match: "/announced-prefixes/", reply: { status: "ok", data: { prefixes } } },
    ]);
    const out = await collect(provider.run({ type: "asn", value: "AS64496" }, makeCtx(http)));
    expect(out.entities?.length).toBeLessThanOrEqual(500);
    expect(out.entities?.filter((e) => e.type === "netblock").length).toBeLessThanOrEqual(200);
  });
});

describe("canonical prefixes and addresses", () => {
  it("yields one spelling per network", () => {
    expect(parseCidr("192.0.2.0/24")?.cidr).toBe("192.0.2.0/24");
    expect(parseCidr("192.0.2.77/24")?.cidr).toBe("192.0.2.0/24");
    expect(parseCidr("192.0.2.0/024")?.cidr).toBe("192.0.2.0/24");
    expect(parseCidr("0.0.0.0/0")?.cidr).toBe("0.0.0.0/0");
    expect(parseCidr("2001:0DB8:0:0::/32")?.cidr).toBe("2001:db8::/32");
    expect(parseCidr("2001:db8::1/32")?.cidr).toBe("2001:db8::/32");
    expect(parseCidr("2001:db8:0:0:0:0:0:0/48")?.cidr).toBe("2001:db8::/48");
  });

  it("rejects ambiguous or invalid input", () => {
    const bad = [
      "192.000.002.0/24",
      "192.0.2/24",
      "192.0.2.0/33",
      "192.0.2.0/",
      "/24",
      "2001:db8::/129",
      "192.0.2.0/2/4",
      "0xc0.0.2.0/24",
      "192.0.2.0 /24",
    ];
    for (const value of bad) expect(parseCidr(value), value).toBeNull();
    expect(canonicalPrefix(42)).toBeNull();
    expect(canonicalPrefix(" 192.0.2.5/24 ")).toBe("192.0.2.0/24");
  });

  it("canonicalizes IPv6 literals and rejects non-canonical IPv4", () => {
    expect(canonicalIp("2001:0DB8:0::1")).toBe("2001:db8::1");
    expect(canonicalIp("192.0.2.10")).toBe("192.0.2.10");
    expect(canonicalIp("192.000.2.10")).toBeNull();
    expect(canonicalIp("0300.0.0.1")).toBeNull();
  });

  it("collapses differently spelled prefixes into a single netblock entity and edge", async () => {
    const prefixes = [
      { prefix: "192.0.2.0/24" },
      { prefix: "192.0.2.9/24" },
      { prefix: "192.0.2.0/024" },
      { prefix: "2001:db8:0::/32" },
      { prefix: "2001:DB8::/32" },
    ];
    const { http } = stubHttp([
      { match: "/as-overview/", reply: asOverview },
      { match: "/announced-prefixes/", reply: { status: "ok", data: { prefixes } } },
    ]);
    const out = await collect(provider.run({ type: "asn", value: "AS64496" }, makeCtx(http)));
    expect(out.entities?.filter((e) => e.type === "netblock").map((e) => e.value)).toEqual([
      "192.0.2.0/24",
      "2001:db8::/32",
    ]);
    expect(out.edges?.filter((e) => e.type === "announced_by")).toHaveLength(2);
  });

  it("uses the canonical form for the netblock seed and its edges", async () => {
    const { http, urls } = stubHttp([
      { match: "/prefix-overview/", reply: prefixOverview },
      { match: "/geoloc/", reply: geoloc },
    ]);
    const out = await collect(provider.run({ type: "netblock", value: "198.51.100.7/024" }, makeCtx(http)));
    expect(urls[0]).toContain("resource=198.51.100.0%2F24");
    expect(out.entities?.find((e) => e.type === "netblock")?.value).toBe("198.51.100.0/24");
    expect(out.edges?.every((e) => e.from.value === "198.51.100.0/24")).toBe(true);
  });
});

describe("address policy (no private or reserved queries)", () => {
  it("never queries third parties for non-public IPs or netblocks with the default policy", async () => {
    const { http, urls } = stubHttp([]);
    const ctx = makeCtx(http);
    const empty = { entities: [], edges: [], evidence: [] };
    for (const ip of [
      "10.1.2.3",
      "127.0.0.1",
      "169.254.169.254",
      "192.168.0.5",
      "100.64.0.1",
      "::1",
      "fd00::1",
      "192.0.2.10",
    ]) {
      expect(await collect(ripestatProvider.run({ type: "ip", value: ip }, ctx))).toEqual(empty);
    }
    for (const cidr of ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "0.0.0.0/0", "fc00::/7"]) {
      expect(await collect(ripestatProvider.run({ type: "netblock", value: cidr }, ctx))).toEqual(empty);
    }
    expect(urls).toHaveLength(0);
  });

  it("allows public addresses and networks", () => {
    expect(strictAddressPolicy.isBlockedIp("8.8.8.8")).toBe(false);
    expect(strictAddressPolicy.isBlockedIp("2606:4700:4700::1111")).toBe(false);
    expect(strictAddressPolicy.isBlockedPrefix("8.8.8.0/24")).toBe(false);
    expect(strictAddressPolicy.isBlockedPrefix("2606:4700::/32")).toBe(false);
    expect(strictAddressPolicy.isBlockedPrefix("not-a-cidr")).toBe(true);
  });

  it("queries a public IP with the default provider", async () => {
    const { http, urls } = stubHttp([{ match: "/network-info/", reply: networkInfo }]);
    await collect(ripestatProvider.run({ type: "ip", value: "8.8.8.8" }, makeCtx(http)));
    expect(urls).toHaveLength(1);
  });
});

describe("getJson", () => {
  it("rejects with a retryable timeout instead of hanging", async () => {
    const hanging: HttpClient = { get: () => new Promise<HttpResponse>(() => undefined) };
    await expect(
      getJson(makeCtx(hanging), "https://stat.ripe.net/x", { provider: "t", deadlineMs: 20 }),
    ).rejects.toMatchObject({
      kind: "timeout",
      retryable: true,
    });
  });

  it("rejects with AbortError when the run is cancelled", async () => {
    const hanging: HttpClient = { get: () => new Promise<HttpResponse>(() => undefined) };
    const ac = new AbortController();
    const pending = getJson(makeCtx(hanging, ac.signal), "https://stat.ripe.net/x", {
      provider: "t",
      deadlineMs: 5000,
    });
    ac.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });

  it("returns null for 404 only when asked to", async () => {
    const http: HttpClient = { get: async () => response(404, {}) };
    expect(
      await getJson(makeCtx(http), "https://stat.ripe.net/x", {
        provider: "t",
        deadlineMs: 1000,
        notFoundIsEmpty: true,
      }),
    ).toBeNull();
    await expect(
      getJson(makeCtx(http), "https://stat.ripe.net/x", { provider: "t", deadlineMs: 1000 }),
    ).rejects.toMatchObject({ status: 404, retryable: false });
  });

  it("reports unreadable bodies with the requested retryability", async () => {
    const http: HttpClient = {
      get: async () => ({
        status: 200,
        headers: {},
        text: async () => "<html>",
        json: async () => Promise.reject(new SyntaxError("bad")),
      }),
    };
    await expect(
      getJson(makeCtx(http), "u", { provider: "t", deadlineMs: 1000, badBodyRetryable: true }),
    ).rejects.toMatchObject({ retryable: true });
    await expect(getJson(makeCtx(http), "u", { provider: "t", deadlineMs: 1000 })).rejects.toMatchObject({
      retryable: false,
    });
  });
});

describe("OutputBuilder", () => {
  it("drops edges whose endpoints were never emitted and dedupes", () => {
    const b = new OutputBuilder("ripestat", "2026-10-26T12:00:00.000Z", { type: "ip", value: "192.0.2.1" });
    const nb = { type: "netblock", value: "192.0.2.0/24" } as const;
    const ip = { type: "ip", value: "192.0.2.1" } as const;
    expect(b.edge("within_netblock", ip, nb, { confidence: 0.9, snippet: "x" })).toBe(false);
    expect(b.entity(nb, { confidence: 0.9, snippet: "x" })).toBe(true);
    expect(b.entity(nb, { confidence: 0.9, snippet: "again" })).toBe(true);
    expect(b.edge("within_netblock", ip, nb, { confidence: 0.9, snippet: "x" })).toBe(true);
    expect(b.edge("within_netblock", ip, nb, { confidence: 0.9, snippet: "x" })).toBe(true);
    const out = b.flush();
    expect(out?.entities).toHaveLength(1);
    expect(out?.edges).toHaveLength(1);
    expect(out?.evidence).toHaveLength(2);
    expect(b.flush()).toBeNull();
  });

  it("refuses entities beyond the cap", () => {
    const b = new OutputBuilder("ripestat", "2026-10-26T12:00:00.000Z", undefined, 2);
    expect(b.entity({ type: "asn", value: "AS64496" }, { confidence: 0.5, snippet: "a" })).toBe(true);
    expect(b.entity({ type: "asn", value: "AS64497" }, { confidence: 0.5, snippet: "b" })).toBe(true);
    expect(b.entity({ type: "asn", value: "AS64498" }, { confidence: 0.5, snippet: "c" })).toBe(false);
    expect(b.full).toBe(true);
  });
});
