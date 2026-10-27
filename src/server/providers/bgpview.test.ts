// @part W03 Providers B: BGPView | author: writer-03 | integrated: I1
import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpError } from "../core/http";
import type { HttpClient, HttpResponse } from "../core/http";
import { EvidenceSchema, ProviderOutputSchema, edgeKey, nodeKey } from "../core/types";
import type { ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import asnFixture from "./__fixtures__/bgpview/asn.json";
import asnPrefixesFixture from "./__fixtures__/bgpview/asn-prefixes.json";
import ipFixture from "./__fixtures__/bgpview/ip.json";
import errorFixture from "./__fixtures__/bgpview/error.json";
import notFoundFixture from "./__fixtures__/bgpview/not-found.json";
import {
  bgpviewProvider,
  createBgpviewProvider,
  parseAsnDetails,
  parseAsnPrefixes,
  parseIpLookup,
} from "./bgpview";
import { createRipestatProvider } from "./ripestat";
import { strictAddressPolicy } from "./shared";
import networkInfo from "./__fixtures__/ripestat/network-info.json";
import asOverview from "./__fixtures__/ripestat/as-overview.json";

type Route = { match: string; reply: unknown | (() => Promise<HttpResponse>) };

/** Documentation ranges used by the fixtures are non-public, so run tests lift the address policy. */
const open = { isBlockedIp: () => false, isBlockedPrefix: () => false };
const bgpview = createBgpviewProvider({ policy: open });
const ripestat = createRipestatProvider({ policy: open });

function response(status: number, body: unknown): HttpResponse {
  return { status, headers: {}, text: async () => JSON.stringify(body), json: async () => body };
}

function stubHttp(routes: Route[]): { http: HttpClient; urls: string[] } {
  const urls: string[] = [];
  const http: HttpClient = {
    async get(url) {
      urls.push(url);
      const route = routes.find((r) => url.endsWith(r.match));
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
    expect(ev.source).toBe("bgpview");
    expect(ev.apiUrl?.startsWith("https://api.bgpview.io/")).toBe(true);
  }
  expect(ProviderOutputSchema.safeParse(out).success).toBe(true);
}

describe("parsers", () => {
  it("parses ASN details with organization from the short description", () => {
    expect(parseAsnDetails(asnFixture)).toEqual({
      name: "EXAMPLE-AS",
      organization: "Example Network Inc",
      country: "ZZ",
    });
  });

  it("falls back to description_full and tolerates nulls", () => {
    const json = {
      status: "ok",
      data: {
        name: null,
        description_short: null,
        description_full: [null, "Fallback Org Ltd"],
        country_code: "toolong",
      },
    };
    expect(parseAsnDetails(json)).toEqual({ name: null, organization: "Fallback Org Ltd", country: null });
  });

  it("rejects error and malformed envelopes", () => {
    expect(parseAsnDetails(errorFixture)).toBeNull();
    expect(parseAsnPrefixes("garbage")).toBeNull();
    expect(parseIpLookup({ status: "ok", data: "x" })).toBeNull();
  });

  it("parses ASN prefixes (v4 and v6) and drops malformed rows", () => {
    const parsed = parseAsnPrefixes(asnPrefixesFixture);
    expect(parsed?.map((p) => p.prefix)).toEqual(["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"]);
    expect(parsed?.[0]).toEqual({
      prefix: "192.0.2.0/24",
      name: "EXAMPLE-NET",
      description: "Example Network Inc",
      country: "ZZ",
    });
  });

  it("parses the ip lookup and drops rows with an invalid prefix", () => {
    const parsed = parseIpLookup(ipFixture);
    expect(parsed?.map((p) => [p.prefix, p.asn, p.organization])).toEqual([
      ["192.0.2.0/24", "AS64496", "Example Network Inc"],
      ["192.0.2.0/23", "AS64497", null],
      ["192.0.0.0/22", null, null],
    ]);
  });
});

describe("bgpviewProvider metadata", () => {
  it("is precise about supported types and hosts", () => {
    expect(bgpviewProvider.id).toBe("bgpview");
    expect(bgpviewProvider.allowedHosts).toEqual(["api.bgpview.io"]);
    expect(bgpviewProvider.supports("ip")).toBe(true);
    expect(bgpviewProvider.supports("asn")).toBe(true);
    expect(bgpviewProvider.supports("domain")).toBe(false);
    expect(bgpviewProvider.supports("netblock")).toBe(false);
    expect(bgpviewProvider.keyRequired).toBeFalsy();
  });
});

// @fix Q1-11 | author: fixer-01
describe("bgpviewProvider availability (deprecated, off by default)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("is unavailable unless ENABLE_BGPVIEW is set, so its failures never reach a live run", async () => {
    vi.stubEnv("ENABLE_BGPVIEW", "");
    expect(await bgpviewProvider.isAvailable()).toBe(false);
    for (const on of ["1", "true", " YES ", "on"]) {
      vi.stubEnv("ENABLE_BGPVIEW", on);
      expect(await bgpviewProvider.isAvailable(), on).toBe(true);
    }
    vi.stubEnv("ENABLE_BGPVIEW", "0");
    expect(await bgpviewProvider.isAvailable()).toBe(false);
  });

  it("honours an injected switch", async () => {
    expect(await createBgpviewProvider({ enabled: () => true }).isAvailable()).toBe(true);
    expect(await createBgpviewProvider({ enabled: () => false }).isAvailable()).toBe(false);
  });
});

describe("bgpviewProvider.run", () => {
  it("maps an ASN to organization and netblocks", async () => {
    const { http, urls } = stubHttp([
      { match: "/asn/64496", reply: asnFixture },
      { match: "/asn/64496/prefixes", reply: asnPrefixesFixture },
    ]);
    const chunks: ProviderOutput[] = [];
    for await (const o of bgpview.run({ type: "asn", value: "AS64496" }, makeCtx(http))) chunks.push(o);
    expect(chunks).toHaveLength(2);
    expect(urls).toEqual(["https://api.bgpview.io/asn/64496", "https://api.bgpview.io/asn/64496/prefixes"]);
    const out = await collect(bgpview.run({ type: "asn", value: "64496" }, makeCtx(http)));
    expect(out.entities?.find((e) => e.type === "organization")?.value).toBe("Example Network Inc");
    expect(out.entities?.filter((e) => e.type === "netblock")).toHaveLength(3);
    expect(out.edges?.filter((e) => e.type === "announced_by")).toHaveLength(3);
    expect(out.edges?.filter((e) => e.type === "registered_by")).toHaveLength(1);
    expectEvidenceCoversOutput(out);
  });

  it("maps an IP to netblocks, ASNs and organizations", async () => {
    const { http, urls } = stubHttp([{ match: "/ip/192.0.2.10", reply: ipFixture }]);
    const out = await collect(bgpview.run({ type: "ip", value: "192.0.2.10" }, makeCtx(http)));
    expect(urls).toEqual(["https://api.bgpview.io/ip/192.0.2.10"]);
    expect(out.edges?.map((e) => edgeKey(e.type, e.from, e.to))).toEqual([
      "within_netblock|ip:192.0.2.10|netblock:192.0.2.0/24",
      "announced_by|netblock:192.0.2.0/24|asn:AS64496",
      "registered_by|asn:AS64496|organization:Example Network Inc",
      "within_netblock|ip:192.0.2.10|netblock:192.0.2.0/23",
      "announced_by|netblock:192.0.2.0/23|asn:AS64497",
      "within_netblock|ip:192.0.2.10|netblock:192.0.0.0/22",
    ]);
    expectEvidenceCoversOutput(out);
  });

  it("corroborates RIPEstat: same node and edge keys for the same facts", async () => {
    const bgp = await collect(
      bgpview.run(
        { type: "ip", value: "192.0.2.10" },
        makeCtx(stubHttp([{ match: "/ip/192.0.2.10", reply: ipFixture }]).http),
      ),
    );
    const ripe = await collect(
      ripestat.run(
        { type: "ip", value: "192.0.2.10" },
        makeCtx(stubHttp([{ match: "sourceapp=apodead-osint", reply: networkInfo }]).http),
      ),
    );
    const edgeKeys = (o: ProviderOutput): Set<string> =>
      new Set((o.edges ?? []).map((e) => edgeKey(e.type, e.from, e.to)));
    const shared = [...edgeKeys(ripe)].filter((k) => edgeKeys(bgp).has(k));
    expect(shared).toEqual([
      "within_netblock|ip:192.0.2.10|netblock:192.0.2.0/24",
      "announced_by|netblock:192.0.2.0/24|asn:AS64496",
    ]);

    const orgBgp = (bgp.entities ?? []).find((e) => e.type === "organization");
    const orgRipe = await collect(
      ripestat.run(
        { type: "asn", value: "AS64496" },
        makeCtx(
          stubHttp([
            { match: "as-overview/data.json?resource=AS64496&sourceapp=apodead-osint", reply: asOverview },
            {
              match: "announced-prefixes/data.json?resource=AS64496&sourceapp=apodead-osint",
              reply: { status: "ok", data: { prefixes: [] } },
            },
          ]).http,
        ),
      ),
    );
    expect(nodeKey(orgBgp as { type: "organization"; value: string })).toBe(
      nodeKey(
        (orgRipe.entities ?? []).find((e) => e.type === "organization") as {
          type: "organization";
          value: string;
        },
      ),
    );
  });

  it("does nothing for invalid input or unsupported types", async () => {
    const { http, urls } = stubHttp([]);
    expect((await collect(bgpview.run({ type: "ip", value: "nope" }, makeCtx(http)))).entities).toEqual([]);
    expect((await collect(bgpview.run({ type: "asn", value: "nope" }, makeCtx(http)))).entities).toEqual([]);
    expect(
      (await collect(bgpview.run({ type: "netblock", value: "192.0.2.0/24" }, makeCtx(http)))).entities,
    ).toEqual([]);
    expect(urls).toHaveLength(0);
  });

  it("raises a retryable error for upstream rate-limit messages and a final one for not found", async () => {
    const limited = stubHttp([{ match: "/ip/192.0.2.10", reply: errorFixture }]);
    await expect(
      collect(bgpview.run({ type: "ip", value: "192.0.2.10" }, makeCtx(limited.http))),
    ).rejects.toMatchObject({ name: "HttpError", retryable: true });
    const missing = stubHttp([{ match: "/asn/64496", reply: notFoundFixture }]);
    await expect(
      collect(bgpview.run({ type: "asn", value: "AS64496" }, makeCtx(missing.http))),
    ).rejects.toMatchObject({ name: "HttpError", retryable: false });
  });

  it("propagates retryable errors thrown by the HTTP client and flags unreadable bodies as retryable", async () => {
    const limited = new HttpError("rate limited", "rate_limited", 429, true);
    const failing: HttpClient = { get: async () => Promise.reject(limited) };
    await expect(collect(bgpview.run({ type: "ip", value: "192.0.2.10" }, makeCtx(failing)))).rejects.toBe(
      limited,
    );
    const html: HttpClient = {
      get: async () => ({
        status: 200,
        headers: {},
        text: async () => "<html>",
        json: async () => Promise.reject(new SyntaxError("x")),
      }),
    };
    await expect(
      collect(bgpview.run({ type: "ip", value: "192.0.2.10" }, makeCtx(html))),
    ).rejects.toMatchObject({ retryable: true });
  });

  it("raises a retryable error when the 200 body has an unexpected shape", async () => {
    const { http } = stubHttp([{ match: "/ip/192.0.2.10", reply: { status: "ok", data: "weird" } }]);
    await expect(
      collect(bgpview.run({ type: "ip", value: "192.0.2.10" }, makeCtx(http))),
    ).rejects.toMatchObject({ retryable: true });
  });

  it("never hangs: an unresponsive upstream times out with a retryable error", async () => {
    const hanging: HttpClient = { get: () => new Promise<HttpResponse>(() => undefined) };
    const provider = createBgpviewProvider({ deadlineMs: 20, policy: open });
    await expect(
      collect(provider.run({ type: "asn", value: "AS64496" }, makeCtx(hanging))),
    ).rejects.toMatchObject({ kind: "timeout", retryable: true });
  });

  it("stops promptly when the run is cancelled", async () => {
    const hanging: HttpClient = { get: () => new Promise<HttpResponse>(() => undefined) };
    const ac = new AbortController();
    const pending = collect(bgpview.run({ type: "ip", value: "192.0.2.10" }, makeCtx(hanging, ac.signal)));
    ac.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("canonical prefixes and address policy", () => {
  it("emits the same netblock spelling as ripestat for differently spelled prefixes", () => {
    const fixture = {
      status: "ok",
      data: {
        ipv4_prefixes: [{ prefix: "192.0.2.9/024" }, { prefix: "192.0.2.0/24" }],
        ipv6_prefixes: [{ prefix: "2001:0db8:0::/32" }],
      },
    };
    expect(parseAsnPrefixes(fixture)?.map((p) => p.prefix)).toEqual(["192.0.2.0/24", "2001:db8::/32"]);
    const ip = parseIpLookup({
      status: "ok",
      data: { prefixes: [{ prefix: "2001:DB8:0:0::/32", asn: { asn: 64496 } }] },
    });
    expect(ip?.[0]?.prefix).toBe("2001:db8::/32");
  });

  it("canonicalizes the queried IPv6 address in the URL and edges", async () => {
    const reply = {
      status: "ok",
      data: {
        prefixes: [{ prefix: "2001:db8::/32", asn: { asn: 64496, description: "Example Network Inc" } }],
      },
    };
    const { http, urls } = stubHttp([{ match: "/ip/2001%3Adb8%3A%3A1", reply }]);
    const out = await collect(bgpview.run({ type: "ip", value: "2001:0DB8:0::1" }, makeCtx(http)));
    expect(urls).toEqual(["https://api.bgpview.io/ip/2001%3Adb8%3A%3A1"]);
    expect(out.edges?.find((e) => e.type === "within_netblock")?.from.value).toBe("2001:db8::1");
  });

  it("never queries for non-public IPs with the default policy", async () => {
    const { http, urls } = stubHttp([]);
    for (const ip of ["10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.1.1", "fe80::1", "198.51.100.5"]) {
      expect((await collect(bgpviewProvider.run({ type: "ip", value: ip }, makeCtx(http)))).entities).toEqual(
        [],
      );
    }
    expect(urls).toHaveLength(0);
    expect(strictAddressPolicy.isBlockedIp("8.8.8.8")).toBe(false);
  });
});
