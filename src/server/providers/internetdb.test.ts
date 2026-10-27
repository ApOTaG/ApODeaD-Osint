// @part W03 Providers B: Shodan InternetDB | author: writer-03 | integrated: I1
import { describe, expect, it, vi } from "vitest";
import { HttpError } from "../core/http";
import type { HttpClient, HttpResponse } from "../core/http";
import { EvidenceSchema, ProviderOutputSchema, edgeKey, nodeKey } from "../core/types";
import type { ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import ipFixture from "./__fixtures__/internetdb/ip.json";
import emptyFixture from "./__fixtures__/internetdb/ip-empty.json";
import notFoundFixture from "./__fixtures__/internetdb/not-found.json";
import {
  createInternetdbProvider,
  internetdbProvider,
  parseCpe,
  parseInternetDb,
} from "./internetdb";
import { classifyHost } from "./shared";

/** Documentation ranges used by the fixtures are non-public, so run tests lift the address policy. */
const provider = createInternetdbProvider({
  policy: { isBlockedIp: () => false, isBlockedPrefix: () => false },
});

function response(status: number, body: unknown): HttpResponse {
  return { status, headers: {}, text: async () => JSON.stringify(body), json: async () => body };
}

function stubHttp(reply: () => Promise<HttpResponse>): { http: HttpClient; urls: string[] } {
  const urls: string[] = [];
  return {
    urls,
    http: {
      async get(url) {
        urls.push(url);
        return reply();
      },
    },
  };
}

function makeCtx(http: HttpClient): ProviderContext {
  return {
    http,
    signal: new AbortController().signal,
    now: () => new Date("2026-10-26T12:00:00.000Z"),
    log: vi.fn(),
  };
}

async function collect(iter: AsyncIterable<ProviderOutput>): Promise<Required<ProviderOutput>> {
  const merged: Required<ProviderOutput> = { entities: [], edges: [], evidence: [] };
  for await (const o of iter) {
    merged.entities.push(...(o.entities ?? []));
    merged.edges.push(...(o.edges ?? []));
    merged.evidence.push(...(o.evidence ?? []));
  }
  return merged;
}

const IP = { type: "ip", value: "192.0.2.10" } as const;

describe("parseCpe", () => {
  it("parses CPE 2.2 URIs and 2.3 strings", () => {
    expect(parseCpe("cpe:/a:apache:http_server:2.4.41")).toMatchObject({
      value: "apache:http_server:2.4.41",
      label: "http server 2.4.41",
      part: "a",
      version: "2.4.41",
    });
    expect(parseCpe("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")).toMatchObject({
      value: "nginx:nginx:1.18.0",
    });
    expect(parseCpe("cpe:/o:canonical:ubuntu_linux")).toMatchObject({
      value: "canonical:ubuntu_linux",
      version: null,
    });
    expect(parseCpe("cpe:2.3:a:vendor:product:*:*")).toMatchObject({
      value: "vendor:product",
      version: null,
    });
  });

  it("rejects malformed CPEs", () => {
    expect(parseCpe("not-a-cpe")).toBeNull();
    expect(parseCpe("cpe:/a::broken")).toBeNull();
    expect(parseCpe("cpe:/x:vendor:product")).toBeNull();
    expect(parseCpe("cpe:/a:ven dor:product")).toBeNull();
  });
});

describe("parseInternetDb", () => {
  it("normalizes ports, CVE ids, tags, technologies and hostnames", () => {
    const r = parseInternetDb(ipFixture);
    expect(r?.ports).toEqual([22, 80, 443, 8443]);
    expect(r?.vulns).toEqual(["CVE-2019-0211", "CVE-2021-41773", "CVE-2021-42013"]);
    expect(r?.vulns.every((v) => /^CVE-\d{4}-\d{4,}$/.test(v))).toBe(true);
    expect(r?.tags).toEqual(["cloud", "self-signed"]);
    expect(r?.technologies.map((t) => t.value)).toEqual([
      "apache:http_server:2.4.41",
      "openbsd:openssh:8.2p1",
      "nginx:nginx:1.18.0",
      "canonical:ubuntu_linux",
    ]);
    expect(r?.hostnames).toEqual(["www.example.com", "example.net", "host.example.com"]);
  });

  it("returns null for non-object bodies and empties for empty records", () => {
    expect(parseInternetDb("x")).toBeNull();
    expect(parseInternetDb(null)).toBeNull();
    expect(parseInternetDb(emptyFixture)).toEqual({
      ports: [],
      vulns: [],
      tags: [],
      technologies: [],
      hostnames: [],
    });
  });
});

describe("internetdbProvider metadata", () => {
  it("supports only ip entities and is keyless", () => {
    expect(internetdbProvider.id).toBe("internetdb");
    expect(internetdbProvider.allowedHosts).toEqual(["internetdb.shodan.io"]);
    expect(internetdbProvider.keyEnv).toBeUndefined();
    expect(internetdbProvider.keyRequired).toBeFalsy();
    for (const t of [
      "domain",
      "subdomain",
      "netblock",
      "asn",
      "certificate",
      "nameserver",
      "mailserver",
      "organization",
      "technology",
      "repository",
      "url",
    ] as const) {
      expect(internetdbProvider.supports(t)).toBe(false);
    }
    expect(internetdbProvider.supports("ip")).toBe(true);
  });
});

describe("internetdbProvider.run", () => {
  it("emits ip attrs, technologies and low-confidence hostnames with evidence", async () => {
    const { http, urls } = stubHttp(async () => response(200, ipFixture));
    const out = await collect(provider.run(IP, makeCtx(http)));
    expect(urls).toEqual(["https://internetdb.shodan.io/192.0.2.10"]);

    const ip = out.entities.find((e) => e.type === "ip");
    expect(ip?.attrs).toMatchObject({
      ports: [22, 80, 443, 8443],
      vulns: ["CVE-2019-0211", "CVE-2021-41773", "CVE-2021-42013"],
      tags: ["cloud", "self-signed"],
    });
    expect(out.entities.filter((e) => e.type === "technology")).toHaveLength(4);
    expect(
      out.edges
        .filter((e) => e.type === "runs_technology")
        .every((e) => e.from.type === "ip" && e.to.type === "technology"),
    ).toBe(true);

    const hosts = out.entities.filter((e) => e.type === "domain" || e.type === "subdomain");
    expect(hosts.map((h) => [h.type, h.value])).toEqual([
      ["subdomain", "www.example.com"],
      ["domain", "example.net"],
      ["subdomain", "host.example.com"],
    ]);
    for (const h of hosts) expect(h.confidence).toBeLessThanOrEqual(0.4);
    const resolves = out.edges.filter((e) => e.type === "resolves_to");
    expect(resolves).toHaveLength(3);
    expect(
      resolves.every((e) => e.to.type === "ip" && e.to.value === "192.0.2.10" && (e.confidence ?? 1) <= 0.4),
    ).toBe(true);

    const about = new Set(out.evidence.flatMap((e) => e.about));
    for (const e of out.entities) expect(about.has(nodeKey(e))).toBe(true);
    for (const e of out.edges) expect(about.has(edgeKey(e.type, e.from, e.to))).toBe(true);
    for (const ev of out.evidence) {
      expect(EvidenceSchema.safeParse(ev).success).toBe(true);
      expect(ev.source).toBe("internetdb");
      expect(ev.apiUrl).toBe("https://internetdb.shodan.io/192.0.2.10");
    }
    expect(ProviderOutputSchema.safeParse(out).success).toBe(true);
  });

  it("yields nothing on HTTP 404", async () => {
    const { http } = stubHttp(async () => response(404, notFoundFixture));
    const out = await collect(provider.run(IP, makeCtx(http)));
    expect(out).toEqual({ entities: [], edges: [], evidence: [] });
  });

  it("yields nothing for an empty record", async () => {
    const { http } = stubHttp(async () => response(200, emptyFixture));
    expect(await collect(provider.run({ type: "ip", value: "198.51.100.7" }, makeCtx(http)))).toEqual({
      entities: [],
      edges: [],
      evidence: [],
    });
  });

  it("propagates typed client errors unchanged and treats other statuses as final", async () => {
    const limited = new HttpError("rate limited", "rate_limited", 429, true);
    const failing = stubHttp(async () => Promise.reject(limited));
    await expect(collect(provider.run(IP, makeCtx(failing.http)))).rejects.toBe(limited);
    const four = stubHttp(async () => response(403, {}));
    await expect(collect(provider.run(IP, makeCtx(four.http)))).rejects.toMatchObject({
      name: "HttpError",
      retryable: false,
    });
    const shape = stubHttp(async () => response(200, "not an object"));
    await expect(collect(provider.run(IP, makeCtx(shape.http)))).rejects.toMatchObject({
      name: "HttpError",
      retryable: false,
    });
  });

  it("never queries for invalid or non-ip entities", async () => {
    const { http, urls } = stubHttp(async () => response(200, ipFixture));
    await collect(provider.run({ type: "ip", value: "192.0.2.10/../x" }, makeCtx(http)));
    await collect(provider.run({ type: "domain", value: "example.com" }, makeCtx(http)));
    expect(urls).toHaveLength(0);
  });

  it("only ever contacts the InternetDB host", async () => {
    const { http, urls } = stubHttp(async () => response(200, ipFixture));
    await collect(provider.run({ type: "ip", value: "2001:db8::1" }, makeCtx(http)));
    expect(urls.every((u) => new URL(u).host === "internetdb.shodan.io")).toBe(true);
  });
});

describe("reverse hostnames are scope-limited", () => {
  const many = {
    ...ipFixture,
    hostnames: Array.from({ length: 600 }, (_, i) => `tenant${i}.shared-host.example`),
  };

  it("keeps at most 10 hostnames", () => {
    expect(parseInternetDb(many)?.hostnames).toHaveLength(10);
  });

  it("flags hostname nodes and edges with viaReverse and low confidence", async () => {
    const { http } = stubHttp(async () => response(200, many));
    const out = await collect(provider.run(IP, makeCtx(http)));
    const hosts = out.entities.filter((e) => e.type === "domain" || e.type === "subdomain");
    expect(hosts).toHaveLength(10);
    for (const h of hosts) {
      expect(h.attrs).toEqual({ viaReverse: true });
      expect(h.confidence).toBeLessThanOrEqual(0.3);
    }
    const resolves = out.edges.filter((e) => e.type === "resolves_to");
    expect(resolves).toHaveLength(10);
    for (const e of resolves) {
      expect(e.attrs).toEqual({ viaReverse: true });
      expect(e.confidence).toBeLessThanOrEqual(0.3);
    }
  });

  it("classifies hosts one label above a known two-label public suffix as domains", () => {
    expect(classifyHost("example.com")).toBe("domain");
    expect(classifyHost("www.example.com")).toBe("subdomain");
    expect(classifyHost("example.co.uk")).toBe("domain");
    expect(classifyHost("www.example.co.uk")).toBe("subdomain");
    expect(classifyHost("a.b.example.co.uk")).toBe("subdomain");
  });
});

describe("address policy", () => {
  it("never queries Shodan for non-public or reserved IPs with the default policy", async () => {
    const { http, urls } = stubHttp(async () => response(200, ipFixture));
    for (const ip of [
      "10.0.0.1",
      "127.0.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "::1",
      "fc00::1",
      "192.0.2.10",
    ]) {
      expect(await collect(internetdbProvider.run({ type: "ip", value: ip }, makeCtx(http)))).toEqual({
        entities: [],
        edges: [],
        evidence: [],
      });
    }
    expect(urls).toHaveLength(0);
  });

  it("queries a public IP and canonicalizes IPv6 spelling", async () => {
    const { http, urls } = stubHttp(async () => response(200, ipFixture));
    await collect(internetdbProvider.run({ type: "ip", value: "8.8.8.8" }, makeCtx(http)));
    await collect(internetdbProvider.run({ type: "ip", value: "2606:4700:0:0:0:0:0:1111" }, makeCtx(http)));
    expect(urls).toEqual([
      "https://internetdb.shodan.io/8.8.8.8",
      "https://internetdb.shodan.io/2606%3A4700%3A%3A1111",
    ]);
  });
});
