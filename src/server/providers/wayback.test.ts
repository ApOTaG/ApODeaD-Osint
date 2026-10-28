// @part W04 Providers C: Wayback CDX | author: writer-04 | integrated: I1
import { describe, expect, it } from "vitest";
import type { HttpClient, HttpResponse } from "../core/http";
import { edgeKey, nodeKey, type ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import cdxFixture from "./__fixtures__/wayback/cdx.json";
import { buildCdxUrl, isInfrastructureUrl, isNoiseUrl, MAX_URL_NODES, parseCdxTimestamp, parseWaybackCdx, sanitizeArchivedUrl, waybackProvider } from "./wayback";

const NOW = new Date("2026-04-01T12:00:00.000Z");
const META = { observedAt: NOW.toISOString(), apiUrl: buildCdxUrl("acme-demo.example") };

interface Call { url: string; headers: Record<string, string> }
function stubHttp(respond: (url: string) => { status: number; body: string }, calls: Call[] = []): HttpClient {
  return {
    async get(url, opts) {
      calls.push({ url, headers: opts?.headers ?? {} });
      const { status, body } = respond(url);
      const res: HttpResponse = { status, headers: {}, text: async () => body, json: async () => JSON.parse(body) as unknown };
      return res;
    },
  };
}
function ctxFor(http: HttpClient): ProviderContext {
  return { http, signal: new AbortController().signal, now: () => NOW, log: () => undefined };
}
async function collect(iter: AsyncIterable<ProviderOutput>): Promise<ProviderOutput[]> {
  const all: ProviderOutput[] = [];
  for await (const o of iter) all.push(o);
  return all;
}

describe("sanitizeArchivedUrl", () => {
  it("strips query, fragment, default ports and session path params", () => {
    expect(sanitizeArchivedUrl("https://Acme-Demo.example/login?token=abc#top")?.url).toBe("https://acme-demo.example/login");
    expect(sanitizeArchivedUrl("http://acme-demo.example:80/a")?.url).toBe("http://acme-demo.example/a");
    expect(sanitizeArchivedUrl("https://acme-demo.example/p;jsessionid=XYZ/q")?.url).toBe("https://acme-demo.example/p/q");
    expect(sanitizeArchivedUrl("https://acme-demo.example:8443/x")?.url).toBe("https://acme-demo.example:8443/x");
  });

  it("drops anything with userinfo, non-http schemes, bad hosts, and @ in the path", () => {
    expect(sanitizeArchivedUrl("https://user:pw@acme-demo.example/")).toBeNull();
    expect(sanitizeArchivedUrl("https://user@acme-demo.example/")).toBeNull();
    expect(sanitizeArchivedUrl("ftp://acme-demo.example/")).toBeNull();
    expect(sanitizeArchivedUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeArchivedUrl("https://192.0.2.1/x")).toBeNull();
    expect(sanitizeArchivedUrl("https://acme-demo.example/u/jane@example.com")).toBeNull();
    expect(sanitizeArchivedUrl("https://acme-demo.example/u/jane%40example.com")).toBeNull();
    expect(sanitizeArchivedUrl(`https://acme-demo.example/${"a".repeat(600)}`)).toBeNull();
    expect(sanitizeArchivedUrl("garbage")).toBeNull();
  });
});

describe("sanitizeArchivedUrl person and token paths", () => {
  const drop = (path: string) => sanitizeArchivedUrl(`https://acme-demo.example${path}`);

  it("drops person-bearing paths", () => {
    for (const p of ["/team/jane-doe", "/author/john-smith", "/authors/john", "/~jsmith/", "/~jsmith", "/users/jdoe/settings", "/user123", "/profile42", "/profile-jane", "/profiles/jane", "/members/x", "/people/x", "/staff/bob", "/u/jdoe", "/en/team/jane-doe", "/blog/author/x"]) {
      expect(drop(p), p).toBeNull();
    }
  });

  it("keeps generic index pages such as /team/ and /about/people", () => {
    expect(drop("/team/")?.url).toBe("https://acme-demo.example/team/");
    expect(drop("/leadership/")?.url).toBe("https://acme-demo.example/leadership/");
    expect(drop("/about/")?.url).toBe("https://acme-demo.example/about/");
    expect(drop("/accounting/")?.url).toBe("https://acme-demo.example/accounting/");
    expect(drop("/docs/getting-started")?.url).toBe("https://acme-demo.example/docs/getting-started");
  });

  it("drops synonyms and hyphenated variants (tokenised person words)", () => {
    for (const p of ["/about/our-team/jane-doe", "/our-team", "/meet-the-team/x", "/team-jane", "/leadership/john-smith", "/management/john-smith", "/bio/jane", "/bios/jane", "/by/jane-doe",
      "/board/jane", "/directors/x", "/faculty/x", "/attorneys/x", "/lawyers/x", "/press/jane", "/people-and-culture", "/customer-support", "/news/john.smith", "/a_team/x", "/Our.Team/x"]) {
      expect(drop(p), p).toBeNull();
    }
  });

  it("drops anything deeper than the index of an about/company section", () => {
    for (const p of ["/about/jane-doe", "/about/people", "/company/history", "/who-we-are/anyone", "/about-us/x", "/en/about/someone"]) expect(drop(p), p).toBeNull();
    expect(drop("/company/")?.url).toBe("https://acme-demo.example/company/");
    expect(drop("/about-us")?.url).toBe("https://acme-demo.example/about-us");
  });

  it("drops spaces, plus signs, camelCase, concatenated compounds and encoded separators", () => {
    for (const p of ["/Our%20Team/Jane%20Doe", "/our+team/jane", "/OurTeam/JaneDoe", "/MeetTheTeam/x", "/ourteam/jane-doe", "/meettheteam/x", "/whoweare/x",
      "/t%65am%2Fjane", "/team%252Fjane", "/team%5Cjane", "/team%255Cjane", "/Meet%20The%20Team/x"]) {
      expect(drop(p), p).toBeNull();
    }
  });

  it("drops lookalike, fullwidth and invisible-character spellings", () => {
    for (const p of ["/tеam/jane", "/ｔｅａｍ/jane", "/te%E2%80%8Bam/jane", "/te‍am/jane", "/тeam/x", "/abcο/x"]) expect(drop(p), p).toBeNull();
    expect(drop("/café/menu")?.url).toContain("/menu");
  });

  it("drops paths that are still encoded or malformed after decoding, and dot segments hidden by encoding", () => {
    for (const p of ["/100%zz", "/a/%2525/b", "/a/%252e%252e/b", "/a/%252e/b"]) expect(drop(p), p).toBeNull();
  });

  it("keeps ordinary documentation, product and asset paths (weak person words only count as a whole segment or first segment)", () => {
    for (const p of ["/products/user-guide", "/docs/user-guide", "/support/author-guidelines", "/accounting/", "/blog/2020/05/how-to-do-x", "/products/widget-pro",
      "/download/annual-report-2024.pdf", "/assets/app.3f9a1c2b7d.js", "/static/js/main.8a7b6c5d4e3f2a1b.chunk.js", "/index.html", "/v1.2.3"]) {
      expect(drop(p), p).not.toBeNull();
    }
  });

  it("documents the fail-closed over-blocking at the first path position", () => {
    for (const p of ["/customer-support", "/press-releases", "/by-laws", "/owner-manual", "/people-and-culture"]) expect(drop(p), p).toBeNull();
  });

  it("judges the unsplit lower-cased segment too (mixed case, concatenated slugs, handle prefixes)", () => {
    for (const p of ["/TeAm/jane", "/tEaM/jane", "/STAFF/bob", "/teamjane", "/staffbob", "/peoplejdoe", "/c/jdoe", "/in/jdoe", "/pub/jane-doe", "/en/TeAm/jane"]) {
      expect(drop(p), p).toBeNull();
    }
    expect(drop("/TeAm/")?.url).toBe("https://acme-demo.example/TeAm/");
    expect(drop("/c/")?.url).toBe("https://acme-demo.example/c/");
    expect(drop("/a/b/c/d/e")?.url).toBe("https://acme-demo.example/a/b/c/d/e");
  });

  it("applies person words as ANY token to the first segment only, and as a whole phrase from the second segment on", () => {
    for (const p of ["/en-us/people/jdoe", "/investor-relations/management/jane", "/en/our-team/x", "/en/meet-the-team/x", "/x/management-team/x", "/team-jane"]) {
      expect(drop(p), p).toBeNull();
    }
    for (const p of ["/products/team-collaboration", "/blog/team-building-tips", "/blog/how-to-build-a-team", "/docs/management-api", "/docs/people-api",
      "/services/staff-augmentation", "/products/expert-mode", "/cgi-bin/script.cgi", "/scripts/build.py", "/tools/setup.exe", "/teamwork", "/teamviewer", "/staffing"]) {
      expect(drop(p), p).not.toBeNull();
    }
  });

  it("decides quickly on pathological inputs (no catastrophic backtracking)", () => {
    const shapes = ["a".repeat(100_000), "a-".repeat(50_000), "a1".repeat(5_000), "A".repeat(100_000), `${"%25".repeat(30_000)}`, `${"team/".repeat(20_000)}`, "tEaM".repeat(25_000), `${"Te Am/".repeat(10_000)}`, `${"​".repeat(50_000)}`];
    for (const shape of shapes) {
      const start = performance.now();
      expect(drop(`/${shape}`)).toBeNull();
      expect(performance.now() - start).toBeLessThan(50);
    }
  });

  it("detects hyphenated and extension-wrapped tokens", () => {
    for (const p of ["/x/abcDEF-123_ghi-456-jkl-789-mno", "/files/9f86d081884c7d659a2feaa0c55ad015.pdf", "/files/9f86d081-884c7d65-9a2feaa0-c55ad015", "/f/ab12-cd34-ef56-gh78-ij90", "/img/1234567890123.png"]) expect(drop(p), p).toBeNull();
  });

  it("does not over-block ordinary slugs, dated slugs and asset files", () => {
    for (const p of ["/news/release-notes-2024-05-12-final", "/assets/app.min.js", "/static/jquery.min.css", "/downloads/report.v2.pdf", "/blog/getting-started-with-the-api"]) expect(drop(p), p).not.toBeNull();
  });

  it("drops token-like segments", () => {
    for (const p of ["/files/550e8400-e29b-41d4-a716-446655440000", "/x/9f86d081884c7d659a2feaa0c55ad015", "/d/AbC123dEf456GhI789jKl012", "/order/1234567890123"]) expect(drop(p), p).toBeNull();
    expect(drop("/2024/05/12/release-notes")?.url).toBe("https://acme-demo.example/2024/05/12/release-notes");
  });

  it("drops anything after reset/invite/share-style prefixes", () => {
    for (const p of ["/reset/abc", "/invite/xyz", "/share/42", "/verify/e", "/unsubscribe/7", "/password/reset"]) expect(drop(p), p).toBeNull();
    expect(drop("/share")?.url).toBe("https://acme-demo.example/share");
  });

  it("caps path depth at 5 segments", () => {
    expect(drop("/a/b/c/d/e")?.url).toBe("https://acme-demo.example/a/b/c/d/e");
    expect(drop("/a/b/c/d/e/f")).toBeNull();
  });

  it("applies the same rules to percent-encoded segments", () => {
    expect(drop("/%75sers/jdoe")).toBeNull();
    expect(drop("/%7Ejsmith/")).toBeNull();
  });
});

describe("parseCdxTimestamp", () => {
  it("parses valid timestamps and rejects malformed ones", () => {
    expect(parseCdxTimestamp("20260115083000")).toBe("2026-01-15T08:30:00.000Z");
    expect(parseCdxTimestamp("bad-ts")).toBeNull();
    expect(parseCdxTimestamp("20261345000000")).toBeNull();
    expect(parseCdxTimestamp("20240101086000")).toBeNull(); // 60 seconds
    expect(parseCdxTimestamp("20240101246000")).toBeNull();
    expect(parseCdxTimestamp("20240101000060")).toBeNull();
    expect(parseCdxTimestamp("20240230000000")).toBeNull();
  });
});

describe("parseWaybackCdx", () => {
  const out = parseWaybackCdx(cdxFixture, "acme-demo.example", META);
  const entities = out?.entities ?? [];
  const edges = out?.edges ?? [];
  const urls = entities.filter((e) => e.type === "url").map((e) => e.value).sort();

  // @fix U-4 | author: fixer-01
  it("emits url nodes only for infrastructure-relevant pages (login, docs ...), never for assets, catalog or content paths", () => {
    expect(urls).toEqual([
      "https://acme-demo.example/docs/getting-started",
      "https://acme-demo.example/login",
    ]);
    expect(urls.length).toBeLessThanOrEqual(MAX_URL_NODES);
  });

  // @fix U-4 | author: fixer-01
  it("folds the other archived pages into one summary on the domain node, with a count, a sample and evidence", () => {
    const domain = entities.find((e) => e.type === "domain" && e.value === "acme-demo.example");
    const attrs = domain?.attrs as { archivedUrlCount: number; archivedUrlsIgnored: number; archivedUrlSample: string[] };
    expect(attrs.archivedUrlCount).toBeGreaterThanOrEqual(urls.length);
    expect(attrs.archivedUrlsIgnored).toBeGreaterThan(0); // /assets/app.min.js, /products/..., /news/..., /checkout
    expect(attrs.archivedUrlSample.length).toBeLessThanOrEqual(10);
    expect(attrs.archivedUrlSample.every((u) => !u.endsWith(".js"))).toBe(true);
    const snippets = (out?.evidence ?? []).filter((ev) => ev.about.includes("domain:acme-demo.example")).map((ev) => ev.snippet);
    expect(snippets[0]).toMatch(/archived \d+ page URL\(s\)/);
    expect(snippets.some((x) => x.startsWith("Wayback sample: https://acme-demo.example/"))).toBe(true);
  });

  it("links hosts to the kept urls with references edges", () => {
    expect(edges.some((e) => e.type === "references" && e.from.type === "domain" && e.from.value === "acme-demo.example" && e.to.value === "https://acme-demo.example/login")).toBe(true);
  });

  it("keeps the latest capture time and the status code", () => {
    const login = entities.find((e) => e.value === "https://acme-demo.example/login");
    expect(login?.attrs).toMatchObject({ lastArchived: "2026-01-10T12:00:00.000Z", status: "200" });
  });

  it("has evidence for everything and no malformed (2-column) row survives", () => {
    const about = new Set((out?.evidence ?? []).flatMap((ev) => ev.about));
    for (const e of entities) expect(about.has(nodeKey(e)), nodeKey(e)).toBe(true);
    for (const e of edges) expect(about.has(edgeKey(e.type, e.from, e.to)), e.type).toBe(true);
    expect(urls).not.toContain("https://shop.acme-demo.example/cart");
  });

  it("returns null for non-array bodies and an empty output for an empty set", () => {
    expect(parseWaybackCdx({ a: 1 }, "acme-demo.example", META)).toBeNull();
    expect(parseWaybackCdx([], "acme-demo.example", META)).toEqual({ entities: [], edges: [], evidence: [] });
  });

  // @fix U-4 | author: fixer-01
  it("never turns 400 archived pages into 400 nodes: hosts plus at most 10 url nodes, the rest is one summary", () => {
    const rows: string[][] = [["original", "timestamp", "statuscode"]];
    for (let i = 0; i < 400; i++) rows.push([`https://h${i}.acme-demo.example/dead`, "20240101000000", "404"]);
    for (let i = 0; i < 400; i++) rows.push([`https://acme-demo.example/page-${i}`, "20240101000000", "200"]);
    for (let i = 0; i < 40; i++) rows.push([`https://acme-demo.example/api/v${i}/status`, "20240101000000", "200"]);
    for (let i = 0; i < 100; i++) rows.push([`https://acme-demo.example/images/p${i}.jpg`, "20240101000000", "200"]);
    const big = parseWaybackCdx(rows, "acme-demo.example", META);
    const kept = (big?.entities ?? []).filter((e) => e.type === "url");
    expect(kept.length).toBeLessThanOrEqual(MAX_URL_NODES);
    expect(kept.length).toBeGreaterThan(0);
    expect((big?.entities ?? []).length).toBeLessThanOrEqual(500);
    const attrs = (big?.entities ?? []).find((e) => e.type === "domain")?.attrs as { archivedUrlCount: number; archivedUrlsIgnored: number; archivedUrlSample: string[] };
    expect(attrs.archivedUrlsIgnored).toBe(100);
    expect(attrs.archivedUrlSample).toHaveLength(10);
  });

  // @fix U-4 | author: fixer-01
  it.each([
    ["https://kanzabum.com.ua/image/catalog/product-1.jpg", true],
    ["https://kanzabum.com.ua/wp-content/uploads/2020/01/a.png", true],
    ["https://kanzabum.com.ua/catalog/pens/gel-pen-blue", true],
    ["https://kanzabum.com.ua/product/12345", true],
    ["https://kanzabum.com.ua/assets/app.js", true],
    ["https://kanzabum.com.ua/fonts/a.woff2", true],
    ["https://kanzabum.com.ua/admin/login", false],
    ["https://kanzabum.com.ua/api/v1/health", false],
    ["https://kanzabum.com.ua/robots.txt", false],
  ])("isNoiseUrl(%s) = %s", (url, noise) => {
    expect(isNoiseUrl(url)).toBe(noise);
  });

  it.each(["https://x.example/wp-login.php", "https://x.example/phpmyadmin/", "https://x.example/api/v2/", "https://x.example/docs"])(
    "isInfrastructureUrl(%s)",
    (url) => expect(isInfrastructureUrl(url)).toBe(true),
  );
});

describe("waybackProvider", () => {
  it("declares a precise contract", () => {
    expect(waybackProvider.id).toBe("wayback");
    expect(waybackProvider.allowedHosts).toEqual(["web.archive.org"]);
    expect(waybackProvider.supports("domain")).toBe(true);
    for (const t of ["subdomain", "ip", "organization", "url"] as const) expect(waybackProvider.supports(t)).toBe(false);
  });

  it("builds the documented CDX request", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: JSON.stringify(cdxFixture) }), calls);
    const outputs = await collect(waybackProvider.run({ type: "domain", value: "acme-demo.example" }, ctxFor(http)));
    expect(calls[0]?.url).toBe("https://web.archive.org/cdx/search/cdx?url=*.acme-demo.example&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=1000");
    expect(outputs).toHaveLength(1);
    expect(outputs[0]?.entities?.length).toBeGreaterThan(0);
    expect(outputs[0]?.evidence?.every((ev) => ev.apiUrl === calls[0]?.url && ev.source === "wayback")).toBe(true);
  });

  it("treats an empty body as no results", async () => {
    const out = await collect(waybackProvider.run({ type: "domain", value: "acme-demo.example" }, ctxFor(stubHttp(() => ({ status: 200, body: "" })))));
    expect(out).toEqual([{ entities: [], edges: [], evidence: [] }]);
  });

  it("surfaces errors with correct retryability", async () => {
    const run = (status: number, body = "[]") => collect(waybackProvider.run({ type: "domain", value: "acme-demo.example" }, ctxFor(stubHttp(() => ({ status, body })))));
    await expect(run(429)).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    await expect(run(503)).rejects.toMatchObject({ retryable: true });
    await expect(run(400)).rejects.toMatchObject({ retryable: false });
    await expect(run(200, "<html>")).rejects.toMatchObject({ retryable: false });
  });

  it("makes no request for unsupported types or invalid domains", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: "[]" }), calls);
    expect(await collect(waybackProvider.run({ type: "ip", value: "192.0.2.1" }, ctxFor(http)))).toEqual([]);
    expect(await collect(waybackProvider.run({ type: "domain", value: "x y&z" }, ctxFor(http)))).toEqual([]);
    expect(calls).toHaveLength(0);
  });
});
