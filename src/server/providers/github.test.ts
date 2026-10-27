// @part W04 Providers C: GitHub | author: writer-04
import { describe, expect, it } from "vitest";
import type { HttpClient, HttpResponse } from "../core/http";
import { edgeKey, nodeKey, type ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import reposDomain from "./__fixtures__/github/repos_domain.json";
import usersOrg from "./__fixtures__/github/users_org.json";
import reposOrg from "./__fixtures__/github/repos_org.json";
import {
  buildOrgSearchUrl,
  buildRepoSearchByDomainUrl,
  buildRepoSearchByOrgUrl,
  githubProvider,
  parseGithubOrgSearch,
  parseGithubRepos,
  sanitizeOrgQuery,
  scrubPersonalText,
} from "./github";

const NOW = new Date("2026-04-01T12:00:00.000Z");
const META = { observedAt: NOW.toISOString(), apiUrl: buildRepoSearchByDomainUrl("acme-demo.example") };
const DOMAIN = { type: "domain", value: "acme-demo.example" } as const;
const ORG = { type: "organization", value: "Acme Demo Corp" } as const;

interface Call { url: string; headers: Record<string, string> }
interface Reply { status: number; body: unknown; headers?: Record<string, string> }
function stubHttp(respond: (url: string, n: number) => Reply, calls: Call[] = []): HttpClient {
  return {
    async get(url, opts) {
      calls.push({ url, headers: opts?.headers ?? {} });
      const { status, body, headers = {} } = respond(url, calls.length);
      const res: HttpResponse = { status, headers, text: async () => JSON.stringify(body), json: async () => body };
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

describe("parseGithubRepos (domain mode)", () => {
  const out = parseGithubRepos(reposDomain, DOMAIN, { kind: "domain" }, META);
  const entities = out?.entities ?? [];
  const edges = out?.edges ?? [];

  it("keeps only org-owned public non-fork repos that match the domain", () => {
    expect(entities.map((e) => e.value).sort()).toEqual(["acme-demo-corp/infra-notes", "acme-demo-corp/website"]);
    expect(entities.every((e) => e.type === "repository")).toBe(true);
  });

  it("never emits individual-owned repositories, forks, private repos or look-alike domains", () => {
    const dump = JSON.stringify(out);
    expect(dump).not.toContain("jdoe-example");
    expect(dump).not.toContain("someorg");
    expect(dump).not.toContain("private-org");
    expect(dump).not.toContain("lookalike-org");
    expect(dump).not.toContain("bad repo name");
  });

  it("scores homepage matches above description-only matches and records why", () => {
    const site = entities.find((e) => e.value === "acme-demo-corp/website");
    const notes = entities.find((e) => e.value === "acme-demo-corp/infra-notes");
    expect(site?.confidence).toBeGreaterThan(notes?.confidence ?? 1);
    expect(site?.attrs).toMatchObject({ url: "https://github.com/acme-demo-corp/website", matchedOn: ["homepage", "description"], stars: 12, language: "TypeScript", homepageHost: "www.acme-demo.example" });
    expect(notes?.attrs).toMatchObject({ archived: true, matchedOn: ["description"] });
  });

  it("links the domain to each repository with references edges", () => {
    expect(edges).toHaveLength(2);
    expect(edges.every((e) => e.type === "references" && e.from.type === "domain" && e.from.value === "acme-demo.example" && e.to.type === "repository")).toBe(true);
  });

  it("has evidence for every entity and edge", () => {
    const about = new Set((out?.evidence ?? []).flatMap((ev) => ev.about));
    for (const e of entities) expect(about.has(nodeKey(e)), nodeKey(e)).toBe(true);
    for (const e of edges) expect(about.has(edgeKey(e.type, e.from, e.to)), e.to.value).toBe(true);
    for (const ev of out?.evidence ?? []) expect(ev).toMatchObject({ source: "github", observedAt: NOW.toISOString(), apiUrl: META.apiUrl });
  });

  it("returns null on a bad envelope and caps entities at 500", () => {
    expect(parseGithubRepos({ items: 3 }, DOMAIN, { kind: "domain" }, META)).toBeNull();
    const items = Array.from({ length: 700 }, (_, i) => ({ full_name: `acme-demo-corp/r${i}`, description: "acme-demo.example", owner: { login: "acme-demo-corp", type: "Organization" } }));
    expect(parseGithubRepos({ items }, DOMAIN, { kind: "domain" }, META)?.entities?.length).toBeLessThanOrEqual(500);
  });
});

describe("scrubPersonalText", () => {
  it("removes e-mail addresses and @handles", () => {
    expect(scrubPersonalText("Maintained by jane.doe@example.com and @jdoe-dev, see acme-demo.example")).toBe("Maintained by and , see acme-demo.example");
    expect(scrubPersonalText("contact <ops@acme-demo.example>")).toBe("contact");
    expect(scrubPersonalText("(@someone) docs")).toBe("docs");
    expect(scrubPersonalText(null)).toBeNull();
  });

  it("is applied to stored descriptions and evidence", () => {
    const items = [{ full_name: "acme-demo-corp/tool", description: "acme-demo.example CLI by jane@example.com @jdoe", fork: false, owner: { login: "acme-demo-corp", type: "Organization" } }];
    const out = parseGithubRepos({ items }, DOMAIN, { kind: "domain" }, META);
    const dump = JSON.stringify(out);
    expect(out?.entities).toHaveLength(1);
    expect(dump).not.toContain("jane@example.com");
    expect(dump).not.toContain("@jdoe");
    expect(out?.entities?.[0]?.attrs).toMatchObject({ description: expect.stringContaining("acme-demo.example CLI") });
  });
});

describe("parseGithubOrgSearch", () => {
  it("returns only Organization logins matching the org name", () => {
    expect(parseGithubOrgSearch(usersOrg, "Acme Demo Corp")).toEqual(["acme-demo-corp", "acme-demo"]);
  });
  it("never returns user accounts and handles the org: prefix", () => {
    expect(parseGithubOrgSearch(usersOrg, "org:Acme Demo Corp")).not.toContain("acme-demo-fan");
    expect(parseGithubOrgSearch({ items: [{ login: "acme-demo", type: "User" }] }, "Acme Demo")).toEqual([]);
    expect(parseGithubOrgSearch({ nope: 1 }, "Acme")).toBeNull();
  });
});

describe("parseGithubRepos (org mode)", () => {
  it("keeps repositories owned by the matched org only", () => {
    const out = parseGithubRepos(reposOrg, ORG, { kind: "org", login: "acme-demo-corp" }, META);
    expect(out?.entities?.map((e) => e.value).sort()).toEqual(["acme-demo-corp/api-client", "acme-demo-corp/website"]);
    expect(out?.edges?.every((e) => e.from.type === "organization" && e.type === "references")).toBe(true);
    expect(JSON.stringify(out)).not.toContain("someone-else");
    expect(JSON.stringify(out)).not.toContain("forked-lib");
  });
});

describe("query builders", () => {
  it("builds spec-shaped URLs", () => {
    expect(buildRepoSearchByDomainUrl("acme-demo.example")).toBe("https://api.github.com/search/repositories?q=acme-demo.example+in%3Areadme&per_page=30");
    expect(buildOrgSearchUrl("Acme Demo")).toBe("https://api.github.com/search/users?q=Acme+Demo+type%3Aorg&per_page=10");
    expect(buildRepoSearchByOrgUrl("acme-demo-corp")).toBe("https://api.github.com/search/repositories?q=org%3Aacme-demo-corp&per_page=30");
  });
  it("strips search qualifiers from org names", () => {
    expect(sanitizeOrgQuery("Acme user:victim in:email")).toBe("Acme user victim in email");
    expect(sanitizeOrgQuery("ab")).toBeNull();
    expect(sanitizeOrgQuery('Acme "Demo"; type:user')).not.toMatch(/[":;]/);
  });
});

describe("githubProvider", () => {
  it("declares a precise contract", () => {
    expect(githubProvider.id).toBe("github");
    expect(githubProvider.allowedHosts).toEqual(["api.github.com"]);
    expect(githubProvider.keyEnv).toBe("GITHUB_TOKEN");
    expect(githubProvider.keyRequired).toBe(false);
    expect(githubProvider.supports("domain")).toBe(true);
    expect(githubProvider.supports("organization")).toBe(true);
    for (const t of ["subdomain", "ip", "asn", "url", "repository"] as const) expect(githubProvider.supports(t)).toBe(false);
  });

  it("domain seed: one repository search, token in Authorization only", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: reposDomain }), calls);
    const outputs = await collect(githubProvider.run(DOMAIN, ctxFor(http, "ghp_secret_token")));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(buildRepoSearchByDomainUrl("acme-demo.example"));
    expect(calls[0]?.url).not.toContain("/search/code");
    expect(calls[0]?.headers.Authorization).toBe("Bearer ghp_secret_token");
    expect(JSON.stringify(outputs)).not.toContain("ghp_secret_token");
    expect(outputs[0]?.entities).toHaveLength(2);
  });

  it("sends no Authorization without a token", async () => {
    const calls: Call[] = [];
    await collect(githubProvider.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 200, body: { items: [] } }), calls))));
    expect(calls[0]?.headers).not.toHaveProperty("Authorization");
  });

  it("org seed: users search, then repositories for each matched Organization", async () => {
    const calls: Call[] = [];
    const http = stubHttp((url) => ({ status: 200, body: url.includes("/search/users") ? usersOrg : reposOrg }), calls);
    const outputs = await collect(githubProvider.run(ORG, ctxFor(http)));
    expect(calls.map((c) => c.url)).toEqual([
      "https://api.github.com/search/users?q=Acme+Demo+Corp+type%3Aorg&per_page=10",
      buildRepoSearchByOrgUrl("acme-demo-corp"),
      buildRepoSearchByOrgUrl("acme-demo"),
    ]);
    expect(outputs).toHaveLength(2);
    expect(outputs[0]?.entities).toHaveLength(2); // acme-demo-corp matches the owner
    expect(outputs[1]?.entities).toHaveLength(0); // second org: fixture repos belong to a different owner
    expect(JSON.stringify(outputs)).not.toContain("acme-demo-fan");
  });

  it("org seed with no matching org makes no repository request", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: { items: [] } }), calls);
    expect(await collect(githubProvider.run(ORG, ctxFor(http)))).toEqual([]);
    expect(calls).toHaveLength(1);
  });

  it("surfaces primary and secondary rate limits as retryable rate_limited errors", async () => {
    const limited = (status: number, headers: Record<string, string>) =>
      collect(githubProvider.run(DOMAIN, ctxFor(stubHttp(() => ({ status, body: { message: "rate limit" }, headers })))));
    await expect(limited(403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1800000000" })).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    await expect(limited(403, { "Retry-After": "60" })).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    await expect(limited(429, {})).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    await expect(limited(403, { "x-ratelimit-reset": "1800000000" })).rejects.toMatchObject({ kind: "status", retryable: false });
    await expect(limited(422, {})).rejects.toMatchObject({ retryable: false });
    await expect(limited(502, {})).rejects.toMatchObject({ retryable: true });
  });

  it("includes the reset time in the rate limit message", async () => {
    const run = collect(githubProvider.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 403, body: {}, headers: { "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000" } })))));
    await expect(run).rejects.toThrow(/resets at 2027-01-15T08:00:00\.000Z/);
  });

  it("yields what it has, then fails retryably, when the quota is exhausted mid-run", async () => {
    const http = stubHttp((url) => ({ status: 200, body: url.includes("/search/users") ? usersOrg : reposOrg, headers: { "x-ratelimit-remaining": url.includes("/search/users") ? "5" : "0" } }));
    const seen: ProviderOutput[] = [];
    await expect(
      (async () => {
        for await (const o of githubProvider.run(ORG, ctxFor(http))) seen.push(o);
      })(),
    ).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    expect(seen).toHaveLength(1);
    expect(seen[0]?.entities).toHaveLength(2);
  });

  it("makes no request for unsupported types, invalid domains or empty org names", async () => {
    const calls: Call[] = [];
    const http = stubHttp(() => ({ status: 200, body: { items: [] } }), calls);
    expect(await collect(githubProvider.run({ type: "ip", value: "192.0.2.1" }, ctxFor(http)))).toEqual([]);
    expect(await collect(githubProvider.run({ type: "domain", value: "x y+user:z" }, ctxFor(http)))).toEqual([]);
    expect(await collect(githubProvider.run({ type: "organization", value: "::" }, ctxFor(http)))).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  it("rejects non-JSON-object shapes as non-retryable", async () => {
    const run = collect(githubProvider.run(DOMAIN, ctxFor(stubHttp(() => ({ status: 200, body: "oops" })))));
    await expect(run).rejects.toMatchObject({ retryable: false });
  });
});
