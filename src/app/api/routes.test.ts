// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetEnvForTests } from "@/server/core/env";
import { HttpError } from "@/server/core/http";
import { redact } from "@/server/core/redact";
import { classifySeed } from "@/server/core/seed";
import { ApiErrorSchema, InvestigationEventSchema, InvestigationRecordSchema, type ProviderOutput } from "@/server/core/types";
import { createAuditLog } from "@/server/db/audit";
import { openDatabase, type DbHandle } from "@/server/db/client";
import { createRepos } from "@/server/db/repos";
import { MemoryFixtureStore } from "@/server/engine/fixtures";
import { InProcessQueue } from "@/server/engine/queue/inprocess";
import { createInvestigationService, type InvestigationService } from "@/server/engine/service";
import { GraphStore } from "@/server/graph/merge";
import { classifySharedInfra, detectWildcard } from "@/server/graph/sharedInfra";
import { ProviderRegistry } from "@/server/providers/registry";
import type { Provider } from "@/server/providers/types";
import { CLIENT_ID_HEADER } from "@/server/security/clientRateLimit";
import { resetCreateBudgetForTests } from "@/server/security/createBudget";
import { MAX_STREAMS_PER_CLIENT, resetStreamLimiterForTests } from "@/server/security/streamLimit";

let service: InvestigationService;
vi.mock("@/server/engine/service", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/engine/service")>()),
  getService: () => service,
}));

const health = await import("./health/route");
const providersRoute = await import("./providers/route");
const collection = await import("./investigations/route");
const item = await import("./investigations/[id]/route");
const events = await import("./investigations/[id]/events/route");
const expand = await import("./investigations/[id]/expand/route");
const cancel = await import("./investigations/[id]/cancel/route");
const retry = await import("./investigations/[id]/providers/[providerId]/retry/route");
const evidence = await import("./investigations/[id]/nodes/[nodeId]/evidence/route");
const catchAll = await import("./[...path]/route");
const exportRoute = await import("./investigations/[id]/export/route");
const reportRoute = await import("./investigations/[id]/report/route");
const diffRoute = await import("./investigations/[id]/diff/route");

const SCOPE = { basis: "own_asset", statement: "I operate example.org and own its infrastructure", confirmed: true };
const subOutput: ProviderOutput = {
  entities: [{ type: "subdomain", value: "www.example.org", confidence: 0.9 }],
  edges: [
    { type: "subdomain_of", from: { type: "subdomain", value: "www.example.org" }, to: { type: "domain", value: "example.org" }, confidence: 0.9 },
  ],
};

function provider(id: string, run: Provider["run"], extra: Partial<Provider> = {}): Provider {
  return {
    id,
    label: id,
    attribution: { name: id, url: "https://example.org" },
    allowedHosts: ["api.example.org"],
    rateLimit: { requests: 10, perMs: 1000 },
    ttlMs: 0,
    supports: (type) => type === "domain",
    run,
    ...extra,
  };
}
const quick = provider("quick", async function* () {
  yield subOutput;
});
const withEvidence = provider("witness", async function* (entity, ctx) {
  const www = { type: "subdomain" as const, value: `www.${entity.value}` };
  yield {
    entities: [{ ...www, confidence: 0.9 }],
    edges: [{ type: "subdomain_of", from: www, to: entity, confidence: 0.9 }],
    evidence: [
      { about: ["subdomain:www.example.org"], source: "witness", observedAt: ctx.now().toISOString(), snippet: "www.example.org seen", apiUrl: "https://api.example.org/q" },
      { about: ["subdomain_of|subdomain:www.example.org|domain:example.org"], source: "witness", observedAt: ctx.now().toISOString(), snippet: "www is under example.org" },
    ],
  };
});
const hang = provider("hang", async function* (_entity, ctx) {
  await new Promise<void>((resolve) => ctx.signal.addEventListener("abort", () => resolve()));
});

const params = <T extends Record<string, string>>(value: T) => ({ params: Promise.resolve(value) });
const post = (url: string, body?: unknown, headers: Record<string, string> = {}) =>
  new Request(url, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "vitest", ...headers },
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });

describe("API routes", () => {
  let handle: DbHandle;
  let queue: InProcessQueue;

  const useProviders = (providers: Provider[]) => {
    handle = openDatabase(":memory:");
    queue = new InProcessQueue();
    service = createInvestigationService({
      repos: createRepos(handle),
      audit: createAuditLog(handle),
      queue,
      registry: new ProviderRegistry(providers),
      statusContext: { getApiKey: () => undefined },
      fixtures: new MemoryFixtureStore(),
      classifySeed,
      createGraph: () => new GraphStore(),
      graphFromSnapshot: (s) => GraphStore.fromSnapshot(s),
      createHttp: () => ({ get: () => Promise.reject(new HttpError("no network in tests", "blocked")) }),
      getApiKey: () => undefined,
      classifySharedInfra,
      detectWildcard,
      redact,
      demoMode: () => false,
      now: () => new Date("2026-01-01T00:00:00.000Z"),
      newId: (() => {
        let n = 0;
        return () => `inv-${++n}`;
      })(),
    });
  };

  beforeEach(() => {
    delete process.env.TRUSTED_PROXY;
    process.env.PUBLIC_HISTORY = "1"; // @fix U-1 | author: fixer-01 the ownership tests below switch it off explicitly
    resetEnvForTests();
    resetStreamLimiterForTests(); // @fix Q1-4 | author: fixer-01
    resetCreateBudgetForTests(); // @fix F1-3 | author: fixer-01
    useProviders([quick]);
  });
  afterEach(async () => {
    await queue.close();
    handle.close();
    resetEnvForTests();
    vi.useRealTimers();
  });

  const repos = () => createRepos(handle);
  const create = async (body: unknown = { seed: "example.org", scope: SCOPE }, headers: Record<string, string> = {}) =>
    collection.POST(post("http://localhost/api/investigations", body, headers));
  const settle = async (id: string) => service.subscribe(id, 0, () => {}, new AbortController().signal);
  const errorOf = async (res: Response) => ApiErrorSchema.parse(await res.json()).error;

  describe("POST /api/investigations", () => {
    // @fix F1-3 | author: fixer-01
    it("charges the 5/min create budget only for accepted creations, never for refusals or typos", async () => {
      const refused: unknown[] = [
        { seed: "example.org" }, // no scope
        { seed: "example.org", scope: { ...SCOPE, confirmed: false } },
        { seed: "jane@example.com", scope: SCOPE },
        { seed: "Jane Doe", scope: SCOPE },
        { seed: "10.0.0.1", scope: SCOPE },
        { seed: "example.org", scope: { ...SCOPE, statement: "short" } },
      ];
      for (let round = 0; round < 3; round += 1) {
        for (const body of refused) expect((await create(body)).status).toBeGreaterThanOrEqual(400);
      }
      for (let i = 0; i < 5; i += 1) expect((await create({ seed: `site${i}.example.org`, scope: SCOPE })).status).toBe(201);
      const over = await create({ seed: "site9.example.org", scope: SCOPE });
      expect(over.status).toBe(429);
      expect(over.headers.get("retry-after")).toMatch(/^\d+$/);
      expect((await errorOf(over)).code).toBe("rate_limited");
      // another (verified) client still has its own budget
      expect((await create({ seed: "other.example.org", scope: SCOPE }, { [CLIENT_ID_HEADER]: "AAAAAAAAAAAAAAAAAAAAAA" })).status).toBe(201);
    });

    it("creates (201) and returns an InvestigationRecord", async () => {
      const res = await create();
      expect(res.status).toBe(201);
      expect(res.headers.get("cache-control")).toBe("no-store");
      const record = InvestigationRecordSchema.parse(await res.json());
      expect(record.seed).toBe("example.org");
      await settle(record.id);
    });

    it("answers 400 for bad JSON, non-objects and missing scope (audited)", async () => {
      expect((await create("{not json")).status).toBe(400);
      expect((await create("[1,2]")).status).toBe(400);
      const noScope = await create({ seed: "example.org" });
      expect(noScope.status).toBe(400);
      expect((await errorOf(noScope)).code).toBe("scope_required");
      expect(createAuditLog(handle).recent(5).map((r) => `${r.action}:${r.detail}`)).toEqual([
        "rejected:scope confirmation missing or invalid",
        "rejected:create: invalid_request",
        "rejected:create: invalid_json",
      ]);
    });

    it("answers 422 with the classifier message for personal emails and people", async () => {
      const res = await create({ seed: "jane.doe@gmail.com", scope: SCOPE });
      expect(res.status).toBe(422);
      const error = await errorOf(res);
      expect(error.code).toBe("personal_email");
      expect(error.message.length).toBeGreaterThan(10);
      expect(createAuditLog(handle).recent(1)[0]).toMatchObject({ action: "refused", seed: "jane.doe@gmail.com" });
    });

    it("rejects oversized bodies with 413", async () => {
      const res = await create({ seed: "example.org", scope: SCOPE, pad: "x".repeat(70_000) });
      expect(res.status).toBe(413);
    });

    it("never echoes internal errors", async () => {
      service = { ...service, create: async () => { throw new Error("secret /srv/path leaked"); } };
      const res = await create();
      expect(res.status).toBe(500);
      expect(JSON.stringify(await res.json())).not.toContain("secret");
    });

    it("derives the audited address like the rate limiter: Nth hop from the right, only behind a trusted proxy", async () => {
      const ipOf = async (seed: string, headers: Record<string, string>) => {
        const record = InvestigationRecordSchema.parse(await (await create({ seed, scope: SCOPE }, headers)).json());
        await settle(record.id);
        return createAuditLog(handle).forInvestigation(record.id)[0]?.clientIp;
      };
      const forged = { "x-forwarded-for": "6.6.6.6, 198.51.100.77" }; // the left entry is attacker-controlled
      expect(await ipOf("example.org", forged)).toBe("unknown");

      process.env.TRUSTED_PROXY = "1";
      resetEnvForTests();
      expect(await ipOf("example.net", forged)).toBe("198.51.100.77");
      expect(await ipOf("example.com", { "x-forwarded-for": "not-an-ip" })).toBe("unknown");
      expect(await ipOf("example.io", {})).toBe("unknown");

      process.env.TRUSTED_PROXY_HOPS = "2";
      try {
        expect(await ipOf("example.dev", forged)).toBe("6.6.6.6");
      } finally {
        delete process.env.TRUSTED_PROXY_HOPS;
      }
    });

    // @fix F1-2 | author: fixer-01
    it("derives the client id from the middleware-verified header only, never from the raw cookie", async () => {
      const idOf = async (seed: string, headers: Record<string, string>) => {
        const record = InvestigationRecordSchema.parse(await (await create({ seed, scope: SCOPE }, headers)).json());
        await settle(record.id);
        return createAuditLog(handle).forInvestigation(record.id)[0]?.clientId;
      };
      const a = await idOf("example.org", { [CLIENT_ID_HEADER]: "AAAAAAAAAAAAAAAAAAAAAA" });
      const b = await idOf("example.net", { [CLIENT_ID_HEADER]: "BBBBBBBBBBBBBBBBBBBBBB" });
      const a2 = await idOf("example.com", { [CLIENT_ID_HEADER]: "AAAAAAAAAAAAAAAAAAAAAA" });
      expect(a).not.toBe(b);
      expect(a).toBe(a2);
      // Rotating the (unverified) cookie value changes nothing: everyone without a verified id is the same anonymous client.
      const c = await idOf("example.io", { cookie: "apo_cid=CCCCCCCCCCCCCCCCCCCCCC.XXXXXXXXXXXXXXXXXXXXXX" });
      const d = await idOf("example.app", { cookie: "apo_cid=DDDDDDDDDDDDDDDDDDDDDD.YYYYYYYYYYYYYYYYYYYYYY", "user-agent": "other" });
      const anon = await idOf("example.dev", { [CLIENT_ID_HEADER]: "anon" });
      expect(c).toBe(d);
      expect(c).toBe(anon);
      expect(c).not.toBe(a);
    });

    it("requires application/json and refuses cross-site posts (CSRF), independent of the middleware", async () => {
      const body = JSON.stringify({ seed: "example.org", scope: SCOPE });
      const send = (headers: Record<string, string>) =>
        collection.POST(new Request("http://localhost/api/investigations", { method: "POST", headers, body }));

      expect((await send({ "content-type": "text/plain" })).status).toBe(415);
      expect((await send({ "content-type": "application/x-www-form-urlencoded" })).status).toBe(415);
      expect((await send({})).status).toBe(415);
      expect((await send({ "content-type": "application/json", "sec-fetch-site": "cross-site" })).status).toBe(403);
      expect((await send({ "content-type": "application/json", "sec-fetch-site": "same-site" })).status).toBe(403);
      expect((await send({ "content-type": "application/json", origin: "https://evil.example", host: "localhost" })).status).toBe(403);
      expect((await send({ "content-type": "application/json", origin: "null", host: "localhost" })).status).toBe(403);
      expect(repos().investigations.list(10)).toHaveLength(0);
      // Wrong media types are audited; cross-site attempts are refused silently (nothing for a foreign page to spam).
      expect(createAuditLog(handle).recent(10).map((r) => r.detail)).toEqual(Array(3).fill("create: unsupported_media_type"));

      const allowed: Record<string, string>[] = [
        { "content-type": "application/json", "sec-fetch-site": "same-origin" },
        { "content-type": "application/json; charset=utf-8", origin: "http://localhost", host: "localhost" },
        { "content-type": "application/json" }, // non-browser client
      ];
      for (const ok of allowed) {
        const res = await send(ok);
        expect(res.status).toBe(201);
        await settle(InvestigationRecordSchema.parse(await res.json()).id);
      }
    });

    it("applies the same cross-site guard to cancel, retry and expand", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const cross = { "sec-fetch-site": "cross-site", "content-type": "application/json" };
      const mk = (path: string, body?: string) =>
        new Request(`http://localhost/api/investigations/${id}${path}`, { method: "POST", headers: cross, body });
      expect((await cancel.POST(mk("/cancel"), params({ id }))).status).toBe(403);
      expect((await retry.POST(mk("/providers/quick/retry"), params({ id, providerId: "quick" }))).status).toBe(403);
      expect((await expand.POST(mk("/expand", '{"nodeId":"x"}'), params({ id }))).status).toBe(403);
      const plain = new Request(`http://localhost/api/investigations/${id}/expand`, {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: '{"nodeId":"x"}',
      });
      expect((await expand.POST(plain, params({ id }))).status).toBe(415);
    });

    it("caps chunked bodies without a Content-Length by bytes, stopping the read early, and audits the refusal", async () => {
      let pulled = 0;
      const chunk = new Uint8Array(10_000).fill(0x61);
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulled += 1;
          if (pulled > 50) controller.close();
          else controller.enqueue(chunk);
        },
      });
      const res = await collection.POST(
        new Request("http://localhost/api/investigations", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: stream,
          duplex: "half",
        } as RequestInit & { duplex: "half" }),
      );
      expect(res.status).toBe(413);
      expect(pulled).toBeLessThan(15); // ~64 KB worth, not the 500 KB on offer
      expect(createAuditLog(handle).recent(1)[0]).toMatchObject({ action: "rejected", detail: "create: payload_too_large" });
    });

    it("counts bytes, not characters, for the size limit", async () => {
      const multibyte = "€".repeat(30_000); // 30k characters, 90 kB
      const res = await create({ seed: "example.org", scope: SCOPE, pad: multibyte });
      expect(res.status).toBe(413);
    });

    it("audits malformed JSON bodies", async () => {
      expect((await create("{broken")).status).toBe(400);
      expect(createAuditLog(handle).recent(1)[0]).toMatchObject({ action: "rejected", detail: "create: invalid_json" });
    });
  });

  describe("reads", () => {
    it("lists, gets and 404s", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const list = (await (await collection.GET(new Request("http://localhost/api/investigations"))).json()) as { items: unknown[] };
      expect(list.items).toHaveLength(1);
      const found = (await (await item.GET(new Request("http://localhost/x"), params({ id }))).json()) as {
        investigation: { status: string };
        snapshot: { nodes: unknown[] };
      };
      expect(found.investigation.status).toBe("finished");
      expect(found.snapshot.nodes).toHaveLength(2);
      const missing = await item.GET(new Request("http://localhost/x"), params({ id: "nope" }));
      expect(missing.status).toBe(404);
      expect(ApiErrorSchema.safeParse(await missing.json()).success).toBe(true);
      expect((await item.GET(new Request("http://localhost/x"), params({ id: "bad id!" }))).status).toBe(400);
      expect((await collection.GET(new Request("http://localhost/api/investigations?limit=0"))).status).toBe(400);
    });

    it("health reports demo flag and version", async () => {
      const body = (await (await health.GET()).json()) as { ok: boolean; demo: boolean; version: string };
      const pkg = JSON.parse(readFileSync(new URL("../../../package.json", import.meta.url), "utf8")) as { version: string };
      expect(body).toEqual({ ok: true, demo: false, version: pkg.version });
      process.env.DEMO_MODE = "1";
      resetEnvForTests();
      expect(((await (await health.GET()).json()) as { demo: boolean }).demo).toBe(true);
      delete process.env.DEMO_MODE;
    });

    it("providers listing never contains key values", async () => {
      process.env.GITHUB_TOKEN = "ghp_ROUTESECRET1234567890";
      process.env.URLSCAN_API_KEY = "urlscan-ROUTESECRET";
      try {
        const res = await providersRoute.GET();
        const text = await res.text();
        expect(text).not.toContain("ROUTESECRET");
        const body = JSON.parse(text) as { items: { id: string; keyConfigured: boolean; status: string }[] };
        expect(body.items).toHaveLength(12);
        expect(body.items.find((i) => i.id === "github")?.keyConfigured).toBe(true);
        expect(Object.keys(body.items[0] ?? {}).sort()).toEqual(
          ["attribution", "id", "keyConfigured", "label", "rateLimit", "status", "ttlMs"],
        );
      } finally {
        delete process.env.GITHUB_TOKEN;
        delete process.env.URLSCAN_API_KEY;
      }
    });
  });

  describe("GET /api/investigations/[id]/nodes/[nodeId]/evidence", () => {
    const read = (id: string, nodeId: string) =>
      evidence.GET(new Request(`http://localhost/api/investigations/${id}/nodes/${nodeId}/evidence`), params({ id, nodeId }));

    it("returns { items } for a node and for an edge, from a finished run (rebuilt snapshot) and from a running one", async () => {
      useProviders([withEvidence]);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const found = await service.get(id);
      const www = found?.snapshot.nodes.find((n) => n.value === "www.example.org");
      const edge = found?.snapshot.edges[0];
      expect(www && edge).toBeTruthy();

      const nodeRes = await read(id, www?.id ?? "");
      expect(nodeRes.status).toBe(200);
      expect(nodeRes.headers.get("content-type")).toContain("application/json");
      expect(nodeRes.headers.get("cache-control")).toBe("no-store");
      const nodeBody = (await nodeRes.json()) as { items: { source: string; snippet: string; apiUrl?: string; id: string }[] };
      expect(Object.keys(nodeBody)).toEqual(["items"]);
      expect(nodeBody.items.map((e) => e.snippet)).toEqual(["www.example.org seen"]);
      expect(nodeBody.items[0]).toMatchObject({ source: "witness", apiUrl: "https://api.example.org/q" });
      expect(typeof nodeBody.items[0]?.id).toBe("string");

      const edgeBody = (await (await read(id, edge?.id ?? "")).json()) as { items: { snippet: string }[] };
      expect(edgeBody.items.map((e) => e.snippet)).toEqual(["www is under example.org"]);

      // same items as the snapshot carries for that node
      const fromSnapshot = found?.snapshot.evidence.filter((e) => e.about.includes(www?.key ?? "")) ?? [];
      expect(nodeBody.items.map((e) => e.id)).toEqual(fromSnapshot.map((e) => e.id));
    });

    it("also answers while the investigation is still running (live graph)", async () => {
      useProviders([hang]);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      let seed: string | undefined;
      for (let i = 0; i < 100 && !seed; i++) {
        seed = (await service.get(id))?.snapshot.nodes.find((n) => n.value === "example.org")?.id;
        if (!seed) await new Promise((r) => setTimeout(r, 10));
      }
      expect(seed).toBeDefined();
      const res = await read(id, seed ?? "");
      expect(res.status).toBe(200);
      expect(Array.isArray(((await res.json()) as { items: unknown[] }).items)).toBe(true);
      await service.cancel(id, { id: "c", ip: "unknown" });
      await settle(id);
    });

    it("answers with an empty list for a known node without evidence, and 404 for unknown investigation or node", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const snapshot = (await service.get(id))?.snapshot;
      const seed = snapshot?.nodes.find((n) => n.value === "example.org");
      const ok = await read(id, seed?.id ?? "");
      expect(ok.status).toBe(200);
      expect(Array.isArray(((await ok.json()) as { items: unknown[] }).items)).toBe(true);

      const noInvestigation = await read("missing", seed?.id ?? "x");
      expect(noInvestigation.status).toBe(404);
      expect((await errorOf(noInvestigation)).code).toBe("not_found");
      const noNode = await read(id, "doesnotexist");
      expect(noNode.status).toBe(404);
      expect((await errorOf(noNode)).code).toBe("not_found");
    });

    it("validates both ids with the strict id pattern before touching the service", async () => {
      const spy = vi.spyOn(service, "evidenceFor");
      for (const [id, nodeId] of [["a/b", "n"], ["a", "../b"], ["a", "x y"], ["a", ""], ["", "n"], ["a", "n".repeat(129)], ["a", "n%00"]] as const) {
        const res = await read(id, nodeId);
        expect(res.status, `${id} ${nodeId}`).toBe(400);
        expect((await errorOf(res)).code).toBe("invalid_request");
      }
      expect(spy).not.toHaveBeenCalled();
    });

    it("never echoes internal errors", async () => {
      vi.spyOn(service, "evidenceFor").mockRejectedValueOnce(new Error("secret internals /var/db"));
      const res = await read("a", "b");
      expect(res.status).toBe(500);
      expect(JSON.stringify(await res.json())).not.toContain("secret");
    });
  });

  describe("commands", () => {
    it("expand: 202 for a known node, 404 unknown node, 400 bad body", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const snapshot = (await service.get(id))?.snapshot;
      const nodeId = snapshot?.nodes.find((n) => n.value === "www.example.org")?.id ?? "";
      const url = `http://localhost/api/investigations/${id}/expand`;
      expect((await expand.POST(post(url, { nodeId: "ghost" }), params({ id }))).status).toBe(404);
      expect((await expand.POST(post(url, {}), params({ id }))).status).toBe(400);
      expect((await expand.POST(post(url, "oops"), params({ id }))).status).toBe(400);
      // @fix U-12 | author: fixer-01 202 = heard; the body says that nothing started and why (no provider takes subdomains here)
      const res = await expand.POST(post(url, { nodeId }), params({ id }));
      expect(res.status).toBe(202);
      expect(await res.json()).toEqual({ accepted: true, started: false, providers: [], reason: expect.stringContaining("No data source supports subdomain nodes") });
      await service.subscribe(id, (await service.getRecord(id))?.lastSeq ?? 0, () => {}, new AbortController().signal);
    });

    // @fix U-12 | author: fixer-01
    it("expand: the 202 body lists the providers of a run that really started", async () => {
      const deep = provider("deep", async function* () {}, { supports: (type) => type === "domain" || type === "subdomain" });
      useProviders([quick, deep]);
      const { id } = InvestigationRecordSchema.parse(await (await create({ seed: "example.org", scope: SCOPE, config: { maxDepth: 1 } })).json());
      await settle(id);
      const nodeId = (await service.get(id))?.snapshot.nodes.find((n) => n.value === "www.example.org")?.id ?? "";
      const res = await expand.POST(post(`http://localhost/api/investigations/${id}/expand`, { nodeId }), params({ id }));
      expect(res.status).toBe(202);
      expect(await res.json()).toEqual({ accepted: true, started: true, providers: ["deep"] });
      await service.subscribe(id, (await service.getRecord(id))?.lastSeq ?? 0, () => {}, new AbortController().signal);
    });

    it("retry: 409 when nothing failed; 400 on a malformed provider id; 404 unknown investigation", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const url = (pid: string) => `http://localhost/api/investigations/${id}/providers/${pid}/retry`;
      expect((await retry.POST(post(url("quick")), params({ id, providerId: "quick" }))).status).toBe(409);
      expect((await retry.POST(post(url("Bad..Id")), params({ id, providerId: "Bad..Id" }))).status).toBe(400);
      expect((await retry.POST(post(url("quick")), params({ id: "none", providerId: "quick" }))).status).toBe(404);
    });

    it("cancel: 202 and the run ends cancelled; 404 for unknown ids", async () => {
      useProviders([hang]);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await new Promise((r) => setTimeout(r, 20));
      const res = await cancel.POST(post(`http://localhost/api/investigations/${id}/cancel`), params({ id }));
      expect(res.status).toBe(202);
      await settle(id);
      expect((await service.getRecord(id))?.status).toBe("cancelled");
      expect((await cancel.POST(post("http://localhost/x"), params({ id: "none" }))).status).toBe(404);
      expect(createAuditLog(handle).forInvestigation(id).map((r) => r.action)).toEqual(["created", "cancel"]);
    });
  });

  // @fix U-1 | author: fixer-01
  describe("private history (PUBLIC_HISTORY=0)", () => {
    const A = { [CLIENT_ID_HEADER]: "AAAAAAAAAAAAAAAAAAAAAA" };
    const B = { [CLIENT_ID_HEADER]: "BBBBBBBBBBBBBBBBBBBBBB" };
    const ANON = { [CLIENT_ID_HEADER]: "anon" };
    const privateMode = () => {
      process.env.PUBLIC_HISTORY = "0";
      resetEnvForTests();
    };
    const idsOf = async (headers: Record<string, string>) => {
      const res = await collection.GET(new Request("http://localhost/api/investigations", { headers }));
      return ((await res.json()) as { items: { id: string }[] }).items.map((i) => i.id).sort();
    };
    const getBy = (route: { GET: (r: Request, c: never) => Promise<Response> }, id: string, headers: Record<string, string>, path = "") =>
      route.GET(new Request(`http://localhost/api/investigations/${id}${path}`, { headers }), params({ id }) as never);

    it("lists only the caller's own investigations; anonymous callers see none, and cannot start one", async () => {
      privateMode();
      const a = InvestigationRecordSchema.parse(await (await create({ seed: "example.org", scope: SCOPE }, A)).json());
      const b = InvestigationRecordSchema.parse(await (await create({ seed: "example.net", scope: SCOPE }, B)).json());
      await settle(a.id);
      await settle(b.id);
      expect(await idsOf(A)).toEqual([a.id]);
      expect(await idsOf(B)).toEqual([b.id]);
      expect(await idsOf(ANON)).toEqual([]);
      expect(await idsOf({})).toEqual([]);
      const anonymous = await create({ seed: "example.com", scope: SCOPE }, ANON);
      expect(anonymous.status).toBe(403);
      expect((await errorOf(anonymous)).code).toBe("session_required");
    });

    it("answers 404 (not 403) to everyone but the owner on every by-id route", async () => {
      privateMode();
      const a = InvestigationRecordSchema.parse(await (await create({ seed: "example.org", scope: SCOPE }, A)).json());
      await settle(a.id);
      const id = a.id;
      const node = (await service.get(id))?.snapshot.nodes[0]?.id ?? "x";

      for (const other of [B, ANON, {}]) {
        expect((await getBy(item, id, other)).status).toBe(404);
        expect((await getBy(events, id, other, "/events")).status).toBe(404);
        expect((await getBy(exportRoute, id, other, "/export")).status).toBe(404);
        expect((await getBy(reportRoute, id, other, "/report")).status).toBe(404);
        expect((await getBy(diffRoute, id, other, "/diff")).status).toBe(404);
        expect((await evidence.GET(new Request("http://x/e", { headers: other }), params({ id, nodeId: node }) as never)).status).toBe(404);
        expect((await expand.POST(post("http://localhost/e", { nodeId: node }, other), params({ id }) as never)).status).toBe(404);
        expect((await cancel.POST(post("http://localhost/c", undefined, other), params({ id }) as never)).status).toBe(404);
        expect((await retry.POST(post("http://localhost/r", undefined, other), params({ id, providerId: "quick" }) as never)).status).toBe(404);
      }
      // the owner still gets everything, and a non-existent id looks the same as someone else's
      expect((await getBy(item, id, A)).status).toBe(200);
      expect((await getBy(exportRoute, id, A, "/export")).status).toBe(200);
      expect((await getBy(reportRoute, id, A, "/report")).status).toBe(200);
      expect((await getBy(item, "does-not-exist", A)).status).toBe(404);
    });

    it("PUBLIC_HISTORY=1 restores the shared list and shared access", async () => {
      privateMode();
      const a = InvestigationRecordSchema.parse(await (await create({ seed: "example.org", scope: SCOPE }, A)).json());
      await settle(a.id);
      expect(await idsOf(B)).toEqual([]);
      process.env.PUBLIC_HISTORY = "1";
      resetEnvForTests();
      expect(await idsOf(B)).toEqual([a.id]);
      expect(await idsOf(ANON)).toEqual([a.id]);
      expect((await getBy(item, a.id, B)).status).toBe(200);
    });
  });

  // @fix Q1-13 | author: fixer-01
  describe("unknown /api paths", () => {
    it("answer with the JSON ApiError 404 for every method", async () => {
      for (const handler of [catchAll.GET, catchAll.POST, catchAll.PUT, catchAll.PATCH, catchAll.DELETE, catchAll.OPTIONS]) {
        const res = handler();
        expect(res.status).toBe(404);
        expect(res.headers.get("content-type")).toContain("application/json");
        expect(res.headers.get("cache-control")).toBe("no-store");
        expect(ApiErrorSchema.parse(await res.json()).error.code).toBe("not_found");
      }
    });
  });

  describe("GET /api/investigations/[id]/events (SSE)", () => {
    const parse = (text: string) =>
      text
        .split("\n\n")
        .filter((block) => block.includes("data: "))
        .map((block) => {
          const id = /^id: (\d+)$/m.exec(block)?.[1];
          const data = /^data: (.*)$/m.exec(block)?.[1] ?? "";
          return { id: Number(id), event: InvestigationEventSchema.parse(JSON.parse(data)) };
        });
    const get = (id: string, query = "", headers: Record<string, string> = {}, signal?: AbortSignal) =>
      events.GET(new Request(`http://localhost/api/investigations/${id}/events${query}`, { headers, signal }), params({ id }));

    it("streams the full log with id and data lines, correct headers, and closes after finished", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      const res = await get(id);
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toContain("text/event-stream");
      expect(res.headers.get("cache-control")).toBe("no-cache, no-transform");
      expect(res.headers.get("x-accel-buffering")).toBe("no");
      const frames = parse(await res.text()); // resolves only because the stream ends by itself
      expect(frames.map((f) => f.id)).toEqual(frames.map((f) => f.event.seq));
      expect(frames.map((f) => f.id)).toEqual(frames.map((_, i) => i + 1));
      expect(frames.at(-1)?.event.type).toBe("investigation.finished");
    });

    it("resumes from ?after= and Last-Event-ID (header wins)", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const total = (await service.events(id)).length;
      const viaQuery = parse(await (await get(id, "?after=3")).text());
      expect(viaQuery[0]?.id).toBe(4);
      expect(viaQuery).toHaveLength(total - 3);
      const viaHeader = parse(await (await get(id, "?after=3", { "last-event-id": "6" })).text());
      expect(viaHeader[0]?.id).toBe(7);
      expect(parse(await (await get(id, `?after=${total}`)).text())).toEqual([]);
    });

    it("validates input and 404s before streaming", async () => {
      expect((await get("nope")).status).toBe(404);
      expect((await get("x y")).status).toBe(400);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      expect((await get(id, "?after=abc")).status).toBe(400);
      await settle(id);
      // seq starts at 1 and `after` is exclusive: 0 and -1 both mean "from the beginning".
      const total = (await service.events(id)).length;
      for (const q of ["?after=0", "?after=-1", ""]) expect(parse(await (await get(id, q)).text())).toHaveLength(total);
    });

    it("applies backpressure: a client that stops reading does not make the server buffer the whole log", async () => {
      const many = provider("many", async function* () {
        yield {
          entities: Array.from({ length: 1200 }, (_, i) => ({ type: "subdomain" as const, value: `h${i}.example.org`, confidence: 0.5 })),
        };
      });
      useProviders([many]);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const total = (await service.events(id)).length;
      expect(total).toBeGreaterThan(1_000);

      let delivered = 0;
      const real = service;
      const spy = Object.create(real) as InvestigationService;
      spy.subscribe = (sid, after, onEvent, signal) =>
        real.subscribe(sid, after, (event) => {
          delivered += 1;
          return onEvent(event);
        }, signal);
      service = spy;

      const ac = new AbortController();
      const res = await get(id, "", {}, ac.signal);
      const reader = (res.body as ReadableStream<Uint8Array>).getReader();
      await reader.read(); // take one chunk, then stall
      await new Promise((r) => setTimeout(r, 150));
      expect(delivered).toBeLessThan(total / 4); // bounded by the 64 KB high-water mark, not the log size
      const stalled = delivered;
      await new Promise((r) => setTimeout(r, 50));
      expect(delivered).toBe(stalled); // and it does not creep on while the client is not reading

      ac.abort();
      let done = false;
      for (let i = 0; i < 5_000 && !done; i++) done = (await reader.read()).done;
      expect(done).toBe(true);

      // A reading client still receives everything, in order.
      service = real;
      const frames = parse(await (await get(id)).text());
      expect(frames.map((f) => f.id)).toEqual(Array.from({ length: total }, (_, i) => i + 1));
    });

    it("disconnects a client that stops reading during a pure replay after the stall timeout", async () => {
      const many = provider("many", async function* () {
        yield {
          entities: Array.from({ length: 1200 }, (_, i) => ({ type: "subdomain" as const, value: `s${i}.example.org`, confidence: 0.5 })),
        };
      });
      useProviders([many]);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const total = (await service.events(id)).length;

      let delivered = 0;
      const real = service;
      const spy = Object.create(real) as InvestigationService;
      spy.subscribe = (sid, after, onEvent, signal) =>
        real.subscribe(sid, after, (event) => {
          delivered += 1;
          return onEvent(event);
        }, signal);
      service = spy;

      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
      const res = await get(id);
      const reader = (res.body as ReadableStream<Uint8Array>).getReader();
      await reader.read(); // one chunk, then the client stalls
      await vi.advanceTimersByTimeAsync(29_000);
      const beforeTimeout = delivered;
      await vi.advanceTimersByTimeAsync(2_000); // past 30 s without draining
      vi.useRealTimers();

      // @fix Q1-4 | author: fixer-01
      // The server ERRORED the stream (so the socket is destroyed, not left open until unread bytes flush) and
      // discarded what was queued: the next read fails instead of draining.
      await expect(reader.read()).rejects.toThrow(/stalled/);
      expect(delivered).toBeLessThan(total / 4);
      expect(delivered).toBe(beforeTimeout);
      service = real;
    });

    // @fix Q1-4 | author: fixer-01
    it("refuses a client's 21st concurrent stream with 429 and frees the slot when one closes", async () => {
      useProviders([hang]);
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      resetStreamLimiterForTests();
      const open: AbortController[] = [];
      for (let i = 0; i < MAX_STREAMS_PER_CLIENT; i++) {
        const ac = new AbortController();
        open.push(ac);
        expect((await get(id, "", {}, ac.signal)).status).toBe(200);
      }
      const refused = await get(id);
      expect(refused.status).toBe(429);
      // @fix F1-2 | author: fixer-01 Rotating the raw cookie does not buy another allowance.
      expect((await get(id, "", { cookie: "apo_cid=ZZZZZZZZZZZZZZZZZZZZZZ.ZZZZZZZZZZZZZZZZZZZZZZ" })).status).toBe(429);
      expect(ApiErrorSchema.parse(await refused.json()).error.code).toBe("too_many_streams");
      open[0]?.abort();
      await new Promise((r) => setTimeout(r, 20));
      const again = new AbortController();
      expect((await get(id, "", {}, again.signal)).status).toBe(200);
      again.abort();
      for (const ac of open) ac.abort();
      resetStreamLimiterForTests();
    });

    it("ignores a malformed Last-Event-ID instead of failing the reconnect", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const total = (await service.events(id)).length;
      const res = await get(id, "?after=2", { "last-event-id": "not-a-number" });
      expect(res.status).toBe(200);
      expect(parse(await res.text())).toHaveLength(total - 2);
    });

    it("answers without opening a stream when the client is already gone", async () => {
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      await settle(id);
      const ac = new AbortController();
      ac.abort();
      const res = await get(id, "", {}, ac.signal);
      expect(res.body).toBeNull();
    });

    it("sends a heartbeat comment every 15s and shuts down cleanly when the client disconnects", async () => {
      useProviders([hang]);
      vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
      const { id } = InvestigationRecordSchema.parse(await (await create()).json());
      const ac = new AbortController();
      const res = await get(id, "", {}, ac.signal);
      const reader = (res.body as ReadableStream<Uint8Array>).getReader();
      const decoder = new TextDecoder();
      let text = decoder.decode((await reader.read()).value);
      expect(text).toContain(": connected");
      expect(text).not.toContain(": heartbeat");
      await vi.advanceTimersByTimeAsync(15_000);
      for (let i = 0; i < 20 && !text.includes(": heartbeat"); i++) text += decoder.decode((await reader.read()).value);
      expect(text).toContain(": heartbeat");

      ac.abort();
      let done = false;
      for (let i = 0; i < 50 && !done; i++) done = (await reader.read()).done;
      expect(done).toBe(true);
      vi.useRealTimers();
      await service.cancel(id, { id: "c", ip: "unknown" });
      await settle(id);
    });
  });
});
