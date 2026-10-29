// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HttpError } from "../core/http";
import { AppError } from "../core/errors";
import { redact } from "../core/redact";
import { classifySeed } from "../core/seed";
import type { CreateInvestigationInput, EntityRef, InvestigationEvent, NodeType, ProviderOutput } from "../core/types";
import { createAuditLog } from "../db/audit";
import { openDatabase, type DbHandle } from "../db/client";
import { createRepos, type Repos } from "../db/repos";
import { GraphStore } from "../graph/merge";
import { classifySharedInfra, detectWildcard } from "../graph/sharedInfra";
import { ProviderRegistry, getRegistry } from "../providers/registry";
import type { Provider, ProviderContext } from "../providers/types";
import { DiskFixtureStore, MemoryFixtureStore } from "./fixtures";
import { InProcessQueue } from "./queue/inprocess";
import { EXPAND_COALESCE_MS, MAX_EXPANDS_PER_INVESTIGATION, createInvestigationService, isMeaningfulStatement, normalizeScopeStatement, type InvestigationService, type ServiceDeps } from "./service";

const CLIENT = { id: "client-1", ip: "203.0.113.5" };
const SCOPE = { basis: "own_asset", statement: "I operate example.org and own its infrastructure", confirmed: true } as const;
const input = (seed = "example.org", extra: Partial<CreateInvestigationInput> = {}): CreateInvestigationInput => ({
  seed,
  scope: SCOPE,
  ...extra,
});

const ref = (type: NodeType, value: string): EntityRef => ({ type, value });
const entity = (type: NodeType, value: string) => ({ type, value, confidence: 0.9 });
type Script = (target: EntityRef, ctx: ProviderContext) => ProviderOutput[] | Promise<ProviderOutput[]>;

function scripted(id: string, types: NodeType[], script: Script, extra: Partial<Provider> = {}): Provider {
  return {
    id,
    label: id,
    attribution: { name: id, url: "https://example.org" },
    allowedHosts: ["api.example.org"],
    rateLimit: { requests: 10, perMs: 1000 },
    ttlMs: 0,
    supports: (type) => types.includes(type),
    async *run(target, ctx) {
      for (const output of await script(target, ctx)) yield output;
    },
    ...extra,
  };
}

const subdomains = (target: EntityRef): ProviderOutput[] => [
  {
    entities: ["www", "mail"].map((l) => entity("subdomain", `${l}.${target.value}`)),
    edges: ["www", "mail"].map((l) => ({
      type: "subdomain_of" as const,
      from: ref("subdomain", `${l}.${target.value}`),
      to: target,
      confidence: 0.9,
    })),
  },
];

interface Setup {
  providers?: Provider[];
  demo?: boolean;
  fixtures?: ServiceDeps["fixtures"];
  maxActive?: number;
  createHttp?: ServiceDeps["createHttp"];
  subscribeQueueLimit?: number;
  lookupTimeoutMs?: number;
  idPrefix?: string;
  rejectionAudit?: ServiceDeps["rejectionAudit"];
}

describe("InvestigationService", () => {
  let handle: DbHandle;
  let repos: Repos;
  let services: InvestigationService[];
  let queues: InProcessQueue[];

  beforeEach(() => {
    handle = openDatabase(":memory:");
    repos = createRepos(handle);
    services = [];
    queues = [];
  });
  afterEach(async () => {
    await Promise.all(queues.map((q) => q.close()));
    handle.close();
    vi.unstubAllGlobals();
  });

  function setup(opts: Setup = {}) {
    const providers = opts.providers ?? [scripted("subs", ["domain"], subdomains)];
    const queue = new InProcessQueue();
    queues.push(queue);
    let counter = 0;
    const clock = { now: new Date("2026-01-01T00:00:00.000Z") };
    const deps: ServiceDeps = {
      repos,
      audit: createAuditLog(handle),
      queue,
      registry: new ProviderRegistry(providers),
      statusContext: { getApiKey: () => undefined },
      fixtures: opts.fixtures ?? new MemoryFixtureStore(),
      classifySeed,
      createGraph: () => new GraphStore(),
      graphFromSnapshot: (snapshot) => GraphStore.fromSnapshot(snapshot),
      createHttp: opts.createHttp ?? (() => ({ get: () => Promise.reject(new HttpError("no network in tests", "blocked")) })),
      getApiKey: () => undefined,
      classifySharedInfra,
      detectWildcard,
      redact,
      demoMode: () => opts.demo ?? false,
      now: () => clock.now,
      newId: () => `${opts.idPrefix ?? "inv"}-${++counter}`,
      sleep: async () => {},
      maxActive: opts.maxActive,
      subscribeQueueLimit: opts.subscribeQueueLimit,
      lookupTimeoutMs: opts.lookupTimeoutMs,
      rejectionAudit: opts.rejectionAudit,
    };
    const service = createInvestigationService(deps);
    services.push(service);
    return { service, deps, clock };
  }

  const finished = (service: InvestigationService, id: string) => service.subscribe(id, 0, () => {}, new AbortController().signal);
  /** Waits for the next run of an already finished investigation (expand/retry). */
  const nextFinish = async (service: InvestigationService, id: string) =>
    service.subscribe(id, (await service.getRecord(id))?.lastSeq ?? 0, () => {}, new AbortController().signal);

  describe("scope gate and audit", () => {
    it("rejects a request without scope confirmation, audits it, and starts nothing", async () => {
      const { service } = setup();
      const bad = { seed: "example.org" } as unknown as CreateInvestigationInput;
      await expect(service.create(bad, CLIENT)).rejects.toMatchObject({ status: 400, code: "scope_required" });
      const unchecked = { seed: "example.org", scope: { ...SCOPE, confirmed: false } } as unknown as CreateInvestigationInput;
      await expect(service.create(unchecked, CLIENT)).rejects.toMatchObject({ status: 400, code: "scope_required" });
      expect(repos.investigations.list(10)).toHaveLength(0);
      const rows = createAuditLog(handle).recent(10);
      expect(rows.map((r) => r.action)).toEqual(["rejected", "rejected"]);
      expect(rows[0]).toMatchObject({ clientId: CLIENT.id, clientIp: CLIENT.ip, seed: "example.org" });
    });

    it("refuses personal emails and people with 422, auditing each with the scope statement", async () => {
      const { service } = setup();
      for (const seed of ["jane.doe@gmail.com", "John Smith"]) {
        const error = await service.create(input(seed), CLIENT).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(AppError);
        expect(error).toMatchObject({ status: 422 });
        expect((error as AppError).message.length).toBeGreaterThan(10);
      }
      await expect(service.create(input("192.168.1.10"), CLIENT)).rejects.toMatchObject({ status: 422, code: "private_target" });
      const rows = createAuditLog(handle).recent(10);
      expect(rows).toHaveLength(3);
      expect(rows.every((r) => r.action === "refused" && r.scopeBasis === "own_asset" && r.scopeStatement === SCOPE.statement)).toBe(true);
      expect(repos.investigations.list(10)).toHaveLength(0);
    });

    it("accepts documentation-range seeds only for demo investigations", async () => {
      const fixtures = new MemoryFixtureStore();
      const { service } = setup({ fixtures });
      await expect(service.create(input("203.0.113.9"), CLIENT)).rejects.toMatchObject({ status: 422, code: "private_target" });
      const demo = await service.create(input("203.0.113.9", { config: { demo: true } }), CLIENT);
      expect(demo.seedType).toBe("ip");
      await finished(service, demo.id);
      await expect(service.create(input("AS64500"), CLIENT)).rejects.toMatchObject({ status: 422 });
      const asn = await service.create(input("AS64500", { config: { demo: true } }), CLIENT);
      await finished(service, asn.id);
    });

    it("writes the audit row before any provider work begins", async () => {
      let auditRowsAtFirstLookup = -1;
      let rowExistedAtFirstLookup = false;
      const probe = scripted("probe", ["domain"], () => {
        const rows = createAuditLog(handle).recent(10);
        auditRowsAtFirstLookup = rows.length;
        rowExistedAtFirstLookup = rows[0]?.action === "created" && rows[0].investigationId === "inv-1";
        return [];
      });
      const { service } = setup({ providers: [probe] });
      const record = await service.create(input(" Example.ORG "), CLIENT);
      await finished(service, record.id);
      expect(auditRowsAtFirstLookup).toBe(1);
      expect(rowExistedAtFirstLookup).toBe(true);
      expect(createAuditLog(handle).recent(1)[0]).toMatchObject({
        action: "created",
        seed: " Example.ORG ",
        normalizedSeed: "example.org",
        seedType: "domain",
        scopeBasis: "own_asset",
        scopeStatement: SCOPE.statement,
        clientId: CLIENT.id,
        clientIp: CLIENT.ip,
      });
    });

    it("does not start work if the audit insert fails", async () => {
      const calls: string[] = [];
      const { service, deps } = setup({ providers: [scripted("p", ["domain"], () => (calls.push("run"), []))] });
      vi.spyOn(deps.audit, "record").mockImplementation(() => {
        throw new Error("disk full");
      });
      await expect(service.create(input(), CLIENT)).rejects.toThrow("disk full");
      expect(calls).toEqual([]);
      expect(repos.investigations.list(10)).toHaveLength(0);
    });

    it("rejects unknown providers and enforces the concurrent investigation cap", async () => {
      const gate = scripted("hang", ["domain"], (_t, ctx) => new Promise<ProviderOutput[]>((r) => ctx.signal.addEventListener("abort", () => r([]))));
      const { service } = setup({ providers: [gate], maxActive: 1 });
      await expect(service.create(input("example.org", { config: { providers: ["nope"] } }), CLIENT)).rejects.toMatchObject({
        status: 400,
        code: "unknown_provider",
      });
      const first = await service.create(input(), CLIENT);
      await expect(service.create(input("example.net"), CLIENT)).rejects.toMatchObject({ status: 429 });
      await service.cancel(first.id, CLIENT);
      await finished(service, first.id);
    });
  });

  describe("lifecycle and persistence", () => {
    it("runs to completion and persists record, snapshot and every event", async () => {
      const { service } = setup();
      const created = await service.create(input(), CLIENT);
      expect(created).toMatchObject({ id: "inv-1", seed: "example.org", seedType: "domain" });
      await finished(service, created.id);

      const found = await service.get(created.id);
      expect(found?.investigation).toMatchObject({ status: "finished", nodeCount: 3, edgeCount: 2 });
      expect(found?.snapshot.nodes.map((n) => n.value).sort()).toEqual(["example.org", "mail.example.org", "www.example.org"]);

      const events = await service.events(created.id);
      expect(events.map((e) => e.seq)).toEqual(events.map((_, i) => i + 1));
      expect(events.at(-1)).toMatchObject({ type: "investigation.finished", status: "finished" });
      expect(found?.investigation.lastSeq).toBe(events.length);
      expect((await service.list())[0]?.id).toBe(created.id);
      expect(await service.get("missing")).toBeNull();
    });

    it("marks a failed investigation and keeps provider errors out of the API surface", async () => {
      const bad = scripted("bad", ["domain"], () => {
        throw new HttpError("upstream https://x.test/?apikey=TOPSECRETVALUE1 failed", "status", 500);
      });
      const { service } = setup({ providers: [bad] });
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      expect((await service.get(id))?.investigation.status).toBe("failed");
      const failed = (await service.events(id)).find((e) => e.type === "provider.failed");
      expect(JSON.stringify(failed)).not.toContain("TOPSECRETVALUE1");
    });

    it("skips keyed providers that have no key and says so", async () => {
      const keyed = scripted("keyed", ["domain"], () => [], { keyEnv: "KEYED_API_KEY", keyRequired: true });
      const { service } = setup({ providers: [keyed, scripted("subs", ["domain"], subdomains)] });
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      const skipped = (await service.events(id)).find((e) => e.type === "provider.failed" && e.provider === "keyed");
      expect(skipped).toMatchObject({ status: "skipped", retryable: false });
    });

    it("cancel ends the run with status cancelled", async () => {
      const hang = scripted("hang", ["domain"], (_t, ctx) => new Promise<ProviderOutput[]>((r) => ctx.signal.addEventListener("abort", () => r([]))));
      const { service } = setup({ providers: [hang] });
      const { id } = await service.create(input(), CLIENT);
      await new Promise((r) => setTimeout(r, 20));
      await service.cancel(id, CLIENT);
      await finished(service, id);
      const events = await service.events(id);
      expect(events.at(-1)).toMatchObject({ type: "investigation.finished", status: "cancelled" });
      expect((await service.getRecord(id))?.status).toBe("cancelled");
      await expect(service.cancel("missing", CLIENT)).rejects.toMatchObject({ status: 404 });
      await service.cancel(id, CLIENT); // idempotent on finished runs
    });

    it("expand runs an extra wave from a stored snapshot after the investigation finished", async () => {
      const deeper = scripted("deeper", ["subdomain"], (target) => [{ entities: [entity("ip", target.value === "www.example.org" ? "203.0.113.9" : "203.0.113.10")] }]);
      const { service } = setup({ providers: [scripted("subs", ["domain"], subdomains), deeper], });
      const { id } = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      await finished(service, id);
      const before = await service.get(id);
      expect(before?.snapshot.nodes).toHaveLength(3);
      const www = before?.snapshot.nodes.find((n) => n.value === "www.example.org");

      await expect(service.expand(id, "ghost", CLIENT)).rejects.toMatchObject({ status: 404 });
      await service.expand(id, www?.id ?? "", CLIENT);
      // @fix Q1-16 | author: fixer-01 A repeat of the same expand is coalesced (accepted, not run twice, not audited).
      await service.expand(id, www?.id ?? "", CLIENT);
      const other = before?.snapshot.nodes.find((n) => n.value === "example.org");
      await expect(service.expand(id, other?.id ?? "", CLIENT)).rejects.toMatchObject({ status: 409, code: "busy" });
      await nextFinish(service, id);
      const after = await service.get(id);
      expect(after?.snapshot.nodes.map((n) => n.value)).toContain("203.0.113.9");
      expect(after?.snapshot.nodes).toHaveLength(4);
      const events = await service.events(id);
      const seqs = events.map((e) => e.seq);
      expect(seqs).toEqual(seqs.map((_, i) => i + 1));
      expect(events.filter((e) => e.type === "investigation.finished")).toHaveLength(2);
      // The ghost node and the busy expand of ANOTHER node were refused and audited as rejections; the repeat was coalesced.
      expect(createAuditLog(handle).forInvestigation(id).map((r) => r.action)).toEqual(["created", "rejected", "expand", "rejected"]);
    });

    it("retryProvider reruns only failed lookups; 409 when there is nothing to retry", async () => {
      let healthy = false;
      const flaky = scripted("flaky", ["domain"], () => {
        if (!healthy) throw new HttpError("rate limited", "rate_limited", 429);
        return subdomains(ref("domain", "example.org"));
      });
      const { service } = setup({ providers: [flaky] });
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      expect((await service.get(id))?.investigation.status).toBe("failed");
      await expect(service.retryProvider(id, "other", CLIENT)).rejects.toMatchObject({ status: 409, code: "nothing_to_retry" });

      healthy = true;
      await service.retryProvider(id, "flaky", CLIENT);
      await nextFinish(service, id);
      expect((await service.get(id))?.snapshot.nodes).toHaveLength(3);
      await expect(service.retryProvider(id, "flaky", CLIENT)).rejects.toMatchObject({ status: 409 });
    });

    it("closes out investigations a previous process left running", async () => {
      repos.investigations.insert({
        id: "stale",
        seed: "example.org",
        seedType: "domain",
        status: "running",
        configJson: JSON.stringify({ maxDepth: 3, maxNodes: 100, perWaveBudget: 50, demo: false }),
        createdAt: "2026-01-01T00:00:00.000Z",
      });
      repos.events.appendMany("stale", [
        { investigationId: "stale", seq: 1, ts: "2026-01-01T00:00:00.000Z", type: "wave.started", wave: 1, frontier: 1 },
      ]);
      const { service } = setup();
      expect((await service.getRecord("stale"))?.status).toBe("failed");
      const events = await service.events("stale");
      expect(events.at(-1)).toMatchObject({ seq: 2, type: "investigation.finished", status: "failed" });
    });
  });

  describe("subscribe (SSE replay ordering)", () => {
    it("delivers a gapless, duplicate-free stream to a late subscriber that joins mid-run", async () => {
      const slow = scripted("slow", ["domain", "subdomain"], async (target) => {
        await new Promise((r) => setTimeout(r, 15));
        return target.type === "domain" ? subdomains(target) : [];
      });
      const { service } = setup({ providers: [slow] });
      const { id } = await service.create(input(), CLIENT);
      await new Promise((r) => setTimeout(r, 20)); // some events exist, run still going

      const seen: InvestigationEvent[] = [];
      await service.subscribe(id, 0, (e) => void seen.push(e), new AbortController().signal);
      expect(seen[0]?.seq).toBe(1);
      expect(seen.map((e) => e.seq)).toEqual(seen.map((_, i) => i + 1));
      expect(seen.at(-1)?.type).toBe("investigation.finished");
      expect(seen.length).toBe((await service.events(id)).length);
    });

    it("honours afterSeq both mid-run and after completion", async () => {
      const { service } = setup();
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      const all = await service.events(id);
      const tail: number[] = [];
      await service.subscribe(id, 5, (e) => void tail.push(e.seq), new AbortController().signal);
      expect(tail).toEqual(all.slice(5).map((e) => e.seq));
      const none: number[] = [];
      await service.subscribe(id, all.length, (e) => void none.push(e.seq), new AbortController().signal);
      expect(none).toEqual([]);
    });

    it("stops delivering when the signal aborts and rejects unknown investigations", async () => {
      const hang = scripted("hang", ["domain"], (_t, ctx) => new Promise<ProviderOutput[]>((r) => ctx.signal.addEventListener("abort", () => r([]))));
      const { service } = setup({ providers: [hang] });
      const { id } = await service.create(input(), CLIENT);
      const ac = new AbortController();
      const seen: number[] = [];
      const pending = service.subscribe(id, 0, (e) => void seen.push(e.seq), ac.signal);
      await new Promise((r) => setTimeout(r, 10));
      ac.abort();
      await pending;
      const count = seen.length;
      await service.cancel(id, CLIENT);
      await finished(service, id);
      expect(seen.length).toBe(count);
      await expect(service.subscribe("missing", 0, () => {}, new AbortController().signal)).rejects.toMatchObject({ status: 404 });
    });

    it("drops a subscriber whose callback throws without disturbing others", async () => {
      const { service } = setup();
      const { id } = await service.create(input(), CLIENT);
      const good: number[] = [];
      const [bad] = await Promise.all([
        service.subscribe(id, 0, () => { throw new Error("socket closed"); }, new AbortController().signal),
        service.subscribe(id, 0, (e) => void good.push(e.seq), new AbortController().signal),
      ]);
      expect(bad).toBeUndefined();
      expect((await service.events(id)).length).toBe(good.length);
    });
  });

  describe("capacity, validation and audit hardening", () => {
    const hanging = () =>
      scripted("hang", ["domain"], (_t, ctx) => new Promise<ProviderOutput[]>((r) => ctx.signal.addEventListener("abort", () => r([]))));

    it("never admits more than maxActive investigations under concurrent creates", async () => {
      const { service } = setup({ providers: [hanging()], maxActive: 5 });
      const results = await Promise.allSettled(Array.from({ length: 30 }, (_, i) => service.create(input(`site${i}.example.org`), CLIENT)));
      const ok = results.filter((r) => r.status === "fulfilled");
      const refused = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
      expect(ok).toHaveLength(5);
      expect(refused).toHaveLength(25);
      expect(refused.every((r) => (r.reason as AppError).status === 429)).toBe(true);
      expect(repos.investigations.list(100)).toHaveLength(5);
      expect(createAuditLog(handle).recent(100).filter((r) => r.action === "created")).toHaveLength(5);
      for (const r of ok) await service.cancel((r as PromiseFulfilledResult<{ id: string }>).value.id, CLIENT);
    });

    it("applies the cap to reopening a finished investigation (expand / retry) and frees slots afterwards", async () => {
      const { service } = setup({ maxActive: 1 });
      const done = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      await finished(service, done.id);
      const www = (await service.get(done.id))?.snapshot.nodes.find((n) => n.value === "www.example.org");

      // A second service sharing the database but with a hanging provider keeps the only slot busy.
      const blocker = setup({ providers: [hanging()], maxActive: 1, idPrefix: "blk" });
      const running = await blocker.service.create(input("example.net"), CLIENT);
      await expect(blocker.service.expand(done.id, www?.id ?? "", CLIENT)).rejects.toMatchObject({ status: 429, code: "too_many_active" });
      await blocker.service.cancel(running.id, CLIENT);
      await finished(blocker.service, running.id);
      // The slot is free again and no reservation leaked.
      await blocker.service.expand(done.id, www?.id ?? "", CLIENT);
      await nextFinish(blocker.service, done.id);
    });

    // @fix Q1-16 | author: fixer-01
    it("throttles the audit rows of refused creates instead of writing one per attempt", async () => {
      const { service } = setup({ providers: [hanging()], maxActive: 1 });
      const first = await service.create(input("example.org"), CLIENT);
      const attempts = await Promise.allSettled(Array.from({ length: 60 }, (_, i) => service.create(input(`site${i}.example.net`), CLIENT)));
      expect(attempts.every((a) => a.status === "rejected")).toBe(true);
      const rejected = createAuditLog(handle).recent(500).filter((r) => r.action === "rejected");
      expect(rejected.length).toBeGreaterThan(0);
      expect(rejected.length).toBeLessThan(30);
      await service.cancel(first.id, CLIENT);
    });

    // @fix Q1-16 | author: fixer-01
    it("caps expansions per investigation (counted from the audit log) with a 429", async () => {
      const { service } = setup({ maxActive: 5 });
      const done = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      await finished(service, done.id);
      const www = (await service.get(done.id))?.snapshot.nodes.find((n) => n.value === "www.example.org");
      const audit = createAuditLog(handle);
      for (let i = 0; i < MAX_EXPANDS_PER_INVESTIGATION; i += 1) {
        audit.record({ action: "expand", clientId: CLIENT.id, clientIp: CLIENT.ip, seed: "example.org", investigationId: done.id, detail: `n${i}` });
      }
      await expect(service.expand(done.id, www?.id ?? "", CLIENT)).rejects.toMatchObject({ status: 429, code: "expand_limit" });
      expect(audit.forInvestigation(done.id).filter((r) => r.action === "expand")).toHaveLength(MAX_EXPANDS_PER_INVESTIGATION);
    });

    // @fix Q1-16 | author: fixer-01
    // @fix U-12 | author: fixer-01
    it("tells the caller what an expand did: started with its providers, coalesced, nothing left to look up, no provider for the type", async () => {
      const { service, clock } = setup({ maxActive: 5, providers: [scripted("subs", ["domain"], subdomains), scripted("deeper", ["subdomain"], (t) => [{ entities: [entity("ip", t.value === "www.example.org" ? "203.0.113.9" : "203.0.113.10")] }])] });
      const done = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      await finished(service, done.id);
      const nodes = (await service.get(done.id))?.snapshot.nodes ?? [];
      const www = nodes.find((n) => n.value === "www.example.org");
      const count = () => createAuditLog(handle).forInvestigation(done.id).filter((r) => r.action === "expand").length;

      expect(await service.expand(done.id, www?.id ?? "", CLIENT)).toEqual({ started: true, providers: ["deeper"] });
      await nextFinish(service, done.id);
      expect(count()).toBe(1);

      const again = await service.expand(done.id, www?.id ?? "", CLIENT); // inside the window: not run, not audited, explained
      expect(again).toMatchObject({ started: false, reason: expect.stringContaining("within 30 seconds") });
      expect(count()).toBe(1);

      clock.now = new Date(clock.now.getTime() + EXPAND_COALESCE_MS + 1_000);
      const later = await service.expand(done.id, www?.id ?? "", CLIENT); // every provider already looked this up
      expect(later).toMatchObject({ started: false, providers: ["deeper"], reason: expect.stringContaining("already looked this up") });
      expect(count()).toBe(1);

      const ip = (await service.get(done.id))?.snapshot.nodes.find((n) => n.type === "ip");
      const none = await service.expand(done.id, ip?.id ?? "", CLIENT);
      expect(none).toEqual({ started: false, providers: [], reason: expect.stringContaining("No data source supports ip nodes") });
      // no run was started, so no investigation is left "running"
      expect((await service.getRecord(done.id))?.status).toBe("finished");
    });

    // @fix F1-11 | author: fixer-01
    it("does not coalesce a repeat expand after the first attempt failed (every lookup failed)", async () => {
      let healthy = false;
      const flaky = scripted("flaky", ["subdomain"], (target) => {
        if (!healthy) throw new HttpError("temporarily unavailable", "timeout");
        return [{ entities: [entity("ip", target.value === "www.example.org" ? "203.0.113.9" : "203.0.113.10")] }];
      });
      const { service } = setup({ providers: [scripted("subs", ["domain"], subdomains), flaky], maxActive: 5 });
      const done = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      await finished(service, done.id);
      const www = (await service.get(done.id))?.snapshot.nodes.find((n) => n.value === "www.example.org");
      const count = () => createAuditLog(handle).forInvestigation(done.id).filter((r) => r.action === "expand").length;

      await service.expand(done.id, www?.id ?? "", CLIENT);
      await nextFinish(service, done.id);
      expect(count()).toBe(1);

      healthy = true;
      await service.expand(done.id, www?.id ?? "", CLIENT); // immediately: not a silent no-op, it really runs
      expect(count()).toBe(2);
      await nextFinish(service, done.id);
      expect((await service.get(done.id))?.snapshot.nodes.map((n) => n.value)).toContain("203.0.113.9");
    });

    it("releases the reserved slot when creation fails", async () => {
      const { service, deps } = setup({ maxActive: 1 });
      vi.spyOn(deps.repos.investigations, "insert").mockImplementationOnce(() => {
        throw new Error("db write failed");
      });
      await expect(service.create(input(), CLIENT)).rejects.toThrow("db write failed");
      const rows = createAuditLog(handle).recent(5).map((r) => r.action);
      expect(rows).toEqual(["rejected", "created"]); // the follow-up row explains the dangling "created"
      const ok = await service.create(input("example.net"), CLIENT);
      await finished(service, ok.id);
    });

    it("rejects whitespace-only scope statements and dedupes the provider list", async () => {
      const { service } = setup();
      const blank = { ...input(), scope: { ...SCOPE, statement: "          " } };
      await expect(service.create(blank, CLIENT)).rejects.toMatchObject({ status: 400, code: "scope_required" });
      expect(createAuditLog(handle).recent(1)[0]).toMatchObject({ action: "rejected", detail: "scope statement too short" });
      const dup = await service.create(input("example.org", { config: { providers: ["subs", "subs", "subs"] } }), CLIENT);
      expect(dup.config.providers).toEqual(["subs"]);
      await finished(service, dup.id);
    });

    // @fix Q1-7 | author: fixer-01
    it("does not count invisible characters toward the scope statement and never stores them", async () => {
      const { service } = setup();
      for (const statement of ["\u00a0\u200b".repeat(10), "\u200b\u200d\ufeff".repeat(8), "..........", "a\u200bb\u200bc\u200bd\u200b", "\u2028\u3000\u2003 ".repeat(6)]) {
        const bad = { ...input(), scope: { ...SCOPE, statement } };
        await expect(service.create(bad, CLIENT)).rejects.toMatchObject({ status: 400, code: "scope_required" });
      }
      // Rejections are throttled, so only the first reaches the log; whatever is stored carries no invisible characters.
      const rows = createAuditLog(handle).recent(10).filter((r) => r.detail === "scope statement too short");
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(row.scopeStatement ?? "").not.toMatch(/[\u200b\u00a0\ufeff\u200d]/);
      const padded = { ...input(), scope: { ...SCOPE, statement: "I\u00a0own\u200b  example.org\u200d\tfully" } };
      const created = await service.create(padded, CLIENT);
      expect(createAuditLog(handle).forInvestigation(created.id)[0]?.scopeStatement).toBe("I own example.org fully");
      await finished(service, created.id);
    });

    it("audits refused commands and requires a client identity", async () => {
      const { service } = setup();
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      await expect(service.expand("missing", "x", CLIENT)).rejects.toMatchObject({ status: 404 });
      await expect(service.expand(id, "ghost", CLIENT)).rejects.toMatchObject({ code: "node_not_found" });
      await expect(service.cancel("missing", CLIENT)).rejects.toMatchObject({ status: 404 });
      service.recordRejection(CLIENT, "create: invalid_json");
      const details = createAuditLog(handle).recent(10).map((r) => `${r.action}:${r.detail}`);
      expect(details).toEqual(
        expect.arrayContaining(["rejected:expand: not_found", "rejected:expand: node_not_found", "rejected:cancel: not_found", "rejected:create: invalid_json"]),
      );
    });

    it("degrades to skipping a provider whose availability probe throws, and still audits the creation", async () => {
      const broken = Object.assign(scripted("broken", ["domain"], () => []), {
        isAvailable: async (): Promise<boolean> => {
          throw new Error("which: spawn failed");
        },
      });
      const { service } = setup({ providers: [broken, scripted("subs", ["domain"], subdomains)] });
      const record = await service.create(input(), CLIENT);
      await finished(service, record.id);
      expect(createAuditLog(handle).forInvestigation(record.id).map((r) => r.action)).toEqual(["created"]);
      const events = await service.events(record.id);
      expect(events.find((e) => e.type === "provider.failed" && e.provider === "broken")).toMatchObject({
        status: "skipped",
        error: expect.stringContaining("availability check failed"),
      });
      expect((await service.get(record.id))?.snapshot.nodes).toHaveLength(3); // the healthy provider still ran
    });

    // @fix U-9 | author: fixer-01
    it("uses a provider's own explanation when it is skipped as disabled (existing provider.failed error field)", async () => {
      const local = Object.assign(scripted("localbin", ["domain"], () => []), {
        isAvailable: async (): Promise<boolean> => false,
        explainUnavailable: async (): Promise<string> => "Skipped: no local tool was found in the tools directory (tools_bin) or on PATH",
      });
      const plain = Object.assign(scripted("plain", ["domain"], () => []), { isAvailable: async (): Promise<boolean> => false });
      const { service } = setup({ providers: [local, plain, scripted("subs", ["domain"], subdomains)] });
      const record = await service.create(input(), CLIENT);
      await finished(service, record.id);
      const failed = (await service.events(record.id)).filter((e) => e.type === "provider.failed");
      expect(failed.find((e) => e.provider === "localbin")).toMatchObject({ status: "skipped", error: expect.stringContaining("no local tool was found") });
      expect(failed.find((e) => e.provider === "plain")).toMatchObject({ status: "skipped", error: "Skipped: not enabled on this server" });
    });

    it("bounds audit growth from invalid requests per client and globally, but records every accepted create", async () => {
      const { service, clock } = setup({ rejectionAudit: { perClient: 3, global: 10 }, maxActive: 50 });
      const bad = { seed: "example.org" } as unknown as CreateInvestigationInput;
      const rejections = () => createAuditLog(handle).recent(1_000).filter((r) => r.action === "rejected");

      for (let i = 0; i < 20; i++) await service.create(bad, CLIENT).catch(() => undefined);
      expect(rejections().map((r) => r.detail)).toEqual(
        expect.arrayContaining(["further rejections from this client are suppressed for the rest of the window"]),
      );
      expect(rejections()).toHaveLength(3 + 1); // three rows plus the single suppression notice

      // Accepted (scope-confirmed) creations are never throttled, even from the throttled client.
      for (let i = 0; i < 6; i++) await service.create(input(`site${i}.example.org`), CLIENT);
      expect(createAuditLog(handle).recent(1_000).filter((r) => r.action === "created")).toHaveLength(6);
      // Refused seeds are individual rows too.
      for (let i = 0; i < 5; i++) await service.create(input("jane.doe@gmail.com"), CLIENT).catch(() => undefined);
      expect(createAuditLog(handle).recent(1_000).filter((r) => r.action === "refused")).toHaveLength(5);

      // A client rotating identities is held by the global budget.
      for (let i = 0; i < 100; i++) await service.create(bad, { id: `rotating-${i}`, ip: "unknown" }).catch(() => undefined);
      const total = rejections();
      expect(total.length).toBeLessThanOrEqual(10 + 3 /* notices */ + 1);
      expect(total.some((r) => r.detail?.startsWith("global rejection limit reached"))).toBe(true);

      // A new window resumes recording and summarises what was dropped.
      clock.now = new Date(clock.now.getTime() + 61_000);
      await service.create(bad, CLIENT).catch(() => undefined);
      const details = rejections().map((r) => r.detail ?? "");
      expect(details.some((d) => /^\d+ rejections from this client suppressed in the previous window$/.test(d))).toBe(true);
      expect(details.some((d) => /rejections suppressed \(global limit\)/.test(d))).toBe(true);
    });

    it("stops a lookup whose provider ignores its signal (watchdog) and keeps the slot usable", async () => {
      const stuck = scripted("stuck", ["domain"], () => new Promise<ProviderOutput[]>(() => {}));
      const { service } = setup({ providers: [stuck], lookupTimeoutMs: 30, maxActive: 1 });
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      const failed = (await service.events(id)).find((e) => e.type === "provider.failed");
      expect(failed).toMatchObject({ provider: "stuck", retryable: true, status: "failed" });
      expect((failed as { error: string }).error).toMatch(/timed out/i);
      const next = await service.create(input("example.net"), CLIENT);
      await finished(service, next.id);
    });
  });

  describe("event stream semantics", () => {
    it("replays every run of a multi-run investigation and only ends after the latest finished event", async () => {
      const slowDeeper = scripted("deeper", ["subdomain"], async (target) => {
        await new Promise((r) => setTimeout(r, 40));
        return [{ entities: [entity("ip", target.value === "www.example.org" ? "203.0.113.9" : "203.0.113.10")] }];
      });
      const { service } = setup({ providers: [scripted("subs", ["domain"], subdomains), slowDeeper] });
      const { id } = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      await finished(service, id);
      const www = (await service.get(id))?.snapshot.nodes.find((n) => n.value === "www.example.org");
      await service.expand(id, www?.id ?? "", CLIENT);

      // Joins while run 2 is active: run 1 (with its finished event) is replayed, then run 2 streams live.
      const mid: InvestigationEvent[] = [];
      await service.subscribe(id, 0, (e) => void mid.push(e), new AbortController().signal);
      expect(mid.filter((e) => e.type === "investigation.finished")).toHaveLength(2);
      expect(mid.at(-1)?.type).toBe("investigation.finished");
      expect(mid.map((e) => e.seq)).toEqual(mid.map((_, i) => i + 1));

      // A fresh page load after both runs finished gets the complete history too.
      const later: number[] = [];
      await service.subscribe(id, 0, (e) => void later.push(e.seq), new AbortController().signal);
      expect(later).toEqual(mid.map((e) => e.seq));
    });

    it("keeps replay ordered when the consumer is slow (backpressure through the returned promise)", async () => {
      const { service } = setup({ providers: [scripted("subs", ["domain"], subdomains)] });
      const { id } = await service.create(input(), CLIENT);
      await finished(service, id);
      const total = (await service.events(id)).length;
      const seen: number[] = [];
      let concurrent = 0;
      let overlapped = false;
      await service.subscribe(
        id,
        0,
        async (e) => {
          concurrent += 1;
          if (concurrent > 1) overlapped = true;
          await new Promise((r) => setTimeout(r, 1));
          seen.push(e.seq);
          concurrent -= 1;
        },
        new AbortController().signal,
      );
      expect(overlapped).toBe(false);
      expect(seen).toEqual(Array.from({ length: total }, (_, i) => i + 1));
    });

    it("drops a live consumer that falls too far behind and lets it resume from its last seq", async () => {
      const many = scripted("many", ["domain"], (target) => [
        { entities: Array.from({ length: 150 }, (_, i) => entity("subdomain", `h${i}.${target.value}`)) },
      ]);
      const { service } = setup({ providers: [many], subscribeQueueLimit: 20 });
      const { id } = await service.create(input("example.org", { config: { maxDepth: 1 } }), CLIENT);
      let release: () => void = () => {};
      const gate = new Promise<void>((r) => (release = r));
      const received: number[] = [];
      const started = Date.now();
      await service.subscribe(
        id,
        0,
        async (e) => {
          received.push(e.seq);
          await gate; // never reads on
        },
        new AbortController().signal,
      );
      release();
      expect(Date.now() - started).toBeLessThan(5_000);
      expect(received.length).toBeLessThan(50); // dropped, not flooded
      await finished(service, id);

      const resumed: number[] = [];
      await service.subscribe(id, received.at(-1) ?? 0, (e) => void resumed.push(e.seq), new AbortController().signal);
      expect([...received, ...resumed]).toEqual(Array.from({ length: (await service.events(id)).length }, (_, i) => i + 1));
    });

    it("queues a retry requested during a run and starts it when the run ends", async () => {
      let healthy = false;
      const flaky = scripted("flaky", ["domain"], () => {
        if (!healthy) throw new HttpError("rate limited", "rate_limited", 429);
        return subdomains(ref("domain", "example.org"));
      });
      const slow = scripted("slow", ["domain"], () => new Promise<ProviderOutput[]>((r) => setTimeout(() => r([]), 120)));
      const { service } = setup({ providers: [flaky, slow] });
      const { id } = await service.create(input(), CLIENT);
      for (let i = 0; i < 100; i++) {
        const failed = (await service.events(id)).some((e) => e.type === "provider.failed");
        if (failed) break;
        await new Promise((r) => setTimeout(r, 5));
      }
      healthy = true;
      expect((await service.getRecord(id))?.status).not.toBe("finished");
      await service.retryProvider(id, "flaky", CLIENT); // accepted (no 409 busy) while the run is active
      await expect(service.retryProvider(id, "slow", CLIENT)).rejects.toMatchObject({ code: "nothing_to_retry" });

      for (let i = 0; i < 200; i++) {
        const events = await service.events(id);
        if (events.filter((e) => e.type === "investigation.finished").length >= 2) break;
        await new Promise((r) => setTimeout(r, 10));
      }
      const final = await service.get(id);
      expect(final?.snapshot.nodes.map((n) => n.value)).toContain("www.example.org");
      expect((await service.events(id)).filter((e) => e.type === "investigation.finished")).toHaveLength(2);
    });

    it("still tells subscribers the run is over when the result cannot be stored", async () => {
      const { service, deps } = setup();
      vi.spyOn(deps.repos.investigations, "setSnapshotJson").mockImplementation(() => {
        throw new Error("disk full");
      });
      const { id } = await service.create(input(), CLIENT);
      const seen: InvestigationEvent[] = [];
      await service.subscribe(id, 0, (e) => void seen.push(e), new AbortController().signal);
      expect(seen.at(-1)).toMatchObject({ type: "investigation.finished", status: "failed" });
      expect((await service.getRecord(id))?.status).toBe("failed");
      // The slot was released: another investigation can start.
      vi.restoreAllMocks();
      const next = await service.create(input("example.net"), CLIENT);
      await finished(service, next.id);
    });
  });

  describe("demo mode", () => {
    it("answers entirely from fixtures and never touches the network", async () => {
      const fetchSpy = vi.fn(() => {
        throw new Error("network call in demo mode");
      });
      vi.stubGlobal("fetch", fetchSpy);
      const httpFactory = vi.fn(() => {
        throw new Error("createHttp called in demo mode");
      });
      const fixtures = new MemoryFixtureStore().set("subs", ref("domain", "example.org"), subdomains(ref("domain", "example.org")));
      const apiKeyProvider = scripted("subs", ["domain"], () => {
        throw new Error("real provider must not run in demo mode");
      }, { keyEnv: "SUBS_KEY", keyRequired: true });
      const { service } = setup({ providers: [apiKeyProvider], demo: true, fixtures, createHttp: httpFactory });
      const { id, config } = await service.create(input(), CLIENT);
      expect(config.demo).toBe(true);
      await finished(service, id);
      const result = await service.get(id);
      expect(result?.investigation.status).toBe("finished");
      expect(result?.snapshot.nodes).toHaveLength(3);
      expect(httpFactory).not.toHaveBeenCalled();
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("per-request demo flag also uses fixtures", async () => {
      const fixtures = new MemoryFixtureStore().set("subs", ref("domain", "example.org"), subdomains(ref("domain", "example.org")));
      const p = scripted("subs", ["domain"], () => {
        throw new Error("must not run");
      });
      const { service } = setup({ providers: [p], fixtures });
      const { id } = await service.create(input("example.org", { config: { demo: true } }), CLIENT);
      await finished(service, id);
      expect((await service.get(id))?.snapshot.nodes).toHaveLength(3);
    });

    it("maps the bundled demo dataset end to end, offline", async () => {
      vi.stubGlobal("fetch", () => {
        throw new Error("network call in demo mode");
      });
      const { service, deps } = setup({ providers: getRegistry().all(), demo: true, fixtures: new DiskFixtureStore() });
      const { id } = await service.create(input("acme-demo.example", { config: { maxDepth: 4, maxNodes: 1000 } }), CLIENT);
      await finished(service, id);
      const result = await service.get(id);
      expect(result?.investigation.status).toBe("finished");
      expect(result?.snapshot.nodes.length).toBeGreaterThan(40);
      expect(new Set(result?.snapshot.nodes.map((n) => n.type)).size).toBeGreaterThan(5);
      expect(deps.repos.events.maxSeq(id)).toBeGreaterThan(100);
    }, 30_000);
  });
});

// @fix Q1-7 | author: fixer-01
describe("normalizeScopeStatement", () => {
  it("strips format and control characters and folds Unicode spaces", () => {
    expect(normalizeScopeStatement("a\u200bb\u00a0c\u3000d\u0000e\r\nf\u2028g")).toBe("ab c de f g");
    expect(normalizeScopeStatement("  \ufeffticket\u00ad SEC-1  ")).toBe("ticket SEC-1");
  });

  it("requires 10 characters of which at least 5 are letters or digits", () => {
    expect(isMeaningfulStatement(normalizeScopeStatement("\u00a0\u200b".repeat(10)))).toBe(false);
    expect(isMeaningfulStatement("----------")).toBe(false);
    expect(isMeaningfulStatement("ab-cd-ef--")).toBe(true);
    expect(isMeaningfulStatement("Jira SEC-1423")).toBe(true);
    expect(isMeaningfulStatement("short")).toBe(false);
    expect(isMeaningfulStatement("собственность")).toBe(true);
  });
});
