// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpError } from "../core/http";
import { redact } from "../core/redact";
import {
  InvestigationConfigSchema,
  InvestigationEventSchema,
  type EntityRef,
  type InvestigationConfig,
  type InvestigationEvent,
  type NodeType,
  type ProviderOutput,
} from "../core/types";
import { GraphStore } from "../graph/merge";
import { TOOL_STATUS_LOG } from "../core/types";
import { classifySharedInfra, detectWildcard } from "../graph/sharedInfra";
import type { Provider, ProviderContext } from "../providers/types";
import { ExpansionEngine, LOOKUP_JOB, describeFailure, type EngineDeps, type RunSummary } from "./expand";
import { EventLog, scanLookups } from "./events";
import { offlineHttp } from "./fixtures";
import { createProviderContext } from "./providerContext";
import { InProcessQueue } from "./queue/inprocess";
import { buildReport } from "../export/report";

const ref = (type: NodeType, value: string): EntityRef => ({ type, value });
const entity = (type: NodeType, value: string) => ({ type, value, confidence: 0.9 });
const edge = (type: "subdomain_of" | "resolves_to" | "announced_by" | "within_netblock", from: EntityRef, to: EntityRef) => ({
  type,
  from,
  to,
  confidence: 0.9,
});

type Script = (entity: EntityRef, ctx: ProviderContext) => ProviderOutput[] | Promise<ProviderOutput[]>;

function scripted(id: string, types: NodeType[], script: Script, calls: EntityRef[] = []): Provider {
  return {
    id,
    label: id,
    attribution: { name: id, url: "https://example.org" },
    allowedHosts: [],
    rateLimit: { requests: 10, perMs: 1000 },
    ttlMs: 0,
    supports: (type) => types.includes(type),
    async *run(target, ctx) {
      calls.push(target);
      for (const output of await script(target, ctx)) yield output;
    },
  };
}

interface HarnessOptions {
  providers: Provider[];
  config?: Partial<InvestigationConfig>;
  unavailable?: { provider: Provider; reason: string }[];
  graph?: GraphStore;
  lookupTimeoutMs?: number;
  seed?: { input: string; entity: EntityRef };
}

function harness(opts: HarnessOptions) {
  const config = InvestigationConfigSchema.parse({ maxDepth: 3, maxNodes: 500, perWaveBudget: 200, ...opts.config });
  const events: InvestigationEvent[] = [];
  const stored: InvestigationEvent[] = [];
  const log = new EventLog({
    investigationId: "inv-1",
    sink: { appendMany: (_id, batch) => void stored.push(...batch) },
    now: () => new Date("2026-01-01T00:00:00.000Z"),
    batchSize: 10,
  });
  log.subscribe((e) => events.push(e));
  const queue = new InProcessQueue();
  const graph = opts.graph ?? new GraphStore();
  const deps: EngineDeps = {
    graph,
    log,
    queue,
    providers: opts.providers,
    unavailable: opts.unavailable ?? [],
    createContext: (_provider, signal, logger) => createProviderContext({ http: offlineHttp, signal, log: logger }),
    classifySharedInfra,
    detectWildcard,
    redact,
    now: () => new Date("2026-01-01T00:00:00.000Z"),
    lookupTimeoutMs: opts.lookupTimeoutMs,
  };
  const engine = new ExpansionEngine(deps, config);
  queue.process(LOOKUP_JOB, (data, signal) => engine.lookup(data as never, signal));
  const seed = {
    input: opts.seed?.input ?? "example.org",
    seedType: "domain" as const,
    entity: opts.seed?.entity ?? ref("domain", "example.org"),
  };
  const run = (signal: AbortSignal = new AbortController().signal): Promise<RunSummary> => engine.run(seed, signal);
  return { engine, events, stored, graph, run, log, config };
}

const types = (events: InvestigationEvent[]) => events.map((e) => e.type);
const ofType = <T extends InvestigationEvent["type"]>(events: InvestigationEvent[], type: T) =>
  events.filter((e): e is Extract<InvestigationEvent, { type: T }> => e.type === type);

describe("ExpansionEngine waves", () => {
  it("runs BFS waves, emitting schema-valid events with strictly increasing seq", async () => {
    const subs = scripted("subs", ["domain"], () => [
      {
        entities: [entity("subdomain", "a.example.org"), entity("subdomain", "b.example.org")],
        edges: [
          edge("subdomain_of", ref("subdomain", "a.example.org"), ref("domain", "example.org")),
          edge("subdomain_of", ref("subdomain", "b.example.org"), ref("domain", "example.org")),
        ],
      },
    ]);
    const dns = scripted("dns", ["subdomain"], (target) => [
      {
        entities: [entity("ip", target.value.startsWith("a") ? "203.0.113.10" : "203.0.113.11")],
        edges: [edge("resolves_to", target, ref("ip", target.value.startsWith("a") ? "203.0.113.10" : "203.0.113.11"))],
      },
    ]);
    const h = harness({ providers: [subs, dns] });
    const summary = await h.run();

    expect(summary).toMatchObject({ status: "finished", nodes: 5, edges: 4 });
    expect(types(h.events)[0]).toBe("investigation.started");
    const seqs = h.events.map((e) => e.seq);
    expect(seqs).toEqual(seqs.map((_, i) => i + 1));
    for (const e of h.events) expect(InvestigationEventSchema.safeParse(e).success).toBe(true);

    expect(ofType(h.events, "wave.started").map((e) => [e.wave, e.frontier])).toEqual([
      [1, 1],
      [2, 2],
    ]);
    // Depth bookkeeping: seed 0, subdomains 1, IPs 2.
    const depthOf = (value: string) => h.graph.nodes().find((n) => n.value === value)?.depth;
    expect([depthOf("example.org"), depthOf("a.example.org"), depthOf("203.0.113.10")]).toEqual([0, 1, 2]);
    // Parent attribution on node.added.
    const added = ofType(h.events, "node.added").find((e) => e.node.value === "a.example.org");
    expect(added?.parentId).toBe(h.graph.nodes().find((n) => n.value === "example.org")?.id);
    h.log.flush(); // persisted in batches, nothing lost

    expect(h.stored.map((e) => e.seq)).toEqual(seqs);
  });

  it("respects maxDepth", async () => {
    const chain = scripted("chain", ["domain", "subdomain"], (target) => [
      { entities: [entity("subdomain", `x.${target.value}`)], edges: [edge("subdomain_of", ref("subdomain", `x.${target.value}`), target)] },
    ]);
    const h = harness({ providers: [chain], config: { maxDepth: 2 } });
    const summary = await h.run();
    expect(ofType(h.events, "wave.started")).toHaveLength(2);
    expect(h.graph.nodes()).toHaveLength(3);
    expect(summary.reason).toMatch(/depth limit/i);
  });

  it("never repeats a provider x entity lookup", async () => {
    const calls: EntityRef[] = [];
    const p = scripted("p", ["domain", "subdomain"], (target) =>
      target.type === "domain"
        ? [{ entities: [entity("subdomain", "a.example.org")], edges: [edge("subdomain_of", ref("subdomain", "a.example.org"), target)] }]
        : [{ entities: [entity("domain", "example.org")] }],
      calls,
    );
    const h = harness({ providers: [p] });
    await h.run();
    expect(calls.map((c) => `${c.type}:${c.value}`).sort()).toEqual(["domain:example.org", "subdomain:a.example.org"]);
  });

  it("stops at maxNodes without ever exceeding it, and reports why", async () => {
    const flood = scripted("flood", ["domain", "subdomain"], (target) => [
      {
        entities: Array.from({ length: 40 }, (_, i) => entity("subdomain", `h${i}.${target.value}`)),
        edges: Array.from({ length: 40 }, (_, i) =>
          edge("subdomain_of", ref("subdomain", `h${i}.${target.value}`), target),
        ),
      },
    ]);
    const h = harness({ providers: [flood], config: { maxNodes: 12, maxDepth: 4 } });
    const summary = await h.run();
    expect(h.graph.nodes().length).toBe(12);
    expect(summary.nodes).toBe(12);
    expect(summary.reason).toMatch(/node limit/i);
    expect(ofType(h.events, "wave.started")).toHaveLength(1);
    // Every edge endpoint exists (trimming never leaves dangling edges).
    const ids = new Set(h.graph.nodes().map((n) => n.id));
    for (const e of h.graph.edges()) expect(ids.has(e.source) && ids.has(e.target)).toBe(true);
  });

  it("limits each wave to perWaveBudget lookups", async () => {
    const calls: EntityRef[] = [];
    const subs = scripted("subs", ["domain"], () => [
      { entities: Array.from({ length: 20 }, (_, i) => entity("subdomain", `s${i}.example.org`)) },
    ]);
    const probe = scripted("probe", ["subdomain"], () => [], calls);
    const h = harness({ providers: [subs, probe], config: { perWaveBudget: 5, maxDepth: 2 } });
    const summary = await h.run();
    expect(calls).toHaveLength(5);
    expect(summary.reason).toMatch(/budget skipped 15/);
  });

  it("reports unavailable providers once, as skipped", async () => {
    const keyed = scripted("keyed", ["domain"], () => []);
    const h = harness({ providers: [], unavailable: [{ provider: keyed, reason: "Skipped: requires an API key (KEYED_API_KEY)" }] });
    await h.run();
    const skipped = ofType(h.events, "provider.failed");
    expect(skipped).toHaveLength(1);
    expect(skipped[0]).toMatchObject({ provider: "keyed", status: "skipped", retryable: false });
    expect(skipped[0]?.entity).toBeUndefined();
  });
});

describe("shared infrastructure and wildcard guards", () => {
  it("tags shared-infra nodes (node.updated/added carry the tag) and does not expand them", async () => {
    const calls: EntityRef[] = [];
    const root = scripted("root", ["domain"], (target) => [
      {
        entities: [entity("ip", "198.51.100.7"), entity("ip", "198.51.100.8")],
        edges: [edge("resolves_to", target, ref("ip", "198.51.100.7")), edge("resolves_to", target, ref("ip", "198.51.100.8"))],
      },
    ]);
    const netinfo = scripted(
      "netinfo",
      ["ip"],
      (target) => [
        {
          entities: [entity("netblock", "198.51.100.0/24"), entity("asn", target.value === "198.51.100.7" ? "AS13335" : "AS64500")],
          edges: [
            edge("within_netblock", target, ref("netblock", "198.51.100.0/24")),
            edge("announced_by", ref("netblock", "198.51.100.0/24"), ref("asn", target.value === "198.51.100.7" ? "AS13335" : "AS64500")),
          ],
        },
      ],
      calls,
    );
    const asnInfo = scripted("asninfo", ["asn", "netblock", "ip"], () => []);
    const h = harness({ providers: [root, netinfo, asnInfo], config: { maxDepth: 4 } });
    await h.run();

    const asn = h.graph.nodes().find((n) => n.value === "AS13335");
    expect(asn?.tags).toContain("shared-infra");
    // The ASN's announced netblock and the IPs inside it inherit the tag.
    expect(h.graph.nodes().find((n) => n.type === "netblock")?.tags).toContain("shared-infra");
    expect(h.graph.nodes().find((n) => n.value === "198.51.100.7")?.tags).toContain("shared-infra");
    const updated = ofType(h.events, "node.updated").filter((e) => e.node.tags.includes("shared-infra"));
    expect(updated.length).toBeGreaterThan(0);
    // No later wave expands anything tagged shared.
    const lookups = ofType(h.events, "provider.started").filter((e) => e.wave > 2);
    const sharedValues = new Set(h.graph.nodes().filter((n) => n.tags.includes("shared-infra")).map((n) => n.value));
    for (const started of lookups) expect(sharedValues.has(started.entity.value)).toBe(false);
  });

  it("an explicit expandNode may still expand a shared-infra node", async () => {
    const seen: EntityRef[] = [];
    const root = scripted("root", ["domain"], () => [{ entities: [entity("asn", "AS13335")] }]);
    const asnInfo = scripted("asninfo", ["asn"], () => [{ entities: [entity("organization", "Cloudflare, Inc.")] }], seen);
    const h = harness({ providers: [root, asnInfo], config: { maxDepth: 1 } });
    await h.run();
    const asn = h.graph.nodes().find((n) => n.value === "AS13335");
    expect(asn?.tags).toContain("shared-infra");
    expect(seen).toHaveLength(0);

    const summary = await h.engine.expandNode(asn?.id ?? "", new AbortController().signal);
    expect(seen).toHaveLength(1);
    expect(summary.status).toBe("finished");
    expect(ofType(h.events, "wave.started").at(-1)).toMatchObject({ wave: 2, frontier: 1 });
  });

  it("tags wildcard-resolving subdomains and skips them in the next wave", async () => {
    const calls: EntityRef[] = [];
    const names = Array.from({ length: 12 }, (_, i) => `a1b2c3d4e${i}f.example.org`);
    const root = scripted("root", ["domain"], (target) => [
      {
        entities: [...names.map((n) => entity("subdomain", n)), entity("ip", "192.0.2.50")],
        edges: [
          ...names.map((n) => edge("subdomain_of", ref("subdomain", n), target)),
          ...names.map((n) => edge("resolves_to", ref("subdomain", n), ref("ip", "192.0.2.50"))),
        ],
      },
    ]);
    const probe = scripted("probe", ["subdomain"], () => [], calls);
    const h = harness({ providers: [root, probe], config: { maxDepth: 3 } });
    await h.run();
    const tagged = h.graph.nodes().filter((n) => n.type === "subdomain" && n.tags.includes("wildcard"));
    expect(tagged).toHaveLength(12);
    expect(calls).toHaveLength(0);
  });
});

describe("failures, retry and cancellation", () => {
  it("maps HttpError kinds to retryable/rate_limited statuses and redacts messages", () => {
    expect(describeFailure(new HttpError("slow down", "rate_limited", 429), redact)).toMatchObject({ status: "rate_limited", retryable: true });
    expect(describeFailure(new HttpError("timeout", "timeout"), redact)).toMatchObject({ status: "failed", retryable: true });
    expect(describeFailure(new HttpError("nope", "blocked"), redact)).toMatchObject({ status: "failed", retryable: false });
    expect(describeFailure(new HttpError("boom", "status", 503), redact)).toMatchObject({ retryable: true });
    const secret = describeFailure(new Error("GET https://x.test/?apikey=SUPERSECRET123 failed"), redact);
    expect(secret.message).not.toContain("SUPERSECRET123");
    expect(describeFailure(new Error("x".repeat(2000)), redact).message.length).toBeLessThanOrEqual(500);
  });

  it("emits provider.failed with status, marks the run failed when everything failed, and retry reruns only failures", async () => {
    let healthy = false;
    const flaky = scripted("flaky", ["domain", "subdomain"], (target) => {
      if (!healthy) throw new HttpError("429 too many requests", "rate_limited", 429);
      return [{ entities: [entity("subdomain", `r.${target.value}`)] }];
    });
    const h = harness({ providers: [flaky], config: { maxDepth: 1 } });
    const summary = await h.run();
    expect(summary).toMatchObject({ status: "failed", reason: "Every provider lookup failed" });
    const failed = ofType(h.events, "provider.failed");
    expect(failed[0]).toMatchObject({ provider: "flaky", status: "rate_limited", retryable: true });

    const history = scanLookups(h.events);
    const failures = [...(history.failed.get("flaky")?.values() ?? [])].map((f) => f.entity);
    expect(failures).toEqual([ref("domain", "example.org")]);

    healthy = true;
    const retry = await h.engine.retryLookups("flaky", failures, new AbortController().signal);
    expect(retry.status).toBe("finished");
    expect(h.graph.nodes().some((n) => n.value === "r.example.org")).toBe(true);
    expect(scanLookups(h.events).failed.get("flaky")?.size ?? 0).toBe(0);
  });

  it("a provider crashing mid-stream keeps what it already delivered", async () => {
    const p: Provider = {
      ...scripted("partial", ["domain"], () => []),
      async *run() {
        yield { entities: [entity("subdomain", "kept.example.org")] };
        throw new Error("stream broke");
      },
    };
    const h = harness({ providers: [p], config: { maxDepth: 1 } });
    await h.run();
    expect(h.graph.nodes().some((n) => n.value === "kept.example.org")).toBe(true);
    expect(ofType(h.events, "provider.failed")).toHaveLength(1);
  });

  it("drops malformed chunks instead of failing the lookup", async () => {
    const p = scripted("messy", ["domain"], () => [
      { entities: [{ type: "bogus", value: "x" }] } as unknown as ProviderOutput,
      { entities: [entity("subdomain", "ok.example.org")] },
    ]);
    const h = harness({ providers: [p], config: { maxDepth: 1 } });
    const summary = await h.run();
    expect(summary.status).toBe("finished");
    expect(h.graph.nodes().map((n) => n.value)).toContain("ok.example.org");
  });

  it("cancels a running investigation: aborts lookups, marks them skipped, returns cancelled", async () => {
    const ac = new AbortController();
    const hang = scripted("hang", ["domain"], (_t, ctx) => new Promise<ProviderOutput[]>((resolve) => {
      ctx.signal.addEventListener("abort", () => resolve([]));
      queueMicrotask(() => ac.abort());
    }));
    const h = harness({ providers: [hang], config: { maxDepth: 3 } });
    const summary = await h.run(ac.signal);
    expect(summary.status).toBe("cancelled");
    expect(ofType(h.events, "provider.failed")[0]).toMatchObject({ status: "skipped", retryable: true });
    expect(ofType(h.events, "wave.started")).toHaveLength(1); // no further waves after cancel
  });

  it("cancels lookups that are still waiting in the queue", async () => {
    const ac = new AbortController();
    let started = 0;
    const subs = scripted("subs", ["domain"], () => [
      { entities: Array.from({ length: 30 }, (_, i) => entity("subdomain", `s${i}.example.org`)) },
    ]);
    const slow = scripted("slow", ["subdomain"], (_t, ctx) => {
      started += 1;
      if (started === 1) queueMicrotask(() => ac.abort());
      return new Promise<ProviderOutput[]>((resolve) => ctx.signal.addEventListener("abort", () => resolve([])));
    });
    const h = harness({ providers: [subs, slow] });
    const summary = await h.run(ac.signal);
    expect(summary.status).toBe("cancelled");
    expect(started).toBeLessThanOrEqual(4); // per-provider concurrency window only
    const lastProgress = ofType(h.events, "provider.progress").filter((e) => e.provider === "slow").at(-1);
    expect(lastProgress?.done).toBe(lastProgress?.total);
  });
});

describe("tenants of shared infrastructure", () => {
  const netInfo = (asn: string) =>
    scripted("netinfo", ["ip"], (target) => [
      {
        entities: [entity("netblock", "198.51.100.0/24"), entity("asn", asn)],
        edges: [
          edge("within_netblock", target, ref("netblock", "198.51.100.0/24")),
          edge("announced_by", ref("netblock", "198.51.100.0/24"), ref("asn", asn)),
        ],
      },
    ]);
  const reverse = (calls: EntityRef[] = []) =>
    scripted(
      "reverse",
      ["ip", "subdomain"],
      (target) =>
        target.type === "ip" ? [{ entities: [entity("subdomain", "tenant-a.other.example"), entity("subdomain", "tenant-b.other.example")] }] : [],
      calls,
    );

  it("marks nodes found only through a shared IP as via-shared and never expands them", async () => {
    const probed: EntityRef[] = [];
    const root = scripted("root", ["domain"], (target) => [
      { entities: [entity("ip", "198.51.100.7")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.7"))] },
    ]);
    const probe = scripted("probe", ["subdomain"], () => [], probed);
    const h = harness({ providers: [root, netInfo("AS13335"), reverse(), probe], config: { maxDepth: 4 } });
    await h.run();

    const byValue = (value: string) => h.graph.nodes().find((n) => n.value === value);
    expect(byValue("198.51.100.7")?.tags).toContain("shared-infra");
    expect(byValue("tenant-a.other.example")?.tags).toContain("via-shared");
    expect(byValue("tenant-b.other.example")?.tags).toContain("via-shared");
    expect(probed).toEqual([]);
    expect(ofType(h.events, "node.updated").some((e) => e.node.tags.includes("via-shared"))).toBe(true);
  });

  it("keeps hosts that another, non-shared lookup also found", async () => {
    const probed: EntityRef[] = [];
    const root = scripted("root", ["domain"], (target) => [
      {
        entities: [entity("ip", "198.51.100.7"), entity("subdomain", "tenant-a.other.example")],
        edges: [edge("resolves_to", target, ref("ip", "198.51.100.7")), edge("subdomain_of", ref("subdomain", "tenant-a.other.example"), target)],
      },
    ]);
    const probe = scripted("probe", ["subdomain"], () => [], probed);
    const h = harness({ providers: [root, netInfo("AS13335"), reverse(), probe], config: { maxDepth: 4 } });
    await h.run();
    const shared = h.graph.nodes().find((n) => n.value === "tenant-a.other.example");
    expect(shared?.tags).not.toContain("via-shared");
    expect(probed.map((p) => p.value)).toEqual(["tenant-a.other.example"]);
    expect(h.graph.nodes().find((n) => n.value === "tenant-b.other.example")?.tags).toContain("via-shared");
  });

  it("does not taint hosts below the investigated domain (a small organization on one cloud VPS)", async () => {
    const probed: EntityRef[] = [];
    const root = scripted("root", ["domain"], (target) => [
      { entities: [entity("ip", "198.51.100.7")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.7"))] },
    ]);
    const vpsReverse = scripted("vpsreverse", ["ip"], () => [
      { entities: [entity("subdomain", "mail.example.org"), entity("subdomain", "tenant-z.other.example")] },
    ]);
    const probe = scripted("probe", ["subdomain"], () => [], probed);
    // AS24940 (Hetzner) is classified as cloud/shared infrastructure.
    const h = harness({ providers: [root, netInfo("AS24940"), vpsReverse, probe], config: { maxDepth: 4 } });
    await h.run();
    const tags = (value: string) => h.graph.nodes().find((n) => n.value === value)?.tags ?? [];
    expect(tags("198.51.100.7")).toContain("shared-infra");
    expect(tags("mail.example.org")).not.toContain("via-shared");
    expect(tags("tenant-z.other.example")).toContain("via-shared");
    expect(probed.map((p) => p.value)).toEqual(["mail.example.org"]);
  });

  it("lifts via-shared once a lookup from a non-shared node confirms the host", async () => {
    let confirm = false;
    const seen: EntityRef[] = [];
    const root = scripted("root", ["domain"], (target) => [
      {
        entities: [entity("ip", "198.51.100.7"), entity("subdomain", "www.example.org")],
        edges: [edge("resolves_to", target, ref("ip", "198.51.100.7")), edge("subdomain_of", ref("subdomain", "www.example.org"), target)],
      },
    ]);
    // Fails during the run (so it is not marked done) and succeeds when the user expands the node later.
    const late = scripted("late", ["subdomain"], (target) => {
      if (!confirm) throw new HttpError("temporarily unavailable", "timeout");
      return target.value === "www.example.org" ? [{ entities: [entity("subdomain", "tenant-a.other.example")] }] : [];
    });
    const probe = scripted("probe", ["subdomain"], () => [], seen);
    const h = harness({ providers: [root, netInfo("AS13335"), reverse(), late, probe], config: { maxDepth: 4 } });
    await h.run();
    const tenant = () => h.graph.nodes().find((n) => n.value === "tenant-a.other.example");
    expect(tenant()?.tags).toContain("via-shared");
    expect(tenant()?.tags).not.toContain("via-shared-confirmed");
    expect(seen.map((e) => e.value)).not.toContain("tenant-a.other.example");

    confirm = true;
    const www = h.graph.nodes().find((n) => n.value === "www.example.org");
    await h.engine.expandNode(www?.id ?? "", new AbortController().signal);
    expect(tenant()?.tags).toContain("via-shared-confirmed");
    expect(ofType(h.events, "node.updated").some((e) => e.node.value === "tenant-a.other.example" && e.node.tags.includes("via-shared-confirmed"))).toBe(true);
  });

  it("never taints what the user explicitly chose (a shared seed still gets explored)", async () => {
    const probed: EntityRef[] = [];
    const probe = scripted("probe", ["subdomain"], () => [], probed);
    const h = harness({
      providers: [netInfo("AS13335"), reverse(), probe],
      config: { maxDepth: 3 },
      seed: { input: "198.51.100.7", entity: ref("ip", "198.51.100.7") },
    });
    await h.run();
    expect(h.graph.nodes().find((n) => n.value === "198.51.100.7")?.tags).toContain("shared-infra");
    expect(h.graph.nodes().find((n) => n.value === "tenant-a.other.example")?.tags ?? []).not.toContain("via-shared");
    expect(probed.length).toBeGreaterThan(0);
  });
});

describe("lookup watchdog and host typing", () => {
  it("abandons a provider that ignores its abort signal after the deadline and reports a retryable failure", async () => {
    const stuck = scripted("stuck", ["domain"], () => new Promise<ProviderOutput[]>(() => {}));
    const h = harness({ providers: [stuck], lookupTimeoutMs: 25 });
    const summary = await h.run();
    expect(summary.status).toBe("failed");
    const failed = ofType(h.events, "provider.failed")[0];
    expect(failed).toMatchObject({ provider: "stuck", retryable: true, status: "failed" });
    expect(failed?.error).toMatch(/timed out/i);
    const progress = ofType(h.events, "provider.progress").at(-1);
    expect(progress?.done).toBe(progress?.total);
  });

  it("keeps one node when the seed is typed domain but a provider reports the same host as subdomain", async () => {
    const p = scripted("dns", ["domain", "subdomain"], (target) =>
      target.value === "www.example.org"
        ? [
            {
              entities: [entity("subdomain", "www.example.org"), entity("ip", "203.0.113.5")],
              edges: [edge("resolves_to", ref("subdomain", "www.example.org"), ref("ip", "203.0.113.5"))],
              evidence: [
                {
                  about: ["subdomain:www.example.org", "resolves_to|subdomain:www.example.org|ip:203.0.113.5"],
                  source: "dns",
                  observedAt: "2026-01-01T00:00:00.000Z",
                  snippet: "A 203.0.113.5",
                },
              ],
            },
          ]
        : [],
    );
    const h = harness({
      providers: [p],
      config: { maxDepth: 1 },
      seed: { input: "www.example.org", entity: ref("domain", "www.example.org") },
    });
    await h.run();
    const hosts = h.graph.nodes().filter((n) => n.value === "www.example.org");
    expect(hosts).toHaveLength(1);
    expect(hosts[0]?.type).toBe("domain");
    expect(h.graph.evidenceFor(hosts[0]?.id ?? "").length).toBeGreaterThan(0);
    expect(h.graph.edges().some((e) => e.type === "resolves_to" && e.source === hosts[0]?.id)).toBe(true);
  });
});

// @fix Q1-1 | author: fixer-01
describe("reverse-lookup co-tenants stay out of the graph", () => {
  const reverseEntity = (host: string) => ({ type: "subdomain" as const, value: host, confidence: 0.3, attrs: { viaReverse: true } });
  const reverseOutput = (hosts: string[], ip: string): ProviderOutput => ({
    entities: hosts.map(reverseEntity),
    edges: hosts.map((host) => ({
      type: "resolves_to" as const,
      from: ref("subdomain", host),
      to: ref("ip", ip),
      attrs: { viaReverse: true },
      confidence: 0.3,
    })),
    evidence: hosts.flatMap((host) => [
      { about: [`subdomain:${host}`], source: "rev", observedAt: "2026-01-01T00:00:00.000Z", snippet: `reverse ${host}` },
      { about: [`resolves_to|subdomain:${host}|ip:${ip}`], source: "rev", observedAt: "2026-01-01T00:00:00.000Z", snippet: `reverse edge ${host}` },
    ]),
  });
  const resolver = scripted("dns", ["domain"], (target) => [
    { entities: [entity("ip", "198.51.100.9")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.9"))] },
  ]);

  it("drops 40 foreign domains returned for a CDN IP even when every ASN provider fails", async () => {
    const asnProviderFails = scripted("asn", ["ip"], () => {
      throw new HttpError("DNS resolution failed", "network");
    });
    const foreign = Array.from({ length: 40 }, (_, i) => `site-${i}.third-party.example`);
    const cdnReverse = scripted("rev", ["ip"], (target) => [
      reverseOutput([...foreign, "www.example.org", "mail.example.org"], target.value),
    ]);
    const h = harness({ providers: [resolver, asnProviderFails, cdnReverse], config: { maxDepth: 3 } });
    const summary = await h.run();

    const values = h.graph.nodes().map((n) => n.value);
    expect(values.filter((v) => v.endsWith(".third-party.example"))).toEqual([]);
    expect(values).toEqual(expect.arrayContaining(["www.example.org", "mail.example.org"]));
    expect(h.graph.edges().filter((e) => e.type === "resolves_to")).toHaveLength(3); // seed + the two in-tree hosts
    expect(h.graph.snapshot().evidence.some((ev) => ev.snippet.includes("third-party"))).toBe(false);
    expect(h.events.some((e) => JSON.stringify(e).includes("third-party.example"))).toBe(false);
    expect(summary.reason).toContain("Ignored 40 reverse-lookup host(s)");
    // No ASN could be found for a probed IP: fail closed.
    expect(h.graph.nodes().find((n) => n.value === "198.51.100.9")?.tags).toContain("asn-unknown");
  });

  it("keeps a reverse host the graph already holds from forward evidence", async () => {
    const forward = scripted("fwd", ["domain"], (target) => [
      { entities: [entity("subdomain", "partner.other.example")], edges: [edge("subdomain_of", ref("subdomain", "partner.other.example"), target)] },
      { entities: [entity("ip", "198.51.100.9")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.9"))] },
    ]);
    const rev = scripted("rev", ["ip"], (target) => [reverseOutput(["partner.other.example", "stranger.other.example"], target.value)]);
    const h = harness({ providers: [forward, rev], config: { maxDepth: 3 } });
    await h.run();
    const values = h.graph.nodes().map((n) => n.value);
    expect(values).toContain("partner.other.example");
    expect(values).not.toContain("stranger.other.example");
  });

  it("treats a probed IP without ASN as shared, and one with a non-shared ASN as the organization's", async () => {
    const twoIps = scripted("dns", ["domain"], (target) => [
      {
        entities: [entity("ip", "198.51.100.9"), entity("ip", "198.51.100.10")],
        edges: [edge("resolves_to", target, ref("ip", "198.51.100.9")), edge("resolves_to", target, ref("ip", "198.51.100.10"))],
      },
    ]);
    const asn = scripted("asn", ["ip"], (target) =>
      target.value === "198.51.100.10"
        ? [
            {
              entities: [entity("netblock", "198.51.100.8/29"), entity("asn", "AS64999")],
              edges: [
                edge("within_netblock", target, ref("netblock", "198.51.100.8/29")),
                edge("announced_by", ref("netblock", "198.51.100.8/29"), ref("asn", "AS64999")),
              ],
            },
          ]
        : [],
    );
    const h = harness({ providers: [twoIps, asn], config: { maxDepth: 3 } });
    await h.run();
    const tags = (value: string) => h.graph.nodes().find((n) => n.value === value)?.tags ?? [];
    expect(tags("198.51.100.9")).toContain("asn-unknown");
    expect(tags("198.51.100.10")).not.toContain("asn-unknown");
  });

  it("does not tag IPs that were never looked up (depth limit) as shared", async () => {
    const h = harness({ providers: [resolver, scripted("asn", ["ip"], () => [])], config: { maxDepth: 1 } });
    await h.run();
    expect(h.graph.nodes().find((n) => n.value === "198.51.100.9")?.tags ?? []).not.toContain("asn-unknown");
  });

  it("propagates InternetDB cdn tags onto the IP node tags", async () => {
    const idb = scripted("idb", ["ip"], (target) => [
      { entities: [{ type: "ip", value: target.value, confidence: 0.8, attrs: { tags: ["cdn"] } }] },
    ]);
    const h = harness({ providers: [resolver, idb], config: { maxDepth: 3 } });
    await h.run();
    expect(h.graph.nodes().find((n) => n.value === "198.51.100.9")?.tags).toEqual(expect.arrayContaining(["shared-infra", "cdn"]));
  });
});

// @fix Q1-9 | author: fixer-01
describe("provider output is redacted before it is emitted or stored", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("scrubs a dummy key from evidence snippets, API URLs and labels (graph, SSE events and the stored log)", async () => {
    const dummy = "DUMMYOTXKEYa1b2c3d4e5f6";
    vi.stubEnv("OTX_API_KEY", dummy);
    const leaky = scripted("leaky", ["domain"], (target) => [
      {
        entities: [{ type: "subdomain", value: "www.example.org", label: `www (key ${dummy})`, confidence: 0.9 }],
        edges: [edge("subdomain_of", ref("subdomain", "www.example.org"), target)],
        evidence: [
          {
            about: ["subdomain:www.example.org"],
            source: "leaky",
            observedAt: "2026-01-01T00:00:00.000Z",
            snippet: `Authorization: Bearer ghp_${"A".repeat(30)} and ${dummy}`,
            apiUrl: `https://otx.example/api?q=1&key=${dummy}`,
          },
        ],
      },
    ]);
    const h = harness({ providers: [leaky], config: { maxDepth: 1 } });
    await h.run();
    h.log.flush();

    const everything = JSON.stringify([h.graph.snapshot(), h.events, h.stored]);
    expect(everything).not.toContain(dummy);
    expect(everything).not.toContain(`ghp_${"A".repeat(30)}`);
    expect(everything).toContain("[REDACTED]");
    expect(h.graph.nodes().find((n) => n.value === "www.example.org")?.value).toBe("www.example.org");
  });
});

// @fix F1-1 | author: fixer-01
describe("reverse hosts and public suffixes", () => {
  const rev = (host: string) => ({
    entities: [{ type: "subdomain" as const, value: host, confidence: 0.3, attrs: { viaReverse: true } }],
    edges: [{ type: "resolves_to" as const, from: ref("subdomain", host), to: ref("ip", "198.51.100.77"), attrs: { viaReverse: true }, confidence: 0.3 }],
  });
  // seed host, a stranger under the same suffix, a host the target owns (null = the seed owns only itself and below)
  const cases: [string, string, string | null][] = [
    ["shop.company.com.pl", "other-firm.com.pl", "mail.company.com.pl"],
    ["www.company.com.ua", "stranger.com.ua", "api.company.com.ua"],
    ["www.x.org.il", "another.org.il", null],
    ["www.agency.gov.br", "other.gov.br", "intranet.agency.gov.br"],
    ["www.shop.co.id", "rival.co.id", "cdn.shop.co.id"],
    ["www.shop.com.es", "rival.com.es", "mail.shop.com.es"],
    ["acme.github.io", "someone-else.github.io", "docs.acme.github.io"],
    ["app.vercel.app", "stranger.vercel.app", "preview.app.vercel.app"],
    ["x.herokuapp.com", "stranger.herokuapp.com", "api.x.herokuapp.com"],
    ["foo.pages.dev", "bar.pages.dev", "dev.foo.pages.dev"],
    ["bucket.s3.amazonaws.com", "other.s3.amazonaws.com", "k.bucket.s3.amazonaws.com"],
    ["e123.cloudfront.net", "e456.cloudfront.net", "x.e123.cloudfront.net"],
    ["www.example.org", "stranger.third-party.example", "mail.example.org"],
  ];

  it.each(cases)("seed %s: stranger %s is not imported, the target's own tree is", async (seedHost, stranger, own) => {
    const resolver = scripted("dns", ["domain"], (target) => [
      { entities: [entity("ip", "198.51.100.77")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.77"))] },
    ]);
    const reverse = scripted("rev", ["ip"], () => [rev(stranger), ...(own ? [rev(own)] : [])]);
    const h = harness({ providers: [resolver, reverse], config: { maxDepth: 3 }, seed: { input: seedHost, entity: ref("domain", seedHost) } });
    await h.run();
    const values = h.graph.nodes().map((n) => n.value);
    expect(values).not.toContain(stranger);
    if (own) expect(values).toContain(own);
  });

  it("a seed that is itself a public suffix owns nothing", async () => {
    const resolver = scripted("dns", ["domain"], (target) => [
      { entities: [entity("ip", "198.51.100.77")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.77"))] },
    ]);
    const reverse = scripted("rev", ["ip"], () => [rev("anyone.com.pl")]);
    const h = harness({ providers: [resolver, reverse], config: { maxDepth: 3 }, seed: { input: "com.pl", entity: ref("domain", "com.pl") } });
    await h.run();
    expect(h.graph.nodes().map((n) => n.value)).not.toContain("anyone.com.pl");
  });
});

// @fix F1-7 | author: fixer-01
describe("a small organization on one shared VPS", () => {
  it("keeps its own technologies and hosts visible: only hosts can be tenants, and the IP it resolves to is labelled honestly", async () => {
    const dns = scripted("dns", ["domain"], (target) => [
      { entities: [entity("ip", "198.51.100.5")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.5"))] },
    ]);
    const asn = scripted("asn", ["ip"], (target) => [
      {
        entities: [entity("netblock", "198.51.100.0/24"), entity("asn", "AS24940")], // Hetzner: shared hosting
        edges: [
          edge("within_netblock", target, ref("netblock", "198.51.100.0/24")),
          edge("announced_by", ref("netblock", "198.51.100.0/24"), ref("asn", "AS24940")),
        ],
      },
    ]);
    const idb = scripted("idb", ["ip"], (target) => [
      {
        entities: [entity("technology", "nginx:nginx")],
        edges: [{ type: "runs_technology" as const, from: target, to: ref("technology", "nginx:nginx"), confidence: 0.5 }],
      },
      { entities: [{ type: "subdomain" as const, value: "neighbour.other.example", confidence: 0.3, attrs: { viaReverse: true } }] },
    ]);
    const h = harness({ providers: [dns, asn, idb], config: { maxDepth: 3 } });
    await h.run();
    const node = (value: string) => h.graph.nodes().find((n) => n.value === value);
    expect(node("198.51.100.5")?.tags).toContain("shared-infra");
    expect(node("nginx:nginx")?.tags ?? []).not.toContain("via-shared");
    expect(node("neighbour.other.example")).toBeUndefined();

    const { markdown } = buildReport(
      { id: "inv-1", seed: "example.org", seedType: "domain", status: "finished", config: h.config, createdAt: "2026-01-01T00:00:00.000Z", finishedAt: "2026-01-01T00:01:00.000Z", lastSeq: 1, nodeCount: 0, edgeCount: 0 } as never,
      h.graph.snapshot(),
      new Date("2026-01-02T00:00:00.000Z"),
    );
    expect(markdown).toMatch(/\| technology \| 1 \|/);
    expect(markdown).not.toContain("not counted as assets");
  });

  it("labels an IP no provider could attribute 'asn-unknown' (not a known shared network) and lets nothing about it expand", async () => {
    const dns = scripted("dns", ["domain"], (target) => [
      { entities: [entity("ip", "198.51.100.6")], edges: [edge("resolves_to", target, ref("ip", "198.51.100.6"))] },
    ]);
    const h = harness({ providers: [dns, scripted("asn", ["ip"], () => [])], config: { maxDepth: 3 } });
    await h.run();
    const tags = h.graph.nodes().find((n) => n.value === "198.51.100.6")?.tags ?? [];
    expect(tags).toContain("asn-unknown");
    expect(tags).not.toContain("shared-infra");
  });
});

// @fix U-8 | author: fixer-01
describe("local tool overlap (duplicateRatio)", () => {
  const hosts = ["a", "b", "c", "d", "e", "f"].map((l) => `${l}.example.org`);
  const chunk = (tool: string, list: string[]): ProviderOutput => ({
    entities: list.map((value) => ({ type: "subdomain" as const, value, confidence: 0.6, attrs: { discoveredBy: tool } })),
    edges: list.map((value) => edge("subdomain_of", ref("subdomain", value), ref("domain", "example.org"))),
    evidence: list.map((value) => ({ about: [`subdomain:${value}`], source: "localbin", observedAt: "2026-01-01T00:00:00.000Z", snippet: `${tool}: ${value}` })),
  });

  it("records, per tool, how many returned hostnames were already known, and flags a fully redundant tool", async () => {
    const local = scripted("localbin", ["domain"], () => [chunk("subfinder", hosts), chunk("amass", hosts), chunk("theharvester", [...hosts.slice(0, 3), "new.example.org"])]);
    const h = harness({ providers: [local], config: { maxDepth: 1 } });
    await h.run();
    const seed = h.graph.nodes().find((n) => n.value === "example.org");
    const notes = h.graph.evidenceFor(seed?.id ?? "").map((e) => e.snippet);
    expect(notes).toContain("subfinder (local) returned 6 hostname(s), 0 already known (duplicateRatio 0.00)");
    expect(notes).toContain("amass (local) returned 6 hostname(s), 6 already known (duplicateRatio 1.00) - mostly redundant with other sources");
    expect(notes).toContain("theharvester (local) returned 4 hostname(s), 3 already known (duplicateRatio 0.75)");
    // visible to the UI: the seed node was announced again with its new evidence
    expect(ofType(h.events, "node.updated").some((e) => e.node.id === seed?.id && e.node.evidenceCount >= 3)).toBe(true);
  });

  it("adds nothing for other providers", async () => {
    const other = scripted("other", ["domain"], () => [chunk("subfinder", hosts)]);
    const h = harness({ providers: [other], config: { maxDepth: 1 } });
    await h.run();
    const seed = h.graph.nodes().find((n) => n.value === "example.org");
    expect(h.graph.evidenceFor(seed?.id ?? "").some((e) => e.snippet.includes("duplicateRatio"))).toBe(false);
  });
});

// @fix U-11 | author: fixer-01
describe("per-provider lookup deadline and per-tool status", () => {
  it("lets a provider that asks for a longer deadline outlive the engine default, but never shortens it", async () => {
    const slow = scripted("slowlocal", ["domain"], async () => {
      await new Promise((r) => setTimeout(r, 120));
      return [{ entities: [entity("subdomain", "late.example.org")] }];
    });
    const patient = { ...slow, lookupTimeoutMs: 2_000 };
    const h = harness({ providers: [patient], lookupTimeoutMs: 40 });
    const summary = await h.run();
    expect(summary.status).toBe("finished");
    expect(h.graph.nodes().map((n) => n.value)).toContain("late.example.org");
    expect(ofType(h.events, "provider.failed")).toHaveLength(0);

    const eager = { ...slow, lookupTimeoutMs: 5 }; // a shorter request is ignored: the engine default (40 ms) still applies
    const h2 = harness({ providers: [eager], lookupTimeoutMs: 40 });
    await h2.run();
    expect(ofType(h2.events, "provider.failed")[0]?.error).toContain("timed out");
  });

  it("turns tool-status log lines into provider.progress.tools (validated, redacted), keeping the latest state per tool", async () => {
    const wrapper = scripted("wrap", ["domain"], (_target, ctx) => {
      ctx.log(TOOL_STATUS_LOG, { id: "subfinder", label: "subfinder", state: "running" });
      ctx.log(TOOL_STATUS_LOG, { id: "amass", state: "skipped", reason: "token ghp_" + "A".repeat(30) + " was not found" });
      ctx.log(TOOL_STATUS_LOG, { id: "subfinder", state: "done", found: 2, durationMs: 1234 });
      ctx.log(TOOL_STATUS_LOG, { id: "", state: "nonsense" }); // invalid: ignored
      return [{ entities: [entity("subdomain", "a.example.org"), entity("subdomain", "b.example.org")].map((e) => ({ ...e, attrs: { discoveredBy: "subfinder" } })) }];
    });
    const h = harness({ providers: [{ ...wrapper, id: "localbin" }], config: { maxDepth: 1 } });
    await h.run();
    const progress = ofType(h.events, "provider.progress").filter((e) => e.provider === "localbin");
    const last = progress.at(-1);
    expect(last?.tools?.map((t) => [t.id, t.state])).toEqual([
      ["subfinder", "done"],
      ["amass", "skipped"],
    ]);
    expect(last?.tools?.[0]).toMatchObject({ found: 2, durationMs: 1234, label: "subfinder" });
    expect(JSON.stringify(h.events)).not.toContain("ghp_");
    for (const e of h.events) expect(InvestigationEventSchema.safeParse(e).success).toBe(true);
    // earlier progress events carry the then-current list
    expect(progress.some((e) => e.tools?.some((t) => t.state === "running"))).toBe(true);
  });

  it("adds duplicateRatio and the redundant flag to a tool's status once the lookup has finished", async () => {
    const hosts = ["a", "b", "c", "d", "e", "f"].map((l) => `${l}.example.org`);
    const chunk = (tool: string) => ({ entities: hosts.map((value) => ({ type: "subdomain" as const, value, confidence: 0.6, attrs: { discoveredBy: tool } })) });
    const wrapper = scripted("wrap", ["domain"], (_t, ctx) => {
      ctx.log(TOOL_STATUS_LOG, { id: "subfinder", state: "done", found: 6 });
      ctx.log(TOOL_STATUS_LOG, { id: "amass", state: "done", found: 6 });
      return [chunk("subfinder"), chunk("amass")];
    });
    const h = harness({ providers: [{ ...wrapper, id: "localbin" }], config: { maxDepth: 1 } });
    await h.run();
    const tools = ofType(h.events, "provider.progress").filter((e) => e.provider === "localbin").at(-1)?.tools ?? [];
    expect(tools.find((t) => t.id === "subfinder")).toMatchObject({ duplicateRatio: 0 });
    expect(tools.find((t) => t.id === "amass")).toMatchObject({ duplicateRatio: 1, redundant: true });
  });
});
