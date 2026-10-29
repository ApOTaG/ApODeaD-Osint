// @part I1 Server integration | author: integrator-01
// End-to-end check of the server side in DEMO_MODE: real registry, real service, real SQLite file, the real demo
// dataset in fixtures/demo, the real route handlers (create, SSE, snapshot, exports, diff). The network is stubbed
// to throw and counted.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { resetEnvForTests } from "@/server/core/env";
import { HttpError } from "@/server/core/http";
import { redact } from "@/server/core/redact";
import { classifySeed } from "@/server/core/seed";
import {
  EDGE_TYPES,
  GraphSnapshotSchema,
  InvestigationEventSchema,
  InvestigationRecordSchema,
  NODE_TYPES,
  type GraphEdge,
  type GraphNode,
  type InvestigationEvent,
} from "@/server/core/types";
import { createAuditLog } from "@/server/db/audit";
import { openDatabase, type DbHandle } from "@/server/db/client";
import { createRepos } from "@/server/db/repos";
import { DiskFixtureStore } from "@/server/engine/fixtures";
import { InProcessQueue } from "@/server/engine/queue/inprocess";
import { createInvestigationService, type InvestigationService } from "@/server/engine/service";
import { GraphStore } from "@/server/graph/merge";
import { buildObservations } from "@/server/graph/observations";
import { classifySharedInfra, detectWildcard } from "@/server/graph/sharedInfra";
import { getRegistry } from "@/server/providers/registry";
import { diffSnapshots } from "@/shared/graph/diff";

let service: InvestigationService;
vi.mock("@/server/engine/service", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/engine/service")>()),
  getService: () => service,
}));

const collection = await import("@/app/api/investigations/route");
const item = await import("@/app/api/investigations/[id]/route");
const eventsRoute = await import("@/app/api/investigations/[id]/events/route");
const exportRoute = await import("@/app/api/investigations/[id]/export/route");
const reportRoute = await import("@/app/api/investigations/[id]/report/route");
const diffRoute = await import("@/app/api/investigations/[id]/diff/route");
const evidenceRoute = await import("@/app/api/investigations/[id]/nodes/[nodeId]/evidence/route");
const expandRoute = await import("@/app/api/investigations/[id]/expand/route");
const providersRoute = await import("@/app/api/providers/route");

const manifest = JSON.parse(readFileSync(join(process.cwd(), "fixtures", "demo", "manifest.json"), "utf8")) as {
  seed: string;
  referenceDate: string;
};

const SCOPE = { basis: "own_asset", statement: "Demo dataset: Acme Demo Corp is a fictional organization", confirmed: true };
const params = <T extends Record<string, string>>(value: T) => ({ params: Promise.resolve(value) });
const post = (body: unknown) =>
  new Request("http://localhost/api/investigations", {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "vitest" },
    body: JSON.stringify(body),
  });

function parseSse(text: string): InvestigationEvent[] {
  const events: InvestigationEvent[] = [];
  for (const block of text.split("\n\n")) {
    const data = block.split("\n").find((line) => line.startsWith("data: "));
    if (data) events.push(InvestigationEventSchema.parse(JSON.parse(data.slice("data: ".length))));
  }
  return events;
}

/** Applies the event log the way a client does and returns the resulting graph. */
function replay(events: InvestigationEvent[]): { nodes: Map<string, GraphNode>; edges: Map<string, GraphEdge> } {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  for (const e of events) {
    if (e.type === "node.added" || e.type === "node.updated") nodes.set(e.node.id, e.node);
    else if (e.type === "edge.added" || e.type === "edge.updated") edges.set(e.edge.id, e.edge);
  }
  return { nodes, edges };
}

describe("server end-to-end in DEMO_MODE (offline, real fixtures, real SQLite file)", () => {
  let dir: string;
  let handle: DbHandle;
  let queue: InProcessQueue;
  let fetchCalls = 0;
  let httpCalls = 0;
  const firstEventAuditRows: { action: string; investigationId: string | null }[][] = [];

  beforeAll(() => {
    process.env.DEMO_MODE = "1";
    process.env.PUBLIC_HISTORY = "1"; // @fix U-1 | author: fixer-01 this suite calls the routes without a browser session
    resetEnvForTests();
    vi.stubGlobal(
      "fetch",
      vi.fn(() => {
        fetchCalls++;
        throw new Error("network call in demo mode");
      }),
    );
    dir = mkdtempSync(join(tmpdir(), "apodead-it-"));
    handle = openDatabase(join(dir, "it.db"));
    const repos = createRepos(handle);
    const audit = createAuditLog(handle);
    // Records which audit rows already exist when the first events of an investigation are persisted.
    const events = {
      ...repos.events,
      appendMany: (investigationId: string, batch: readonly InvestigationEvent[]) => {
        if (batch.some((e) => e.seq === 1)) firstEventAuditRows.push(audit.forInvestigation(investigationId));
        repos.events.appendMany(investigationId, batch);
      },
    };
    queue = new InProcessQueue();
    service = createInvestigationService({
      repos: { ...repos, events },
      audit,
      queue,
      registry: getRegistry(),
      fixtures: new DiskFixtureStore(),
      classifySeed,
      createGraph: () => new GraphStore(),
      graphFromSnapshot: (s) => GraphStore.fromSnapshot(s),
      createHttp: () => ({
        get: () => {
          httpCalls++;
          return Promise.reject(new HttpError("no network in demo mode", "blocked"));
        },
      }),
      getApiKey: () => undefined,
      classifySharedInfra,
      detectWildcard,
      redact,
      demoMode: () => true,
      now: () => new Date(),
      newId: (() => {
        let n = 0;
        return () => `it-${++n}`;
      })(),
      sleep: async () => {},
    });
  });

  afterAll(async () => {
    await queue.close();
    handle.close();
    rmSync(dir, { recursive: true, force: true });
    vi.unstubAllGlobals();
    delete process.env.DEMO_MODE;
    delete process.env.PUBLIC_HISTORY;
    resetEnvForTests();
  });

  async function runInvestigation(): Promise<{ id: string; events: InvestigationEvent[] }> {
    const created = await collection.POST(post({ seed: manifest.seed, scope: SCOPE }));
    expect(created.status).toBe(201);
    const record = InvestigationRecordSchema.parse(await created.json());
    expect(record.config.demo).toBe(true);
    const sse = await eventsRoute.GET(new Request(`http://localhost/api/investigations/${record.id}/events`), params({ id: record.id }));
    expect(sse.status).toBe(200);
    expect(sse.headers.get("content-type")).toContain("text/event-stream");
    return { id: record.id, events: parseSse(await sse.text()) };
  }

  let first: { id: string; events: InvestigationEvent[] };

  it("runs the whole demo dataset with zero network calls", async () => {
    first = await runInvestigation();
    expect(first.events.length).toBeGreaterThan(100);
    expect(fetchCalls).toBe(0);
    expect(httpCalls).toBe(0);
  }, 60_000);

  it("emits a well-formed event stream: seq 1..N, one started, a final finished", () => {
    const seqs = first.events.map((e) => e.seq);
    expect(seqs).toEqual(seqs.map((_, i) => i + 1));
    expect(first.events.filter((e) => e.type === "investigation.started")).toHaveLength(1);
    expect(first.events[0]?.type).toBe("investigation.started");
    const last = first.events[first.events.length - 1];
    expect(last).toMatchObject({ type: "investigation.finished", status: "finished" });
    expect(first.events.filter((e) => e.type === "investigation.finished")).toHaveLength(1);
    for (const e of first.events) expect(e.investigationId).toBe(first.id);
  });

  it("writes the audit row before the first event is persisted", async () => {
    expect(firstEventAuditRows.length).toBeGreaterThanOrEqual(1);
    const rows = firstEventAuditRows[0] ?? [];
    expect(rows.map((r) => r.action)).toContain("created");
    const audited = createAuditLog(handle).forInvestigation(first.id);
    const created = audited.find((r) => r.action === "created");
    expect(created).toMatchObject({ seed: manifest.seed, scopeBasis: "own_asset", seedType: "domain" });
    const startedTs = first.events[0]?.ts ?? "";
    expect((created?.ts ?? "") <= startedTs).toBe(true);
  });

  it("maps >= 100 nodes covering all node types and all edge types", async () => {
    const res = await item.GET(new Request(`http://localhost/api/investigations/${first.id}`), params({ id: first.id }));
    expect(res.status).toBe(200);
    const body = (await res.json()) as { investigation: unknown; snapshot: unknown };
    const record = InvestigationRecordSchema.parse(body.investigation);
    const snapshot = GraphSnapshotSchema.parse(body.snapshot);
    expect(record.status).toBe("finished");
    expect(record.nodeCount).toBe(snapshot.nodes.length);
    expect(snapshot.nodes.length).toBeGreaterThanOrEqual(100);
    expect([...new Set(snapshot.nodes.map((n) => n.type))].sort()).toEqual([...NODE_TYPES].sort());
    expect(new Set(snapshot.edges.map((e) => e.type)).size).toBe(EDGE_TYPES.length);
    expect([...new Set(snapshot.edges.map((e) => e.type))].sort()).toEqual([...EDGE_TYPES].sort());
  });

  it("GET snapshot equals the graph replayed from the event stream", async () => {
    const snapshot = (await service.get(first.id))?.snapshot;
    const replayed = replay(first.events);
    expect(snapshot).toBeDefined();
    expect(replayed.nodes.size).toBe(snapshot?.nodes.length);
    expect(replayed.edges.size).toBe(snapshot?.edges.length);
    const byId = <T extends { id: string }>(items: T[]) => [...items].sort((a, b) => (a.id < b.id ? -1 : 1));
    // Re-observing an unchanged asset only moves lastSeen, and the engine deliberately emits no update for that,
    // so a replayed graph may lag the snapshot on lastSeen (never ahead of it) and must match on everything else.
    const withoutLastSeen = <T extends { id: string; lastSeen: string }>(items: T[]) =>
      byId(items).map((item) => ({ ...item, lastSeen: undefined }));
    expect(withoutLastSeen([...replayed.nodes.values()])).toEqual(withoutLastSeen(snapshot?.nodes ?? []));
    expect(withoutLastSeen([...replayed.edges.values()])).toEqual(withoutLastSeen(snapshot?.edges ?? []));
    for (const n of snapshot?.nodes ?? []) expect((replayed.nodes.get(n.id)?.lastSeen ?? "") <= n.lastSeen).toBe(true);
  });

  it("the stream replays identically after the run (Last-Event-ID resume)", async () => {
    const res = await eventsRoute.GET(
      new Request(`http://localhost/api/investigations/${first.id}/events`, { headers: { "last-event-id": "10" } }),
      params({ id: first.id }),
    );
    const resumed = parseSse(await res.text());
    expect(resumed.map((e) => e.seq)).toEqual(first.events.slice(10).map((e) => e.seq));
  });

  it("serves every export with the right content type and a valid, script-free HTML report", async () => {
    const get = (route: typeof exportRoute | typeof reportRoute, query: string) =>
      route.GET(new Request(`http://localhost/api/investigations/${first.id}/x${query}`), params({ id: first.id }));

    const cases: [typeof exportRoute | typeof reportRoute, string, string][] = [
      [exportRoute, "?format=json", "application/json"],
      [exportRoute, "?format=nodes.csv", "text/csv"],
      [exportRoute, "?format=edges.csv", "text/csv"],
      [exportRoute, "?format=graphml", "application/graphml+xml"],
      [reportRoute, "?format=md", "text/markdown"],
      [reportRoute, "?format=html", "text/html"],
    ];
    for (const [route, query, type] of cases) {
      const res = await get(route, query);
      expect(res.status, query).toBe(200);
      expect(res.headers.get("content-type"), query).toContain(type);
      expect(res.headers.get("content-disposition"), query).toMatch(/^attachment; filename="[a-z0-9.-]+"$/);
      expect(res.headers.get("x-content-type-options"), query).toBe("nosniff");
      expect((await res.text()).length, query).toBeGreaterThan(100);
    }

    const json = JSON.parse(await (await get(exportRoute, "?format=json")).text()) as { snapshot?: { nodes: unknown[] }; nodes?: unknown[] };
    expect((json.snapshot?.nodes ?? json.nodes ?? []).length).toBeGreaterThanOrEqual(100);

    const html = await (await get(reportRoute, "?format=html")).text();
    expect(html.trimStart().toLowerCase().startsWith("<!doctype html")).toBe(true);
    expect(html.trimEnd().toLowerCase().endsWith("</html>")).toBe(true);
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/\son[a-z]+\s*=/i);
    expect(html).not.toMatch(/<(?:link|iframe|img|object|embed)\b/i);
    expect(html).toContain("acme-demo.example");
  });

  it("fires the demo observations (dangling CNAME, expiring certificate at the reference date, shared infra, wildcard)", async () => {
    const snapshot = (await service.get(first.id))?.snapshot;
    const kinds = new Set(buildObservations(snapshot ?? { nodes: [], edges: [], evidence: [] }, new Date(manifest.referenceDate)).map((o) => o.kind));
    for (const kind of ["dangling_cname", "expiring_cert", "shared_infra", "wildcard"] as const) expect(kinds.has(kind), kind).toBe(true);

    // The report judges demo data at the manifest's reference date, not at the wall clock (regression: with the
    // wall clock the expiring certificate read "expired 130 days ago" and every archived URL looked stale).
    const md = await (
      await reportRoute.GET(new Request(`http://localhost/api/investigations/${first.id}/report?format=md`), params({ id: first.id }))
    ).text();
    expect(md).toContain("Certificate expires in 18 days");
    expect(md).not.toMatch(/expired \d{3,} days ago/);
  });

  it("serves lightweight evidence for a node and an edge of the finished run", async () => {
    const snapshot = (await service.get(first.id))?.snapshot;
    const node = snapshot?.nodes.find((n) => n.evidenceCount > 0);
    expect(node).toBeDefined();
    const res = await evidenceRoute.GET(
      new Request("http://localhost/x"),
      params({ id: first.id, nodeId: node?.id ?? "" }),
    );
    expect(res.status).toBe(200);
    const { items } = (await res.json()) as { items: { about: string[] }[] };
    expect(items.length).toBeGreaterThan(0);
    for (const ev of items) expect(ev.about).toContain(node?.key);
  });

  it("/api/providers lists all 12 providers, offline fixtures and no key material", async () => {
    const res = await providersRoute.GET();
    const { items } = (await res.json()) as { items: { id: string; status: string; keyConfigured: boolean }[] };
    expect(items.map((p) => p.id).sort()).toEqual(
      ["bgpview", "certspotter", "crtsh", "doh", "github", "internetdb", "localbin", "otx", "rdap", "ripestat", "urlscan", "wayback"].sort(),
    );
    expect(JSON.stringify(items)).not.toMatch(/api[_-]?key["']?\s*:\s*"[^"]/i);
  });

  it("diffing two runs of the same seed yields an empty diff", async () => {
    const second = await runInvestigation();
    expect(second.id).not.toBe(first.id);
    expect(fetchCalls).toBe(0);
    expect(httpCalls).toBe(0);
    const res = await diffRoute.GET(
      new Request(`http://localhost/api/investigations/${second.id}/diff?against=${first.id}`),
      params({ id: second.id }),
    );
    expect(res.status).toBe(200);
    const diff = (await res.json()) as ReturnType<typeof diffSnapshots>;
    expect(diff.summary).toEqual({ addedNodes: 0, removedNodes: 0, changedNodes: 0, addedEdges: 0, removedEdges: 0 });
    const a = (await service.get(first.id))?.snapshot;
    const b = (await service.get(second.id))?.snapshot;
    expect(b?.nodes.length).toBe(a?.nodes.length);
    expect(b?.edges.length).toBe(a?.edges.length);
  }, 60_000);

  it("expanding a node after the run continues the sequence and ends with a second finished event (fixtures only)", async () => {
    const before = await service.get(first.id);
    // @fix U-12 | author: fixer-01 A node whose lookups all ran during the first run has nothing left to expand and starts no
    // run (the API says so); pick the first candidate that does start one.
    const candidates = (before?.snapshot.nodes ?? []).filter(
      (n) => n.type === "subdomain" && !n.tags.some((t) => t.startsWith("via-shared") || t === "shared-infra"),
    );
    expect(candidates.length).toBeGreaterThan(0);
    let started = false;
    for (const target of candidates) {
      const res = await expandRoute.POST(
        new Request(`http://localhost/api/investigations/${first.id}/expand`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ nodeId: target.id }),
        }),
        params({ id: first.id }),
      );
      expect(res.status).toBe(202);
      const outcome = (await res.json()) as { started: boolean; reason?: string };
      if (outcome.started) {
        started = true;
        break;
      }
      expect(outcome.reason).toBeTruthy();
    }
    expect(started).toBe(true);
    const lastSeq = first.events[first.events.length - 1]?.seq ?? 0;
    const sse = await eventsRoute.GET(
      new Request(`http://localhost/api/investigations/${first.id}/events?after=${lastSeq}`),
      params({ id: first.id }),
    );
    const more = parseSse(await sse.text());
    expect(more.length).toBeGreaterThan(0);
    expect(more.map((e) => e.seq)).toEqual(more.map((_, i) => lastSeq + 1 + i));
    expect(more[more.length - 1]).toMatchObject({ type: "investigation.finished" });
    expect(more.filter((e) => e.type === "investigation.started")).toHaveLength(0);
    expect(fetchCalls).toBe(0);
    expect(httpCalls).toBe(0);
    const audit = createAuditLog(handle).forInvestigation(first.id).map((r) => r.action);
    expect(audit).toEqual(["created", "expand"]);
  });
});
