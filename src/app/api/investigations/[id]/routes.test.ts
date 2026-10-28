// @part W10 export/report/diff/security headers | author: writer-10
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetEnvForTests } from "@/server/core/env";
import { makeRecord, makeSnapshot } from "@/server/export/__fixtures__/snapshot";
import type { GraphSnapshot, InvestigationRecord } from "@/server/core/types";

const current = { investigation: makeRecord({ id: "cur" }), snapshot: makeSnapshot() };
const older = {
  investigation: makeRecord({ id: "old", createdAt: "2025-12-01T00:00:00.000Z" }),
  snapshot: makeSnapshot({ nodes: makeSnapshot().nodes.slice(0, 3), edges: [] }),
};
const stranger = { investigation: makeRecord({ id: "str", seed: "other.example" }), snapshot: makeSnapshot() };

const store: Record<string, { investigation: InvestigationRecord; snapshot: GraphSnapshot }> = {
  cur: current, old: older, str: stranger,
};
const service = {
  get: vi.fn(async (id: string) => store[id] ?? null),
  list: vi.fn(async () => Object.values(store).map((s) => s.investigation)),
};
vi.mock("@/server/engine/service", () => ({ getService: () => service }));
vi.mock("@/server/graph/observations", () => ({ buildObservations: () => [] }));
vi.mock("@/shared/graph/snapshotUtils", () => ({ groupByAsn: () => ({}) }));
vi.mock("@/shared/graph/diff", () => ({
  diffSnapshots: (a: GraphSnapshot, b: GraphSnapshot) => ({
    addedNodes: b.nodes.filter((n) => !a.nodes.some((m) => m.key === n.key)),
    removedNodes: [],
    changedNodes: [],
    addedEdges: [],
    removedEdges: [],
    summary: { addedNodes: b.nodes.length - a.nodes.length, removedNodes: 0, changedNodes: 0, addedEdges: 0, removedEdges: 0 },
  }),
}));

const call = async (
  handler: (r: Request, c: { params: Promise<{ id: string }> }) => Promise<Response>,
  id: string,
  qs = "",
) => handler(new Request(`http://localhost/api/investigations/${id}/x${qs}`), { params: Promise.resolve({ id }) });

const expectHardened = (res: Response) => {
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("cache-control")).toBe("no-store");
};

beforeEach(() => {
  process.env.PUBLIC_HISTORY = "1"; // @fix U-1 | author: fixer-01 these tests mock the service and exercise formatting, not ownership
  resetEnvForTests();
  service.get.mockClear();
  service.list.mockClear();
});

const exportRoute = await import("./export/route");
const reportRoute = await import("./report/route");
const diffRoute = await import("./diff/route");

describe("export route", () => {
  const route = exportRoute;

  it("declares nodejs + force-dynamic", () => {
    expect(route.runtime).toBe("nodejs");
    expect(route.dynamic).toBe("force-dynamic");
  });

  it.each([
    ["json", "application/json", /^acme-demo-example-\d{4}-\d{2}-\d{2}\.json$/],
    ["nodes.csv", "text/csv", /\.nodes\.csv$/],
    ["edges.csv", "text/csv", /\.edges\.csv$/],
    ["graphml", "application/graphml+xml", /\.graphml$/],
  ])("format=%s", async (format, type, file) => {
    const res = await call(route.GET, "cur", `?format=${format}`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain(type);
    const disposition = res.headers.get("content-disposition") ?? "";
    expect(disposition).toMatch(/^attachment; filename="[a-z0-9.-]+"$/);
    expect(/filename="([^"]+)"/.exec(disposition)?.[1]).toMatch(file);
    expectHardened(res);
    expect((await res.text()).length).toBeGreaterThan(10);
  });

  it("defaults to json and emits the record + snapshot", async () => {
    const body = JSON.parse(await (await call(route.GET, "cur")).text()) as { investigation: { id: string }; schemaVersion: number };
    expect(body.investigation.id).toBe("cur");
    expect(body.schemaVersion).toBe(1);
  });

  it("JSON is compact unless pretty=1; pretty value is validated", async () => {
    expect((await (await call(route.GET, "cur")).text()).trimEnd()).not.toContain("\n");
    expect((await (await call(route.GET, "cur", "?pretty=1")).text()).split("\n").length).toBeGreaterThan(10);
    expect((await call(route.GET, "cur", "?pretty=yes")).status).toBe(400);
  });

  it.each([
    ["", /^investigation-\d{4}-\d{2}-\d{2}\.json$/],
    ["x\r\nSet-Cookie: a=b\"", /^x-set-cookie-a-b-\d{4}-\d{2}-\d{2}\.json$/],
    ["a".repeat(600), /^a{1,48}-\d{4}-\d{2}-\d{2}\.json$/],
    ["‮\u0000", /^investigation-\d{4}-\d{2}-\d{2}\.json$/],
  ])("sanitises hostile seed %j in Content-Disposition", async (seed, pattern) => {
    store.evil = { investigation: makeRecord({ id: "evil", seed }), snapshot: makeSnapshot() };
    const res = await call(route.GET, "evil");
    const disposition = res.headers.get("content-disposition") ?? "";
    expect(disposition).toMatch(/^attachment; filename="[a-z0-9.-]+"$/);
    expect(/filename="([^"]+)"/.exec(disposition)?.[1]).toMatch(pattern);
    delete store.evil;
  });

  it("404s with an ApiError body, 400s on bad id/format", async () => {
    const missing = await call(route.GET, "nope");
    expect(missing.status).toBe(404);
    expect(await missing.json()).toEqual({ error: { code: "not_found", message: "Investigation not found." } });
    expectHardened(missing);
    expect((await call(route.GET, "cur", "?format=exe")).status).toBe(400);
    expect((await call(route.GET, "../etc")).status).toBe(400);
    expect(service.get).not.toHaveBeenCalledWith("../etc");
  });

  it("returns a generic 500 without leaking internals", async () => {
    service.get.mockRejectedValueOnce(new Error("SQLITE: secret path C:\\db"));
    const res = await call(route.GET, "cur");
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain("SQLITE");
  });
});

describe("report route", () => {
  const route = reportRoute;

  it("serves markdown and html attachments", async () => {
    const md = await call(route.GET, "cur", "?format=md");
    expect(md.headers.get("content-type")).toContain("text/markdown");
    expect(md.headers.get("content-disposition")).toMatch(/filename="acme-demo-example-report-\d{4}-\d{2}-\d{2}\.md"/);
    expect(await md.text()).toContain("## Methodology");
    const html = await call(route.GET, "cur", "?format=html");
    expect(html.headers.get("content-type")).toContain("text/html");
    expect(html.headers.get("content-disposition")).toMatch(/^attachment;/);
    expect(await html.text()).toContain("<!doctype html>");
    expectHardened(html);
  });

  it("404 and 400", async () => {
    expect((await call(route.GET, "nope")).status).toBe(404);
    expect((await call(route.GET, "cur", "?format=pdf")).status).toBe(400);
  });
});

describe("diff route", () => {
  const route = diffRoute;

  it("lists earlier runs with the same seed when `against` is omitted", async () => {
    const res = await call(route.GET, "cur");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { items: { id: string }[] };
    expect(body.items.map((r) => r.id)).toEqual(["old"]);
    expectHardened(res);
  });

  it("returns GraphDiff computed older -> newer", async () => {
    const res = await call(route.GET, "cur", "?against=old");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { summary: { addedNodes: number } };
    expect(body.summary.addedNodes).toBe(current.snapshot.nodes.length - older.snapshot.nodes.length);
  });

  it("can return the diff as a markdown download", async () => {
    const res = await call(route.GET, "cur", "?against=old&format=md");
    expect(res.headers.get("content-type")).toContain("text/markdown");
    expect(res.headers.get("content-disposition")).toMatch(/^attachment; filename="[a-z0-9.-]+\.md"$/);
    expect(await res.text()).toContain("# ApODeaD Osint diff");
  });

  it("400 when comparing with itself or with a malformed id, 404 for unknown runs", async () => {
    expect((await call(route.GET, "cur", "?against=cur")).status).toBe(400);
    expect((await call(route.GET, "cur", "?against=a%2Fb")).status).toBe(400);
    expect((await call(route.GET, "cur", "?against=ghost")).status).toBe(404);
    expect((await call(route.GET, "ghost", "?against=old")).status).toBe(404);
  });
});
