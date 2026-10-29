// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { afterEach, describe, expect, it, vi } from "vitest";
import type { CreateInvestigationInput, InvestigationRecord } from "@/server/core/types";
import {
  ApiClientError,
  cancelInvestigation,
  combineSignals,
  createRequestSignal,
  REQUEST_TIMEOUT_MS,
  SNAPSHOT_TIMEOUT_MS,
  createInvestigation,
  expandNode,
  getHealth,
  getInvestigation,
  getProviders,
  listInvestigations,
  retryProvider,
} from "./api-client";

const record: InvestigationRecord = {
  id: "inv_1",
  seed: "acme.com",
  seedType: "domain",
  status: "running",
  config: { maxDepth: 3, maxNodes: 1500, perWaveBudget: 200, demo: false },
  createdAt: "2026-01-02T03:04:05.000Z",
  finishedAt: null,
  nodeCount: 4,
  edgeCount: 3,
  lastSeq: 9,
};

const input: CreateInvestigationInput = {
  seed: "acme.com",
  scope: { basis: "own_asset", statement: "Registrar account owner", confirmed: true },
};

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

function mockFetch(impl: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  const fn = vi.fn(async (url: string | URL | Request, init?: RequestInit) => impl(String(url), init));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("createInvestigation", () => {
  it("POSTs JSON to a relative URL and parses the record", async () => {
    const fetchMock = mockFetch(() => json(record, 201));
    await expect(createInvestigation(input)).resolves.toEqual(record);
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe("/api/investigations");
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual(input);
    expect((init?.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(init?.credentials).toBe("same-origin");
  });

  it("maps a 422 refusal to ApiClientError with the server code and message", async () => {
    mockFetch(() => json({ error: { code: "person_name", message: "Individuals are out of scope." } }, 422));
    const err = await createInvestigation(input).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiClientError);
    expect(err).toMatchObject({ status: 422, code: "person_name", message: "Individuals are out of scope." });
  });

  it("surfaces Retry-After on 429", async () => {
    mockFetch(() => json({ error: { code: "rate_limited", message: "Slow down" } }, 429, { "Retry-After": "12" }));
    const err = await createInvestigation(input).catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 429, code: "rate_limited", retryAfterSec: 12 });
  });

  it("ignores a non-numeric Retry-After", async () => {
    mockFetch(() => json({ error: { code: "rate_limited", message: "Slow down" } }, 429, { "Retry-After": "soon" }));
    const err = await createInvestigation(input).catch((e: unknown) => e);
    expect((err as ApiClientError).retryAfterSec).toBeUndefined();
  });

  it("falls back to an http_<status> code for non-API error bodies", async () => {
    mockFetch(() => new Response("<html>bad gateway</html>", { status: 502 }));
    const err = await createInvestigation(input).catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 502, code: "http_502" });
  });

  it("rejects a 2xx body that violates the schema", async () => {
    mockFetch(() => json({ ...record, status: "exploded" }, 201));
    await expect(createInvestigation(input)).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("rejects a 2xx body that is not JSON", async () => {
    mockFetch(() => new Response("nope", { status: 200 }));
    await expect(createInvestigation(input)).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("wraps transport failures", async () => {
    mockFetch(() => {
      throw new TypeError("failed to fetch");
    });
    await expect(createInvestigation(input)).rejects.toMatchObject({ status: 0, code: "network_error" });
  });

  it("propagates aborts untouched", async () => {
    mockFetch(() => {
      throw new DOMException("aborted", "AbortError");
    });
    await expect(createInvestigation(input)).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("read endpoints", () => {
  it("listInvestigations unwraps items", async () => {
    mockFetch(() => json({ items: [record] }));
    await expect(listInvestigations()).resolves.toEqual([record]);
  });

  it("getInvestigation encodes the id and validates the snapshot", async () => {
    const fetchMock = mockFetch(() => json({ investigation: record, snapshot: { nodes: [], edges: [], evidence: [] } }));
    const detail = await getInvestigation("a/b c");
    expect(detail.investigation.id).toBe("inv_1");
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/investigations/a%2Fb%20c");
  });

  it("getInvestigation rejects a malformed snapshot", async () => {
    mockFetch(() => json({ investigation: record, snapshot: { nodes: [{ id: 1 }], edges: [], evidence: [] } }));
    await expect(getInvestigation("inv_1")).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("getProviders parses attribution and refuses non-https links", async () => {
    const provider = {
      id: "crtsh",
      label: "crt.sh",
      attribution: { name: "crt.sh", url: "https://crt.sh" },
      status: "available",
      keyConfigured: false,
      rateLimit: { requests: 5, perMs: 1000 },
      ttlMs: 60000,
    };
    mockFetch(() => json({ items: [provider] }));
    await expect(getProviders()).resolves.toHaveLength(1);

    for (const url of ["javascript:alert(1)", "http://crt.sh"]) {
      mockFetch(() => json({ items: [{ ...provider, attribution: { name: "x", url } }] }));
      await expect(getProviders()).rejects.toMatchObject({ code: "invalid_response" });
    }
  });

  it("getHealth parses demo mode", async () => {
    mockFetch(() => json({ ok: true, demo: true, version: "0.1.0" }));
    await expect(getHealth()).resolves.toEqual({ ok: true, demo: true, version: "0.1.0" });
  });
});

describe("action endpoints", () => {
  it("expandNode POSTs the node id as application/json (the CSRF guard rejects other body types with 415)", async () => {
    // @fix U-12 | author: fixer-01 the server answers with the outcome (started / providers / reason)
    const fetchMock = mockFetch(() => json({ accepted: true, started: true, providers: ["crtsh"] }, 202));
    await expect(expandNode("inv_1", "node9")).resolves.toEqual({ started: true, providers: ["crtsh"] });
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe("/api/investigations/inv_1/expand");
    expect(init?.method).toBe("POST");
    expect((init?.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(JSON.parse(String(init?.body))).toEqual({ nodeId: "node9" });
  });

  it("sends Content-Type on every request that has a body and none on body-less ones", async () => {
    const fetchMock = mockFetch((url) => (url.endsWith("/api/investigations") ? json(record, 201) : url.endsWith("/expand") ? json({ accepted: true, started: false, reason: "nothing to do" }, 202) : new Response(null, { status: 202 })));
    await createInvestigation(input);
    await expandNode("inv_1", "n");
    await retryProvider("inv_1", "crtsh");
    await cancelInvestigation("inv_1");
    const withHeader = fetchMock.mock.calls.map(([, init]) => ({
      body: init?.body !== undefined,
      type: (init?.headers as Record<string, string>)["Content-Type"],
    }));
    expect(withHeader).toEqual([
      { body: true, type: "application/json" },
      { body: true, type: "application/json" },
      { body: false, type: undefined },
      { body: false, type: undefined },
    ]);
  });

  it("only ever requests same-origin relative /api paths", async () => {
    const fetchMock = mockFetch(() => json({ items: [] }));
    await listInvestigations();
    await getProviders();
    for (const [url] of fetchMock.mock.calls) expect(String(url)).toMatch(/^\/api\//);
  });

  it("retryProvider and cancelInvestigation hit the documented routes", async () => {
    const fetchMock = mockFetch(() => new Response(null, { status: 202 }));
    await retryProvider("inv_1", "crtsh");
    await cancelInvestigation("inv_1");
    expect(fetchMock.mock.calls.map((c) => c[0])).toEqual([
      "/api/investigations/inv_1/providers/crtsh/retry",
      "/api/investigations/inv_1/cancel",
    ]);
  });

  it("action endpoints surface API errors", async () => {
    mockFetch(() => json({ error: { code: "not_found", message: "Unknown investigation" } }, 404));
    await expect(expandNode("nope", "n")).rejects.toMatchObject({ status: 404, code: "not_found" });
  });
});

describe("timeouts", () => {
  it("passes an abortable signal to fetch", async () => {
    const fetchMock = mockFetch(() => json({ items: [] }));
    await listInvestigations();
    expect(fetchMock.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal);
  });

  it("combineSignals aborts on timeout and on the caller's signal", async () => {
    const timed = combineSignals(undefined, 10);
    expect(timed.aborted).toBe(false);
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(timed.aborted).toBe(true);
    expect((timed.reason as DOMException).name).toBe("TimeoutError");

    const controller = new AbortController();
    const combined = combineSignals(controller.signal, 60_000);
    controller.abort();
    expect(combined.aborted).toBe(true);
    expect((combined.reason as DOMException).name).toBe("AbortError");
  });

  it("maps a timed-out request to a typed ApiClientError", async () => {
    mockFetch(() => {
      throw new DOMException("timed out", "TimeoutError");
    });
    await expect(listInvestigations()).rejects.toMatchObject({ status: 0, code: "timeout" });
  });
});

describe("timeout budgets and the AbortSignal fallback", () => {
  it("gives the whole-graph snapshot a longer budget than ordinary calls", () => {
    expect(SNAPSHOT_TIMEOUT_MS).toBeGreaterThanOrEqual(60_000);
    expect(SNAPSHOT_TIMEOUT_MS).toBeGreaterThan(REQUEST_TIMEOUT_MS);
  });

  it("getInvestigation requests the snapshot with the long budget", async () => {
    const spy = vi.spyOn(AbortSignal, "timeout");
    mockFetch(() => json({ investigation: record, snapshot: { nodes: [], edges: [], evidence: [] } }));
    await getInvestigation("inv_1");
    expect(spy).toHaveBeenCalledWith(SNAPSHOT_TIMEOUT_MS);
    spy.mockRestore();
  });

  it("fallback combiner times out with a TimeoutError", async () => {
    const signal = combineSignals(undefined, 10, false);
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(signal.aborted).toBe(true);
    expect((signal.reason as DOMException).name).toBe("TimeoutError");
  });

  it("fallback combiner forwards the caller's abort, including an already-aborted signal", () => {
    const controller = new AbortController();
    const combined = combineSignals(controller.signal, 60_000, false);
    expect(combined.aborted).toBe(false);
    controller.abort();
    expect(combined.aborted).toBe(true);
    expect((combined.reason as DOMException).name).toBe("AbortError");

    const already = new AbortController();
    already.abort();
    expect(combineSignals(already.signal, 60_000, false).aborted).toBe(true);
  });
});

describe("fallback timer hygiene (no AbortSignal.timeout)", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("createRequestSignal.dispose clears the pending timer and the listeners on the caller signal", () => {
    vi.useFakeTimers();
    const controller = new AbortController();
    const removed = vi.spyOn(controller.signal, "removeEventListener");
    const request = createRequestSignal(controller.signal, 15_000, false);
    expect(vi.getTimerCount()).toBe(1);
    request.dispose();
    expect(vi.getTimerCount()).toBe(0);
    expect(removed).toHaveBeenCalled();
    controller.abort();
    expect(request.signal.aborted).toBe(false); // detached after disposal
  });

  it("a finished request leaves no timer behind when the platform has no AbortSignal.timeout", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("AbortSignal", Object.assign(function () {}, { timeout: undefined, any: undefined }));
    mockFetch(() => json({ items: [] }));
    // AbortController is untouched; only the static helpers are missing, like on an old browser.
    await listInvestigations();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a failed request (HTTP error or network error) also releases the timer", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("AbortSignal", Object.assign(function () {}, { timeout: undefined, any: undefined }));
    mockFetch(() => json({ error: { code: "not_found", message: "nope" } }, 404));
    await expect(listInvestigations()).rejects.toMatchObject({ status: 404 });
    expect(vi.getTimerCount()).toBe(0);
    mockFetch(() => {
      throw new TypeError("offline");
    });
    await expect(listInvestigations()).rejects.toMatchObject({ code: "network_error" });
    expect(vi.getTimerCount()).toBe(0);
  });
});
