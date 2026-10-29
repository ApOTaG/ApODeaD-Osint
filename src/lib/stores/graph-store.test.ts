// @part W08 Graph view | author: writer-08 | integrated: I2
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { InvestigationEventSchema } from "@/server/core/types";
import type {
  GraphEdge,
  GraphNode,
  GraphSnapshot,
  InvestigationEvent,
  InvestigationRecord,
} from "@/server/core/types";
import type { EventSourceLike } from "@/lib/sse/client";
import {
  applyEventBatch,
  ensureNodeEvidence,
  flushPendingEvents,
  flushReplayDerived,
  getEdgeSeq,
  getNodeSeq,
  getSnapshotSeq,
  indexEvidence,
  needsNodeEvidence,
  nodeCountOf,
  rebuildProviders,
  resetGraphStore,
  setSseOverridesForTests,
  useGraphStore,
} from "./graph-store";

const TS = "2026-01-01T00:00:00.000Z";
const base = (seq: number) => ({ investigationId: "inv1", seq, ts: TS });

const node = (id: string, over: Partial<GraphNode> = {}): GraphNode => ({
  id,
  key: `domain:${id}`,
  type: "domain",
  value: id,
  label: id,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.9,
  attrs: {},
  tags: [],
  depth: 0,
  evidenceCount: 0,
  ...over,
});
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id,
  key: `resolves_to|${source}|${target}`,
  type: "resolves_to",
  source,
  target,
  firstSeen: TS,
  lastSeen: TS,
  sources: ["doh"],
  confidence: 0.8,
  attrs: {},
});
const nodeAdded = (seq: number, n: GraphNode, parentId: string | null = null): InvestigationEvent => ({
  ...base(seq),
  type: "node.added",
  node: n,
  parentId,
});
const edgeAdded = (seq: number, e: GraphEdge): InvestigationEvent => ({
  ...base(seq),
  type: "edge.added",
  edge: e,
});

const record = (over: Partial<InvestigationRecord> = {}): InvestigationRecord => ({
  id: "inv1",
  seed: "acme.example",
  seedType: "domain",
  status: "running",
  config: { maxDepth: 3, maxNodes: 1500, perWaveBudget: 200, demo: false },
  createdAt: TS,
  finishedAt: null,
  nodeCount: 0,
  edgeCount: 0,
  lastSeq: 0,
  ...over,
});

beforeEach(() => resetGraphStore());
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  resetGraphStore();
});

describe("event application", () => {
  it("adds and updates nodes and edges, tracking creation seq", () => {
    const s = useGraphStore.getState();
    s.applyEvent(nodeAdded(1, node("a")));
    s.applyEvent(nodeAdded(2, node("b")));
    s.applyEvent(edgeAdded(3, edge("e1", "a", "b")));
    s.applyEvent({ ...base(4), type: "node.updated", node: node("a", { confidence: 0.5 }) });
    s.applyEvent({ ...base(5), type: "edge.updated", edge: { ...edge("e1", "a", "b"), confidence: 0.4 } });
    const st = useGraphStore.getState();
    expect(Object.keys(st.nodes)).toEqual(["a", "b"]);
    expect(st.nodes.a?.confidence).toBe(0.5);
    expect(st.edges.e1?.confidence).toBe(0.4);
    expect(getNodeSeq("a")).toBe(1);
    expect(getNodeSeq("b")).toBe(2);
    expect(getEdgeSeq("e1")).toBe(3);
    expect(st.events).toHaveLength(5);
  });

  it("batches into one store update and ignores already-seen seq values", () => {
    const listener = vi.fn();
    const unsub = useGraphStore.subscribe(listener);
    applyEventBatch([
      nodeAdded(1, node("a")),
      nodeAdded(2, node("b")),
      nodeAdded(2, node("c")),
      nodeAdded(1, node("d")),
    ]);
    unsub();
    expect(listener).toHaveBeenCalledTimes(1);
    expect(Object.keys(useGraphStore.getState().nodes)).toEqual(["a", "b"]);
  });

  it("keeps the snapshot creation seq at 0 until a creating event arrives", () => {
    useGraphStore.setState({ nodes: { a: node("a") } });
    expect(getNodeSeq("a")).toBe(0);
    useGraphStore.getState().applyEvent(nodeAdded(9, node("a")));
    expect(getNodeSeq("a")).toBe(9);
  });

  it("updates the investigation record from lifecycle events", () => {
    useGraphStore.setState({ investigation: record() });
    const s = useGraphStore.getState();
    s.applyEvent(nodeAdded(1, node("a")));
    s.applyEvent({ ...base(2), type: "investigation.finished", status: "finished", nodes: 1, edges: 0 });
    const inv = useGraphStore.getState().investigation;
    expect(inv?.status).toBe("finished");
    expect(inv?.finishedAt).toBe(TS);
    expect(inv?.nodeCount).toBe(1);
    expect(inv?.lastSeq).toBe(2);
  });

  // @fix U-11 | author: fixer-01
  it("keeps the per-tool list of a provider from provider.progress and survives progress events without one", () => {
    const s = useGraphStore.getState();
    const tools = [
      { id: "subfinder", label: "subfinder", state: "done" as const, found: 3, durationMs: 1200, duplicateRatio: 0.5 },
      { id: "amass", state: "skipped" as const, reason: "Amass was not found" },
    ];
    s.applyEvent({ ...base(1), type: "provider.progress", provider: "localbin", done: 0, total: 1, found: 0, tools });
    expect(useGraphStore.getState().providers.localbin?.tools).toEqual(tools);
    s.applyEvent({ ...base(2), type: "provider.progress", provider: "localbin", done: 1, total: 1, found: 3 });
    expect(useGraphStore.getState().providers.localbin?.tools).toEqual(tools);
    // old persisted events (no tools field) still validate
    expect(InvestigationEventSchema.safeParse({ ...base(3), type: "provider.progress", provider: "doh", done: 1, total: 1, found: 0 }).success).toBe(true);
    expect(InvestigationEventSchema.safeParse({ ...base(4), type: "provider.progress", provider: "x", done: 0, total: 1, found: 0, tools }).success).toBe(true);
    expect(InvestigationEventSchema.safeParse({ ...base(5), type: "provider.progress", provider: "x", done: 0, total: 1, found: 0, tools: [{ id: "a", state: "bogus" }] }).success).toBe(false);
    expect(
      InvestigationEventSchema.safeParse({ ...base(6), type: "provider.progress", provider: "x", done: 0, total: 1, found: 0, tools: Array.from({ length: 13 }, (_, i) => ({ id: `t${i}`, state: "done" })) }).success,
    ).toBe(false);
  });

  it("tracks provider state and wave", () => {
    const s = useGraphStore.getState();
    const entity = { type: "domain" as const, value: "acme.example" };
    s.applyEvent({ ...base(1), type: "wave.started", wave: 2, frontier: 4 });
    s.applyEvent({ ...base(2), type: "provider.started", provider: "doh", wave: 2, entity });
    s.applyEvent({ ...base(3), type: "provider.progress", provider: "doh", done: 1, total: 4, found: 3 });
    expect(useGraphStore.getState().providers.doh).toMatchObject({
      status: "running",
      done: 1,
      total: 4,
      found: 3,
    });
    s.applyEvent({ ...base(4), type: "provider.progress", provider: "doh", done: 4, total: 4, found: 9 });
    s.applyEvent({
      ...base(5),
      type: "provider.finished",
      provider: "doh",
      entity,
      found: 2,
      fromCache: false,
    });
    expect(useGraphStore.getState().providers.doh).toMatchObject({ status: "done", found: 9 });
    s.applyEvent({
      ...base(6),
      type: "provider.failed",
      provider: "rdap",
      error: "429",
      retryable: true,
      status: "rate_limited",
    });
    expect(useGraphStore.getState().providers.rdap).toMatchObject({
      status: "rate_limited",
      lastError: "429",
      retryable: true,
    });
    expect(useGraphStore.getState().wave).toBe(2);
  });

  it("settles a provider when the final progress count arrives after the last finished event (engine order)", () => {
    const entity = { type: "domain" as const, value: "acme.example" };
    const s = useGraphStore.getState();
    s.applyEvent({ ...base(1), type: "provider.progress", provider: "crtsh", done: 0, total: 1, found: 0 });
    s.applyEvent({ ...base(2), type: "provider.started", provider: "crtsh", wave: 1, entity });
    s.applyEvent({ ...base(3), type: "provider.finished", provider: "crtsh", entity, found: 4, fromCache: false });
    expect(useGraphStore.getState().providers.crtsh?.status).toBe("running");
    s.applyEvent({ ...base(4), type: "provider.progress", provider: "crtsh", done: 1, total: 1, found: 4 });
    expect(useGraphStore.getState().providers.crtsh).toMatchObject({ status: "done", done: 1, total: 1 });
    // The next wave raises the total again: the card goes back to running until that work completes.
    s.applyEvent({ ...base(5), type: "provider.progress", provider: "crtsh", done: 1, total: 2, found: 4 });
    expect(useGraphStore.getState().providers.crtsh?.status).toBe("running");
    // A failed provider is not resurrected by a progress event.
    s.applyEvent({ ...base(6), type: "provider.failed", provider: "rdap", error: "x", retryable: true, status: "failed" });
    s.applyEvent({ ...base(7), type: "provider.progress", provider: "rdap", done: 1, total: 1, found: 0 });
    expect(useGraphStore.getState().providers.rdap?.status).toBe("failed");
  });

  it("counts found from finished events when no progress is reported", () => {
    const entity = { type: "domain" as const, value: "acme.example" };
    const s = useGraphStore.getState();
    s.applyEvent({
      ...base(1),
      type: "provider.finished",
      provider: "crtsh",
      entity,
      found: 5,
      fromCache: true,
    });
    s.applyEvent({
      ...base(2),
      type: "provider.finished",
      provider: "crtsh",
      entity,
      found: 2,
      fromCache: false,
    });
    expect(useGraphStore.getState().providers.crtsh?.found).toBe(7);
  });
});

describe("replay", () => {
  const events: InvestigationEvent[] = [
    { ...base(1), type: "wave.started", wave: 1, frontier: 1 },
    {
      ...base(2),
      type: "provider.started",
      provider: "doh",
      wave: 1,
      entity: { type: "domain", value: "a" },
    },
    nodeAdded(3, node("a")),
    { ...base(4), type: "wave.started", wave: 2, frontier: 3 },
    { ...base(5), type: "provider.failed", provider: "doh", error: "x", retryable: false, status: "failed" },
    nodeAdded(6, node("b")),
  ];

  it("keeps the full data while the cursor only rewinds derived views", () => {
    applyEventBatch(events);
    useGraphStore.getState().setReplayCursor(3);
    flushReplayDerived();
    let st = useGraphStore.getState();
    expect(st.replayCursor).toBe(3);
    expect(st.wave).toBe(1);
    expect(st.providers.doh?.status).toBe("running");
    expect(Object.keys(st.nodes)).toEqual(["a", "b"]);
    expect(getNodeSeq("b")).toBe(6);

    useGraphStore.getState().setReplayCursor(null);
    flushReplayDerived();
    st = useGraphStore.getState();
    expect(st.replayCursor).toBeNull();
    expect(st.wave).toBe(2);
    expect(st.providers.doh?.status).toBe("failed");
  });

  it("does not move providers when live events arrive during a replay", () => {
    applyEventBatch(events.slice(0, 3));
    useGraphStore.getState().setReplayCursor(2);
    flushReplayDerived();
    applyEventBatch(events.slice(3));
    expect(useGraphStore.getState().providers.doh?.status).toBe("running");
    expect(useGraphStore.getState().events).toHaveLength(6);
  });

  it("clamps negative cursors and rebuildProviders honours the cursor", () => {
    useGraphStore.getState().setReplayCursor(-4);
    expect(useGraphStore.getState().replayCursor).toBe(0);
    expect(rebuildProviders(events, 4).wave).toBe(2);
    expect(rebuildProviders(events, 3).wave).toBe(1);
    expect(rebuildProviders(events, null).providers.doh?.status).toBe("failed");
  });
});

describe("interaction state", () => {
  it("toggles pin/hide, clears selection when hiding the selected node", () => {
    const s = useGraphStore.getState();
    s.togglePin("a");
    s.togglePin("b");
    s.togglePin("a");
    expect(useGraphStore.getState().pinnedIds).toEqual(["b"]);
    s.select("c");
    s.toggleHide("c");
    expect(useGraphStore.getState().hiddenIds).toEqual(["c"]);
    expect(useGraphStore.getState().selectedId).toBeNull();
    s.toggleHide("c");
    expect(useGraphStore.getState().hiddenIds).toEqual([]);
  });

  it("merges filter patches", () => {
    const s = useGraphStore.getState();
    s.setFilters({ types: ["ip"] });
    s.setFilters({ minConfidence: 0.5 });
    expect(useGraphStore.getState().filters).toEqual({
      types: ["ip"],
      sources: null,
      minConfidence: 0.5,
      hideShared: false,
    });
  });

  it("normalises empty paths and bumps focus/fit nonces", () => {
    const s = useGraphStore.getState();
    s.setPathHighlight([]);
    expect(useGraphStore.getState().pathHighlight).toBeNull();
    s.setPathHighlight(["a", "b"]);
    expect(useGraphStore.getState().pathHighlight).toEqual(["a", "b"]);
    s.requestFocus("a");
    s.requestFocus("a");
    s.requestFit();
    const st = useGraphStore.getState();
    expect(st.focusRequest).toEqual({ id: "a", nonce: 2 });
    expect(st.fitNonce).toBe(1);
    expect(st.followCamera).toBe(false);
  });
});

describe("indexEvidence", () => {
  it("maps evidence about node and edge keys to ids", () => {
    const snapshot: GraphSnapshot = {
      nodes: [node("a")],
      edges: [edge("e1", "a", "a")],
      evidence: [
        {
          id: "ev1",
          about: ["domain:a", "resolves_to|a|a", "domain:unknown"],
          source: "doh",
          observedAt: TS,
          snippet: "x",
        },
      ],
    };
    const idx = indexEvidence(snapshot);
    expect(idx.a?.map((e) => e.id)).toEqual(["ev1"]);
    expect(idx.e1?.map((e) => e.id)).toEqual(["ev1"]);
    expect(Object.keys(idx)).toHaveLength(2);
  });
});

class FakeSource implements EventSourceLike {
  static last: FakeSource | null = null;
  static all: FakeSource[] = [];
  readyState = 0;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  constructor(readonly url: string) {
    FakeSource.last = this;
    FakeSource.all.push(this);
  }
  close() {
    this.readyState = 2;
  }
  serverClose() {
    this.onerror?.(new Event("error"));
  }
  emit(e: InvestigationEvent) {
    this.onmessage?.({ data: JSON.stringify(e) } as MessageEvent<string>);
  }
}

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("load()", () => {
  const snapshot: GraphSnapshot = {
    nodes: [node("a"), node("b")],
    edges: [edge("e1", "a", "b")],
    evidence: [{ id: "ev1", about: ["domain:a"], source: "doh", observedAt: TS, snippet: "s" }],
  };

  it("loads the snapshot, then streams validated events coalesced per flush", async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ investigation: record(), snapshot }));
    vi.stubGlobal("fetch", fetchMock);
    setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });

    await useGraphStore.getState().load("inv1");
    const st = useGraphStore.getState();
    expect(fetchMock).toHaveBeenCalledWith("/api/investigations/inv1", expect.anything());
    expect(Object.keys(st.nodes)).toEqual(["a", "b"]);
    expect(st.evidence.a).toHaveLength(1);
    expect(FakeSource.last?.url).toBe("/api/investigations/inv1/events?after=0");
    expect(st.connection).toBe("connecting");

    FakeSource.last?.onopen?.(new Event("open"));
    expect(useGraphStore.getState().connection).toBe("live");

    FakeSource.last?.emit(nodeAdded(1, node("c"), "a"));
    FakeSource.last?.emit(nodeAdded(2, node("d"), "a"));
    expect(useGraphStore.getState().nodes.c).toBeUndefined(); // queued until the flush
    flushPendingEvents();
    expect(Object.keys(useGraphStore.getState().nodes)).toEqual(["a", "b", "c", "d"]);

    FakeSource.last?.emit({
      ...base(3),
      type: "investigation.finished",
      status: "finished",
      nodes: 4,
      edges: 1,
    });
    expect(useGraphStore.getState().connection).toBe("live"); // finished alone does not end the stream
    FakeSource.last?.serverClose();
    expect(useGraphStore.getState().connection).toBe("closed");
    expect(useGraphStore.getState().investigation?.status).toBe("finished");
  });

  it("sets connection=error and rejects with the API message on failure", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ error: { code: "not_found", message: "Investigation not found" } }, 404),
      ),
    );
    await expect(useGraphStore.getState().load("nope")).rejects.toThrow("Investigation not found");
    expect(useGraphStore.getState().connection).toBe("error");
  });

  it("rejects payloads that fail schema validation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ investigation: { id: 1 }, snapshot: {} })),
    );
    await expect(useGraphStore.getState().load("inv1")).rejects.toThrow();
    expect(useGraphStore.getState().connection).toBe("error");
  });

  it("ignores a stale load that resolves after a newer one started", async () => {
    let release: (r: Response) => void = () => undefined;
    const slow = new Promise<Response>((r) => {
      release = r;
    });
    const fetchMock = vi
      .fn()
      .mockReturnValueOnce(slow)
      .mockResolvedValueOnce(
        jsonResponse({
          investigation: record({ id: "inv2" }),
          snapshot: { nodes: [node("z")], edges: [], evidence: [] },
        }),
      );
    vi.stubGlobal("fetch", fetchMock);
    setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });
    const first = useGraphStore.getState().load("inv1");
    await useGraphStore.getState().load("inv2");
    release(jsonResponse({ investigation: record(), snapshot }));
    await first;
    expect(Object.keys(useGraphStore.getState().nodes)).toEqual(["z"]);
    expect(useGraphStore.getState().investigation?.id).toBe("inv2");
  });
});

describe("actions", () => {
  it("expandNode and retryProvider POST to the investigation endpoints", async () => {
    const fetchMock = vi.fn(async (url: string) =>
      url.endsWith("/retry") || url.endsWith("/expand")
        ? jsonResponse({}, 202)
        : jsonResponse({ investigation: record(), snapshot: { nodes: [], edges: [], evidence: [] } }),
    );
    vi.stubGlobal("fetch", fetchMock);
    setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });
    await useGraphStore.getState().load("inv1");
    useGraphStore.setState({
      providers: { doh: { id: "doh", status: "failed", done: 0, total: 0, found: 0, lastError: "x" } },
    });

    await useGraphStore.getState().expandNode("n1");
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/investigations/inv1/expand",
      expect.objectContaining({ method: "POST", body: JSON.stringify({ nodeId: "n1" }) }),
    );
    await useGraphStore.getState().retryProvider("doh");
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/investigations/inv1/providers/doh/retry",
      expect.objectContaining({ method: "POST" }),
    );
    expect(useGraphStore.getState().providers.doh?.status).toBe("queued");
  });

  // @fix U-12 | author: fixer-01
  describe("expansion result", () => {
    const loadQuietly = async (expandBody: unknown) => {
      vi.stubGlobal(
        "fetch",
        vi.fn(async (url: string) =>
          url.endsWith("/expand")
            ? jsonResponse(expandBody, 202)
            : jsonResponse({ investigation: record(), snapshot: { nodes: [node("c")], edges: [], evidence: [] } }),
        ),
      );
      FakeSource.all = [];
      setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });
      await useGraphStore.getState().load("inv1");
      FakeSource.last?.onopen?.(new Event("open"));
    };
    const finish = (seq: number) => {
      FakeSource.last?.emit({ ...base(seq), type: "investigation.finished", status: "finished", nodes: 0, edges: 0 });
      flushPendingEvents(); // live events are applied on the next frame
    };

    it("a run that did not start leaves the stream alone and shows the reason", async () => {
      await loadQuietly({ accepted: true, started: false, providers: [], reason: "No data source supports certificate nodes, so there is nothing to expand for c." });
      const opened = FakeSource.all.length;
      const result = await useGraphStore.getState().expandNode("c");
      expect(result.started).toBe(false);
      expect(FakeSource.all).toHaveLength(opened); // no reconnect churn
      expect(useGraphStore.getState().expansion).toMatchObject({ nodeId: "c", status: "nothing", message: expect.stringContaining("No data source supports certificate") });
    });

    it("reports +nodes/+links and the providers when the run finishes, on the reopened stream", async () => {
      await loadQuietly({ accepted: true, started: true, providers: ["doh", "otx"] });
      await useGraphStore.getState().expandNode("c");
      expect(useGraphStore.getState().expansion).toMatchObject({ status: "running", providers: ["doh", "otx"], message: expect.stringContaining("Expanding") });
      const es = FakeSource.last;
      es?.onopen?.(new Event("open"));
      es?.emit(nodeAdded(2, node("d")));
      es?.emit(nodeAdded(3, node("e")));
      es?.emit({ ...base(4), type: "edge.added", edge: edge("e1", "c", "d") });
      finish(5);
      expect(useGraphStore.getState().expansion).toMatchObject({
        status: "done",
        addedNodes: 2,
        addedEdges: 1,
        message: "Expanded c: +2 nodes, +1 link from doh, otx.",
      });
      es?.serverClose();
      expect(useGraphStore.getState().connection).toBe("closed");
    });

    it("says so when nothing was added, and names the provider that failed when one did", async () => {
      await loadQuietly({ accepted: true, started: true, providers: ["doh"] });
      await useGraphStore.getState().expandNode("c");
      finish(2);
      expect(useGraphStore.getState().expansion).toMatchObject({ status: "nothing", message: expect.stringContaining("no new nodes or links") });

      FakeSource.all = [];
      await loadQuietly({ accepted: true, started: true, providers: ["doh"] });
      await useGraphStore.getState().expandNode("c");
      FakeSource.last?.emit({ ...base(2), type: "provider.failed", provider: "doh", error: "DNS over HTTPS timed out", retryable: true, status: "failed" });
      finish(3);
      expect(useGraphStore.getState().expansion).toMatchObject({ status: "failed", message: "Nothing was added to c. Provider failed: doh: DNS over HTTPS timed out." });
    });
  });

  it("surfaces API errors from expandNode", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/expand")
          ? jsonResponse({ error: { code: "bad", message: "Cannot expand shared infrastructure" } }, 422)
          : jsonResponse({ investigation: record(), snapshot: { nodes: [], edges: [], evidence: [] } }),
      ),
    );
    setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });
    await useGraphStore.getState().load("inv1");
    await expect(useGraphStore.getState().expandNode("n1")).rejects.toThrow(
      "Cannot expand shared infrastructure",
    );
  });

  it("reopens the stream from the last seq after expand/retry", async () => {
    const fetchMock = vi.fn(async (url: string) =>
      url.endsWith("/retry") || url.endsWith("/expand")
        ? jsonResponse({}, 202)
        : jsonResponse({ investigation: record(), snapshot: { nodes: [], edges: [], evidence: [] } }),
    );
    vi.stubGlobal("fetch", fetchMock);
    FakeSource.all = [];
    setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });
    await useGraphStore.getState().load("inv1");
    FakeSource.last?.onopen?.(new Event("open"));
    FakeSource.last?.emit(nodeAdded(4, node("c")));
    FakeSource.last?.emit({
      ...base(5),
      type: "investigation.finished",
      status: "finished",
      nodes: 1,
      edges: 0,
    });
    FakeSource.last?.serverClose();
    expect(useGraphStore.getState().connection).toBe("closed");
    expect(FakeSource.all).toHaveLength(1);

    await useGraphStore.getState().expandNode("c");
    expect(FakeSource.all).toHaveLength(2);
    expect(FakeSource.last?.url).toBe("/api/investigations/inv1/events?after=5");
    expect(useGraphStore.getState().connection).toBe("connecting");

    // a still-open stream is also replaced, because the server may be about to close it
    FakeSource.last?.onopen?.(new Event("open"));
    FakeSource.last?.emit({ ...base(6), type: "wave.started", wave: 2, frontier: 1 });
    await useGraphStore.getState().retryProvider("doh");
    expect(FakeSource.all).toHaveLength(3);
    expect(FakeSource.last?.url).toBe("/api/investigations/inv1/events?after=6");
  });
});

describe("snapshot history handling", () => {
  const snap: GraphSnapshot = {
    nodes: [node("a", { confidence: 0.95, label: "new-a", tags: ["cdn"] }), node("b")],
    edges: [edge("e1", "a", "b")],
    evidence: [],
  };

  const timers: (() => void)[] = [];

  async function loadWithSeq(lastSeq: number) {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ investigation: record({ lastSeq, status: "finished" }), snapshot: snap }),
      ),
    );
    FakeSource.all = [];
    timers.length = 0;
    setSseOverridesForTests({
      createEventSource: (url) => new FakeSource(url),
      setTimer: (fn) => timers.push(fn),
      stallMs: 0,
    });
    await useGraphStore.getState().load("inv1");
    return FakeSource.last as FakeSource;
  }

  it("exposes the snapshot lastSeq", async () => {
    await loadWithSeq(7);
    expect(getSnapshotSeq()).toBe(7);
  });

  it("logs replayed history but never overwrites the newer snapshot data or the finished status", async () => {
    const es = await loadWithSeq(10);
    const before = useGraphStore.getState();
    es.emit(nodeAdded(1, node("a", { confidence: 0.1, label: "old-a", tags: [] })));
    es.emit({ ...base(2), type: "node.updated", node: node("b", { confidence: 0.2 }) });
    es.emit(edgeAdded(3, { ...edge("e1", "a", "b"), confidence: 0.1 }));
    es.emit({
      ...base(4),
      type: "investigation.started",
      seed: "x",
      seedType: "domain",
      config: record().config,
    });
    es.emit({ ...base(5), type: "investigation.finished", status: "failed", nodes: 1, edges: 0 });
    flushPendingEvents();
    const st = useGraphStore.getState();
    expect(st.events).toHaveLength(5); // still logged for the timeline and replay
    expect(st.nodes).toBe(before.nodes); // untouched: no copy, no new identity
    expect(st.edges).toBe(before.edges);
    expect(st.nodes.a?.label).toBe("new-a");
    expect(st.nodes.a?.confidence).toBe(0.95);
    expect(st.investigation?.status).toBe("finished");
    expect(st.investigation?.lastSeq).toBe(10);
    expect(getNodeSeq("a")).toBe(1); // creation seq still recorded for replay
    expect(getEdgeSeq("e1")).toBe(3);
  });

  it("still adds history items the snapshot lacks, and applies events above lastSeq", async () => {
    const es = await loadWithSeq(10);
    es.emit(nodeAdded(2, node("lagging")));
    es.emit(nodeAdded(11, node("fresh")));
    es.emit({ ...base(12), type: "node.updated", node: node("a", { confidence: 0.5 }) });
    flushPendingEvents();
    const st = useGraphStore.getState();
    expect(Object.keys(st.nodes).sort()).toEqual(["a", "b", "fresh", "lagging"]);
    expect(st.nodes.a?.confidence).toBe(0.5);
    expect(st.investigation?.lastSeq).toBe(12);
    expect(st.investigation?.nodeCount).toBe(4);
  });

  it("does not stop at an earlier run's finished event: the client reconnects from there until lastSeq", async () => {
    const es = await loadWithSeq(10);
    es.onopen?.(new Event("open"));
    es.emit({ ...base(3), type: "investigation.finished", status: "finished", nodes: 2, edges: 1 });
    es.serverClose(); // server settled at the first finished event
    expect(useGraphStore.getState().connection).toBe("connecting");
    expect(timers).toHaveLength(1);
    timers[0]?.();
    expect(FakeSource.all).toHaveLength(2);
    expect(FakeSource.last?.url).toBe("/api/investigations/inv1/events?after=3");
    FakeSource.last?.onopen?.(new Event("open"));
    FakeSource.last?.emit({
      ...base(10),
      type: "investigation.finished",
      status: "finished",
      nodes: 2,
      edges: 1,
    });
    FakeSource.last?.serverClose();
    expect(FakeSource.all).toHaveLength(2); // reached lastSeq: clean close, no further reconnect
    expect(useGraphStore.getState().connection).toBe("closed");
    expect(getSnapshotSeq()).toBe(10);
  });
});

describe("flush cost", () => {
  it("keeps the node record identity when a batch only touches known history", () => {
    useGraphStore.setState({ nodes: { a: node("a") }, investigation: record({ lastSeq: 5 }) });
    const before = useGraphStore.getState().nodes;
    applyEventBatch([{ ...base(1), type: "wave.started", wave: 1, frontier: 1 }]);
    expect(useGraphStore.getState().nodes).toBe(before);
  });

  it("maintains node and edge counts without recounting", () => {
    useGraphStore.setState({ investigation: record() });
    applyEventBatch([nodeAdded(1, node("a")), nodeAdded(2, node("b")), edgeAdded(3, edge("e1", "a", "b"))]);
    applyEventBatch([nodeAdded(4, node("a")), nodeAdded(5, node("c"))]);
    const inv = useGraphStore.getState().investigation;
    expect(inv?.nodeCount).toBe(3);
    expect(inv?.edgeCount).toBe(1);
  });

  it("defers the replay-derived provider table to one recompute per frame", () => {
    const entity = { type: "domain" as const, value: "a" };
    applyEventBatch([
      { ...base(1), type: "provider.started", provider: "doh", wave: 1, entity },
      {
        ...base(2),
        type: "provider.failed",
        provider: "doh",
        error: "x",
        retryable: false,
        status: "failed",
      },
    ]);
    const listener = vi.fn();
    const unsub = useGraphStore.subscribe(listener);
    for (let seq = 0; seq < 20; seq++) useGraphStore.getState().setReplayCursor(seq % 3);
    expect(listener).toHaveBeenCalledTimes(20); // cursor updates are cheap and immediate
    flushReplayDerived();
    flushReplayDerived();
    unsub();
    expect(listener).toHaveBeenCalledTimes(22); // derived state computed on demand, not per cursor change
  });
});

describe("nodeCountOf", () => {
  it("counts the records the store produces and follows additions", () => {
    useGraphStore.setState({ nodes: { a: node("a"), b: node("b") } });
    expect(nodeCountOf(useGraphStore.getState().nodes)).toBe(2);
    applyEventBatch([nodeAdded(1, node("c"))]);
    expect(nodeCountOf(useGraphStore.getState().nodes)).toBe(3);
    applyEventBatch([{ ...base(2), type: "node.updated", node: node("c", { confidence: 0.1 }) }]);
    expect(nodeCountOf(useGraphStore.getState().nodes)).toBe(3);
  });
});

describe("lazy node evidence", () => {
  const evidence = (id: string) => ({ id, about: ["domain:a"], source: "doh", observedAt: TS, snippet: id });

  async function loadWith(nodes: GraphNode[], routes: (url: string) => Response | Promise<Response>) {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === "/api/investigations/inv1") {
        return jsonResponse({ investigation: record(), snapshot: { nodes, edges: [], evidence: [] } });
      }
      return routes(url);
    });
    vi.stubGlobal("fetch", fetchMock);
    setSseOverridesForTests({ createEventSource: (url) => new FakeSource(url) });
    await useGraphStore.getState().load("inv1");
    return fetchMock;
  }

  it("does nothing without a loaded investigation or for unknown nodes and nodes without evidence", async () => {
    expect(needsNodeEvidence("a")).toBe(false);
    await expect(ensureNodeEvidence("a")).resolves.toBe(true);
    const fetchMock = await loadWith([node("a"), node("b", { evidenceCount: 2 })], () => jsonResponse({ items: [] }));
    expect(needsNodeEvidence("a")).toBe(false); // evidenceCount 0
    expect(needsNodeEvidence("nope")).toBe(false);
    await ensureNodeEvidence("a");
    await ensureNodeEvidence("nope");
    expect(fetchMock).toHaveBeenCalledTimes(1); // only the snapshot
  });

  it("fetches one node's evidence from the dedicated endpoint, stores it and does not ask again", async () => {
    const fetchMock = await loadWith([node("a", { evidenceCount: 2 })], (url) =>
      url === "/api/investigations/inv1/nodes/a/evidence" ? jsonResponse({ items: [evidence("e1"), evidence("e2")] }) : jsonResponse({}, 404),
    );
    expect(needsNodeEvidence("a")).toBe(true);
    await expect(ensureNodeEvidence("a")).resolves.toBe(true);
    expect(useGraphStore.getState().evidence.a?.map((e) => e.id)).toEqual(["e1", "e2"]);
    expect(needsNodeEvidence("a")).toBe(false);
    await ensureNodeEvidence("a");
    expect(fetchMock).toHaveBeenCalledTimes(2); // snapshot + one evidence request
  });

  it("shares one request between concurrent callers", async () => {
    const fetchMock = await loadWith([node("a", { evidenceCount: 1 })], () => jsonResponse({ items: [evidence("e1")] }));
    await Promise.all([ensureNodeEvidence("a"), ensureNodeEvidence("a"), ensureNodeEvidence("a")]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("refetches when the node's evidenceCount grows, but not for a snapshot that already has everything", async () => {
    let served = [evidence("e1")];
    const fetchMock = await loadWith([node("a", { evidenceCount: 1 })], () => jsonResponse({ items: served }));
    await ensureNodeEvidence("a");
    served = [evidence("e1"), evidence("e2")];
    applyEventBatch([{ ...base(1), type: "node.updated", node: node("a", { evidenceCount: 2 }) }]);
    expect(needsNodeEvidence("a")).toBe(true);
    await ensureNodeEvidence("a");
    expect(useGraphStore.getState().evidence.a).toHaveLength(2);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    useGraphStore.setState((s) => ({ evidence: { ...s.evidence, a: [evidence("e1"), evidence("e2"), evidence("e3")] } }));
    applyEventBatch([{ ...base(2), type: "node.updated", node: node("a", { evidenceCount: 3 }) }]);
    expect(needsNodeEvidence("a")).toBe(false); // already complete
  });

  it("does not retry a capped list forever: the server may hold fewer records than evidenceCount", async () => {
    const fetchMock = await loadWith([node("a", { evidenceCount: 80 })], () => jsonResponse({ items: [evidence("e1")] }));
    await ensureNodeEvidence("a");
    expect(needsNodeEvidence("a")).toBe(false);
    await ensureNodeEvidence("a");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("reports failure without caching it, so the next call retries", async () => {
    let fail = true;
    const fetchMock = await loadWith([node("a", { evidenceCount: 1 })], () =>
      fail ? jsonResponse({ error: { code: "internal", message: "boom" } }, 500) : jsonResponse({ items: [evidence("e1")] }),
    );
    await expect(ensureNodeEvidence("a")).resolves.toBe(false);
    expect(useGraphStore.getState().evidence.a).toBeUndefined();
    expect(needsNodeEvidence("a")).toBe(true);
    fail = false;
    await expect(ensureNodeEvidence("a")).resolves.toBe(true);
    expect(useGraphStore.getState().evidence.a).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("drops a response that arrives after another investigation was loaded", async () => {
    let release: (r: Response) => void = () => undefined;
    await loadWith([node("a", { evidenceCount: 1 })], () => new Promise<Response>((r) => (release = r)));
    const pending = ensureNodeEvidence("a");
    resetGraphStore();
    release(jsonResponse({ items: [evidence("late")] }));
    await pending;
    expect(useGraphStore.getState().evidence).toEqual({});
  });

  it("no longer downloads the whole snapshot after waves or at the end of a run", async () => {
    const fetchMock = await loadWith([node("a")], () => jsonResponse({}, 404));
    FakeSource.last?.onopen?.(new Event("open"));
    FakeSource.last?.emit({ ...base(1), type: "wave.finished", wave: 1, nodes: 1, edges: 0 });
    FakeSource.last?.emit({ ...base(2), type: "investigation.finished", status: "finished", nodes: 1, edges: 0 });
    flushPendingEvents();
    await new Promise((r) => setTimeout(r, 1500));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
