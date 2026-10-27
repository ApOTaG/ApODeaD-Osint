// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GraphEdge, GraphNode, InvestigationEvent } from "../core/types";
import { EventLog, lookupKey, scanLookups, snapshotFromEvents } from "./events";

const NOW = new Date("2026-01-01T00:00:00.000Z");
const node = (id: string): GraphNode => ({
  id,
  key: `domain:${id}`,
  type: "domain",
  value: id,
  label: id,
  firstSeen: NOW.toISOString(),
  lastSeen: NOW.toISOString(),
  sources: [],
  confidence: 0.5,
  attrs: {},
  tags: [],
  depth: 0,
  evidenceCount: 0,
});

describe("EventLog", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  const make = (batchSize = 3) => {
    const batches: InvestigationEvent[][] = [];
    const log = new EventLog({
      investigationId: "inv",
      sink: { appendMany: (_id, batch) => void batches.push([...batch]) },
      now: () => NOW,
      batchSize,
      flushDelayMs: 100,
    });
    return { log, batches };
  };

  it("assigns monotonic seq starting after startSeq and stamps id and time", () => {
    const sink = { appendMany: () => {} };
    const log = new EventLog({ investigationId: "inv", sink, startSeq: 41, now: () => NOW });
    const a = log.emit({ type: "wave.started", wave: 1, frontier: 1 });
    const b = log.emit({ type: "wave.finished", wave: 1, nodes: 1, edges: 0 });
    expect([a.seq, b.seq]).toEqual([42, 43]);
    expect(a).toMatchObject({ investigationId: "inv", ts: NOW.toISOString() });
    expect(log.lastSeq).toBe(43);
  });

  it("persists in batches of N, then the remainder after the flush delay", () => {
    const { log, batches } = make(3);
    for (let i = 0; i < 7; i++) log.emit({ type: "wave.started", wave: i, frontier: 0 });
    expect(batches.map((b) => b.length)).toEqual([3, 3]);
    vi.advanceTimersByTime(100);
    expect(batches.map((b) => b.length)).toEqual([3, 3, 1]);
    expect(batches.flat().map((e) => e.seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it("flush() persists immediately and is a no-op when empty", () => {
    const { log, batches } = make(50);
    log.flush();
    log.emit({ type: "wave.started", wave: 1, frontier: 0 });
    log.flush();
    log.flush();
    expect(batches).toHaveLength(1);
  });

  it("fans out synchronously in order, supports unsubscribe, and isolates throwing listeners", () => {
    const { log } = make();
    const seen: number[] = [];
    const off = log.subscribe((e) => seen.push(e.seq));
    log.subscribe(() => {
      throw new Error("bad listener");
    });
    log.emit({ type: "wave.started", wave: 1, frontier: 0 });
    log.emit({ type: "wave.started", wave: 2, frontier: 0 });
    expect(seen).toEqual([1, 2]);
    expect(log.listenerCount).toBe(1); // the throwing listener was dropped
    off();
    log.emit({ type: "wave.started", wave: 3, frontier: 0 });
    expect(seen).toEqual([1, 2]);
    expect(log.listenerCount).toBe(0);
  });

  it("keeps events when the sink fails and retries them with the next batch", () => {
    const stored: number[] = [];
    let failing = true;
    const errors: unknown[] = [];
    const log = new EventLog({
      investigationId: "inv",
      sink: {
        appendMany: (_id, batch) => {
          if (failing) throw new Error("db locked");
          stored.push(...batch.map((e) => e.seq));
        },
      },
      batchSize: 2,
      onPersistError: (e) => errors.push(e),
    });
    log.emit({ type: "wave.started", wave: 1, frontier: 0 });
    log.emit({ type: "wave.started", wave: 2, frontier: 0 });
    expect(errors).toHaveLength(1);
    failing = false;
    log.emit({ type: "wave.started", wave: 3, frontier: 0 });
    log.flush();
    expect(stored).toEqual([1, 2, 3]);
  });

  it("reports a fatal persistence failure once when the unsaved backlog exceeds the cap", () => {
    const fatal: unknown[] = [];
    const log = new EventLog({
      investigationId: "inv",
      sink: {
        appendMany: () => {
          throw new Error("db gone");
        },
      },
      batchSize: 1,
      maxBuffered: 3,
      onPersistFatal: (e) => fatal.push(e),
    });
    for (let i = 0; i < 8; i++) log.emit({ type: "wave.started", wave: i, frontier: 0 });
    expect(fatal).toHaveLength(1);
  });

  it("close() flushes and drops listeners", () => {
    const { log, batches } = make(50);
    log.subscribe(() => {});
    log.emit({ type: "wave.started", wave: 1, frontier: 0 });
    log.close();
    expect(batches).toHaveLength(1);
    expect(log.listenerCount).toBe(0);
  });
});

describe("event stream helpers", () => {
  const base = { investigationId: "inv", ts: NOW.toISOString() };
  const edge = (id: string): GraphEdge => ({
    id,
    key: id,
    type: "resolves_to",
    source: "a",
    target: "b",
    firstSeen: NOW.toISOString(),
    lastSeen: NOW.toISOString(),
    sources: [],
    confidence: 0.5,
    attrs: {},
  });

  it("snapshotFromEvents keeps the latest version of each node and edge", () => {
    const stream: InvestigationEvent[] = [
      { ...base, seq: 1, type: "node.added", node: node("a"), parentId: null },
      { ...base, seq: 2, type: "node.updated", node: { ...node("a"), tags: ["shared-infra"] } },
      { ...base, seq: 3, type: "edge.added", edge: edge("e1") },
      { ...base, seq: 4, type: "edge.updated", edge: { ...edge("e1"), confidence: 0.9 } },
    ];
    const snapshot = snapshotFromEvents(stream);
    expect(snapshot.nodes).toHaveLength(1);
    expect(snapshot.nodes[0]?.tags).toEqual(["shared-infra"]);
    expect(snapshot.edges[0]?.confidence).toBe(0.9);
  });

  it("scanLookups derives completed lookups, outstanding failures and the last wave", () => {
    const d = { type: "domain" as const, value: "example.org" };
    const s = { type: "subdomain" as const, value: "a.example.org" };
    const stream: InvestigationEvent[] = [
      { ...base, seq: 1, type: "wave.started", wave: 1, frontier: 1 },
      { ...base, seq: 2, type: "provider.finished", provider: "p", entity: d, found: 1, fromCache: false },
      { ...base, seq: 3, type: "provider.failed", provider: "p", entity: s, error: "x", retryable: true, status: "failed" },
      { ...base, seq: 4, type: "provider.failed", provider: "q", entity: s, error: "x", retryable: true, status: "failed" },
      { ...base, seq: 5, type: "provider.failed", provider: "k", error: "no key", retryable: false, status: "skipped" },
      { ...base, seq: 6, type: "wave.started", wave: 2, frontier: 1 },
      { ...base, seq: 7, type: "provider.finished", provider: "q", entity: s, found: 0, fromCache: false },
    ];
    const history = scanLookups(stream);
    expect(history.lastWave).toBe(2);
    expect(history.completed).toEqual(new Set([lookupKey("p", d), lookupKey("q", s)]));
    expect([...(history.failed.get("p")?.values() ?? [])].map((f) => f.entity)).toEqual([s]);
    expect(history.failed.get("q")?.size).toBe(0);
    expect(history.failed.has("k")).toBe(false);
  });
});
