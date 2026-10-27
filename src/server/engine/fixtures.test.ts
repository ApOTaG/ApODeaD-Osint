// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { HttpError } from "../core/http";
import type { EntityRef, ProviderOutput } from "../core/types";
import type { Provider, ProviderContext } from "../providers/types";
import {
  DiskFixtureStore,
  MemoryFixtureStore,
  abortableSleep,
  createFixtureProvider,
  fixtureFileName,
  loadDemoReferenceDate,
  offlineHttp,
  sanitizeFixtureValue,
  seededRandom,
} from "./fixtures";

const domain: EntityRef = { type: "domain", value: "example.org" };

describe("fixture naming", () => {
  it("lowercases and replaces everything outside [a-z0-9.-] with underscores", () => {
    expect(sanitizeFixtureValue("Acme-Demo.Example")).toBe("acme-demo.example");
    expect(sanitizeFixtureValue("203.0.113.0/24")).toBe("203.0.113.0_24");
    expect(sanitizeFixtureValue("2001:db8::1")).toBe("2001_db8__1");
    expect(fixtureFileName({ type: "asn", value: "13335" })).toBe("asn__as13335.json");
    expect(fixtureFileName({ type: "subdomain", value: "WWW.Example.org." })).toBe("subdomain__www.example.org.json");
  });
});

describe("DiskFixtureStore", () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "apodead-fixtures-"));
    mkdirSync(join(root, "doh"));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("loads and validates a fixture file, and returns null when absent", async () => {
    const output: ProviderOutput = { entities: [{ type: "subdomain", value: "www.example.org", confidence: 0.8, attrs: {} }] };
    writeFileSync(join(root, "doh", "domain__example.org.json"), JSON.stringify([output]));
    const store = new DiskFixtureStore(root);
    const loaded = await store.load("doh", domain);
    expect(loaded?.[0]?.entities?.[0]?.value).toBe("www.example.org");
    expect(await store.load("doh", { type: "domain", value: "other.org" })).toBeNull();
    expect(await store.load("crtsh", domain)).toBeNull();
  });

  it("refuses path-like provider ids", async () => {
    const store = new DiskFixtureStore(root);
    expect(await store.load("../doh", domain)).toBeNull();
    expect(await store.load("doh/..", domain)).toBeNull();
  });

  it("throws on a structurally invalid fixture", async () => {
    writeFileSync(join(root, "doh", "domain__example.org.json"), JSON.stringify([{ entities: [{ type: "nope", value: "x" }] }]));
    await expect(new DiskFixtureStore(root).load("doh", domain)).rejects.toThrow(/Invalid fixture/);
  });
});

describe("seededRandom / abortableSleep", () => {
  it("is deterministic per seed and within [0, 1)", () => {
    const a = seededRandom("doh|domain:example.org");
    const b = seededRandom("doh|domain:example.org");
    const seqA = Array.from({ length: 5 }, a);
    expect(seqA).toEqual(Array.from({ length: 5 }, b));
    expect(seqA.every((n) => n >= 0 && n < 1)).toBe(true);
    expect(Array.from({ length: 5 }, seededRandom("other"))).not.toEqual(seqA);
  });

  it("returns early when the signal aborts", async () => {
    const ac = new AbortController();
    const started = Date.now();
    const pending = abortableSleep(5_000, ac.signal);
    ac.abort();
    await pending;
    expect(Date.now() - started).toBeLessThan(1_000);
  });
});

describe("createFixtureProvider", () => {
  const base: Provider = {
    id: "doh",
    label: "DoH",
    attribution: { name: "DoH", url: "https://example.org" },
    allowedHosts: ["dns.google"],
    rateLimit: { requests: 5, perMs: 1000 },
    ttlMs: 1000,
    keyEnv: "DOH_KEY",
    keyRequired: true,
    supports: (type) => type === "domain",
    run: () => {
      throw new Error("real provider must never run");
    },
  };
  const ctx = (signal = new AbortController().signal): ProviderContext => ({ http: offlineHttp, signal, now: () => new Date(), log: () => {} });
  const outputs: ProviderOutput[] = [
    { entities: [{ type: "subdomain", value: "a.example.org", confidence: 0.8, attrs: {} }] },
    { entities: [{ type: "subdomain", value: "b.example.org", confidence: 0.8, attrs: {} }] },
  ];

  it("keeps identity and supports(), drops hosts and keys, and replays fixtures with seeded delays in range", async () => {
    const delays: number[] = [];
    const provider = createFixtureProvider(base, {
      store: new MemoryFixtureStore().set("doh", domain, outputs),
      sleep: async (ms) => void delays.push(ms),
    });
    expect(provider).toMatchObject({ id: "doh", label: "DoH", allowedHosts: [], ttlMs: 1000 });
    expect(provider.keyEnv).toBeUndefined();
    expect(provider.supports("domain")).toBe(true);
    expect(provider.supports("ip")).toBe(false);

    const yielded: ProviderOutput[] = [];
    for await (const o of provider.run(domain, ctx())) yielded.push(o);
    expect(yielded).toEqual(outputs);
    expect(delays).toHaveLength(2); // initial latency + one pause between chunks
    expect(delays.every((d) => d >= 30 && d <= 250)).toBe(true);

    const again: number[] = [];
    const replay = createFixtureProvider(base, { store: new MemoryFixtureStore().set("doh", domain, outputs), sleep: async (ms) => void again.push(ms) });
    for await (const o of replay.run(domain, ctx())) void o;
    expect(again).toEqual(delays);
  });

  it("yields nothing when no fixture exists and stops when aborted", async () => {
    const empty = createFixtureProvider(base, { store: new MemoryFixtureStore(), sleep: async () => {} });
    const none: ProviderOutput[] = [];
    for await (const o of empty.run(domain, ctx())) none.push(o);
    expect(none).toEqual([]);

    const ac = new AbortController();
    ac.abort();
    const aborted = createFixtureProvider(base, { store: new MemoryFixtureStore().set("doh", domain, outputs), sleep: async () => {} });
    const got: ProviderOutput[] = [];
    for await (const o of aborted.run(domain, ctx(ac.signal))) got.push(o);
    expect(got).toEqual([]);
  });

  it("offlineHttp refuses every request", async () => {
    await expect(offlineHttp.get("https://dns.google/resolve?name=x")).rejects.toBeInstanceOf(HttpError);
  });
});

describe("loadDemoReferenceDate", () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "apodead-ref-"));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("reads referenceDate from the bundled demo manifest", async () => {
    expect((await loadDemoReferenceDate())?.toISOString()).toBe("2026-06-01T12:00:00.000Z");
  });

  it("returns null for a missing or malformed manifest (callers fall back to now)", async () => {
    expect(await loadDemoReferenceDate(join(root, "nope"))).toBeNull();
    writeFileSync(join(root, "manifest.json"), "{not json");
    expect(await loadDemoReferenceDate(root)).toBeNull();
    const other = mkdtempSync(join(tmpdir(), "apodead-ref-"));
    try {
      writeFileSync(join(other, "manifest.json"), JSON.stringify({ referenceDate: "yesterday" }));
      expect(await loadDemoReferenceDate(other)).toBeNull();
    } finally {
      rmSync(other, { recursive: true, force: true });
    }
  });

  it("parses a valid manifest from any root", async () => {
    writeFileSync(join(root, "manifest.json"), JSON.stringify({ referenceDate: "2030-01-02T03:04:05.000Z" }));
    expect((await loadDemoReferenceDate(root))?.toISOString()).toBe("2030-01-02T03:04:05.000Z");
  });
});
