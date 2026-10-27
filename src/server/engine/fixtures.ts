// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { z } from "zod";
import { HttpError, type HttpClient } from "../core/http";
import { nodeKey, normalizeValue, ProviderOutputSchema, type EntityRef, type ProviderOutput } from "../core/types";
import type { FixtureStore, Provider } from "../providers/types";

/** Lowercase; every char outside [a-z0-9.-] becomes "_" (shared convention with the demo data generator). */
export function sanitizeFixtureValue(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9.-]/g, "_");
}

export function fixtureFileName(entity: EntityRef): string {
  return `${entity.type}__${sanitizeFixtureValue(normalizeValue(entity.type, entity.value))}.json`;
}

const PROVIDER_ID = /^[a-z0-9_-]{1,64}$/;
const FixtureFileSchema = z.array(ProviderOutputSchema);

export function defaultFixtureRoot(): string {
  return resolve(process.cwd(), "fixtures", "demo");
}

/** Reads fixtures/demo/<providerId>/<type>__<sanitized>.json. Never touches the network. */
export class DiskFixtureStore implements FixtureStore {
  constructor(private readonly root: string = defaultFixtureRoot()) {}

  async load(providerId: string, entity: EntityRef): Promise<ProviderOutput[] | null> {
    // The id is interpolated into a path: only plain provider ids are accepted.
    if (!PROVIDER_ID.test(providerId)) return null;
    const file = join(this.root, providerId, fixtureFileName(entity));
    let raw: string;
    try {
      raw = await readFile(file, "utf8");
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") return null;
      throw error;
    }
    const parsed = FixtureFileSchema.safeParse(JSON.parse(raw));
    if (!parsed.success) throw new Error(`Invalid fixture for ${providerId}/${entity.type}: ${z.prettifyError(parsed.error)}`);
    return parsed.data;
  }
}

const ManifestSchema = z.object({ referenceDate: z.string().datetime() });
const referenceDates = new Map<string, Date | null>();

/**
 * The instant the demo dataset is anchored to (`referenceDate` in fixtures/demo/manifest.json): certificate and
 * archive timestamps are fixed offsets from it. Time-relative analysis (observations in the report) must use it for
 * demo investigations, otherwise a certificate that is "about to expire" in the dataset reads "expired 130 days ago"
 * and every archived URL looks stale. Null when the manifest is missing or malformed (callers fall back to now).
 */
export async function loadDemoReferenceDate(root: string = defaultFixtureRoot()): Promise<Date | null> {
  const known = referenceDates.get(root);
  if (known !== undefined) return known;
  let date: Date | null = null;
  try {
    const manifest = ManifestSchema.safeParse(JSON.parse(await readFile(join(root, "manifest.json"), "utf8")));
    if (manifest.success) date = new Date(manifest.data.referenceDate);
  } catch {
    date = null;
  }
  referenceDates.set(root, date);
  return date;
}

/** In-memory store (tests). Keys are `${providerId}|${nodeKey}`. */
export class MemoryFixtureStore implements FixtureStore {
  private readonly data = new Map<string, ProviderOutput[]>();

  set(providerId: string, entity: EntityRef, outputs: ProviderOutput[]): this {
    this.data.set(`${providerId}|${nodeKey(entity)}`, outputs);
    return this;
  }

  async load(providerId: string, entity: EntityRef): Promise<ProviderOutput[] | null> {
    return this.data.get(`${providerId}|${nodeKey(entity)}`) ?? null;
  }
}

/** Deterministic PRNG (mulberry32) seeded from a string, so demo timing is reproducible. */
export function seededRandom(seed: string): () => number {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) h = Math.imul(h ^ seed.charCodeAt(i), 16777619);
  let state = h >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Resolves after ms, or immediately when the signal aborts (callers re-check the signal). */
export function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise((resolveSleep) => {
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolveSleep();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/** HttpClient for demo runs: every call is refused, proving nothing can leave the process. */
export const offlineHttp: HttpClient = {
  async get(url) {
    throw new HttpError(`Network access is disabled in demo mode (${new URL(url).hostname})`, "blocked");
  },
};

export const DEMO_MIN_DELAY_MS = 30;
export const DEMO_MAX_DELAY_MS = 250;

export interface FixtureProviderOptions {
  store: FixtureStore;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  minDelayMs?: number;
  maxDelayMs?: number;
}

/**
 * Wraps a real provider so it answers from fixtures. Identity, attribution and `supports()` are kept (the UI
 * and the engine behave the same); `run()` never uses ctx.http and sleeps a seeded 30-250 ms per step.
 */
export function createFixtureProvider(base: Provider, opts: FixtureProviderOptions): Provider {
  const sleep = opts.sleep ?? abortableSleep;
  const min = opts.minDelayMs ?? DEMO_MIN_DELAY_MS;
  const max = Math.max(min, opts.maxDelayMs ?? DEMO_MAX_DELAY_MS);
  return {
    id: base.id,
    label: base.label,
    attribution: base.attribution,
    allowedHosts: [],
    rateLimit: base.rateLimit,
    ttlMs: base.ttlMs,
    supports: (type) => base.supports(type),
    async *run(entity, ctx) {
      const rng = seededRandom(`${base.id}|${nodeKey(entity)}`);
      const pause = () => sleep(min + Math.floor(rng() * (max - min + 1)), ctx.signal);
      await pause();
      const outputs = await opts.store.load(base.id, entity);
      let first = true;
      for (const output of outputs ?? []) {
        if (ctx.signal.aborted) return;
        if (!first) await pause();
        first = false;
        yield output;
      }
    },
  };
}
