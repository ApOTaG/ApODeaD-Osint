// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { and, asc, desc, eq, gt, lt, max, sql } from "drizzle-orm";
import type { InvestigationEvent } from "../core/types";
import type { ResponseCache } from "../resilience/cache";
import type { DbHandle } from "./client";
import { cacheEntries, events, investigations, type InvestigationRow, type NewInvestigationRow } from "./schema";

/** Investigation row without the (potentially large) snapshot payload. */
export type InvestigationSummaryRow = Omit<InvestigationRow, "snapshotJson" | "ownerId">; // @fix U-1 | author: fixer-01 the owner never leaves the repo layer
export type InvestigationPatch = Partial<Omit<InvestigationRow, "id" | "snapshotJson">>;

export interface InvestigationsRepo {
  insert(row: NewInvestigationRow): void;
  get(id: string): InvestigationSummaryRow | undefined;
  /** Newest first. */
  list(limit: number): InvestigationSummaryRow[];
  /** Investigations that were left pending/running (e.g. by a crash or restart). */
  /** @fix U-1 | author: fixer-01 Investigations created by one owner. */
  listByOwner(owner: string, limit: number): InvestigationSummaryRow[];
  /** @fix U-1 | author: fixer-01 The owner digest, null when the row has none, undefined when the investigation does not exist. */
  getOwner(id: string): string | null | undefined;
  listUnfinished(): InvestigationSummaryRow[];
  update(id: string, patch: InvestigationPatch): void;
  setSnapshotJson(id: string, json: string): void;
  getSnapshotJson(id: string): string | null;
}

export interface EventsRepo {
  /** Inserts the batch atomically. Duplicate (investigation, seq) pairs are rejected by the primary key. */
  appendMany(investigationId: string, batch: readonly InvestigationEvent[]): void;
  /** Events with seq > afterSeq in ascending order. */
  after(investigationId: string, afterSeq: number, limit?: number): InvestigationEvent[];
  maxSeq(investigationId: string): number;
}

export interface CacheRepo {
  get(key: string, nowMs: number): string | undefined;
  set(key: string, value: string, ttlMs: number, nowMs: number): void;
  /** Removes expired rows, returns how many were deleted. */
  prune(nowMs: number): number;
}

export interface Repos {
  readonly investigations: InvestigationsRepo;
  readonly events: EventsRepo;
  readonly cache: CacheRepo;
}

const DEFAULT_EVENT_PAGE = 1000;

const summaryColumns = {
  id: investigations.id,
  seed: investigations.seed,
  seedType: investigations.seedType,
  status: investigations.status,
  configJson: investigations.configJson,
  createdAt: investigations.createdAt,
  finishedAt: investigations.finishedAt,
  nodeCount: investigations.nodeCount,
  edgeCount: investigations.edgeCount,
  lastSeq: investigations.lastSeq,
  reason: investigations.reason,
} as const;

export function createRepos({ db }: Pick<DbHandle, "db">): Repos {
  const getInvestigation = db
    .select(summaryColumns)
    .from(investigations)
    .where(eq(investigations.id, sql.placeholder("id")))
    .prepare();
  const listInvestigations = db
    .select(summaryColumns)
    .from(investigations)
    .orderBy(desc(investigations.createdAt), desc(investigations.id))
    .limit(sql.placeholder("limit"))
    .prepare();
  const listByOwner = db
    .select(summaryColumns)
    .from(investigations)
    .where(eq(investigations.ownerId, sql.placeholder("owner")))
    .orderBy(desc(investigations.createdAt), desc(investigations.id))
    .limit(sql.placeholder("limit"))
    .prepare();
  const getOwner = db
    .select({ ownerId: investigations.ownerId })
    .from(investigations)
    .where(eq(investigations.id, sql.placeholder("id")))
    .prepare();
  const listUnfinished = db
    .select(summaryColumns)
    .from(investigations)
    .where(sql`${investigations.status} IN ('pending', 'running')`)
    .prepare();
  const getSnapshot = db
    .select({ snapshotJson: investigations.snapshotJson })
    .from(investigations)
    .where(eq(investigations.id, sql.placeholder("id")))
    .prepare();
  const eventsAfter = db
    .select({ json: events.json })
    .from(events)
    .where(and(eq(events.investigationId, sql.placeholder("id")), gt(events.seq, sql.placeholder("after"))))
    .orderBy(asc(events.seq))
    .limit(sql.placeholder("limit"))
    .prepare();
  const maxSeq = db
    .select({ value: max(events.seq) })
    .from(events)
    .where(eq(events.investigationId, sql.placeholder("id")))
    .prepare();
  const cacheGet = db
    .select({ value: cacheEntries.value, expiresAt: cacheEntries.expiresAt })
    .from(cacheEntries)
    .where(eq(cacheEntries.key, sql.placeholder("key")))
    .prepare();

  return {
    investigations: {
      insert: (row) => {
        db.insert(investigations).values(row).run();
      },
      get: (id) => getInvestigation.get({ id }),
      list: (limit) => listInvestigations.all({ limit }),
      listByOwner: (owner, limit) => listByOwner.all({ owner, limit }),
      getOwner: (id) => {
        const row = getOwner.get({ id });
        return row === undefined ? undefined : row.ownerId;
      },
      listUnfinished: () => listUnfinished.all(),
      update: (id, patch) => {
        if (Object.keys(patch).length === 0) return;
        db.update(investigations).set(patch).where(eq(investigations.id, id)).run();
      },
      setSnapshotJson: (id, json) => {
        db.update(investigations).set({ snapshotJson: json }).where(eq(investigations.id, id)).run();
      },
      getSnapshotJson: (id) => getSnapshot.get({ id })?.snapshotJson ?? null,
    },
    events: {
      appendMany: (investigationId, batch) => {
        if (batch.length === 0) return;
        db.transaction((tx) => {
          tx.insert(events)
            .values(batch.map((e) => ({ investigationId, seq: e.seq, type: e.type, json: JSON.stringify(e) })))
            .run();
        });
      },
      after: (investigationId, afterSeq, limit = DEFAULT_EVENT_PAGE) =>
        eventsAfter
          .all({ id: investigationId, after: afterSeq, limit })
          // Rows are only ever written by EventLog from already-typed events, so the cast restores that type.
          .map((row) => JSON.parse(row.json) as InvestigationEvent),
      maxSeq: (investigationId) => maxSeq.get({ id: investigationId })?.value ?? 0,
    },
    cache: {
      get: (key, nowMs) => {
        const row = cacheGet.get({ key });
        return row && row.expiresAt > nowMs ? row.value : undefined;
      },
      set: (key, value, ttlMs, nowMs) => {
        const expiresAt = nowMs + ttlMs;
        db.insert(cacheEntries)
          .values({ key, value, expiresAt, createdAt: nowMs })
          .onConflictDoUpdate({ target: cacheEntries.key, set: { value, expiresAt, createdAt: nowMs } })
          .run();
      },
      prune: (nowMs) => db.delete(cacheEntries).where(lt(cacheEntries.expiresAt, nowMs)).run().changes,
    },
  };
}

/** Reads every stored event of an investigation in order, page by page (never holds more than one page). */
export function forEachEventAfter(
  repo: EventsRepo,
  investigationId: string,
  afterSeq: number,
  visit: (event: InvestigationEvent) => void,
  pageSize = DEFAULT_EVENT_PAGE,
): void {
  let cursor = afterSeq;
  for (;;) {
    const page = repo.after(investigationId, cursor, pageSize);
    for (const event of page) visit(event);
    const last = page[page.length - 1];
    if (!last || page.length < pageSize) return;
    cursor = last.seq;
  }
}

const PRUNE_EVERY = 200;

/**
 * Provider response cache persisted in `cache_entries` (survives restarts). Keys are namespaced per
 * provider so two providers can never read each other's bodies.
 */
export class SqliteResponseCache implements ResponseCache {
  private writes = 0;
  constructor(
    private readonly repo: CacheRepo,
    private readonly namespace: string,
    private readonly now: () => number = Date.now,
  ) {}

  async get(key: string): Promise<string | undefined> {
    return this.repo.get(this.scoped(key), this.now());
  }

  async set(key: string, value: string, ttlMs: number): Promise<void> {
    const now = this.now();
    this.repo.set(this.scoped(key), value, ttlMs, now);
    this.writes += 1;
    if (this.writes % PRUNE_EVERY === 0) this.repo.prune(now);
  }

  private scoped(key: string): string {
    return `${this.namespace}:${key}`;
  }
}
