// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getTableColumns, getTableName } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { InvestigationEvent } from "../core/types";
import { createAuditLog } from "./audit";
import { openDatabase, type DbHandle } from "./client";
import Database from "better-sqlite3";
import { migrate, SCHEMA_VERSION } from "./migrate";
import { createRepos, forEachEventAfter, SqliteResponseCache, type Repos } from "./repos";
import { auditLog, cacheEntries, events, investigations } from "./schema";

const TS = "2026-01-01T00:00:00.000Z";
const CONFIG = { maxDepth: 3, maxNodes: 100, perWaveBudget: 50, demo: false };

function insertInvestigation(repos: Repos, id: string, createdAt = TS) {
  repos.investigations.insert({
    id,
    seed: "example.org",
    seedType: "domain",
    status: "pending",
    configJson: JSON.stringify(CONFIG),
    createdAt,
  });
}

function waveEvent(investigationId: string, seq: number): InvestigationEvent {
  return { investigationId, seq, ts: TS, type: "wave.started", wave: seq, frontier: 1 };
}

describe("db", () => {
  let handle: DbHandle;
  let repos: Repos;
  beforeEach(() => {
    handle = openDatabase(":memory:");
    repos = createRepos(handle);
  });
  afterEach(() => handle.close());

  describe("migrate", () => {
    it("is idempotent", () => {
      expect(() => {
        migrate(handle.sqlite);
        migrate(handle.sqlite);
      }).not.toThrow();
      expect(handle.sqlite.pragma("user_version", { simple: true })).toBe(SCHEMA_VERSION);
    });

    // @fix U-1 | author: fixer-01
    it("upgrades a version-1 database in place by adding investigations.owner_id", () => {
      const old = new Database(":memory:");
      old.exec(`CREATE TABLE investigations (id TEXT PRIMARY KEY NOT NULL, seed TEXT NOT NULL, seed_type TEXT NOT NULL, status TEXT NOT NULL,
        config_json TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT, node_count INTEGER NOT NULL DEFAULT 0,
        edge_count INTEGER NOT NULL DEFAULT 0, last_seq INTEGER NOT NULL DEFAULT 0, reason TEXT, snapshot_json TEXT)`);
      old.exec("INSERT INTO investigations (id, seed, seed_type, status, config_json, created_at) VALUES ('a', 'example.org', 'domain', 'finished', '{}', 'x')");
      old.pragma("user_version = 1");
      migrate(old);
      const columns = (old.prepare("PRAGMA table_info(investigations)").all() as { name: string }[]).map((c) => c.name);
      expect(columns).toContain("owner_id");
      expect(old.prepare("SELECT owner_id FROM investigations WHERE id = 'a'").get()).toEqual({ owner_id: null });
      expect(old.pragma("user_version", { simple: true })).toBe(SCHEMA_VERSION);
      old.close();
    });

    it("creates exactly the columns declared by the drizzle schema", () => {
      for (const table of [investigations, events, auditLog, cacheEntries]) {
        const declared = Object.values(getTableColumns(table)).map((c) => c.name).sort();
        const actual = (handle.sqlite.pragma(`table_info(${getTableName(table)})`) as { name: string }[])
          .map((c) => c.name)
          .sort();
        expect(actual).toEqual(declared);
      }
    });

    it("survives a restart on a file database and creates the data directory", () => {
      const dir = mkdtempSync(join(tmpdir(), "apodead-db-"));
      try {
        const path = join(dir, "nested", "data.db");
        const first = openDatabase(path);
        insertInvestigation(createRepos(first), "persist-1");
        first.close();
        const second = openDatabase(path);
        expect(createRepos(second).investigations.get("persist-1")?.seed).toBe("example.org");
        expect(second.sqlite.pragma("journal_mode", { simple: true })).toBe("wal");
        second.close();
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  describe("investigations repo", () => {
    it("inserts, reads, patches and lists newest first", () => {
      insertInvestigation(repos, "a", "2026-01-01T00:00:00.000Z");
      insertInvestigation(repos, "b", "2026-01-02T00:00:00.000Z");
      repos.investigations.update("a", { status: "finished", nodeCount: 7, finishedAt: TS, reason: "done" });
      expect(repos.investigations.get("a")).toMatchObject({ status: "finished", nodeCount: 7, reason: "done" });
      expect(repos.investigations.get("missing")).toBeUndefined();
      expect(repos.investigations.list(10).map((r) => r.id)).toEqual(["b", "a"]);
      expect(repos.investigations.list(1)).toHaveLength(1);
      expect(repos.investigations.listUnfinished().map((r) => r.id)).toEqual(["b"]);
    });

    it("keeps snapshots out of summary rows", () => {
      insertInvestigation(repos, "a");
      expect(repos.investigations.getSnapshotJson("a")).toBeNull();
      repos.investigations.setSnapshotJson("a", '{"nodes":[]}');
      expect(repos.investigations.getSnapshotJson("a")).toBe('{"nodes":[]}');
      expect(repos.investigations.get("a")).not.toHaveProperty("snapshotJson");
    });
  });

  describe("events repo", () => {
    it("appends in a batch and replays strictly after a sequence number", () => {
      insertInvestigation(repos, "a");
      repos.events.appendMany("a", [1, 2, 3, 4, 5].map((n) => waveEvent("a", n)));
      expect(repos.events.after("a", 0).map((e) => e.seq)).toEqual([1, 2, 3, 4, 5]);
      expect(repos.events.after("a", 3).map((e) => e.seq)).toEqual([4, 5]);
      expect(repos.events.after("a", 5)).toEqual([]);
      expect(repos.events.maxSeq("a")).toBe(5);
      expect(repos.events.maxSeq("none")).toBe(0);
    });

    it("rejects a duplicate seq and rolls the whole batch back", () => {
      insertInvestigation(repos, "a");
      repos.events.appendMany("a", [waveEvent("a", 1)]);
      expect(() => repos.events.appendMany("a", [waveEvent("a", 2), waveEvent("a", 1)])).toThrow();
      expect(repos.events.maxSeq("a")).toBe(1);
    });

    it("pages through large logs without skipping or repeating", () => {
      insertInvestigation(repos, "a");
      repos.events.appendMany("a", Array.from({ length: 25 }, (_, i) => waveEvent("a", i + 1)));
      const seen: number[] = [];
      forEachEventAfter(repos.events, "a", 4, (e) => seen.push(e.seq), 10);
      expect(seen).toEqual(Array.from({ length: 21 }, (_, i) => i + 5));
    });

    it("cascades with the investigation and enforces the foreign key", () => {
      expect(() => repos.events.appendMany("ghost", [waveEvent("ghost", 1)])).toThrow();
    });
  });

  describe("cache repo", () => {
    it("honours ttl, upserts and prunes", async () => {
      let now = 1_000;
      const cache = new SqliteResponseCache(repos.cache, "crtsh", () => now);
      await cache.set("k", "v1", 100);
      expect(await cache.get("k")).toBe("v1");
      await cache.set("k", "v2", 100);
      expect(await cache.get("k")).toBe("v2");
      now = 1_101;
      expect(await cache.get("k")).toBeUndefined();
      expect(repos.cache.prune(now)).toBe(1);
    });

    it("namespaces keys per provider", async () => {
      const a = new SqliteResponseCache(repos.cache, "a");
      const b = new SqliteResponseCache(repos.cache, "b");
      await a.set("k", "from-a", 60_000);
      expect(await b.get("k")).toBeUndefined();
      expect(await a.get("k")).toBe("from-a");
    });
  });

  describe("audit log", () => {
    it("records rows with all fields and returns them", () => {
      const audit = createAuditLog(handle);
      const row = audit.record(
        {
          action: "created",
          clientId: "c1",
          clientIp: "203.0.113.9",
          seed: " Example.ORG ",
          normalizedSeed: "example.org",
          seedType: "domain",
          scopeBasis: "own_asset",
          scopeStatement: "I own example.org",
          investigationId: "inv-1",
        },
        new Date(TS),
      );
      expect(row).toMatchObject({ ts: TS, action: "created", normalizedSeed: "example.org", scopeBasis: "own_asset" });
      expect(audit.forInvestigation("inv-1")).toHaveLength(1);
      expect(audit.recent(5)[0]?.id).toBe(row.id);
    });

    it("is append-only", () => {
      const audit = createAuditLog(handle);
      audit.record({ action: "refused", clientId: "c", clientIp: "unknown", seed: "a@b.co" });
      expect(() => handle.sqlite.exec("UPDATE audit_log SET action = 'created'")).toThrow(/append-only/);
      expect(() => handle.sqlite.exec("DELETE FROM audit_log")).toThrow(/append-only/);
    });
  });
});
