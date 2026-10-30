// @part A1 Active-mode foundation | author: writer-A1
import Database from "better-sqlite3";
import { getTableColumns, getTableName } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { openDatabase } from "./client";
import { ACTIVE_AUDIT_GUARDS, migrate, missingActiveAuditGuards, SCHEMA_VERSION } from "./migrate";
import { activeAudit } from "./schema";

const V1_INVESTIGATIONS = `CREATE TABLE investigations (id TEXT PRIMARY KEY NOT NULL, seed TEXT NOT NULL, seed_type TEXT NOT NULL, status TEXT NOT NULL,
  config_json TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT, node_count INTEGER NOT NULL DEFAULT 0,
  edge_count INTEGER NOT NULL DEFAULT 0, last_seq INTEGER NOT NULL DEFAULT 0, reason TEXT, snapshot_json TEXT)`;

const tableNames = (db: Database.Database): string[] =>
  (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map((r) => r.name);

describe("migration v3 (active_audit)", () => {
  it("is schema version 3", () => {
    expect(SCHEMA_VERSION).toBe(3);
  });

  it("upgrades a version-1 database, keeping its rows", () => {
    const old = new Database(":memory:");
    old.exec(V1_INVESTIGATIONS);
    old.exec("INSERT INTO investigations (id, seed, seed_type, status, config_json, created_at) VALUES ('a', 'example.org', 'domain', 'finished', '{}', 'x')");
    old.pragma("user_version = 1");
    migrate(old);
    expect(tableNames(old)).toContain("active_audit");
    expect(old.prepare("SELECT id, owner_id FROM investigations").all()).toEqual([{ id: "a", owner_id: null }]);
    expect(old.pragma("user_version", { simple: true })).toBe(3);
    old.close();
  });

  it("upgrades a version-2 database (the schema before active mode), keeping audit_log rows", () => {
    const db = new Database(":memory:");
    migrate(db);
    // Simulate a database written by the previous release: no active_audit, version 2.
    db.exec("DROP TABLE active_audit");
    db.exec("INSERT INTO audit_log (ts, client_id, client_ip, seed, action) VALUES ('t', 'c', 'ip', 'example.org', 'created')");
    db.pragma("user_version = 2");
    expect(tableNames(db)).not.toContain("active_audit");
    migrate(db);
    expect(tableNames(db)).toContain("active_audit");
    expect(db.prepare("SELECT COUNT(*) AS n FROM audit_log").get()).toEqual({ n: 1 });
    expect(db.pragma("user_version", { simple: true })).toBe(3);
    db.close();
  });

  it("is idempotent, also when the version marker was lost, and keeps existing audit rows", () => {
    const db = new Database(":memory:");
    migrate(db);
    db.prepare("INSERT INTO active_audit (ts, action, owner_id, outcome) VALUES ('t', 'consent', 'o', 'ok')").run();
    db.pragma("user_version = 2");
    expect(() => {
      migrate(db);
      migrate(db);
    }).not.toThrow();
    expect(db.prepare("SELECT COUNT(*) AS n FROM active_audit").get()).toEqual({ n: 1 });
    db.close();
  });

  it("declares the same columns as the drizzle schema and keeps the table append-only", () => {
    const handle = openDatabase(":memory:");
    const declared = Object.values(getTableColumns(activeAudit)).map((c) => c.name).sort();
    const actual = (handle.sqlite.pragma(`table_info(${getTableName(activeAudit)})`) as { name: string }[]).map((c) => c.name).sort();
    expect(actual).toEqual(declared);
    handle.sqlite.prepare("INSERT INTO active_audit (ts, action, owner_id, outcome) VALUES ('t', 'consent', 'o', 'ok')").run();
    expect(() => handle.sqlite.exec("UPDATE active_audit SET outcome = 'error'")).toThrow(/append-only/);
    expect(() => handle.sqlite.exec("DELETE FROM active_audit")).toThrow(/append-only/);
    handle.close();
  });
});

// @fix RA-M6 | author: writer-A1
describe("active_audit guards", () => {
  const insert = (db: Database.Database, id?: number): void => {
    if (id === undefined) db.prepare("INSERT INTO active_audit (ts, action, owner_id, outcome) VALUES ('t', 'consent', 'o', 'ok')").run();
    else db.prepare("INSERT INTO active_audit (id, ts, action, owner_id, outcome) VALUES (?, 't', 'consent', 'o', 'ok')").run(id);
  };

  it("refuses INSERT OR REPLACE and REPLACE over an existing id, but allows automatic and higher explicit ids", () => {
    const db = new Database(":memory:");
    migrate(db);
    insert(db);
    insert(db);
    expect(() => db.exec("INSERT OR REPLACE INTO active_audit (id, ts, action, owner_id, outcome) VALUES (1, 'x', 'consent', 'evil', 'ok')")).toThrow(/append-only/);
    expect(() => db.exec("REPLACE INTO active_audit (id, ts, action, owner_id, outcome) VALUES (2, 'x', 'consent', 'evil', 'ok')")).toThrow(/append-only/);
    expect(() => insert(db, 1)).toThrow(/append-only/);
    expect(() => insert(db, 2)).toThrow(/append-only/);
    expect(db.prepare("SELECT owner_id FROM active_audit ORDER BY id").all()).toEqual([{ owner_id: "o" }, { owner_id: "o" }]);
    insert(db);
    insert(db, 50);
    insert(db);
    expect((db.prepare("SELECT id FROM active_audit ORDER BY id").all() as { id: number }[]).map((r) => r.id)).toEqual([1, 2, 3, 50, 51]);
    db.close();
  });

  it("heals a dropped trigger at the next start even though the version marker is current", () => {
    const db = new Database(":memory:");
    migrate(db);
    insert(db);
    expect(missingActiveAuditGuards(db)).toEqual([]);
    db.exec("DROP TRIGGER active_audit_no_delete");
    db.exec("DELETE FROM active_audit");
    expect(missingActiveAuditGuards(db)).toEqual(["active_audit_no_delete"]);
    expect(db.pragma("user_version", { simple: true })).toBe(SCHEMA_VERSION);
    migrate(db);
    expect(missingActiveAuditGuards(db)).toEqual([]);
    insert(db);
    expect(() => db.exec("DELETE FROM active_audit")).toThrow(/append-only/);
    for (const g of ACTIVE_AUDIT_GUARDS) db.exec(`DROP TRIGGER ${g.name}`);
    expect(missingActiveAuditGuards(db)).toHaveLength(3);
    migrate(db);
    expect(missingActiveAuditGuards(db)).toEqual([]);
    db.close();
  });

  it("replaces a weakened trigger with the current definition", () => {
    const db = new Database(":memory:");
    migrate(db);
    db.exec("DROP TRIGGER active_audit_no_update");
    db.exec("CREATE TRIGGER active_audit_no_update BEFORE UPDATE ON active_audit WHEN 0 BEGIN SELECT 1; END");
    insert(db);
    db.exec("UPDATE active_audit SET outcome = 'error'");
    migrate(db);
    expect(() => db.exec("UPDATE active_audit SET outcome = 'ok'")).toThrow(/append-only/);
    db.close();
  });

  it("adds the hash-chain and target columns to an active_audit table created by the first v3", () => {
    const db = new Database(":memory:");
    migrate(db);
    db.exec("DROP TABLE active_audit");
    db.exec(
      "CREATE TABLE active_audit (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, ts TEXT NOT NULL, action TEXT NOT NULL, owner_id TEXT NOT NULL, investigation_id TEXT, scan_id TEXT, tool TEXT, scope_digest TEXT, target_digest TEXT, argv_digest TEXT, outcome TEXT NOT NULL, detail TEXT)",
    );
    insert(db);
    migrate(db);
    const names = (db.prepare("PRAGMA table_info(active_audit)").all() as { name: string }[]).map((c) => c.name);
    expect(names).toEqual(expect.arrayContaining(["prev_hash", "row_hash", "target_count", "target_digests"]));
    expect(db.prepare("SELECT row_hash FROM active_audit").get()).toEqual({ row_hash: null });
    expect(missingActiveAuditGuards(db)).toEqual([]);
    db.close();
  });
});
