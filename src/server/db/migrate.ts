// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import type Database from "better-sqlite3";

/** Bump when DDL below changes; each step must stay idempotent. */
export const SCHEMA_VERSION = 2;

const DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY NOT NULL,
    seed TEXT NOT NULL,
    seed_type TEXT NOT NULL,
    status TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    node_count INTEGER NOT NULL DEFAULT 0,
    edge_count INTEGER NOT NULL DEFAULT 0,
    last_seq INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    snapshot_json TEXT,
    owner_id TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS investigations_created_idx ON investigations (created_at)`,
  `CREATE TABLE IF NOT EXISTS events (
    investigation_id TEXT NOT NULL REFERENCES investigations (id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    json TEXT NOT NULL,
    PRIMARY KEY (investigation_id, seq)
  )`,
  `CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    ts TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    seed TEXT NOT NULL,
    normalized_seed TEXT,
    seed_type TEXT,
    scope_basis TEXT,
    scope_statement TEXT,
    action TEXT NOT NULL,
    investigation_id TEXT,
    detail TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS audit_log_ts_idx ON audit_log (ts)`,
  `CREATE INDEX IF NOT EXISTS audit_log_investigation_idx ON audit_log (investigation_id)`,
  // The audit trail is append-only: rows can be neither rewritten nor removed through normal SQL.
  `CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
     BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
  `CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
     BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END`,
  `CREATE TABLE IF NOT EXISTS cache_entries (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS cache_entries_expires_idx ON cache_entries (expires_at)`,
];

/** Creates all tables if missing. Safe to call on every start. */
export function migrate(sqlite: Database.Database): void {
  const current = Number(sqlite.pragma("user_version", { simple: true }));
  if (current >= SCHEMA_VERSION) return;
  const apply = sqlite.transaction(() => {
    for (const statement of DDL) sqlite.exec(statement);
    // @fix U-1 | author: fixer-01 Version 2 added investigations.owner_id; databases created before it get the column here.
    const columns = sqlite.prepare("PRAGMA table_info(investigations)").all() as { name: string }[];
    if (!columns.some((c) => c.name === "owner_id")) sqlite.exec("ALTER TABLE investigations ADD COLUMN owner_id TEXT");
    sqlite.exec("CREATE INDEX IF NOT EXISTS investigations_owner_idx ON investigations (owner_id)");
    sqlite.pragma(`user_version = ${SCHEMA_VERSION}`);
  });
  apply();
}
