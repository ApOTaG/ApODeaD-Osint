// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import type Database from "better-sqlite3";
import { retryBusy } from "./busy";

/** Bump when DDL below changes; each step must stay idempotent. */
export const SCHEMA_VERSION = 3;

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
  // @part A1 Active-mode foundation | author: writer-A1 Version 3: audit trail of the active ("Verified Scan") surface.
  `CREATE TABLE IF NOT EXISTS active_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    investigation_id TEXT,
    scan_id TEXT,
    tool TEXT,
    scope_digest TEXT,
    target_digest TEXT,
    argv_digest TEXT,
    target_count INTEGER,
    target_digests TEXT,
    outcome TEXT NOT NULL,
    detail TEXT,
    prev_hash TEXT,
    row_hash TEXT,
    chain_key TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS active_audit_ts_idx ON active_audit (ts)`,
  `CREATE INDEX IF NOT EXISTS active_audit_scan_idx ON active_audit (scan_id)`,
  `CREATE INDEX IF NOT EXISTS active_audit_owner_idx ON active_audit (owner_id)`,
];

/**
 * @fix RA-M6, RA2-N2 | author: writer-A1
 * The append-only guards of active_audit. UPDATE and DELETE abort; a BEFORE INSERT guard aborts any insert that names an
 * id that already exists (INSERT OR REPLACE / REPLACE would otherwise overwrite a row without firing the delete trigger,
 * because recursive triggers are off) and any explicit id of 0 or below -1. An automatic id shows up as -1 in a BEFORE INSERT
 * trigger, so an explicit -1 cannot be told apart at insert time; `verifyIntegrity()` treats every row with id <= 0 as
 * tampering.
 */
export const ACTIVE_AUDIT_GUARDS: readonly { name: string; ddl: string }[] = [
  { name: "active_audit_no_update", ddl: `BEFORE UPDATE ON active_audit BEGIN SELECT RAISE(ABORT, 'active_audit is append-only'); END` },
  { name: "active_audit_no_delete", ddl: `BEFORE DELETE ON active_audit BEGIN SELECT RAISE(ABORT, 'active_audit is append-only'); END` },
  {
    name: "active_audit_no_replace",
    ddl: `BEFORE INSERT ON active_audit
      WHEN (NEW.id > 0 AND NEW.id <= (SELECT IFNULL(MAX(id), 0) FROM active_audit)) OR NEW.id = 0 OR NEW.id < -1
      BEGIN SELECT RAISE(ABORT, 'active_audit is append-only'); END`,
  },
];

const AUDIT_EXTRA_COLUMNS: Record<string, string> = {
  target_count: "INTEGER",
  target_digests: "TEXT",
  prev_hash: "TEXT",
  row_hash: "TEXT",
  chain_key: "TEXT",
};

const normalizeSql = (sql: string): string => sql.replace(/\s+/g, " ").trim();
const expectedGuardSql = (g: { name: string; ddl: string }): string => normalizeSql(`CREATE TRIGGER ${g.name} ${g.ddl}`);

export interface TriggerRow {
  name: string;
  sql: string | null;
}
/**
 * Compares the triggers found on active_audit with the expected set. `missing`: expected but absent. `deviating`: absent or
 * with different SQL. `unexpected` (@fix RA3-N4): ANY other trigger on the table; a BEFORE INSERT ... RAISE(IGNORE) silently
 * drops audit rows and an AFTER INSERT trigger can copy them elsewhere, so the full set is compared, not only the named guards.
 */
export function deviatingGuardsFromRows(rows: readonly TriggerRow[]): { missing: string[]; deviating: string[]; unexpected: string[] } {
  const present = new Map(rows.map((r) => [r.name, normalizeSql(r.sql ?? "")]));
  const expected = new Set(ACTIVE_AUDIT_GUARDS.map((g) => g.name));
  return {
    missing: ACTIVE_AUDIT_GUARDS.filter((g) => !present.has(g.name)).map((g) => g.name),
    deviating: ACTIVE_AUDIT_GUARDS.filter((g) => present.get(g.name) !== expectedGuardSql(g)).map((g) => g.name),
    unexpected: rows.map((r) => r.name).filter((n) => !expected.has(n)),
  };
}

export const ACTIVE_AUDIT_TRIGGER_QUERY = "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'active_audit'";

function installedRows(sqlite: Database.Database): TriggerRow[] {
  return sqlite.prepare(ACTIVE_AUDIT_TRIGGER_QUERY).all() as TriggerRow[];
}

/** Names of the guard triggers that are missing from the database (empty when all are present). */
export function missingActiveAuditGuards(sqlite: Database.Database): string[] {
  return deviatingGuardsFromRows(installedRows(sqlite)).missing;
}

/** Guards that are missing OR whose SQL differs from the expected text (a weakened trigger). */
export function deviatingActiveAuditGuards(sqlite: Database.Database): string[] {
  return deviatingGuardsFromRows(installedRows(sqlite)).deviating;
}

/** Triggers on active_audit that are not part of the expected set. */
export function unexpectedActiveAuditTriggers(sqlite: Database.Database): string[] {
  return deviatingGuardsFromRows(installedRows(sqlite)).unexpected;
}

/**
 * Repairs queued by `migrate()` since the process started, per database handle, for the case that no audit row could be
 * written at repair time. The audit log writes one `guard_healed` row on its next write and then clears the queue.
 */
const healNotices = new WeakMap<Database.Database, string[]>();
export const peekHealNotices = (sqlite: Database.Database): readonly string[] => healNotices.get(sqlite) ?? [];
export const clearHealNotices = (sqlite: Database.Database): void => {
  healNotices.delete(sqlite);
};

/**
 * @fix RA3-n5 | author: writer-A1
 * Hook installed by the audit module: writes the `guard_healed` row on the repairing connection, inside the repair's own
 * transaction, so repair and evidence commit together. If the hook is not installed yet (the audit module was not loaded when
 * the database was opened) or throws, the repair is queued for the next audit write instead.
 */
export type HealRecorder = (sqlite: Database.Database, healed: readonly string[]) => void;
let healRecorder: HealRecorder | null = null;
export function setHealRecorder(recorder: HealRecorder | null): void {
  healRecorder = recorder;
}

const quoteIdentifier = (name: string): string => `"${name.replace(/"/g, '""')}"`;

/**
 * @fix RA2-N1, RA3-N4 | author: writer-A1
 * Brings active_audit's extra columns and triggers in line with the expected definitions. It is a no-op without any write
 * (no transaction, no DDL) when everything is already as expected, so a healthy start never contends with other
 * connections. When something must change it runs in ONE `BEGIN IMMEDIATE` transaction (the write lock is taken up front,
 * so `busy_timeout` applies and there is no SQLITE_BUSY_SNAPSHOT), re-checks inside the lock, and retries a few times on
 * contention. Guards that are missing or differ are re-created; every trigger on the table that is NOT one of the expected
 * guards is DROPPED (decision: heal rather than refuse to start, so a stray trigger cannot be used to take the server
 * down, and the repair is reported on the console and in a `guard_healed` audit row, written in the same transaction).
 */
function healActiveAudit(sqlite: Database.Database, announce: boolean): void {
  const columns = (): string[] => (sqlite.prepare("PRAGMA table_info(active_audit)").all() as { name: string }[]).map((c) => c.name);
  const needed = (): { columns: string[]; guards: string[]; unexpected: string[] } | null => {
    const existing = columns();
    if (existing.length === 0) return null;
    const missing = Object.keys(AUDIT_EXTRA_COLUMNS).filter((c) => !existing.includes(c));
    const found = deviatingGuardsFromRows(installedRows(sqlite));
    return missing.length > 0 || found.deviating.length > 0 || found.unexpected.length > 0 ? { columns: missing, guards: found.deviating, unexpected: found.unexpected } : null;
  };
  if (needed() === null) return;
  const outcome = retryBusy(() =>
    sqlite
      .transaction((): { healed: string[]; recorded: boolean } => {
        const todo = needed();
        if (todo === null) return { healed: [], recorded: false };
        for (const name of todo.columns) sqlite.exec(`ALTER TABLE active_audit ADD COLUMN ${name} ${AUDIT_EXTRA_COLUMNS[name]}`);
        for (const name of todo.unexpected) sqlite.exec(`DROP TRIGGER IF EXISTS ${quoteIdentifier(name)}`);
        for (const g of ACTIVE_AUDIT_GUARDS.filter((x) => todo.guards.includes(x.name))) {
          sqlite.exec(`DROP TRIGGER IF EXISTS ${g.name}`);
          sqlite.exec(`CREATE TRIGGER ${g.name} ${g.ddl}`);
        }
        const healed = [...todo.guards, ...todo.unexpected.map((n) => `unexpected:${n}`)];
        let recorded = false;
        if (announce && healed.length > 0 && healRecorder) {
          try {
            healRecorder(sqlite, healed);
            recorded = true;
          } catch {
            recorded = false; // queued below; the repair itself must not fail because the row could not be written
          }
        }
        return { healed, recorded };
      })
      .immediate(),
  );
  // announce is false when this very call created the table: installing the initial guards is not a repair.
  if (outcome.healed.length > 0 && announce) {
    console.warn(`[apodead] WARNING: active_audit guard(s) were missing, modified or unexpected and have been repaired: ${outcome.healed.join(", ")}`);
    if (!outcome.recorded) healNotices.set(sqlite, [...(healNotices.get(sqlite) ?? []), ...outcome.healed]);
  }
}

/** Creates all tables if missing and re-asserts the audit guards. Safe to call on every start and from several connections. */
export function migrate(sqlite: Database.Database): void {
  const tableExisted = (sqlite.prepare("PRAGMA table_info(active_audit)").all() as unknown[]).length > 0;
  const current = Number(sqlite.pragma("user_version", { simple: true }));
  if (current < SCHEMA_VERSION) {
    const apply = sqlite.transaction(() => {
      for (const statement of DDL) sqlite.exec(statement);
      // @fix U-1 | author: fixer-01 Version 2 added investigations.owner_id; databases created before it get the column here.
      const columns = sqlite.prepare("PRAGMA table_info(investigations)").all() as { name: string }[];
      if (!columns.some((c) => c.name === "owner_id")) sqlite.exec("ALTER TABLE investigations ADD COLUMN owner_id TEXT");
      sqlite.exec("CREATE INDEX IF NOT EXISTS investigations_owner_idx ON investigations (owner_id)");
      sqlite.pragma(`user_version = ${SCHEMA_VERSION}`);
    });
    retryBusy(() => apply.immediate());
  }
  healActiveAudit(sqlite, tableExisted);
}
