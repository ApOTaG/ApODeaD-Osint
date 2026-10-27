// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import Database from "better-sqlite3";
import { drizzle, type BetterSQLite3Database } from "drizzle-orm/better-sqlite3";
import { getEnv } from "../core/env";
import { migrate } from "./migrate";
import { schema } from "./schema";

export type AppDatabase = BetterSQLite3Database<typeof schema>;

export interface DbHandle {
  readonly sqlite: Database.Database;
  readonly db: AppDatabase;
  close(): void;
}

const MEMORY = ":memory:";

/** Opens (creating the directory if needed), configures and migrates a SQLite database. */
export function openDatabase(path: string): DbHandle {
  if (path !== MEMORY) mkdirSync(dirname(resolve(path)), { recursive: true });
  const sqlite = new Database(path);
  sqlite.pragma("foreign_keys = ON");
  sqlite.pragma("busy_timeout = 5000");
  if (path !== MEMORY) {
    sqlite.pragma("journal_mode = WAL");
    sqlite.pragma("synchronous = NORMAL");
  }
  migrate(sqlite);
  return { sqlite, db: drizzle(sqlite, { schema }), close: () => sqlite.close() };
}

// A module-level variable would be recreated on every Next.js hot reload and leak connections.
const GLOBAL_KEY = Symbol.for("apodead.osint.db");
type GlobalWithDb = typeof globalThis & { [GLOBAL_KEY]?: DbHandle };

/** Process-wide singleton bound to DATABASE_PATH. */
export function getDb(): DbHandle {
  const g = globalThis as GlobalWithDb;
  g[GLOBAL_KEY] ??= openDatabase(getEnv().databasePath);
  return g[GLOBAL_KEY];
}

export function resetDbForTests(): void {
  const g = globalThis as GlobalWithDb;
  g[GLOBAL_KEY]?.close();
  delete g[GLOBAL_KEY];
}
