// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { index, integer, primaryKey, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * Drizzle schema (sqlite-core, restricted to portable column types so the same layout ports to Postgres).
 * The runtime DDL lives in migrate.ts and is checked against this file by a unit test.
 */
export const investigations = sqliteTable(
  "investigations",
  {
    id: text("id").primaryKey(),
    seed: text("seed").notNull(),
    seedType: text("seed_type").notNull(),
    status: text("status").notNull(),
    configJson: text("config_json").notNull(),
    createdAt: text("created_at").notNull(),
    finishedAt: text("finished_at"),
    nodeCount: integer("node_count").notNull().default(0),
    edgeCount: integer("edge_count").notNull().default(0),
    lastSeq: integer("last_seq").notNull().default(0),
    /** Why the investigation stopped (budget reached, cancelled, ...). */
    reason: text("reason"),
    /** Latest GraphSnapshot (nodes, edges, evidence) as JSON, written at wave boundaries and on finish. */
    snapshotJson: text("snapshot_json"),
    /** @fix U-1 | author: fixer-01 Digest of the verified client cookie id that created it; null for rows from before owners existed. */
    ownerId: text("owner_id"),
  },
  (t) => [index("investigations_created_idx").on(t.createdAt), index("investigations_owner_idx").on(t.ownerId)],
);

export const events = sqliteTable(
  "events",
  {
    investigationId: text("investigation_id")
      .notNull()
      .references(() => investigations.id, { onDelete: "cascade" }),
    seq: integer("seq").notNull(),
    type: text("type").notNull(),
    json: text("json").notNull(),
  },
  (t) => [primaryKey({ columns: [t.investigationId, t.seq] })],
);

/** Append-only (enforced by triggers in migrate.ts). */
export const auditLog = sqliteTable(
  "audit_log",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    ts: text("ts").notNull(),
    clientId: text("client_id").notNull(),
    clientIp: text("client_ip").notNull(),
    seed: text("seed").notNull(),
    normalizedSeed: text("normalized_seed"),
    seedType: text("seed_type"),
    scopeBasis: text("scope_basis"),
    scopeStatement: text("scope_statement"),
    /** created | refused | rejected | expand | retry | cancel */
    action: text("action").notNull(),
    investigationId: text("investigation_id"),
    detail: text("detail"),
  },
  (t) => [index("audit_log_ts_idx").on(t.ts), index("audit_log_investigation_idx").on(t.investigationId)],
);

export const cacheEntries = sqliteTable(
  "cache_entries",
  {
    key: text("key").primaryKey(),
    value: text("value").notNull(),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [index("cache_entries_expires_idx").on(t.expiresAt)],
);

/**
 * @part A1 Active-mode foundation | author: writer-A1
 * Audit trail of the active ("Verified Scan") surface. Append-only (triggers in migrate.ts). Every row is written BEFORE
 * the action it describes. Targets and argv are stored as digests, never raw, and `detail` is redacted JSON.
 */
export const activeAudit = sqliteTable(
  "active_audit",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    ts: text("ts").notNull(),
    /** verify_challenge | verify_attempt | verify_ok | verify_lapsed | scan_requested | scope_computed | consent | grant_minted | grant_denied | tool_start | tool_end | chunk_start | scope_violation | scan_cancel | kill_switch */
    action: text("action").notNull(),
    /** Digest of the verified session id (the same value as investigations.owner_id); never the raw cookie. */
    ownerId: text("owner_id").notNull(),
    investigationId: text("investigation_id"),
    scanId: text("scan_id"),
    tool: text("tool"),
    scopeDigest: text("scope_digest"),
    targetDigest: text("target_digest"),
    argvDigest: text("argv_digest"),
    /** @fix RA-m10 | author: writer-A1 Number of targets and the per-target digests (JSON array, first 100), so "who touched host X" is answerable without recomputation. */
    targetCount: integer("target_count"),
    targetDigests: text("target_digests"),
    /** started | ok | denied | error | info */
    outcome: text("outcome").notNull(),
    /** Redacted JSON, size-capped. */
    detail: text("detail"),
    /** @fix RA-M6 | author: writer-A1 Hash chain: row_hash = sha256(prev_hash + canonical row content); prev_hash is the previous row_hash. Null on rows written before the chain existed. */
    prevHash: text("prev_hash"),
    rowHash: text("row_hash"),
    /** @fix RA2-n1 | author: writer-A1 Which key the row hash was computed with: "none" (plain sha256) or the first 8 hex chars of sha256(derived HMAC key). */
    chainKey: text("chain_key"),
  },
  (t) => [index("active_audit_ts_idx").on(t.ts), index("active_audit_scan_idx").on(t.scanId), index("active_audit_owner_idx").on(t.ownerId)],
);

export const schema = { investigations, events, auditLog, cacheEntries, activeAudit };
export type InvestigationRow = typeof investigations.$inferSelect;
export type NewInvestigationRow = typeof investigations.$inferInsert;
export type AuditRow = typeof auditLog.$inferSelect;
export type NewAuditRow = typeof auditLog.$inferInsert;
export type ActiveAuditRow = typeof activeAudit.$inferSelect;
export type NewActiveAuditRow = typeof activeAudit.$inferInsert;
