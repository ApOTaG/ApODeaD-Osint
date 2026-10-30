// @part A1 Active-mode foundation | author: writer-A1
import { createHmac, hkdfSync } from "node:crypto";
import { asc, desc, eq, gt, lte, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { getEnv } from "../core/env";
import { redact } from "../core/redact";
import { retryBusy } from "../db/busy";
import { getDb, type DbHandle } from "../db/client";
import { ACTIVE_AUDIT_TRIGGER_QUERY, clearHealNotices, deviatingGuardsFromRows, peekHealNotices, setHealRecorder, type TriggerRow } from "../db/migrate";
import { activeAudit, schema, type ActiveAuditRow } from "../db/schema";
import { canonicalJson, digestOf, safeEqualHex, sha256Hex } from "./digest";
import { ActiveDeniedError } from "./errors";

export const ACTIVE_AUDIT_ACTIONS = [
  "verify_challenge",
  "verify_attempt",
  "verify_ok",
  "verify_lapsed",
  "scan_requested",
  "scope_computed",
  "consent",
  "grant_minted",
  "grant_denied",
  "tool_start",
  "tool_end",
  "chunk_start",
  "scope_violation",
  "scan_cancel",
  "kill_switch",
  "guard_healed",
  "key_rotated",
] as const;
export type ActiveAuditAction = (typeof ACTIVE_AUDIT_ACTIONS)[number];

export const ACTIVE_AUDIT_OUTCOMES = ["started", "ok", "denied", "error", "info"] as const;
export type ActiveAuditOutcome = (typeof ACTIVE_AUDIT_OUTCOMES)[number];

export interface ActiveAuditEntry {
  action: ActiveAuditAction;
  /** Digest of the verified session id (the investigations.owner_id value). */
  ownerId: string;
  investigationId?: string;
  scanId?: string;
  tool?: string;
  scopeDigest?: string;
  /** Hashed before it is stored (one digest of the list, one per target, and the count); the raw list never reaches the database. */
  targets?: readonly unknown[];
  /** Hashed before it is stored. */
  argv?: readonly string[];
  outcome: ActiveAuditOutcome;
  /** Redacted and size-capped before it is stored. */
  detail?: unknown;
}

/** Raised when the audit row could not be written. Because it is an ActiveDeniedError, the action it guards does not happen. */
export class ActiveAuditError extends ActiveDeniedError {
  constructor(cause?: unknown) {
    super("audit_failed", { cause });
    this.name = "ActiveAuditError";
  }
}

export interface AuditIntegrity {
  ok: boolean;
  /** Rows covered by the hash chain that were checked (linkage verified). */
  checked: number;
  /** First row id where the chain or the content does not verify. */
  brokenAtId?: number;
  reason?: "chain" | "content" | "unchained_row" | "forged_id" | "downgrade" | "unaccepted_key" | "stale_tail" | "missing_guard";
  /** Triggers on active_audit that are missing, changed, or not part of the expected set (prefixed `unexpected:`). */
  missingGuards: string[];
  /** Whether THIS verifier holds the chain key (ACTIVE_VERIFY_SECRET). Without it only accidental or naive edits are detectable. */
  keyed: boolean;
  /** Rows whose content was verified with the plain, unkeyed hash (only possible when `none` is accepted). */
  unkeyedRows: number;
  /** Rows written under another, explicitly accepted key id: linkage checked, content not. */
  unverifiableRows: number;
  /** Rows under the current key. */
  currentKeyRows: number;
  /** Key id of the newest chained row. */
  tailKeyId?: string;
  /** For `unaccepted_key` / `stale_tail`: the key id the operator would have to accept (or rotate from). */
  offendingKeyId?: string;
}

export interface VerifyOptions {
  /**
   * Startup only: let the newest row be under an accepted older key (the first start with a new key). The caller must then
   * write the `key_rotated` row (see `recordKeyRotation`) and verify again WITHOUT this option.
   */
  allowForeignTail?: boolean;
}

export interface ActiveAuditLog {
  /**
   * Synchronous insert with write-before-act semantics: when this returns the row is committed AND was read back from the
   * database, so the caller may start the action. When it throws (ActiveAuditError) the caller MUST NOT start it; that
   * includes a trigger that silently swallowed the insert.
   */
  record(entry: ActiveAuditEntry, now?: Date): ActiveAuditRow;
  recent(limit: number): ActiveAuditRow[];
  forScan(scanId: string): ActiveAuditRow[];
  /**
   * @fix RA-M6, RA2-N2, RA2-n1, RA3-N3 | author: writer-A1
   * Recomputes the hash chain over the whole table (every row, including ids at or below 0, which count as forged) and
   * checks that the table carries exactly the three expected triggers. With a chain key (HMAC-SHA256 under a key derived
   * from ACTIVE_VERIFY_SECRET) a database editor cannot recompute the chain without the secret, and a keyed verifier
   * accepts a row labelled with another key id (or `none`) ONLY if the operator listed that id in
   * ACTIVE_AUDIT_ACCEPT_KEYS; the newest row must be under the current key. Without a key (`keyed: false`) only accidental
   * or naive edits are detected. Residual: with older key ids allow-listed, a whole-table rewrite relabelled to one of
   * those ids cannot be told from the legitimate old rows without an external anchor; and removal of the newest rows is
   * undetectable without one (A8).
   */
  verifyIntegrity(options?: VerifyOptions): AuditIntegrity;
  /** Writes the pending `guard_healed` row now (it is normally written inside the repair itself). Returns how many entries it named. */
  flushHealNotices(): number;
  /** Writes the `key_rotated` row under the current key, naming the older key ids found in the chain. Needs a key. */
  recordKeyRotation(fromKeyIds: readonly string[]): ActiveAuditRow;
  /** Identifier of the current chain key, undefined when unkeyed. Safe to print: it is not derivable back to the secret. */
  readonly chainKeyId: string | undefined;
}

const MAX_DETAIL = 2_000;
const MAX_FIELD = 128;
const MAX_TARGET_DIGESTS = 100;
export const AUDIT_GENESIS_HASH = "0".repeat(64);
const UNKEYED = "none";

/** Digest of one target as stored in `target_digests` (first 32 hex chars of sha256 over its canonical JSON). */
export function targetDigestOf(target: unknown): string {
  return digestOf(target).slice(0, 32);
}

export interface ChainKey {
  /** First 8 hex chars of sha256(key): stored per row so a rotated secret does not orphan older rows. */
  id: string;
  key: Buffer;
}

/** @fix RA2-n1 | author: writer-A1 HKDF-SHA256 over the verification secret with a fixed label, so the chain key is not the secret itself. */
export function deriveChainKey(secret: string): ChainKey {
  const key = Buffer.from(hkdfSync("sha256", secret, "apodead-active-audit-v1", "audit-row-chain", 32));
  return { id: sha256Hex(key.toString("hex")).slice(0, 8), key };
}

function field(name: string, value: string | undefined, required: boolean): string | null {
  if (value === undefined) {
    if (required) throw new TypeError(`${name} is required`);
    return null;
  }
  if (value.length === 0 || value.length > MAX_FIELD) throw new TypeError(`${name} has an invalid length`);
  return value;
}

function serializeDetail(detail: unknown): string | null {
  if (detail === undefined) return null;
  const text = redact(detail);
  return text.length <= MAX_DETAIL ? text : JSON.stringify({ truncated: true, preview: text.slice(0, MAX_DETAIL - 64) });
}

type HashedFields = Omit<ActiveAuditRow, "id" | "prevHash" | "rowHash" | "chainKey">;

/**
 * row_hash = HMAC-SHA256(key, keyId, prev_hash, canonical content) when a key is configured, plain sha256 over the same
 * text otherwise. The id is not part of it (it is unknown before the insert).
 */
function chainHash(prev: string, row: HashedFields, key: ChainKey | undefined): string {
  const payload = `${key?.id ?? UNKEYED}\n${prev}\n${canonicalJson(row)}`;
  return key ? createHmac("sha256", key.key).update(payload).digest("hex") : sha256Hex(payload);
}

const contentOf = (r: ActiveAuditRow): HashedFields => ({
  ts: r.ts,
  action: r.action,
  ownerId: r.ownerId,
  investigationId: r.investigationId,
  scanId: r.scanId,
  tool: r.tool,
  scopeDigest: r.scopeDigest,
  targetDigest: r.targetDigest,
  argvDigest: r.argvDigest,
  targetCount: r.targetCount,
  targetDigests: r.targetDigests,
  outcome: r.outcome,
  detail: r.detail,
});

type Writer = Pick<ReturnType<typeof drizzle<typeof schema>>, "select" | "insert">;

/**
 * Appends one chained row through `tx` and returns it as READ BACK from the database.
 * @fix RA3-N4 | author: writer-A1 If nothing was stored (a BEFORE INSERT trigger with RAISE(IGNORE), a rewritten row) this
 * throws, so a caller is never told "committed" when it is not.
 */
function insertChained(tx: Writer, content: HashedFields, chain: ChainKey | undefined): ActiveAuditRow {
  const last = tx.select({ hash: activeAudit.rowHash }).from(activeAudit).orderBy(desc(activeAudit.id)).limit(1).get();
  const prevHash = last?.hash ?? AUDIT_GENESIS_HASH;
  const rowHash = chainHash(prevHash, content, chain);
  const row = tx
    .insert(activeAudit)
    .values({ ...content, prevHash, rowHash, chainKey: chain?.id ?? UNKEYED })
    .returning()
    .get() as ActiveAuditRow | undefined;
  if (!row || typeof row.id !== "number" || row.id <= 0 || row.rowHash !== rowHash || row.prevHash !== prevHash) throw new Error("audit row was not stored as written");
  const stored = tx.select({ id: activeAudit.id }).from(activeAudit).where(eq(activeAudit.id, row.id)).get();
  if (!stored) throw new Error("audit row was not stored");
  return row;
}

const healedContent = (healed: readonly string[], at: Date): HashedFields => ({
  ts: at.toISOString(),
  action: "guard_healed",
  ownerId: "system",
  investigationId: null,
  scanId: null,
  tool: null,
  scopeDigest: null,
  targetDigest: null,
  argvDigest: null,
  targetCount: null,
  targetDigests: null,
  outcome: "info",
  detail: serializeDetail({ guards: healed }),
});

/** Chain key of the running process (ACTIVE_VERIFY_SECRET), or undefined when none is configured. */
function chainFromEnv(): ChainKey | undefined {
  const secret = getEnv().active.verifySecret;
  return secret ? deriveChainKey(secret) : undefined;
}

// @fix RA3-n5 | author: writer-A1 Durable repair evidence: migrate() calls this inside the repair transaction, so the
// guard_healed row commits together with the repair. If the environment cannot be read the hook throws and migrate() queues the notice instead.
setHealRecorder((sqlite, healed) => {
  insertChained(drizzle(sqlite, { schema }), healedContent(healed, new Date()), chainFromEnv());
});

export interface ActiveAuditOptions {
  /** ACTIVE_VERIFY_SECRET. Without it the chain is plain sha256 and `verifyIntegrity()` reports `keyed: false`. */
  chainSecret?: string;
  /** ACTIVE_AUDIT_ACCEPT_KEYS: older chain key ids (8 hex) and/or `none` that a keyed verifier accepts. Ids only, never secrets. */
  acceptKeys?: readonly string[];
}

export function createActiveAuditLog(handle: Pick<DbHandle, "db"> & Partial<Pick<DbHandle, "sqlite">>, options: ActiveAuditOptions = {}): ActiveAuditLog {
  const { db, sqlite } = handle;
  const chain = options.chainSecret ? deriveChainKey(options.chainSecret) : undefined;
  const accepted = new Set((options.acceptKeys ?? []).map((k) => k.toLowerCase()));

  /** Missing, changed or unexpected triggers on active_audit. */
  const guardProblems = (): string[] => {
    const found = deviatingGuardsFromRows(db.all<TriggerRow>(sql.raw(ACTIVE_AUDIT_TRIGGER_QUERY)));
    return [...found.deviating, ...found.unexpected.map((n) => `unexpected:${n}`)];
  };

  const write = (content: HashedFields, now: Date): ActiveAuditRow => {
    // Refuse to write into a table whose guards were removed, weakened or supplemented: the audit trail would no longer be trustworthy.
    if (guardProblems().length > 0) throw new Error("append-only guards are missing, modified or unexpected triggers exist");
    // @fix RA2-N1 | author: writer-A1 BEGIN IMMEDIATE: the write lock is taken first (busy_timeout applies, no BUSY_SNAPSHOT), retried a bounded number of times.
    const healed = sqlite ? [...peekHealNotices(sqlite)] : [];
    const row = retryBusy(() =>
      db.transaction(
        (tx) => {
          if (healed.length > 0) insertChained(tx, healedContent(healed, now), chain);
          return insertChained(tx, content, chain);
        },
        { behavior: "immediate" },
      ),
    );
    // Cleared only after the commit; a rolled-back write keeps the notice for the next attempt.
    if (sqlite && healed.length > 0) clearHealNotices(sqlite);
    return row;
  };

  return {
    chainKeyId: chain?.id,
    record(entry, now = new Date()) {
      try {
        if (!(ACTIVE_AUDIT_ACTIONS as readonly string[]).includes(entry.action)) throw new TypeError("unknown audit action");
        if (!(ACTIVE_AUDIT_OUTCOMES as readonly string[]).includes(entry.outcome)) throw new TypeError("unknown audit outcome");
        return write(
          {
            ts: now.toISOString(),
            action: entry.action,
            ownerId: field("ownerId", entry.ownerId, true) as string,
            investigationId: field("investigationId", entry.investigationId, false),
            scanId: field("scanId", entry.scanId, false),
            tool: field("tool", entry.tool, false),
            scopeDigest: field("scopeDigest", entry.scopeDigest, false),
            targetDigest: entry.targets === undefined ? null : digestOf(entry.targets),
            argvDigest: entry.argv === undefined ? null : digestOf(entry.argv),
            targetCount: entry.targets === undefined ? null : entry.targets.length,
            targetDigests: entry.targets === undefined ? null : JSON.stringify(entry.targets.slice(0, MAX_TARGET_DIGESTS).map(targetDigestOf)),
            outcome: entry.outcome,
            detail: serializeDetail(entry.detail),
          },
          now,
        );
      } catch (error) {
        throw new ActiveAuditError(error);
      }
    },
    flushHealNotices() {
      if (!sqlite) return 0;
      const healed = [...peekHealNotices(sqlite)];
      if (healed.length === 0) return 0;
      try {
        retryBusy(() => db.transaction((tx) => insertChained(tx, healedContent(healed, new Date()), chain), { behavior: "immediate" }));
      } catch (error) {
        throw new ActiveAuditError(error);
      }
      clearHealNotices(sqlite);
      return healed.length;
    },
    recordKeyRotation(fromKeyIds) {
      if (!chain) throw new ActiveAuditError(new Error("a key rotation row needs a chain key"));
      try {
        return write(
          {
            ts: new Date().toISOString(),
            action: "key_rotated",
            ownerId: "system",
            investigationId: null,
            scanId: null,
            tool: null,
            scopeDigest: null,
            targetDigest: null,
            argvDigest: null,
            targetCount: null,
            targetDigests: null,
            outcome: "info",
            // Key ids are not secrets, but redact() would mask them (the env variable that lists them has KEYS in its name), so the validated ids are serialized directly.
            detail: JSON.stringify({ keyId: chain.id, from: fromKeyIds.filter((k) => /^(?:[0-9a-f]{8}|none)$/.test(k)) }),
          },
          new Date(),
        );
      } catch (error) {
        throw new ActiveAuditError(error);
      }
    },
    recent: (limit) => db.select().from(activeAudit).orderBy(desc(activeAudit.id)).limit(limit).all(),
    forScan: (scanId) => db.select().from(activeAudit).where(eq(activeAudit.scanId, scanId)).orderBy(activeAudit.id).all(),
    verifyIntegrity(verifyOptions = {}) {
      const missingGuards = guardProblems();
      const stats = { checked: 0, unkeyedRows: 0, unverifiableRows: 0, currentKeyRows: 0 };
      let tailKeyId: string | undefined;
      const result = (ok: boolean, extra: Partial<AuditIntegrity> = {}): AuditIntegrity => ({
        ok,
        ...stats,
        missingGuards,
        keyed: chain !== undefined,
        ...(tailKeyId !== undefined ? { tailKeyId } : {}),
        ...extra,
      });
      const fail = (reason: NonNullable<AuditIntegrity["reason"]>, brokenAtId: number, extra: Partial<AuditIntegrity> = {}): AuditIntegrity =>
        result(false, { reason, brokenAtId, ...extra });

      // Ids are assigned from 1 upwards; a row at or below 0 was written around the application.
      const forged = db.select({ id: activeAudit.id }).from(activeAudit).where(lte(activeAudit.id, 0)).orderBy(asc(activeAudit.id)).limit(1).get();
      if (forged) return fail("forged_id", forged.id);

      let expectedPrev = AUDIT_GENESIS_HASH;
      let chained = false;
      let sawKeyed = false;
      let cursor = 0;
      for (;;) {
        const page = db.select().from(activeAudit).where(gt(activeAudit.id, cursor)).orderBy(asc(activeAudit.id)).limit(500).all();
        for (const row of page) {
          cursor = row.id;
          if (row.rowHash === null) {
            if (chained) return fail("unchained_row", row.id);
            continue;
          }
          if (row.prevHash === null || !safeEqualHex(row.prevHash, expectedPrev)) return fail("chain", row.id);
          const keyId = row.chainKey ?? UNKEYED;
          if (keyId === UNKEYED) {
            if (sawKeyed) return fail("downgrade", row.id);
            // @fix RA3-N3 | author: writer-A1 a keyed verifier takes unkeyed rows only if the operator accepts "none".
            if (chain && !accepted.has(UNKEYED)) return fail("unaccepted_key", row.id, { offendingKeyId: UNKEYED });
            if (!safeEqualHex(chainHash(row.prevHash, contentOf(row), undefined), row.rowHash)) return fail("content", row.id);
            stats.unkeyedRows += 1;
          } else {
            sawKeyed = true;
            if (chain && keyId === chain.id) {
              if (!safeEqualHex(chainHash(row.prevHash, contentOf(row), chain), row.rowHash)) return fail("content", row.id);
              stats.currentKeyRows += 1;
            } else {
              if (chain && !accepted.has(keyId)) return fail("unaccepted_key", row.id, { offendingKeyId: keyId });
              // Older keys may only precede the current one; an older-key row after a current-key row is a relabelled tail.
              if (chain && stats.currentKeyRows > 0) return fail("downgrade", row.id, { offendingKeyId: keyId });
              stats.unverifiableRows += 1;
            }
          }
          tailKeyId = keyId;
          expectedPrev = row.rowHash;
          chained = true;
          stats.checked += 1;
        }
        if (page.length < 500) break;
      }
      // The newest row must be under the current key (relabelling only the tail is the cheapest forgery).
      if (chain && chained && tailKeyId !== chain.id && !verifyOptions.allowForeignTail) return fail("stale_tail", cursor, { offendingKeyId: tailKeyId });
      if (missingGuards.length > 0) return result(false, { reason: "missing_guard" });
      return result(true);
    },
  };
}

/** Audit log on the process-wide database, keyed with ACTIVE_VERIFY_SECRET when active mode is configured. */
export function getActiveAuditLog(): ActiveAuditLog {
  const active = getEnv().active;
  return createActiveAuditLog(getDb(), {
    ...(active.verifySecret ? { chainSecret: active.verifySecret } : {}),
    acceptKeys: active.auditAcceptKeys,
  });
}

/**
 * Runs `act` between two audit rows. The `started` row is written first and its failure aborts before `act` is called;
 * the closing row (`ok` or `error`) is written in `finally` order, so no error path skips it. A failing closing row is
 * logged but never replaces the action's own result or error, because the action has already happened.
 */
export async function runAudited<T>(
  log: ActiveAuditLog,
  entry: Omit<ActiveAuditEntry, "outcome">,
  act: () => T | Promise<T>,
  endAction: ActiveAuditAction = entry.action,
): Promise<T> {
  log.record({ ...entry, outcome: "started" });
  const close = (outcome: ActiveAuditOutcome, detail?: unknown): void => {
    try {
      log.record({ ...entry, action: endAction, outcome, ...(detail !== undefined ? { detail } : {}) });
    } catch (error) {
      console.error(`[active] closing audit row failed: ${redact(error)}`);
    }
  };
  try {
    const result = await act();
    close("ok");
    return result;
  } catch (error) {
    close("error", { error: redact(error).slice(0, 300) });
    throw error;
  }
}
