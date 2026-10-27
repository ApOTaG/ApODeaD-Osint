// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { desc, eq } from "drizzle-orm";
import type { DbHandle } from "./client";
import { auditLog, type AuditRow } from "./schema";

export const AUDIT_ACTIONS = ["created", "refused", "rejected", "expand", "retry", "cancel"] as const;
export type AuditAction = (typeof AUDIT_ACTIONS)[number];

export interface AuditEntry {
  action: AuditAction;
  clientId: string;
  clientIp: string;
  /** Seed exactly as the client submitted it. */
  seed: string;
  normalizedSeed?: string;
  seedType?: string;
  scopeBasis?: string;
  scopeStatement?: string;
  investigationId?: string;
  detail?: string;
}

export interface AuditLog {
  /** Synchronous insert: when this returns the row is committed, so callers can order work after it. */
  record(entry: AuditEntry, now?: Date): AuditRow;
  recent(limit: number): AuditRow[];
  forInvestigation(investigationId: string): AuditRow[];
}

const MAX_DETAIL = 500;

export function createAuditLog({ db }: Pick<DbHandle, "db">): AuditLog {
  return {
    record(entry, now = new Date()) {
      return db
        .insert(auditLog)
        .values({
          ts: now.toISOString(),
          clientId: entry.clientId,
          clientIp: entry.clientIp,
          seed: entry.seed,
          normalizedSeed: entry.normalizedSeed ?? null,
          seedType: entry.seedType ?? null,
          scopeBasis: entry.scopeBasis ?? null,
          scopeStatement: entry.scopeStatement ?? null,
          action: entry.action,
          investigationId: entry.investigationId ?? null,
          detail: entry.detail?.slice(0, MAX_DETAIL) ?? null,
        })
        .returning()
        .get();
    },
    recent: (limit) => db.select().from(auditLog).orderBy(desc(auditLog.id)).limit(limit).all(),
    forInvestigation: (investigationId) =>
      db.select().from(auditLog).where(eq(auditLog.investigationId, investigationId)).orderBy(auditLog.id).all(),
  };
}

export interface RejectionThrottleOptions {
  /** Rejection rows one client may add per window. */
  perClient?: number;
  /** Rejection rows all clients together may add per window. */
  global?: number;
  windowMs?: number;
  /** Bound on remembered clients. */
  maxClients?: number;
}

export interface ThrottleDecision {
  /** Whether this rejection gets its own row. */
  write: boolean;
  /** Summary lines to record as extra rows (suppression started / how many were suppressed). */
  notices: string[];
}

interface Window {
  start: number;
  written: number;
  suppressed: number;
}

const fresh = (now: number): Window => ({ start: now, written: 0, suppressed: 0 });

/**
 * The audit table is append-only, so floods of invalid requests (a client rotating headers to look new) must not
 * be able to grow it without bound. Rejections beyond a per-client and a global budget per window are dropped and
 * summarised by notice rows. Accepted and refused-seed requests are never throttled (they bypass this class).
 */
export class RejectionThrottle {
  private readonly clients = new Map<string, Window>();
  private global: Window = fresh(0);
  private readonly perClient: number;
  private readonly globalLimit: number;
  private readonly windowMs: number;
  private readonly maxClients: number;

  constructor(opts: RejectionThrottleOptions = {}) {
    this.perClient = opts.perClient ?? 5;
    this.globalLimit = opts.global ?? 120;
    this.windowMs = opts.windowMs ?? 60_000;
    this.maxClients = opts.maxClients ?? 10_000;
  }

  decide(clientId: string, nowMs: number): ThrottleDecision {
    const notices: string[] = [];
    if (nowMs - this.global.start >= this.windowMs) {
      if (this.global.suppressed > 0) notices.push(`${this.global.suppressed} rejections suppressed (global limit) in the previous window`);
      this.global = fresh(nowMs);
    }
    let client = this.clients.get(clientId);
    if (!client || nowMs - client.start >= this.windowMs) {
      if (client && client.suppressed > 0) notices.push(`${client.suppressed} rejections from this client suppressed in the previous window`);
      client = fresh(nowMs);
      this.clients.set(clientId, client);
      this.prune(nowMs);
    }
    if (client.written >= this.perClient) {
      if (client.suppressed === 0) notices.push("further rejections from this client are suppressed for the rest of the window");
      client.suppressed += 1;
      return { write: false, notices };
    }
    if (this.global.written >= this.globalLimit) {
      if (this.global.suppressed === 0) notices.push("global rejection limit reached; further rejections are suppressed for the rest of the window");
      this.global.suppressed += 1;
      return { write: false, notices };
    }
    client.written += 1;
    this.global.written += 1;
    return { write: true, notices };
  }

  private prune(nowMs: number): void {
    if (this.clients.size <= this.maxClients) return;
    for (const [id, window] of this.clients) if (nowMs - window.start >= this.windowMs) this.clients.delete(id);
    // Still too many live clients: forget the oldest half (insertion order).
    let excess = this.clients.size - Math.floor(this.maxClients / 2);
    for (const id of this.clients.keys()) {
      if (excess-- <= 0) break;
      this.clients.delete(id);
    }
  }
}
