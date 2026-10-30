// @part A1 Active-mode foundation | author: writer-A1
import { z } from "zod";
import { HARD_CAPS, type ActiveConfig } from "./config";
import { ActiveDeniedError, type DenyReason } from "./errors";
import { registerGrant } from "./grantRegistry";
import {
  BudgetSchema,
  computeScopeDigest,
  deny,
  monoMs,
  parseIsoStrict,
  ScopeSnapshotSchema,
  TargetSchema,
  targetKey,
  TOOL_ID,
  wallMs,
  type ActiveGrant,
  type ActiveTarget,
  type ActiveToolId,
  type Budget,
  type GrantDeps,
  type ProofRef,
  type ScopeSnapshot,
  type Tier,
} from "./grantTypes";

/**
 * The ONLY constructor of the ActiveGrant capability (executors recognise grants with `assertGrant`, which lives in
 * `assertGrant.ts`, and cannot mint).
 *
 * A grant is a frozen object registered in a module-private WeakMap (`grantRegistry.ts`), so it is recognised by identity:
 * an object literal, a spread, `structuredClone`, a JSON round trip, a proxy or `Object.create(grant)` is refused at
 * runtime whatever its fields say.
 *
 * WHO MAY CALL THIS. `GrantDeps` carries every check (switch, kill file, verification, scan state, ledger, audit, clock).
 * A caller that supplies its own deps can void them all, so production code must never build deps itself: the orchestrator
 * obtains them from `getGrantDeps()` in `runtime.ts`, the one place that constructs them from the real singletons. Tests
 * may pass stubs. `boundaries.test.ts` fails if any other module imports this file.
 *
 * `mintGrant` is synchronous on purpose: the flag, kill switch, cancel, verification, ledger and audit steps run in one
 * tick, so nothing can interleave between "checked" and "granted".
 */

function hostCovered(host: string, proofs: readonly ProofRef[]): boolean {
  return proofs.some((p) => (p.kind === "host" && p.value === host) || (p.kind === "domain" && (host === p.value || host.endsWith(`.${p.value}`))));
}

function checkTargets(scope: ScopeSnapshot, targets: readonly ActiveTarget[], tier: Tier, caps: ActiveConfig["caps"]): ProofRef[] {
  if (targets.length === 0) deny("invalid_request");
  const hostTargets = targets.filter((t) => t.kind === "host").length;
  if (hostTargets > caps.maxHosts || targets.length - hostTargets > caps.maxIps) deny("invalid_request");
  const seen = new Set<string>();
  const refs: ProofRef[] = [];
  for (const target of targets) {
    const key = targetKey(target);
    if (seen.has(key)) deny("invalid_request");
    seen.add(key);
    if (target.kind === "host") {
      const entry = scope.hosts.find((h) => h.host === target.host);
      if (!entry) deny("target_not_in_scope");
      if (!(entry.tiers as readonly Tier[]).includes(tier)) deny("tier_insufficient");
      // @fix RA-m3 | author: writer-A1 defence in depth: the proofs must actually cover this name.
      if (!hostCovered(entry.host, entry.proofs)) deny("scope_mismatch");
      refs.push(...entry.proofs);
    } else {
      const entry = scope.ips.find((i) => i.ip === target.ip);
      if (!entry) deny("target_not_in_scope");
      if (!(entry.tiers as readonly Tier[]).includes(tier)) deny("tier_insufficient");
      if (!entry.proofs.some((p) => p.kind === "ip" && p.value === entry.ip)) deny("scope_mismatch");
      const ports = target.ports ?? [];
      // @fix RA-m2 | author: writer-A1 a port scan names its ports; an executor must never default to a list of its own.
      if (ports.length === 0) deny("invalid_request");
      if (ports.length > caps.maxPortsPerIp || ports.some((p) => !entry.ports.includes(p))) deny("target_not_in_scope");
      refs.push(...entry.proofs);
    }
  }
  return refs;
}

/** Latest instant (ms) the proofs allow: each must be verified, unexpired and re-checked within the freshness window. */
function proofsValidUntil(deps: GrantDeps, ownerId: string, refs: readonly ProofRef[], at: number): number {
  let until = Number.POSITIVE_INFINITY;
  for (const ref of refs) {
    const record = deps.verifications.find(ownerId, ref);
    if (!record) deny("verification_missing");
    const checked = parseIsoStrict(record.lastCheckedAt);
    const expires = parseIsoStrict(record.expiresAt);
    const fresh =
      record.status === "verified" &&
      Number.isFinite(checked) &&
      Number.isFinite(expires) &&
      expires > at &&
      checked <= at + HARD_CAPS.clockSkewMs &&
      at - checked <= HARD_CAPS.verificationFreshMs;
    if (!fresh) deny("verification_stale");
    until = Math.min(until, expires, checked + HARD_CAPS.verificationFreshMs);
  }
  return until;
}

function mintChecked(scopeInput: unknown, tool: unknown, targetsInput: unknown, budgetInput: unknown, deps: GrantDeps): ActiveGrant {
  const config = deps.config();
  if (!config.enabled) deny("disabled");
  if (deps.killSwitch.refresh()) deny("kill_switch");

  const scopeParsed = ScopeSnapshotSchema.safeParse(scopeInput);
  if (!scopeParsed.success) deny("invalid_request");
  const scope = scopeParsed.data;
  const targetsParsed = z.array(TargetSchema).max(600).safeParse(targetsInput);
  if (!targetsParsed.success) deny("invalid_request");
  const budgetParsed = BudgetSchema.safeParse(budgetInput);
  if (!budgetParsed.success) deny("budget_invalid");
  if (typeof tool !== "string" || !TOOL_ID.test(tool)) deny("unknown_tool");

  if (deps.scans.isCancelled(scope.scanId)) deny("scan_cancelled");
  const { digest, ...body } = scope;
  if (computeScopeDigest(body) !== digest || deps.scans.scopeDigest(scope.scanId) !== digest) deny("scope_mismatch");
  const at = wallMs(deps);
  const scopeExpires = parseIsoStrict(scope.expiresAt);
  if (scopeExpires <= at || parseIsoStrict(scope.computedAt) > at + HARD_CAPS.clockSkewMs) deny("scope_expired");

  const tier = deps.toolTier(tool);
  if (tier === undefined) deny("unknown_tool");
  const refs = checkTargets(scope, targetsParsed.data, tier, config.caps);
  const proofsUntil = proofsValidUntil(deps, scope.ownerId, refs, at);

  const budget = budgetParsed.data;
  // @fix RA-m1 | author: writer-A1 the grant never outlives the scope or the freshness of the proofs it rests on.
  const lifetimeMs = Math.min(budget.timeoutMs, HARD_CAPS.maxGrantMs, scopeExpires - at, proofsUntil - at);
  if (!(lifetimeMs > 0)) deny("verification_stale");

  // @fix RA-M5 | author: writer-A1 cumulative per-scan / per-target spend; reserved before the audit row, refunded if it fails.
  const reservation = deps.ledger.reserve({ scanId: scope.scanId, targetKeys: targetsParsed.data.map(targetKey), maxRequests: budget.maxRequests });
  if (!reservation) deny("budget_exceeded");
  try {
    // Write-before-act: if the row cannot be written, ActiveAuditError propagates and no grant exists.
    deps.audit.record(
      {
        action: "grant_minted",
        ownerId: scope.ownerId,
        investigationId: scope.investigationId,
        scanId: scope.scanId,
        tool,
        scopeDigest: digest,
        targets: targetsParsed.data,
        outcome: "ok",
        detail: { tier, budget, lifetimeMs, targets: targetsParsed.data.length },
      },
      new Date(at),
    );
  } catch (error) {
    reservation.refund();
    throw error;
  }

  const targets = Object.freeze(
    targetsParsed.data.map((t) => Object.freeze(t.kind === "ip" && t.ports ? { ...t, ports: Object.freeze([...t.ports]) as number[] } : { ...t })),
  );
  const expiresAtMs = at + lifetimeMs;
  const grant = Object.freeze({
    scanId: scope.scanId,
    investigationId: scope.investigationId,
    ownerId: scope.ownerId,
    scopeDigest: digest,
    tool,
    tier,
    targets,
    budget: Object.freeze({ ...budget }),
    issuedAt: new Date(at).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
  }) as unknown as ActiveGrant;
  const mono = monoMs(deps);
  registerGrant(grant, {
    deps,
    scanId: scope.scanId,
    ownerId: scope.ownerId,
    scopeDigest: digest,
    proofs: Object.freeze(refs.map((r) => Object.freeze({ ...r }))),
    expiresAtMs,
    startedMono: mono,
    lifetimeMs,
    targetShare: Math.ceil(budget.maxRequests / targets.length),
    used: new Map(targets.map((t) => [targetKey(t), 0])),
    uses: 0,
    requests: 0,
    tokens: Math.max(budget.ratePerSec * 2, 1),
    tokensAtMono: mono,
  });
  return grant;
}

// @fix RA2-n9, RA3-n3 | author: writer-A1 Refusals are audited, but at most DENIAL_ROWS_PER_WINDOW per scan per minute. The refusals
// beyond that are counted and the count is PERSISTED: a summary row is written when the window closes (timer), when the orchestrator
// calls flushDenialSummaries(scanId) at scan end, or when the tracking entry is evicted, and the count is also carried into the next
// denial row. So a burst followed by silence still leaves its total in the audit table, while the table cannot grow without bound.
const DENIAL_ROWS_PER_WINDOW = 20;
const DENIAL_WINDOW_MS = 60_000;
const MAX_TRACKED_SCANS = 1_000;

interface DenialWindow {
  start: number;
  rows: number;
  suppressed: number;
  audit: GrantDeps["audit"];
  ownerId: string;
  investigationId?: string;
  scanId: string;
  timer?: ReturnType<typeof setTimeout>;
}
const denialWindows = new Map<string, DenialWindow>();

function writeSummary(w: DenialWindow): void {
  if (w.timer) clearTimeout(w.timer);
  delete w.timer;
  if (w.suppressed === 0) return;
  const suppressed = w.suppressed;
  w.suppressed = 0;
  try {
    w.audit.record({
      action: "grant_denied",
      ownerId: w.ownerId,
      scanId: w.scanId,
      ...(w.investigationId !== undefined ? { investigationId: w.investigationId } : {}),
      outcome: "denied",
      detail: { summary: true, suppressedRefusals: suppressed, windowMs: DENIAL_WINDOW_MS },
    });
  } catch {
    w.suppressed += suppressed; // keep the count for the next flush; the refusals themselves already stand
  }
}

/** Writes the pending "N refusals suppressed" summary of a scan (or of every scan) now. The orchestrator calls it when a scan ends. */
export function flushDenialSummaries(scanId?: string): void {
  for (const [id, w] of denialWindows) if (scanId === undefined || id === scanId) writeSummary(w);
}

/** Whether a denial row may be written now for this scan; also returns how many were suppressed since the last row. */
function denialBudget(ctx: Omit<DenialWindow, "start" | "rows" | "suppressed" | "timer">, at: number): { write: boolean; suppressed: number } {
  let w = denialWindows.get(ctx.scanId);
  if (!w || at - w.start >= DENIAL_WINDOW_MS || at < w.start) {
    if (w) writeSummary(w); // the window closed: its suppressed total must not be lost
    else if (denialWindows.size >= MAX_TRACKED_SCANS) {
      const oldest = denialWindows.keys().next().value as string;
      const evicted = denialWindows.get(oldest);
      if (evicted) writeSummary(evicted);
      denialWindows.delete(oldest);
    }
    w = { ...ctx, start: at, rows: 0, suppressed: w?.suppressed ?? 0 };
    denialWindows.set(ctx.scanId, w);
  }
  if (w.rows >= DENIAL_ROWS_PER_WINDOW) {
    w.suppressed += 1;
    if (!w.timer) {
      const target = w;
      target.timer = setTimeout(() => writeSummary(target), Math.max(0, target.start + DENIAL_WINDOW_MS - at) + 50);
      target.timer.unref();
    }
    return { write: false, suppressed: 0 };
  }
  w.rows += 1;
  const suppressed = w.suppressed;
  w.suppressed = 0;
  return { write: true, suppressed };
}

export function resetDenialWindowsForTests(): void {
  for (const w of denialWindows.values()) if (w.timer) clearTimeout(w.timer);
  denialWindows.clear();
}

function auditDenial(scope: unknown, tool: unknown, reason: DenyReason, deps: GrantDeps): void {
  const s = (typeof scope === "object" && scope !== null ? scope : {}) as { ownerId?: unknown; scanId?: unknown; investigationId?: unknown };
  if (typeof s.ownerId !== "string" || s.ownerId.length === 0) return;
  const budget = denialBudget(
    { scanId: typeof s.scanId === "string" ? s.scanId : "", ownerId: s.ownerId, audit: deps.audit, ...(typeof s.investigationId === "string" ? { investigationId: s.investigationId } : {}) },
    wallMs(deps),
  );
  if (!budget.write) return;
  try {
    deps.audit.record({
      action: "grant_denied",
      ownerId: s.ownerId,
      ...(typeof s.scanId === "string" ? { scanId: s.scanId } : {}),
      ...(typeof s.investigationId === "string" ? { investigationId: s.investigationId } : {}),
      ...(typeof tool === "string" && TOOL_ID.test(tool) ? { tool } : {}),
      outcome: "denied",
      detail: budget.suppressed > 0 ? { reason, suppressedSinceLastRow: budget.suppressed } : { reason },
    });
  } catch {
    // The refusal already stands; a failing denial row must not mask it.
  }
}

/**
 * Mints a grant for `tool` over `targets` inside `scope`. Throws ActiveDeniedError (or ActiveAuditError) unless:
 * the env switch is on, the kill file is absent, the scan is not cancelled, the scope digest is internally consistent
 * and equals the stored one, the scope has not expired, the tool is known, every target is in the scope with the tier the
 * tool needs (and the proofs cover it; port scans name their ports), every ownership proof behind those targets was
 * re-checked within the freshness window, the budget is inside the hard caps, the per-scan and per-target ledger accepts
 * it, and the `grant_minted` audit row was written. The grant's lifetime is the smallest of the budget timeout, the scope
 * expiry, the proofs' freshness window and 30 minutes.
 * Refusals (except "disabled" and "audit_failed") are audited best-effort as `grant_denied`.
 */
export function mintGrant(scope: ScopeSnapshot, tool: ActiveToolId, targets: readonly ActiveTarget[], budget: Budget, deps: GrantDeps): ActiveGrant {
  try {
    return mintChecked(scope, tool, targets, budget, deps);
  } catch (error) {
    if (error instanceof ActiveDeniedError && error.reason !== "disabled" && error.reason !== "audit_failed") auditDenial(scope, tool, error.reason, deps);
    throw error;
  }
}
