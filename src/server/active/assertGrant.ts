// @part A1 Active-mode foundation | author: writer-A1
import { grantStateOf } from "./grantRegistry";
import { deny, monoMs, parseIsoStrict, targetKey, wallMs, type ActiveGrant, type ActiveTarget } from "./grantTypes";

/**
 * What one executor call is about to spend.
 *
 * Chunking contract: requests are charged to the target that receives them, so a call names its target(s).
 * - `{ target, requests }` charges one target; `{ byTarget: { [targetKey]: n } }` charges several in one call (one use).
 * - A target is an `ActiveTarget` from `grant.targets` or its key (`h:<host>` / `i:<ip>`). Any other target is refused
 *   (`target_not_in_scope`), and requests without a target are refused (`invalid_request`).
 * - A target may consume at most `ceil(budget.maxRequests / grant.targets.length)` requests over the life of the grant.
 * - A single call may spend at most `maxBatchRequests(grant)` requests (two seconds of `ratePerSec`). A larger batch is
 *   refused for good with `batch_too_large` (waiting cannot help): split it. A batch that fits but exceeds the tokens
 *   currently available is `rate_limited`: wait and retry. Executors that spawn an external binary rely on its own rate
 *   flags and call with `requests: 0`, or with the planned total per chunk when it is at most `maxBatchRequests`.
 */
export interface GrantUse {
  target?: ActiveTarget | string;
  requests?: number;
  byTarget?: Readonly<Record<string, number>>;
}

/** Largest number of requests a single `assertGrant` call may charge for this grant (the token bucket capacity). */
export function maxBatchRequests(grant: ActiveGrant): number {
  return Math.max(1, Math.floor(grant.budget.ratePerSec * 2));
}

const bucketCapacity = (ratePerSec: number): number => Math.max(ratePerSec * 2, 1);

/**
 * Executor entry check; every function that spawns a process or opens a socket toward a target calls it first.
 * It lives apart from `mintGrant` so that executors can import it without being able to mint.
 *
 * Throws ActiveDeniedError unless `grant` was minted by `mintGrant` in this module instance, and, on every call:
 * - its lifetime has not ended (the grant lives at most `min(budget.timeoutMs, scope expiry, verification freshness,
 *   30 min)` from minting; both the wall clock and a monotonic clock are consulted, so an NTP step cannot extend it);
 * - active mode is still on, the kill file is absent (cached for at most 1 s, so a stop takes effect within about a
 *   second) and the scan is not cancelled;
 * - the scope digest still equals the stored one (the scope was not replaced) and every ownership proof behind the
 *   targets is still `verified` and unexpired (a revoked or lapsed asset stops working at the next call);
 * - the call fits the budget: one use per call, the requests against `maxRequests` and against the share of each named
 *   target, and a token bucket for `ratePerSec` with a two-second burst (see `GrantUse` for the chunking contract).
 * A refused call is not charged.
 */
export function assertGrant(grant: unknown, use: GrantUse = {}): asserts grant is ActiveGrant {
  const state = grantStateOf(grant);
  if (!state) deny("not_a_grant");
  const g = grant as ActiveGrant;
  const deps = state.deps;
  const wall = wallMs(deps);
  const mono = monoMs(deps);
  if (wall >= state.expiresAtMs || mono - state.startedMono >= state.lifetimeMs || mono < state.startedMono) deny("grant_expired");
  if (!deps.config().enabled) deny("disabled");
  if (deps.killSwitch.isTripped()) deny("kill_switch");
  if (deps.scans.isCancelled(state.scanId)) deny("scan_cancelled");
  if (deps.scans.scopeDigest(state.scanId) !== state.scopeDigest) deny("scope_mismatch");
  for (const ref of state.proofs) {
    const record = deps.verifications.find(state.ownerId, ref);
    if (!record) deny("verification_missing");
    if (record.status !== "verified" || !(parseIsoStrict(record.expiresAt) > wall)) deny("verification_stale");
  }

  // @fix RA2-n6 | author: writer-A1 charges per target, by use.
  const charges: [string, number][] = [];
  if (use.byTarget !== undefined) {
    if (use.requests !== undefined || use.target !== undefined) deny("invalid_request");
    for (const [key, n] of Object.entries(use.byTarget)) charges.push([key, n]);
  } else {
    const requests = use.requests ?? 0;
    if (requests !== 0) {
      if (use.target === undefined) deny("invalid_request");
      charges.push([typeof use.target === "string" ? use.target : targetKey(use.target), requests]);
    } else if (!Number.isSafeInteger(requests)) {
      deny("budget_invalid");
    }
  }
  let total = 0;
  for (const [key, n] of charges) {
    if (!state.used.has(key)) deny("target_not_in_scope");
    if (!Number.isSafeInteger(n) || n < 0) deny("budget_invalid");
    if ((state.used.get(key) as number) + n > state.targetShare) deny("budget_exceeded");
    total += n;
  }
  if (!Number.isSafeInteger(total)) deny("budget_invalid");
  if (state.uses + 1 > g.budget.maxUses || state.requests + total > g.budget.maxRequests) deny("budget_exceeded");

  // @fix RA2-n8 | author: writer-A1 a batch larger than the burst can never succeed: say so instead of "rate_limited" forever.
  const capacity = bucketCapacity(g.budget.ratePerSec);
  if (total > capacity) deny("batch_too_large");
  const tokens = Math.min(capacity, state.tokens + ((mono - state.tokensAtMono) / 1000) * g.budget.ratePerSec);
  if (total > tokens) deny("rate_limited");

  state.uses += 1;
  state.requests += total;
  for (const [key, n] of charges) state.used.set(key, (state.used.get(key) as number) + n);
  state.tokens = tokens - total;
  state.tokensAtMono = mono;
}
