// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Non-blocking token-bucket gate for active-mode requests: per owner, per target host and (optionally) per
 * owner+target pair. `take` consumes one token from every applicable bucket or none, and tells the caller how long to
 * wait when it refuses, so nothing sleeps inside the gate and a refusal never costs a token.
 *
 * Keys are normalized (case, IDN, trailing dot, surrounding whitespace) so respelling a host cannot buy a second budget.
 *
 * @fix RA-m15 | author: writer-A2
 * Memory is bounded without letting key flooding erase debt: only a successful `take` inserts a key (refusals and `peek`
 * never do), and when a map is full only buckets that have refilled to capacity (they carry no debt, forgetting them
 * changes nothing) are evicted. If every tracked bucket is still indebted, a NEW key is refused instead of evicting one;
 * existing keys keep working. The refusal reports the time until the first bucket becomes evictable.
 *
 * @fix RA2-n11 | author: writer-A2
 * Trade-off, stated: a flood of N distinct owners that each consume one token fills the owner map with indebted buckets, and
 * new owners are then refused until the first slot refills (up to the refill time of the bucket, e.g. minutes for 10/hour).
 * That is the fail-closed answer to the eviction bypass, but with a cookie-only identity it is a denial of service for
 * verification. Deployments that expect hostile traffic should put a per-source (client IP) limit in front of the gate and
 * raise `maxKeys`; accounts (A11) remove the cheap Sybil identities. While the map is full of indebted buckets the scan for
 * an evictable one runs at most once per refill interval (`noEvictBefore`), so a flood costs O(1) per request, not O(n).
 *
 * Wire-up: `core/pinnedHttp` takes `rateLimit: gate.asPinnedHook()`; the scan orchestrator uses `take` for chunk budgets.
 */
import { domainToASCII } from "node:url";

export interface BucketSpec {
  /** Tokens added per `perMs`. */
  requests: number;
  perMs: number;
  /** Bucket capacity (defaults to `requests`). */
  burst?: number;
}

export interface RateGateSpec {
  perOwner?: BucketSpec;
  perHost?: BucketSpec;
  /** One bucket per (owner, host) pair, e.g. "1 per 15 s per value". */
  perPair?: BucketSpec;
}

export type GateScope = "owner" | "host" | "pair";

export type GateDecision = { allowed: true } | { allowed: false; scope: GateScope; retryAfterMs: number };

export interface RateGateOptions {
  now?: () => number;
  /** Maximum tracked keys per scope (default 10 000). */
  maxKeys?: number;
}

export interface RateGate {
  /** Consumes one token (or `cost` tokens) from every configured bucket, or none. */
  take(key: { ownerId: string; host: string }, cost?: number): GateDecision;
  /** Same without consuming and without tracking new keys. */
  peek(key: { ownerId: string; host: string }, cost?: number): GateDecision;
  /** Adapter for `PinnedDeps.rateLimit` (the hostname is the host key). */
  asPinnedHook(): (key: { ownerId: string; hostname: string }) => boolean;
  /** Number of tracked keys per scope (for tests and diagnostics). */
  size(): Record<GateScope, number>;
}

interface Bucket {
  tokens: number;
  last: number;
}

class BucketMap {
  private readonly map = new Map<string, Bucket>();
  /** While now < this, no bucket can be evictable (buckets only refill with time), so the O(n) scan is skipped. */
  private noEvictBefore = 0;
  private readonly capacity: number;
  private readonly refillPerMs: number;

  constructor(
    spec: BucketSpec,
    private readonly maxKeys: number,
  ) {
    const capacity = spec.burst ?? spec.requests;
    if (!(spec.requests > 0) || !(spec.perMs > 0) || !(capacity >= 1)) throw new RangeError("bucket requires requests > 0, perMs > 0 and burst >= 1");
    this.capacity = capacity;
    this.refillPerMs = spec.requests / spec.perMs;
  }

  private projected(bucket: Bucket, now: number): number {
    return Math.min(this.capacity, bucket.tokens + Math.max(0, now - bucket.last) * this.refillPerMs);
  }

  /** Oldest key whose bucket has refilled to capacity (no debt), or undefined. */
  private evictable(now: number): string | undefined {
    if (now < this.noEvictBefore) return undefined;
    let soonest = Number.POSITIVE_INFINITY;
    for (const [k, b] of this.map) {
      const tokens = this.projected(b, now);
      if (tokens >= this.capacity) return k;
      soonest = Math.min(soonest, (this.capacity - tokens) / this.refillPerMs);
    }
    this.noEvictBefore = now + Math.max(1, Math.ceil(soonest));
    return undefined;
  }

  /** Milliseconds until some bucket can be evicted; only meaningful right after `evictable` returned undefined. */
  private untilEvictable(now: number): number {
    return Math.max(1, this.noEvictBefore - now);
  }

  /** Milliseconds until `cost` tokens are available for `key` (0 = now). Never mutates the map. */
  wait(key: string, now: number, cost: number): number {
    if (cost > this.capacity) return Number.POSITIVE_INFINITY;
    const existing = this.map.get(key);
    if (existing) {
      const tokens = this.projected(existing, now);
      return tokens >= cost ? 0 : Math.ceil((cost - tokens) / this.refillPerMs);
    }
    // Unknown key: a full bucket, but only if there is room (or an evictable bucket) to track it.
    if (this.map.size < this.maxKeys || this.evictable(now) !== undefined) return 0;
    return this.untilEvictable(now);
  }

  /** Consumes `cost` tokens; call only after `wait` returned 0 for the same `now`. */
  consume(key: string, now: number, cost: number): void {
    const existing = this.map.get(key);
    let bucket: Bucket;
    if (existing) {
      this.map.delete(key);
      bucket = { tokens: this.projected(existing, now), last: now };
    } else {
      if (this.map.size >= this.maxKeys) {
        const victim = this.evictable(now);
        if (victim === undefined) throw new Error("rate gate full of indebted buckets"); // unreachable after wait() === 0
        this.map.delete(victim);
      }
      bucket = { tokens: this.capacity, last: now };
    }
    bucket.tokens -= cost;
    this.map.set(key, bucket);
  }

  get size(): number {
    return this.map.size;
  }
}

/** Case, IDN, trailing dot and whitespace insensitive key; an unparsable host keeps its lowercase text. */
export function normalizeGateKey(value: string): string {
  const v = String(value).trim().toLowerCase().replace(/\.$/, "");
  return domainToASCII(v) || v;
}

export function createRateGate(spec: RateGateSpec, opts: RateGateOptions = {}): RateGate {
  const now = opts.now ?? Date.now;
  const maxKeys = Math.max(1, opts.maxKeys ?? 10_000);
  const owner = spec.perOwner ? new BucketMap(spec.perOwner, maxKeys) : undefined;
  const host = spec.perHost ? new BucketMap(spec.perHost, maxKeys) : undefined;
  const pair = spec.perPair ? new BucketMap(spec.perPair, maxKeys) : undefined;

  function evaluate(key: { ownerId: string; host: string }, cost: number): { decision: GateDecision; keys: [BucketMap, string][]; t: number } {
    if (!(cost >= 1) || !Number.isFinite(cost)) throw new RangeError("cost must be a finite number >= 1");
    const t = now();
    const h = normalizeGateKey(key.host);
    const checks: [GateScope, BucketMap | undefined, string][] = [
      ["pair", pair, `p:${key.ownerId}|${h}`],
      ["owner", owner, `o:${key.ownerId}`],
      ["host", host, `h:${h}`],
    ];
    const keys: [BucketMap, string][] = [];
    let worst: { scope: GateScope; retryAfterMs: number } | undefined;
    for (const [scope, map, k] of checks) {
      if (!map) continue;
      keys.push([map, k]);
      const wait = map.wait(k, t, cost);
      if (wait > 0 && (!worst || wait > worst.retryAfterMs)) worst = { scope, retryAfterMs: wait };
    }
    return { decision: worst ? { allowed: false, ...worst } : { allowed: true }, keys, t };
  }

  const gate: RateGate = {
    take(key, cost = 1) {
      const { decision, keys, t } = evaluate(key, cost);
      if (decision.allowed) for (const [map, k] of keys) map.consume(k, t, cost);
      return decision;
    },
    peek: (key, cost = 1) => evaluate(key, cost).decision,
    asPinnedHook: () => (k) => gate.take({ ownerId: k.ownerId, host: k.hostname }).allowed,
    size: () => ({ owner: owner?.size ?? 0, host: host?.size ?? 0, pair: pair?.size ?? 0 }),
  };
  return gate;
}
