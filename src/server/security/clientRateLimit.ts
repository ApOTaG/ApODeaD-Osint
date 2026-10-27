// @part W10 export/report/diff/security headers | author: writer-10
/**
 * Per-client rate limiting for /api/*. Edge-runtime safe (no node:* imports).
 *
 * Environment (read by the middleware via literal `process.env.X` accesses):
 * - RATE_LIMIT_PER_MIN     requests per minute per client (default 60). POST /api/investigations is fixed at 5/min.
 * - TRUSTED_PROXY          "1" or "true" (case-insensitive, same parser semantics as core/env.ts). Set ONLY when
 *                          every request reaches the app through a reverse proxy you control that APPENDS the
 *                          real client address to `x-forwarded-for` (nginx `$proxy_add_x_forwarded_for`, Caddy,
 *                          Traefik). Default off, because the header is client-controlled when the app is
 *                          reachable directly.
 * - TRUSTED_PROXY_HOPS     number of trusted proxies in front of the app (1..10, default 1). The client address is
 *                          the Nth entry counted from the RIGHT of `x-forwarded-for`; entries further left are
 *                          attacker-controlled and ignored.
 *
 * Client identification, strongest first:
 *  1. Verified: the address from the trusted proxy hop. It must be a strictly valid IPv4/IPv6 literal (parsed with
 *     the SSRF module's parsers; junk such as "a" or "deadbeef" is rejected). IPv6 is keyed by its /64 so a
 *     single allocation cannot rotate keys; IPv4-mapped IPv6 collapses to the IPv4 address.
 *  2. Unverified: a random first-party `apo_cid` cookie issued by the middleware to page requests (browsers send it
 *     on every same-origin API call and SSE connection), else a hash of stable request headers. Unverified
 *     clients can mint fresh identities, so they additionally share a generous GLOBAL ceiling
 *     (GLOBAL_MULTIPLIER x the per-client limit) that bounds a flood without letting one client exhaust the
 *     quota of everyone (they only hit that ceiling if the whole population does).
 *
 * Limits of the no-proxy default (TRUSTED_PROXY unset): an Edge middleware has no socket address, so identities are
 * client-supplied (cookie / headers) and a non-browser client can simply mint a new one per request. The per-client
 * limit is therefore best-effort; the real bound is the shared global ceiling, GLOBAL_MULTIPLIER x the limit
 * (1200/min for general calls at the default 60, 100/min for creating investigations). Behind a trusted proxy the
 * per-client limit is enforced on the verified address. Cookie: `apo_cid` is a random session cookie used only for
 * this limiter (strictly necessary, no tracking, discarded with the browser session).
 *
 * Memory is bounded. Verified and unverified keys live in separate tables, and a full table NEVER evicts live
 * counters: expired entries are purged, and keys that still do not fit are counted in a shared overflow bucket
 * instead. So a flood of distinct keys cannot reset a victim's counter. Counters are per runtime instance. The
 * client key is never logged.
 */
import type { ApiError } from "@/server/core/types";
import { formatIPv4, formatIPv6, maskIPv6, parseIPv4, parseIPv6 } from "@/server/core/ssrf";

const WINDOW_MS = 60_000;
const DEFAULT_LIMIT_PER_MIN = 60;
const CREATE_LIMIT_PER_MIN = 5;
const MAX_TRACKED_KEYS = 10_000;
/** Unverified clients and untracked overflow share a ceiling of this multiple of the per-client limit. */
export const GLOBAL_MULTIPLIER = 20;
const MAX_FORWARDED_LENGTH = 512;
const MAX_HOPS = 10;
export const CLIENT_ID_COOKIE = "apo_cid";

interface Entry {
  windowStart: number;
  count: number;
  prev: number;
}

export interface LimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSec: number;
}

/** Rolls the entry forward to `at` (pure; does not mutate). */
function rollover(entry: Entry, at: number): Entry {
  const elapsed = at - entry.windowStart;
  if (elapsed >= 2 * WINDOW_MS) return { windowStart: at, count: 0, prev: 0 };
  if (elapsed >= WINDOW_MS) return { windowStart: entry.windowStart + WINDOW_MS, count: 0, prev: entry.count };
  return entry;
}

/** Sliding-window counter estimate: previous window weighted by the remaining overlap. */
function estimate(entry: Entry, at: number): number {
  const e = rollover(entry, at);
  return e.prev * (1 - (at - e.windowStart) / WINDOW_MS) + e.count;
}

/**
 * Sliding-window-counter limiter with a bounded key table that never evicts live counters.
 * `hit` returns null when the table is full of live keys and `key` is new (unless `reserved`).
 */
export class SlidingWindowLimiter {
  private readonly entries = new Map<string, Entry>();

  constructor(
    private readonly now: () => number = Date.now,
    private readonly maxKeys: number = MAX_TRACKED_KEYS,
  ) {}

  get size(): number {
    return this.entries.size;
  }

  hit(key: string, limit: number, opts: { reserved?: boolean } = {}): LimitResult | null {
    const at = this.now();
    const existing = this.entries.get(key);
    if (!existing && this.entries.size >= this.maxKeys) {
      this.purgeExpired(at);
      if (this.entries.size >= this.maxKeys && !opts.reserved) return null;
    }
    const entry = existing ? rollover(existing, at) : { windowStart: at, count: 0, prev: 0 };
    // Re-insert so Map order == last-touch order; expired entries are therefore always at the front.
    this.entries.delete(key);
    this.entries.set(key, entry);

    if (estimate(entry, at) < limit) {
      entry.count += 1;
      return { allowed: true, limit, remaining: Math.max(0, Math.floor(limit - estimate(entry, at))), retryAfterSec: 0 };
    }
    return { allowed: false, limit, remaining: 0, retryAfterSec: this.retryAfter(entry, at, limit) };
  }

  private purgeExpired(at: number): void {
    for (const [key, entry] of this.entries) {
      if (at - entry.windowStart < 2 * WINDOW_MS) break;
      this.entries.delete(key);
    }
  }

  /** Smallest whole number of seconds after which a request would be admitted. */
  private retryAfter(entry: Entry, at: number, limit: number): number {
    for (let s = 1; s <= (2 * WINDOW_MS) / 1000; s += 1) {
      if (estimate(entry, at + s * 1000) < limit) return s;
    }
    return (2 * WINDOW_MS) / 1000;
  }
}

// ---- configuration parsing ----
export interface RateLimitEnv {
  RATE_LIMIT_PER_MIN?: string | undefined;
  TRUSTED_PROXY?: string | undefined;
  TRUSTED_PROXY_HOPS?: string | undefined;
}

export function parseLimit(raw: string | undefined): number {
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) && n >= 1 && n <= 100_000 ? n : DEFAULT_LIMIT_PER_MIN;
}

/**
 * Same truthy set as core/env.ts flags (trimmed, case-insensitive 1/true/yes/on). core/env.ts throws on other
 * non-blank values at startup; this Edge-side parser treats them as off, so a typo can only fail closed.
 */
export function parseFlag(raw: string | undefined): boolean {
  const s = raw?.trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

export function parseHops(raw: string | undefined): number {
  const n = Number.parseInt(raw?.trim() ?? "", 10);
  return Number.isInteger(n) && n >= 1 && n <= MAX_HOPS ? n : 1;
}

// ---- client identification ----
/** Strict, canonical client key for one address token, or null for anything that is not an IP literal. */
export function canonicalClientIp(token: string): string | null {
  let text = token.trim();
  const bracketed = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(text);
  if (bracketed?.[1]) text = bracketed[1];
  else {
    const withPort = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/.exec(text);
    if (withPort?.[1]) text = withPort[1];
  }
  const v4 = parseIPv4(text);
  if (v4 !== null) return formatIPv4(v4);
  const groups = parseIPv6(text);
  if (!groups) return null;
  const mapped = groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  if (mapped) return formatIPv4((groups[6] ?? 0) * 65536 + (groups[7] ?? 0));
  return `${formatIPv6(maskIPv6(groups, 64))}/64`;
}

/** The address added by the Nth trusted proxy from the right of `x-forwarded-for`, canonicalised, or null. */
export function forwardedClient(header: string | null | undefined, hops: number): string | null {
  if (!header || header.length > MAX_FORWARDED_LENGTH) return null;
  const parts = header.split(",");
  const entry = parts[parts.length - hops];
  return entry === undefined ? null : canonicalClientIp(entry);
}

/** cyrb53 string hash (non-cryptographic; used only to bucket header fingerprints). */
function hash53(input: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}

const FINGERPRINT_HEADERS = ["user-agent", "accept-language", "accept-encoding", "accept", "sec-ch-ua", "sec-ch-ua-platform"] as const;

export function headerFingerprint(headers: Pick<Headers, "get">): string {
  return hash53(FINGERPRINT_HEADERS.map((h) => (headers.get(h) ?? "").slice(0, 200)).join("\n"));
}

export function isValidClientId(value: string | undefined): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{22}$/.test(value);
}

/** 128-bit random identifier, base64url (22 chars). */
export function newClientId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export interface ClientIdentity {
  tier: "verified" | "unverified";
  key: string;
}

export const UNKNOWN_CLIENT_IP = "unknown";

/**
 * The client address under the limiter's identity rules, shared with the audit log so both agree on who a client is:
 * only with `trustedProxy`, the `hops`-th `x-forwarded-for` entry from the right, strictly parsed and canonicalised
 * (IPv6 as its /64, IPv4-mapped as IPv4). Otherwise, or if the header is missing/invalid, "unknown".
 * Accepts a `Headers` object or a plain record (lookups are case-insensitive).
 */
export function getClientIp(
  headers: Pick<Headers, "get"> | Record<string, string | undefined>,
  opts: { trustedProxy: boolean; hops: number },
): string {
  if (!opts.trustedProxy) return UNKNOWN_CLIENT_IP;
  let raw: string | null | undefined;
  if (typeof (headers as Pick<Headers, "get">).get === "function") raw = (headers as Pick<Headers, "get">).get("x-forwarded-for");
  else {
    const entry = Object.entries(headers as Record<string, string | undefined>).find(([k]) => k.toLowerCase() === "x-forwarded-for");
    raw = entry?.[1];
  }
  const hops = Number.isInteger(opts.hops) && opts.hops >= 1 && opts.hops <= MAX_HOPS ? opts.hops : 1;
  return forwardedClient(raw, hops) ?? UNKNOWN_CLIENT_IP;
}

export function identifyClient(
  headers: Pick<Headers, "get">,
  cookie: string | undefined,
  env: RateLimitEnv,
): ClientIdentity {
  const ip = getClientIp(headers, { trustedProxy: parseFlag(env.TRUSTED_PROXY), hops: parseHops(env.TRUSTED_PROXY_HOPS) });
  if (ip !== UNKNOWN_CLIENT_IP) return { tier: "verified", key: `ip:${ip}` };
  return { tier: "unverified", key: isValidClientId(cookie) ? `cid:${cookie}` : `fp:${headerFingerprint(headers)}` };
}

// ---- request classification ----
/** Decodes once (as Next's router does) and collapses duplicate slashes, so `/%61pi/x` and `//api/x` are seen as /api/x. */
export function normalizePath(pathname: string): string {
  let decoded = pathname;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // Malformed escapes: keep the raw form (the router rejects it anyway).
  }
  return decoded.replace(/\/{2,}/g, "/");
}

export function isApiPath(pathname: string): boolean {
  const p = normalizePath(pathname);
  return p === "/api" || p.startsWith("/api/") || pathname === "/api" || pathname.startsWith("/api/");
}

export type Bucket = "api" | "create" | "events";

/** Which bucket (if any) a request counts against. Only the exact raw `/api/health` GET is exempt. */
export function classifyRequest(method: string, pathname: string): Bucket | null {
  if (!isApiPath(pathname)) return null;
  const path = normalizePath(pathname).replace(/\/+$/, "");
  const m = method.toUpperCase();
  if (m === "GET" && path === "/api/health" && pathname.replace(/\/+$/, "") === "/api/health") return null;
  if (m === "POST" && path === "/api/investigations") return "create";
  // SSE: one count per connection (the stream itself never passes through here again).
  if (m === "GET" && /^\/api\/investigations\/[^/]+\/events$/.test(path)) return "events";
  return "api";
}

// ---- limiter ----
export interface RateLimitDecision {
  limited: boolean;
  retryAfterSec: number;
  limit: number;
}

export interface ApiRateLimiter {
  check(
    input: { method: string; pathname: string; headers: Pick<Headers, "get">; cookie?: string | undefined },
    env: RateLimitEnv,
  ): RateLimitDecision;
}

const ALLOWED: RateLimitDecision = { limited: false, retryAfterSec: 0, limit: 0 };

export function createApiRateLimiter(now: () => number = Date.now, maxKeys: number = MAX_TRACKED_KEYS): ApiRateLimiter {
  const tables = {
    verified: new SlidingWindowLimiter(now, maxKeys),
    unverified: new SlidingWindowLimiter(now, maxKeys),
  };
  return {
    check({ method, pathname, headers, cookie }, env) {
      const bucket = classifyRequest(method, pathname);
      if (!bucket) return ALLOWED;
      const base = parseLimit(env.RATE_LIMIT_PER_MIN);
      const { tier, key } = identifyClient(headers, cookie, env);
      const table = tables[tier];
      // POST /api/investigations has its own strict bucket and also counts toward the general one.
      const checks: [string, number][] =
        bucket === "create" ? [["create", CREATE_LIMIT_PER_MIN], ["api", base]] : [[bucket === "events" ? "events" : "api", base]];
      for (const [name, limit] of checks) {
        const own = table.hit(`${name}:${key}`, limit);
        // Table full of live keys: count in the shared overflow bucket instead of evicting anyone.
        const result = own ?? table.hit(`overflow:${name}`, limit * GLOBAL_MULTIPLIER, { reserved: true });
        if (result && !result.allowed) return { limited: true, retryAfterSec: result.retryAfterSec, limit: result.limit };
        if (tier === "unverified") {
          const ceiling = table.hit(`global:${name}`, limit * GLOBAL_MULTIPLIER, { reserved: true });
          if (ceiling && !ceiling.allowed) return { limited: true, retryAfterSec: ceiling.retryAfterSec, limit: ceiling.limit };
        }
      }
      return ALLOWED;
    },
  };
}

export function rateLimitedResponseBody(): ApiError {
  return { error: { code: "rate_limited", message: "Too many requests. Please retry later." } };
}
