// @part W01 Security core + HTTP resilience | author: writer-01
/**
 * The ONLY network egress for provider code (see HttpClient in ./http).
 *
 * Guarantees enforced for every request and every redirect hop: GET only; https only; exact-host allowlist;
 * no userinfo / non-default ports / IP-literal hosts; the host is resolved and EVERY resolved address must pass
 * isBlockedIp before a connection is attempted; manual redirects (max 3) with full re-validation per hop;
 * per-attempt timeout; response body streamed with a hard byte cap; no cookies or ambient credentials; request
 * headers restricted to an allowlist; jittered exponential backoff retry; per-provider token bucket and circuit
 * breaker; TTL cache that stores 2xx responses only.
 *
 * KNOWN LIMIT - DNS rebinding (TOCTOU). We resolve the name, validate the addresses, then hand the *hostname* to
 * fetch(), which resolves it again. A hostile authoritative DNS server could answer the first lookup with a public
 * address and the second with a private one. The global fetch gives us no portable way to pin the connection to the
 * validated address, so this check narrows but does not eliminate that window. What mitigates it in this
 * application: (1) the allowlist contains only a fixed, code-reviewed set of well-known public API hosts, which an
 * attacker does not control; (2) seeds/targets are never used as request hosts - only as path/query data - so
 * user input cannot choose where we connect; (3) redirects are re-validated on every hop; (4) the app is
 * deployed without access to metadata services or internal networks beyond what egress policy allows. Operators
 * who need a hard guarantee should additionally enforce egress filtering at the network layer.
 */
import { createHash } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { z } from "zod";
import { HttpError, type HttpClient, type HttpRequestOptions, type HttpResponse } from "./http";
import { assertAllowedUrl, assertValidAllowlist, isBlockedIp } from "./ssrf";
import type { RateLimitSpec } from "../providers/types";
import { CircuitBreaker, CircuitOpenError } from "../resilience/circuitBreaker";
import { MemoryTtlCache, type ResponseCache } from "../resilience/cache";
import { TokenBucket } from "../resilience/rateLimiter";
import { parseRetryAfter, sleep as defaultSleep, withRetry, type Sleep } from "../resilience/retry";

export const USER_AGENT = "ApODeaD-Osint/0.1 (+passive)";

const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
const HARD_MAX_BYTES = 25 * 1024 * 1024;
const MAX_REDIRECTS = 3;
const QUEUE_WAIT_LIMIT_MS = 30_000;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** Credential-carrying headers: allowed on request, hashed into the cache key, dropped on cross-host redirects. */
const CREDENTIAL_HEADERS = ["api-key", "authorization", "key", "x-api-key", "x-apikey", "x-otx-api-key"] as const;
const ALLOWED_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  "accept",
  "accept-language",
  "if-modified-since",
  "if-none-match",
  "x-github-api-version",
  ...CREDENTIAL_HEADERS,
]);

export interface SafeHttpOptions {
  providerId: string;
  /** Exact hostnames this client may contact. */
  allowedHosts: readonly string[];
  rateLimit: RateLimitSpec;
  /** TTL for cached 2xx responses; 0 disables caching. */
  ttlMs: number;
  cache?: ResponseCache;
  breaker?: CircuitBreaker;
  limiter?: TokenBucket;
  /** Resolves a hostname to all of its IP addresses. Defaults to the system resolver. */
  lookup?: (host: string) => Promise<string[]>;
  fetchImpl?: typeof fetch;
  /** Extra request headers applied to every call (must be in the request header allowlist). */
  defaultHeaders?: Record<string, string>;
  random?: () => number;
  now?: () => number;
  sleep?: Sleep;
  retry?: { retries?: number; baseMs?: number; maxMs?: number; retryAfterCapMs?: number };
  /**
   * Extra gate for storing a 2xx response in the cache. It can only narrow the built-in rule (non-empty body, never
   * HTML, and JSON must parse when the response or the request says JSON), never widen it.
   */
  cacheable?: (res: { status: number; headers: Record<string, string>; body: string }) => boolean;
}

interface RawResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const CachedSchema = z.object({
  status: z.number().int().min(200).max(299),
  headers: z.record(z.string(), z.string()),
  body: z.string(),
});

/** Retryable failure that remembers the server's Retry-After hint. */
class RetryableStatusError extends HttpError {
  constructor(
    message: string,
    kind: "status" | "rate_limited",
    status: number,
    readonly retryAfterMs?: number,
  ) {
    super(message, kind, status, true);
  }
}

export async function defaultLookup(host: string): Promise<string[]> {
  const records = await dnsLookup(host, { all: true, verbatim: true });
  return records.map((r) => r.address);
}

const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

/** host + path only: query strings may carry API keys and must never reach error messages. */
const describe = (u: URL): string => `${u.hostname}${u.pathname}`;

function normalizeHeaders(input: Record<string, string> | undefined, where: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [rawName, value] of Object.entries(input ?? {})) {
    const name = rawName.toLowerCase();
    if (!ALLOWED_REQUEST_HEADERS.has(name)) throw new HttpError(`Request header not allowed (${where}): ${name}`, "blocked");
    if (typeof value !== "string" || /[\r\n\0]/.test(value) || value.length > 2048) {
      throw new HttpError(`Invalid value for request header (${where}): ${name}`, "blocked");
    }
    out[name] = value;
  }
  return out;
}

function cacheKey(providerId: string, url: URL, headers: Record<string, string>): string {
  // Every allowlisted request header can change the response, so all of them (sorted) are part of the key.
  const material = [
    providerId,
    "GET",
    url.href,
    ...Object.keys(headers)
      .sort()
      .map((n) => `${n}=${headers[n] ?? ""}`),
  ].join("\n");
  // Hashed so API keys embedded in URLs/headers never reach a (possibly persistent) cache backend.
  return `safefetch:v1:${providerId}:${sha256(material)}`;
}

function deadline(parent: AbortSignal | undefined, ms: number) {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, ms);
  const onAbort = (): void => controller.abort();
  if (parent?.aborted) controller.abort();
  else parent?.addEventListener("abort", onAbort, { once: true });
  return {
    signal: controller.signal,
    timedOut: (): boolean => timedOut,
    dispose: (): void => {
      clearTimeout(timer);
      parent?.removeEventListener("abort", onAbort);
    },
  };
}

const isAbort = (e: unknown): boolean => e instanceof Error && e.name === "AbortError";

/** Caller-supplied limits are untrusted: non-finite or non-positive values fall back to the default. */
function boundedInt(value: number | undefined, fallback: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 1) return fallback;
  return Math.min(max, Math.floor(value));
}

/**
 * Only genuine upstream trouble (5xx, 429, 408, timeout, network) feeds the provider-wide circuit breaker.
 * Policy blocks, oversize bodies, caller aborts, bad JSON and local rate-limit queue timeouts must never trip it.
 */
export function isUpstreamFailure(e: unknown): boolean {
  if (!(e instanceof HttpError) || !e.retryable) return false;
  if (e.kind === "rate_limited") return e.status !== undefined;
  return e.kind === "status" || e.kind === "timeout" || e.kind === "network";
}

/** Larger bodies are never cached: validating them blocks the event loop and they are the costly ones to hold. */
const MAX_CACHEABLE_CHARS = 2 * 1024 * 1024;

function defaultCacheable(raw: RawResponse, requestHeaders: Record<string, string>): boolean {
  if (raw.body.length === 0 || raw.body.length > MAX_CACHEABLE_CHARS) return false;
  const type = (raw.headers["content-type"] ?? "").toLowerCase();
  if (type.includes("html")) return false;
  const wantsJson = type.includes("json") || (requestHeaders["accept"] ?? "").toLowerCase().includes("json");
  if (!wantsJson) return true;
  try {
    JSON.parse(raw.body);
    return true;
  } catch {
    return false;
  }
}

/** Rejects with an AbortError as soon as `signal` aborts; the underlying promise is left to settle unobserved. */
function raceAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  promise.catch(() => undefined);
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(new DOMException("The operation was aborted", "AbortError"));
    if (signal.aborted) {
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

async function discard(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // Body already closed or errored; nothing to release.
  }
}

async function readBodyCapped(res: Response, maxBytes: number, target: URL): Promise<string> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await discard(res);
    throw new HttpError(`Response too large (declared) from ${describe(target)}`, "too_large", res.status);
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new HttpError(`Response exceeded ${maxBytes} bytes from ${describe(target)}`, "too_large", res.status);
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8").decode(buf);
}

function toHttpResponse(raw: RawResponse): HttpResponse {
  return {
    status: raw.status,
    headers: { ...raw.headers },
    text: async () => raw.body,
    json: async () => {
      try {
        return JSON.parse(raw.body) as unknown;
      } catch {
        throw new HttpError("Response body is not valid JSON", "status", raw.status, false);
      }
    },
  };
}

/**
 * Creates the provider-facing HTTP client. Resolves for any final status below 500 other than 429 (callers MUST
 * check `status`; helper: `assertOk`); throws HttpError for policy violations, network failures, timeouts, oversize
 * bodies, 429 and 5xx (after retries) and open circuits.
 *
 * Share `cache`, `limiter` and `breaker` between clients of the same provider so budgets apply process-wide.
 */
export function createSafeHttp(opts: SafeHttpOptions): HttpClient {
  assertValidAllowlist(opts.allowedHosts);
  const allowedHosts = [...opts.allowedHosts];
  const now = opts.now ?? Date.now;
  const sleep = opts.sleep ?? defaultSleep;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const lookup = opts.lookup ?? defaultLookup;
  const cache = opts.cache ?? new MemoryTtlCache({ now });
  const limiter = opts.limiter ?? new TokenBucket(opts.rateLimit, now, sleep);
  const retryCfg = {
    retries: opts.retry?.retries ?? 2,
    baseMs: opts.retry?.baseMs ?? 300,
    maxMs: opts.retry?.maxMs ?? 5000,
    retryAfterCapMs: opts.retry?.retryAfterCapMs ?? 30_000,
  };
  const breaker =
    opts.breaker ??
    new CircuitBreaker({ failureThreshold: 5, cooldownMs: 30_000, now, isFailure: isUpstreamFailure });
  const defaultHeaders = normalizeHeaders(opts.defaultHeaders, "default");

  async function assertResolvesPublic(url: URL, signal: AbortSignal): Promise<void> {
    let addresses: string[];
    try {
      // The resolver cannot be cancelled, but the attempt deadline must still bound how long we wait for it.
      addresses = await raceAbort(lookup(url.hostname), signal);
    } catch (e) {
      if (signal.aborted) throw e;
      throw new HttpError(`DNS resolution failed for ${url.hostname}`, "network", undefined, true);
    }
    if (addresses.length === 0) throw new HttpError(`DNS returned no addresses for ${url.hostname}`, "network", undefined, true);
    // Every address must be public: a mixed answer (public + private) is an attack signature, not a fallback.
    if (addresses.some((a) => isBlockedIp(a))) {
      throw new HttpError(`Host ${url.hostname} resolves to a blocked address`, "blocked");
    }
  }

  async function fetchFollowingRedirects(
    start: URL,
    headers: Record<string, string>,
    maxBytes: number,
    signal: AbortSignal,
  ): Promise<RawResponse> {
    let current = start;
    let currentHeaders = headers;
    for (let hops = 0; ; hops++) {
      await assertResolvesPublic(current, signal);
      const res = await fetchImpl(current.href, {
        method: "GET",
        headers: { ...currentHeaders, "user-agent": USER_AGENT },
        redirect: "manual",
        credentials: "omit",
        signal,
      });

      if (REDIRECT_STATUSES.has(res.status)) {
        await discard(res);
        const location = res.headers.get("location");
        if (!location) throw new HttpError(`Redirect without Location from ${describe(current)}`, "status", res.status);
        if (hops >= MAX_REDIRECTS) throw new HttpError("Too many redirects", "blocked", res.status);
        let next: URL;
        try {
          next = new URL(location, current);
        } catch {
          throw new HttpError("Invalid redirect target", "blocked", res.status);
        }
        const validated = assertAllowedUrl(next.href, allowedHosts);
        if (validated.host !== current.host) {
          currentHeaders = Object.fromEntries(
            Object.entries(currentHeaders).filter(([n]) => !(CREDENTIAL_HEADERS as readonly string[]).includes(n)),
          );
        }
        current = validated;
        continue;
      }

      if (res.status === 429 || res.status === 408 || (res.status >= 500 && res.status !== 501)) {
        await discard(res);
        const retryAfterMs = parseRetryAfter(res.headers.get("retry-after"), now(), retryCfg.retryAfterCapMs);
        const rate = res.status === 429;
        throw new RetryableStatusError(
          `${rate ? "Rate limited" : "Server error"} (${res.status}) from ${describe(current)}`,
          rate ? "rate_limited" : "status",
          res.status,
          retryAfterMs,
        );
      }

      const body = await readBodyCapped(res, maxBytes, current);
      const outHeaders: Record<string, string> = {};
      res.headers.forEach((value, name) => {
        if (name.toLowerCase() !== "set-cookie") outHeaders[name.toLowerCase()] = value;
      });
      return { status: res.status, headers: outHeaders, body };
    }
  }

  async function attempt(
    start: URL,
    headers: Record<string, string>,
    maxBytes: number,
    timeoutMs: number,
    callerSignal: AbortSignal | undefined,
  ): Promise<RawResponse> {
    // Wait for rate-limit budget (bounded), then run the request under its own deadline.
    const queue = deadline(callerSignal, QUEUE_WAIT_LIMIT_MS);
    try {
      await limiter.acquire(queue.signal);
    } catch (e) {
      if (queue.timedOut()) throw new HttpError("Timed out waiting for rate-limit budget", "rate_limited", undefined, true);
      if (isAbort(e)) throw new HttpError("Request aborted", "network");
      throw e;
    } finally {
      queue.dispose();
    }

    const dl = deadline(callerSignal, timeoutMs);
    try {
      return await fetchFollowingRedirects(start, headers, maxBytes, dl.signal);
    } catch (e) {
      if (e instanceof HttpError) throw e;
      if (dl.timedOut()) throw new HttpError(`Request to ${describe(start)} timed out`, "timeout", undefined, true);
      if (callerSignal?.aborted || isAbort(e)) throw new HttpError("Request aborted", "network");
      const code = e instanceof Error && e.cause instanceof Error && "code" in e.cause ? String(e.cause.code) : "";
      throw new HttpError(`Network error contacting ${describe(start)}${code ? ` (${code})` : ""}`, "network", undefined, true);
    } finally {
      dl.dispose();
    }
  }

  async function cacheRead(key: string, maxBytes: number): Promise<RawResponse | undefined> {
    try {
      const stored = await cache.get(key);
      if (stored === undefined) return undefined;
      const parsed = CachedSchema.safeParse(JSON.parse(stored));
      if (!parsed.success || Buffer.byteLength(parsed.data.body, "utf8") > maxBytes) return undefined;
      return parsed.data;
    } catch {
      // The cache is best effort: a corrupt or unavailable entry is simply a miss.
      return undefined;
    }
  }

  async function cacheWrite(key: string, raw: RawResponse, requestHeaders: Record<string, string>): Promise<void> {
    if (opts.ttlMs <= 0 || raw.status < 200 || raw.status > 299) return;
    if (!defaultCacheable(raw, requestHeaders) || (opts.cacheable && !opts.cacheable(raw))) return;
    try {
      await cache.set(key, JSON.stringify(raw), opts.ttlMs);
    } catch {
      // Best effort, see cacheRead.
    }
  }

  return {
    async get(url: string, reqOpts: HttpRequestOptions = {}): Promise<HttpResponse> {
      const target = assertAllowedUrl(url, allowedHosts);
      const headers = { ...defaultHeaders, ...normalizeHeaders(reqOpts.headers, "request") };
      const timeoutMs = boundedInt(reqOpts.timeoutMs, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS);
      const maxBytes = boundedInt(reqOpts.maxBytes, DEFAULT_MAX_BYTES, HARD_MAX_BYTES);
      if (reqOpts.signal?.aborted) throw new HttpError("Request aborted", "network");

      const key = cacheKey(opts.providerId, target, headers);
      const hit = opts.ttlMs > 0 ? await cacheRead(key, maxBytes) : undefined;
      if (hit) return toHttpResponse(hit);

      try {
        // The classifier is passed per call, so a shared breaker needs no configuration to behave correctly.
        const raw = await breaker.exec(
          () =>
            withRetry(() => attempt(target, headers, maxBytes, timeoutMs, reqOpts.signal), {
              retries: retryCfg.retries,
              baseMs: retryCfg.baseMs,
              maxMs: retryCfg.maxMs,
              ...(opts.random ? { random: opts.random } : {}),
              sleep,
              ...(reqOpts.signal ? { signal: reqOpts.signal } : {}),
              shouldRetry: (e) => e instanceof HttpError && e.retryable,
              retryAfterMs: (e) => (e instanceof RetryableStatusError ? e.retryAfterMs : undefined),
            }),
          isUpstreamFailure,
        );
        await cacheWrite(key, raw, headers);
        return toHttpResponse(raw);
      } catch (e) {
        if (e instanceof CircuitOpenError) {
          throw new HttpError(`Circuit open for provider ${opts.providerId}`, "circuit_open", undefined, true);
        }
        if (e instanceof HttpError) throw e;
        if (isAbort(e)) throw new HttpError("Request aborted", "network");
        throw e;
      }
    },
  };
}

/** Throws a non-retryable HttpError unless `res` is 2xx. */
export function assertOk(res: HttpResponse, what = "request"): void {
  if (res.status < 200 || res.status > 299) {
    throw new HttpError(`Unexpected status ${res.status} for ${what}`, "status", res.status, false);
  }
}
