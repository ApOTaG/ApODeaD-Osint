// @part A2 Net primitives and findings types | author: writer-A2
/**
 * DNS-over-HTTPS query primitives (Cloudflare first, Google as fallback), extracted from providers/doh.ts so that
 * consumers other than the passive engine (ownership verification, the active scope resolver) can use them without
 * depending on the provider/engine machinery.
 *
 * The transport is an injected `HttpClient` (in production: `createSafeHttp` with the DoH allowlist; in tests: an
 * in-memory stub), so this module opens no socket itself. Two layers:
 *  - `queryDohFallback`: one raw query with endpoint fallback (the exact behaviour providers/doh.ts always had);
 *  - `createDohClient`: typed TXT / A+AAAA / CNAME / PTR lookups that consult the next resolver whenever the previous
 *    one answered "nothing" (DNS propagation and resolver-side caching differ), which verification needs.
 */
import { z } from "zod";
import { HttpError, type HttpClient } from "./http";
import { formatIPv4, formatIPv6, parseIPv4, parseIPv6 } from "./ssrf";

export const RR_TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 } as const;
export type DohQueryType = keyof typeof RR_TYPES;

export const DohAnswerSchema = z.object({
  name: z.string().min(1).max(512),
  type: z.number().int(),
  TTL: z.number().int().min(0).optional(),
  data: z.string().min(1).max(4096),
});
export type DohAnswer = z.infer<typeof DohAnswerSchema>;

const DohEnvelopeSchema = z.object({
  Status: z.number().int().min(0).max(65535),
  Answer: z.array(z.unknown()).optional(),
});

export interface ParsedDoh {
  /** DNS RCODE: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED. */
  status: number;
  answers: DohAnswer[];
}

/** Zod-parses a DoH JSON body. Malformed answer rows are dropped; a malformed envelope yields null. */
export function parseDohResponse(raw: unknown): ParsedDoh | null {
  const envelope = DohEnvelopeSchema.safeParse(raw);
  if (!envelope.success) return null;
  const answers: DohAnswer[] = [];
  for (const row of envelope.data.Answer ?? []) {
    const parsed = DohAnswerSchema.safeParse(row);
    if (parsed.success) answers.push(parsed.data);
  }
  return { status: envelope.data.Status, answers };
}

export const STATUS_NOERROR = 0;
export const STATUS_NXDOMAIN = 3;

/** Joins the character-strings of a TXT RDATA (`"a" "b"` or `"ab"`), decoding `\DDD` and `\X` escapes. */
export function decodeTxt(data: string): string {
  const unescape = (v: string): string =>
    v.replace(/\\(?:(\d{3})|(.))/g, (_m, dec: string | undefined, ch: string | undefined) =>
      dec !== undefined ? String.fromCharCode(Math.min(Number(dec), 255)) : (ch ?? ""),
    );
  const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => unescape(m[1] ?? ""));
  return (parts.length > 0 ? parts.join("") : data).slice(0, 1024);
}

// ---------------------------------------------------------------------------
// Endpoints and the raw fallback query
// ---------------------------------------------------------------------------

export type DohResolverId = "cloudflare" | "google";

export interface DohEndpoint {
  id: DohResolverId;
  url: (name: string, type: DohQueryType) => string;
}

/** Order matters: Cloudflare first, Google as fallback. Both hosts are on the DoH provider's allowlist. */
export const DOH_ENDPOINTS: readonly DohEndpoint[] = [
  { id: "cloudflare", url: (name, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}` },
  { id: "google", url: (name, type) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}` },
];

/** DoH JSON answers are tiny; refuse anything larger than this. */
export const MAX_DOH_RESPONSE_BYTES = 256 * 1024;
const DOH_TIMEOUT_MS = 8_000;

export interface DohQueryOptions {
  signal?: AbortSignal;
}

/** One query against one endpoint. Throws HttpError for transport trouble, bad status, unreadable body or bad RCODE. */
async function queryEndpoint(http: HttpClient, endpoint: DohEndpoint, name: string, type: DohQueryType, signal: AbortSignal | undefined): Promise<{ parsed: ParsedDoh; url: string }> {
  const url = endpoint.url(name, type);
  const res = await http.get(url, {
    headers: { accept: "application/dns-json" },
    timeoutMs: DOH_TIMEOUT_MS,
    maxBytes: MAX_DOH_RESPONSE_BYTES,
    ...(signal ? { signal } : {}),
  });
  // safeFetch itself throws on 429/5xx after retries; these branches guard a custom HttpClient.
  if (res.status !== 200) {
    throw new HttpError(`DoH ${type} lookup returned HTTP ${res.status}`, "status", res.status, res.status === 429 || res.status >= 500);
  }
  const parsed = parseDohResponse(await res.json().catch(() => null));
  if (!parsed) throw new HttpError(`DoH ${type} lookup returned an unreadable body`, "status", res.status, true);
  if (parsed.status !== STATUS_NOERROR && parsed.status !== STATUS_NXDOMAIN) {
    throw new HttpError(`DoH ${type} lookup failed with RCODE ${parsed.status}`, "status", res.status, true);
  }
  return { parsed, url };
}

/**
 * One query with endpoint fallback: the first endpoint that returns NOERROR or NXDOMAIN wins; otherwise the last
 * HttpError is thrown. Non-HttpError failures from a custom client propagate unchanged.
 */
export async function queryDohFallback(
  http: HttpClient,
  name: string,
  type: DohQueryType,
  opts: DohQueryOptions = {},
): Promise<{ parsed: ParsedDoh; url: string; resolver: DohResolverId }> {
  let lastError: unknown = new HttpError("DoH: no endpoint attempted", "network", undefined, true);
  for (const endpoint of DOH_ENDPOINTS) {
    if (opts.signal?.aborted) throw lastError;
    try {
      const { parsed, url } = await queryEndpoint(http, endpoint, name, type, opts.signal);
      return { parsed, url, resolver: endpoint.id };
    } catch (err) {
      if (!(err instanceof HttpError)) throw err;
      lastError = err;
    }
  }
  throw lastError;
}

// ---------------------------------------------------------------------------
// Typed lookups
// ---------------------------------------------------------------------------

/** answer: usable records; empty: NOERROR without data; nxdomain: the name does not exist; unavailable: no resolver answered. */
export type DohOutcome = "answer" | "empty" | "nxdomain" | "unavailable";

export interface DohLookup<T = string> {
  outcome: DohOutcome;
  values: T[];
  /** Resolvers that gave a usable reply, in the order they were asked. */
  consulted: DohResolverId[];
}

export interface DohAddressLookup extends DohLookup<string> {
  /** CNAME targets followed from the queried name, in order. */
  cnameChain: string[];
}

export interface DohClient {
  /** TXT strings of `name` (one entry per record, character-strings joined and decoded). */
  txt(name: string, opts?: DohQueryOptions): Promise<DohLookup<string>>;
  /** Canonical A and AAAA addresses of `name`, following the CNAME chain contained in the answer. No address policy is applied. */
  addresses(name: string, opts?: DohQueryOptions): Promise<DohAddressLookup>;
  /** The CNAME target of `name` (zero or one entry; the chain itself is reported by `addresses`). */
  cname(name: string, opts?: DohQueryOptions): Promise<DohLookup<string>>;
  /** PTR hostnames of an IP literal; an invalid literal yields `unavailable` without any query. */
  ptr(ip: string, opts?: DohQueryOptions): Promise<DohLookup<string>>;
}

const MAX_VALUES = 50;
const RANK: Record<DohOutcome, number> = { answer: 3, empty: 2, nxdomain: 1, unavailable: 0 };

/** Lowercase, one trailing dot removed. Used only to compare owner names and chain members. */
function norm(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "");
}

const HOST_LIKE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$/;

function cleanHostData(data: string): string | null {
  const host = norm(data);
  return host.length > 0 && host.length <= 253 && HOST_LIKE.test(host) ? host : null;
}

/** Reverse-lookup owner name of an IP literal (`in-addr.arpa` / `ip6.arpa`), or null when `ip` is not a strict literal. */
export function reverseName(ip: string): string | null {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return `${formatIPv4(v4).split(".").reverse().join(".")}.in-addr.arpa`;
  const v6 = parseIPv6(ip);
  if (!v6) return null;
  const nibbles = v6.map((g) => g.toString(16).padStart(4, "0")).join("").split("").reverse();
  return `${nibbles.join(".")}.ip6.arpa`;
}

function canonicalAddress(data: string, family: 4 | 6): string | null {
  if (family === 4) {
    const n = parseIPv4(data.trim());
    return n === null ? null : formatIPv4(n);
  }
  const g = parseIPv6(data.trim());
  return g ? formatIPv6(g) : null;
}

function cnameChain(name: string, answers: readonly DohAnswer[]): { names: Set<string>; chain: string[] } {
  const names = new Set<string>([norm(name)]);
  const chain: string[] = [];
  const links = answers.filter((a) => a.type === RR_TYPES.CNAME).map((a) => ({ from: norm(a.name), to: cleanHostData(a.data) }));
  for (let round = 0; round < links.length; round++) {
    let grew = false;
    for (const l of links) {
      if (l.to && names.has(l.from) && !names.has(l.to)) {
        names.add(l.to);
        chain.push(l.to);
        grew = true;
      }
    }
    if (!grew) break;
  }
  return { names, chain };
}

type Extract<T> = (parsed: ParsedDoh) => T[];

/**
 * Asks the resolvers in order and stops at the first that returns usable values. "No data", NXDOMAIN and transport
 * failures all move on to the next resolver; the best outcome seen is reported.
 */
async function consult<T>(
  http: HttpClient,
  name: string,
  type: DohQueryType,
  extract: Extract<T>,
  signal: AbortSignal | undefined,
): Promise<DohLookup<T>> {
  let best: DohOutcome = "unavailable";
  const consulted: DohResolverId[] = [];
  for (const endpoint of DOH_ENDPOINTS) {
    if (signal?.aborted) break;
    try {
      const { parsed } = await queryEndpoint(http, endpoint, name, type, signal);
      consulted.push(endpoint.id);
      const values = extract(parsed).slice(0, MAX_VALUES);
      if (values.length > 0) return { outcome: "answer", values, consulted };
      const outcome: DohOutcome = parsed.status === STATUS_NXDOMAIN ? "nxdomain" : "empty";
      if (RANK[outcome] > RANK[best]) best = outcome;
    } catch (err) {
      if (!(err instanceof HttpError)) throw err;
    }
  }
  return { outcome: best, values: [], consulted };
}

function mergeOutcome(a: DohOutcome, b: DohOutcome): DohOutcome {
  return RANK[a] >= RANK[b] ? a : b;
}

export function createDohClient(http: HttpClient): DohClient {
  return {
    txt: (name, opts = {}) => {
      const owner = norm(name);
      return consult(http, name, "TXT", (p) => p.answers.filter((a) => a.type === RR_TYPES.TXT && norm(a.name) === owner).map((a) => decodeTxt(a.data)), opts.signal);
    },

    async addresses(name, opts = {}) {
      let chain: string[] = [];
      const pick =
        (qtype: "A" | "AAAA"): Extract<string> =>
        (p) => {
          const c = cnameChain(name, p.answers);
          if (c.chain.length > chain.length) chain = c.chain;
          const family = qtype === "A" ? 4 : 6;
          const out: string[] = [];
          for (const a of p.answers) {
            if (a.type !== RR_TYPES[qtype] || !c.names.has(norm(a.name))) continue;
            const ip = canonicalAddress(a.data, family);
            if (ip && !out.includes(ip)) out.push(ip);
          }
          return out;
        };
      const [a, aaaa] = await Promise.all([consult(http, name, "A", pick("A"), opts.signal), consult(http, name, "AAAA", pick("AAAA"), opts.signal)]);
      const values = [...a.values, ...aaaa.values];
      const consulted = [...new Set([...a.consulted, ...aaaa.consulted])];
      return {
        outcome: values.length > 0 ? "answer" : mergeOutcome(a.outcome, aaaa.outcome),
        values,
        consulted,
        cnameChain: chain,
      };
    },

    cname: (name, opts = {}) => {
      const owner = norm(name);
      return consult(
        http,
        name,
        "CNAME",
        (p) => p.answers.filter((a) => a.type === RR_TYPES.CNAME && norm(a.name) === owner).map((a) => cleanHostData(a.data)).filter((h): h is string => h !== null),
        opts.signal,
      );
    },

    async ptr(ip, opts = {}) {
      const owner = reverseName(ip);
      if (!owner) return { outcome: "unavailable", values: [], consulted: [] };
      return consult(
        http,
        owner,
        "PTR",
        (p) => p.answers.filter((a) => a.type === RR_TYPES.PTR && norm(a.name) === owner).map((a) => cleanHostData(a.data)).filter((h): h is string => h !== null),
        opts.signal,
      );
    },
  };
}
