// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02
import { z } from "zod";
import { HttpError } from "../core/http";
import {
  edgeKey,
  nodeKey,
  type EdgeType,
  type Entity,
  type EntityRef,
  type Evidence,
  type NodeType,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import { formatIPv6, isBlockedIp, parseIPv4, parseIPv6 } from "../core/ssrf";
import type { Provider, ProviderContext } from "./types";

// ---------------------------------------------------------------------------
// Shared host / IP helpers (also used by crtsh, certspotter and rdap)
// ---------------------------------------------------------------------------

const LABEL = "[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?";
const HOSTNAME_RE = new RegExp(`^(?:${LABEL}\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`);

/** Two-label public suffixes that must not be mistaken for a registrable domain. */
const TWO_LABEL_SUFFIXES: ReadonlySet<string> = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
  "com.br", "co.in", "co.za", "com.cn", "com.mx", "com.tr", "com.sg", "co.kr",
]);

/**
 * Lower-cases, strips one trailing dot and validates an LDH-style hostname with at least two labels.
 * Returns null for anything else (wildcards, IPs, emails, single labels, over-long names).
 */
export function normalizeHostname(raw: string): string | null {
  const v = raw.trim().toLowerCase().replace(/\.$/, "");
  if (v.length === 0 || v.length > 253) return null;
  if (!HOSTNAME_RE.test(v)) return null;
  if (/^\d+(?:\.\d+)*$/.test(v)) return null;
  return v;
}

/** Heuristic node type for a bare hostname: registrable domain vs. host below one. */
export function classifyHost(host: string): "domain" | "subdomain" {
  const labels = host.split(".");
  if (labels.length <= 2) return "domain";
  const lastTwo = labels.slice(-2).join(".");
  return TWO_LABEL_SUFFIXES.has(lastTwo) && labels.length === 3 ? "domain" : "subdomain";
}

/**
 * True for IPv6 inside the global unicast block 2000::/3, the only space that can hold an ordinary public host. This
 * rejects IPv4-mapped (`::ffff:8.8.8.8`), IPv4-compatible, ULA, link-local and multicast forms even when the embedded
 * IPv4 address would be public, so one host never appears twice (as IPv4 and as mapped IPv6).
 */
export function isGlobalUnicastV6(ip: string): boolean {
  const groups = parseIPv6(ip);
  return groups !== null && ((groups[0] ?? 0) & 0xe000) === 0x2000;
}

/** What a provider may place in the graph: the real SSRF/public-space policy by default (see core/ssrf). */
export interface AddressPolicy {
  isBlockedIp(ip: string): boolean;
}

export const publicAddressPolicy: AddressPolicy = { isBlockedIp };

/** Canonical text of a strict IPv4/IPv6 literal (RFC 5952 for v6), or null for anything else. */
export function canonicalIp(raw: string): { ip: string; family: 4 | 6 } | null {
  const text = raw.trim();
  if (parseIPv4(text) !== null) return { ip: text, family: 4 };
  const groups = parseIPv6(text);
  return groups ? { ip: formatIPv6(groups), family: 6 } : null;
}

// ---------------------------------------------------------------------------
// DoH response parsing (Cloudflare JSON format; Google's `resolve` API is identical)
// ---------------------------------------------------------------------------

export const RR_TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 } as const;
export type DohQueryType = keyof typeof RR_TYPES;

const RR_NAME_BY_CODE: ReadonlyMap<number, DohQueryType> = new Map(
  (Object.entries(RR_TYPES) as [DohQueryType, number][]).map(([name, code]) => [code, name]),
);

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

const STATUS_NOERROR = 0;
const STATUS_NXDOMAIN = 3;

// ---------------------------------------------------------------------------
// RDATA decoding
// ---------------------------------------------------------------------------

/** Joins the character-strings of a TXT RDATA (`"a" "b"` or `"ab"`), decoding `\DDD` and `\X` escapes. */
export function decodeTxt(data: string): string {
  const unescape = (v: string): string =>
    v.replace(/\\(?:(\d{3})|(.))/g, (_m, dec: string | undefined, ch: string | undefined) =>
      dec !== undefined ? String.fromCharCode(Math.min(Number(dec), 255)) : (ch ?? ""),
    );
  const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => unescape(m[1] ?? ""));
  return (parts.length > 0 ? parts.join("") : data).slice(0, 1024);
}

export interface SpfHint {
  record: string;
  includes: string[];
  policy: string | null;
}

/** Extracts SPF mechanisms of interest. Returns null when the TXT is not an SPF record. */
export function parseSpf(txt: string): SpfHint | null {
  if (!/^v=spf1(\s|$)/i.test(txt)) return null;
  const includes: string[] = [];
  let policy: string | null = null;
  for (const token of txt.split(/\s+/).slice(1)) {
    const inc = /^[+?~-]?include:(\S+)$/i.exec(token);
    if (inc?.[1]) {
      const host = normalizeHostname(inc[1]);
      if (host && !includes.includes(host) && includes.length < 10) includes.push(host);
    } else if (/^[+?~-]?all$/i.test(token)) {
      policy = token.toLowerCase();
    }
  }
  return { record: txt.slice(0, 512), includes, policy };
}

/**
 * Decodes a CAA record into "issue <ca>" / "issuewild <ca>". `iodef` is deliberately dropped
 * (its value is a contact mailbox). Handles both presentation form and RFC 3597 generic form
 * (`\# <len> <hex>`), which Cloudflare returns.
 */
export function decodeCaa(data: string): string | null {
  let tag: string;
  let value: string;
  const generic = /^\\#\s+(\d+)\s+([0-9a-fA-F\s]+)$/.exec(data.trim());
  if (generic?.[1] && generic[2]) {
    const bytes = Buffer.from(generic[2].replace(/\s+/g, ""), "hex");
    if (bytes.length !== Number(generic[1]) || bytes.length < 2) return null;
    const tagLen = bytes[1] ?? 0;
    if (bytes.length < 2 + tagLen) return null;
    tag = bytes.subarray(2, 2 + tagLen).toString("ascii").toLowerCase();
    value = bytes.subarray(2 + tagLen).toString("utf8");
  } else {
    const plain = /^\d+\s+([A-Za-z]+)\s+"?([^"]*)"?$/.exec(data.trim());
    if (!plain?.[1]) return null;
    tag = plain[1].toLowerCase();
    value = plain[2] ?? "";
  }
  if (tag !== "issue" && tag !== "issuewild") return null;
  const ca = value.split(";")[0]?.trim() ?? "";
  if (!/^[a-z0-9.-]{1,253}$/i.test(ca)) return null;
  return `${tag} ${ca.toLowerCase()}`;
}

export interface SoaHint {
  primaryNs: string;
  serial: number;
}

/** Keeps only the primary nameserver and serial. The RNAME mailbox (a person's email) is discarded. */
export function parseSoa(data: string): SoaHint | null {
  const [mname, , serial] = data.trim().split(/\s+/);
  const primaryNs = mname ? normalizeHostname(mname) : null;
  const n = Number(serial);
  if (!primaryNs || !Number.isSafeInteger(n) || n < 0) return null;
  return { primaryNs, serial: n };
}

export function parseMx(data: string): { priority: number; host: string } | null {
  const m = /^(\d{1,5})\s+(\S+)$/.exec(data.trim());
  const host = m?.[2] ? normalizeHostname(m[2]) : null;
  return m?.[1] && host ? { priority: Number(m[1]), host } : null;
}

// ---------------------------------------------------------------------------
// Output collector
// ---------------------------------------------------------------------------

const MAX_ENTITIES = 500;
const MAX_ANSWERS_PER_TYPE = 50;
/** DoH JSON answers are tiny; refuse anything larger than this. */
const MAX_RESPONSE_BYTES = 256 * 1024;

class Collector {
  private entities: Entity[] = [];
  private edges: ProviderEdge[] = [];
  private evidence: Evidence[] = [];
  private readonly seen = new Set<string>();
  private readonly keys = new Set<string>();

  constructor(
    private readonly source: string,
    private readonly observedAt: string,
  ) {}

  /** Returns false if the per-run entity cap prevented the entity from being accepted. */
  entity(ref: EntityRef, attrs: Record<string, unknown>, confidence: number, snippet: string, apiUrl: string): boolean {
    const key = nodeKey(ref);
    if (!this.keys.has(key) && this.keys.size >= MAX_ENTITIES) return false;
    this.keys.add(key);
    const sig = `n|${key}|${JSON.stringify(attrs)}`;
    if (this.seen.has(sig)) return true;
    this.seen.add(sig);
    this.entities.push({ type: ref.type, value: ref.value, attrs, confidence });
    this.evidence.push({ about: [key], source: this.source, observedAt: this.observedAt, snippet: snippet.slice(0, 500), apiUrl });
    return true;
  }

  edge(type: EdgeType, from: EntityRef, to: EntityRef, attrs: Record<string, unknown>, confidence: number, snippet: string, apiUrl: string): void {
    const key = edgeKey(type, from, to);
    const sig = `e|${key}|${JSON.stringify(attrs)}`;
    if (this.seen.has(sig)) return;
    this.seen.add(sig);
    this.edges.push({ type, from, to, attrs, confidence });
    this.evidence.push({ about: [key], source: this.source, observedAt: this.observedAt, snippet: snippet.slice(0, 500), apiUrl });
  }

  drain(): ProviderOutput | null {
    if (this.entities.length === 0 && this.edges.length === 0) return null;
    const out: ProviderOutput = { entities: this.entities, edges: this.edges, evidence: this.evidence };
    this.entities = [];
    this.edges = [];
    this.evidence = [];
    return out;
  }
}

// ---------------------------------------------------------------------------
// Answer processing
// ---------------------------------------------------------------------------

interface DnsHints {
  /** CNAME targets already proven nonexistent in this run, so later queries keep the flag. */
  dangling: Set<string>;
  spf?: SpfHint;
  txtCount: number;
  soa?: SoaHint;
  caa: string[];
}

function hostRef(host: string, entity: EntityRef): EntityRef {
  return host === entity.value ? entity : { type: classifyHost(host), value: host };
}

/** Owner names reachable from the queried name through the CNAME chain contained in the answer. */
function cnameChain(entityName: string, answers: DohAnswer[]): { names: Set<string>; links: { from: string; to: string; ttl?: number }[] } {
  const names = new Set<string>([entityName]);
  const links: { from: string; to: string; ttl?: number }[] = [];
  const cnames = answers
    .filter((a) => a.type === RR_TYPES.CNAME)
    .map((a) => ({ from: normalizeHostname(a.name), to: normalizeHostname(a.data), ttl: a.TTL }));
  for (let round = 0; round < cnames.length; round++) {
    let grew = false;
    for (const c of cnames) {
      if (c.from && c.to && names.has(c.from) && !names.has(c.to)) {
        names.add(c.to);
        links.push({ from: c.from, to: c.to, ttl: c.ttl });
        grew = true;
      }
    }
    if (!grew) break;
  }
  return { names, links };
}

function processResponse(
  c: Collector,
  policy: AddressPolicy,
  entity: EntityRef,
  qtype: DohQueryType,
  parsed: ParsedDoh,
  url: string,
  hints: DnsHints,
): void {
  const entityName = entity.value;
  const { names, links } = cnameChain(entityName, parsed.answers);
  const label = (a: DohAnswer): string => `${RR_NAME_BY_CODE.get(a.type) ?? a.type} ${a.name} ${a.data}${a.TTL !== undefined ? ` (TTL ${a.TTL})` : ""}`;

  // CNAME chain (also present in A/AAAA answers). NXDOMAIN while following a chain means the final
  // target does not exist: a dangling CNAME, flagged on the target node and on the last edge.
  links.forEach((link, i) => {
    if (parsed.status === STATUS_NXDOMAIN && i === links.length - 1) hints.dangling.add(link.to);
    const dangling = hints.dangling.has(link.to);
    const from = hostRef(link.from, entity);
    const to = hostRef(link.to, entity);
    const attrs = dangling ? { dangling: true } : {};
    const confidence = dangling ? 0.8 : 0.9;
    const snippet = dangling
      ? `NXDOMAIN while resolving ${entityName}: CNAME target ${link.to} does not exist`
      : `CNAME ${link.from} -> ${link.to}${link.ttl !== undefined ? ` (TTL ${link.ttl})` : ""}`;
    if (c.entity(to, attrs, confidence, snippet, url)) c.edge("cname_to", from, to, attrs, confidence, snippet, url);
  });

  let taken = 0;
  for (const a of parsed.answers) {
    if (taken >= MAX_ANSWERS_PER_TYPE) break;
    const owner = normalizeHostname(a.name);
    if (!owner) continue;
    switch (a.type) {
      case RR_TYPES.A:
      case RR_TYPES.AAAA: {
        if (qtype !== "A" && qtype !== "AAAA") break;
        if (a.type !== RR_TYPES[qtype] || !names.has(owner)) break;
        // Canonicalize first so alternative spellings (0:0:0:0:0:ffff:a00:1, ::a00:1, ...) cannot dodge the policy.
        const addr = canonicalIp(a.data);
        if (!addr || addr.family !== (qtype === "A" ? 4 : 6) || (addr.family === 6 && !isGlobalUnicastV6(addr.ip)) || policy.isBlockedIp(addr.ip)) break;
        const ip: EntityRef = { type: "ip", value: addr.ip };
        const from = hostRef(owner, entity);
        if (c.entity(ip, {}, 0.9, label(a), url)) {
          c.edge("resolves_to", from, ip, { record: qtype }, 0.9, label(a), url);
          taken++;
        }
        break;
      }
      case RR_TYPES.NS: {
        const ns = normalizeHostname(a.data);
        if (qtype !== "NS" || entity.type !== "domain" || owner !== entityName || !ns) break;
        const ref: EntityRef = { type: "nameserver", value: ns };
        if (c.entity(ref, {}, 0.95, label(a), url)) {
          c.edge("uses_nameserver", entity, ref, {}, 0.95, label(a), url);
          taken++;
        }
        break;
      }
      case RR_TYPES.MX: {
        const mx = parseMx(a.data);
        if (qtype !== "MX" || entity.type !== "domain" || owner !== entityName || !mx) break;
        const ref: EntityRef = { type: "mailserver", value: mx.host };
        if (c.entity(ref, {}, 0.95, label(a), url)) {
          c.edge("mail_for", ref, entity, { priority: mx.priority }, 0.95, label(a), url);
          taken++;
        }
        break;
      }
      case RR_TYPES.TXT: {
        if (qtype !== "TXT" || owner !== entityName) break;
        hints.txtCount++;
        const spf = parseSpf(decodeTxt(a.data));
        if (spf && !hints.spf) hints.spf = spf; // first SPF record wins; duplicates are invalid per RFC 7208
        break;
      }
      case RR_TYPES.SOA: {
        const soa = parseSoa(a.data);
        if (qtype === "SOA" && owner === entityName && soa) hints.soa = soa;
        break;
      }
      case RR_TYPES.CAA: {
        const caa = decodeCaa(a.data);
        if (qtype === "CAA" && owner === entityName && caa && !hints.caa.includes(caa) && hints.caa.length < 10) hints.caa.push(caa);
        break;
      }
      default:
        break;
    }
  }
}

function hintAttrs(h: DnsHints): Record<string, unknown> {
  const attrs: Record<string, unknown> = {};
  if (h.txtCount > 0) attrs.txtRecordCount = h.txtCount;
  if (h.spf) {
    attrs.spf = h.spf.record;
    if (h.spf.includes.length > 0) attrs.spfIncludes = h.spf.includes;
    if (h.spf.policy) attrs.spfPolicy = h.spf.policy;
  }
  if (h.soa) {
    attrs.soaPrimaryNs = h.soa.primaryNs;
    attrs.soaSerial = h.soa.serial;
  }
  if (h.caa.length > 0) attrs.caa = h.caa;
  return attrs;
}

// ---------------------------------------------------------------------------
// Transport with host fallback
// ---------------------------------------------------------------------------

const DOH_ENDPOINTS: readonly ((name: string, type: DohQueryType) => string)[] = [
  (name, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
  (name, type) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
];

async function queryDoh(ctx: ProviderContext, name: string, type: DohQueryType): Promise<{ parsed: ParsedDoh; url: string }> {
  let lastError: unknown = new HttpError("DoH: no endpoint attempted", "network", undefined, true);
  for (const build of DOH_ENDPOINTS) {
    if (ctx.signal.aborted) throw lastError;
    const url = build(name, type);
    try {
      const res = await ctx.http.get(url, {
        headers: { accept: "application/dns-json" },
        timeoutMs: 8_000,
        maxBytes: MAX_RESPONSE_BYTES,
        signal: ctx.signal,
      });
      // safeFetch itself throws on 429/5xx after retries; these branches guard a custom HttpClient.
      if (res.status !== 200) {
        lastError = new HttpError(`DoH ${type} lookup returned HTTP ${res.status}`, "status", res.status, res.status === 429 || res.status >= 500);
        continue;
      }
      const parsed = parseDohResponse(await res.json().catch(() => null));
      if (!parsed) {
        lastError = new HttpError(`DoH ${type} lookup returned an unreadable body`, "status", res.status, true);
        continue;
      }
      if (parsed.status !== STATUS_NOERROR && parsed.status !== STATUS_NXDOMAIN) {
        lastError = new HttpError(`DoH ${type} lookup failed with RCODE ${parsed.status}`, "status", res.status, true);
        continue;
      }
      return { parsed, url };
    } catch (err) {
      if (!(err instanceof HttpError)) throw err;
      lastError = err;
    }
  }
  throw lastError;
}

const QUERY_PLAN: Readonly<Partial<Record<NodeType, readonly DohQueryType[]>>> = {
  domain: ["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA"],
  subdomain: ["A", "AAAA", "CNAME"],
  nameserver: ["A", "AAAA"],
  mailserver: ["A", "AAAA"],
};

/** If one of these lookups fails the run is incomplete and is reported as a retryable failure (after yielding what was found). */
const CRITICAL_TYPES: ReadonlySet<DohQueryType> = new Set<DohQueryType>(["A", "NS"]);

async function* runDoh(entity: EntityRef, ctx: ProviderContext, policy: AddressPolicy): AsyncGenerator<ProviderOutput> {
  const plan = QUERY_PLAN[entity.type];
  const name = normalizeHostname(entity.value);
  if (!plan || !name) return;
  const target: EntityRef = { type: entity.type, value: name };

  const collector = new Collector("doh", ctx.now().toISOString());
  const hints: DnsHints = { dangling: new Set(), txtCount: 0, caa: [] };
  let lastUrl = "";
  const failed: DohQueryType[] = [];
  let lastError: unknown;

  for (const qtype of plan) {
    if (ctx.signal.aborted) return;
    try {
      const { parsed, url } = await queryDoh(ctx, name, qtype);
      lastUrl = url;
      processResponse(collector, policy, target, qtype, parsed, url, hints);
    } catch (err) {
      if (!(err instanceof HttpError)) throw err;
      failed.push(qtype);
      lastError = err;
      ctx.log("doh query failed", { type: qtype, error: err.message });
      continue;
    }
    const out = collector.drain();
    if (out) yield out;
  }

  if (failed.length === plan.length) throw lastError;

  const attrs = hintAttrs(hints);
  if (Object.keys(attrs).length > 0) {
    const keys = Object.keys(attrs).join(", ");
    collector.entity(target, attrs, 0.9, `DNS record hints for ${name}: ${keys}`, lastUrl);
    const out = collector.drain();
    if (out) yield out;
  }

  // Partial results above are already delivered; still surface that the picture is incomplete.
  if (failed.some((t) => CRITICAL_TYPES.has(t))) {
    throw new HttpError(`DoH lookup incomplete for ${name}: ${failed.join(", ")} failed`, "status", undefined, true);
  }
}

export interface DohOptions {
  /** Which resolved addresses may enter the graph. Defaults to public space only (core/ssrf). */
  policy?: AddressPolicy;
}

export function createDohProvider(options: DohOptions = {}): Provider {
  const policy = options.policy ?? publicAddressPolicy;
  return {
    id: "doh",
    label: "DNS over HTTPS",
    attribution: {
      name: "Cloudflare DNS over HTTPS (fallback: Google Public DNS)",
      url: "https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/",
    },
    allowedHosts: ["cloudflare-dns.com", "dns.google"],
    rateLimit: { requests: 20, perMs: 10_000, burst: 5 },
    ttlMs: 5 * 60_000,
    supports: (type) => type === "domain" || type === "subdomain" || type === "nameserver" || type === "mailserver",
    run: (entity, ctx) => runDoh(entity, ctx, policy),
  };
}

export const dohProvider: Provider = createDohProvider();
