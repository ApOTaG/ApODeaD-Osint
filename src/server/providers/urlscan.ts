// @part W04 Providers C: URLScan.io | author: writer-04
import { z } from "zod";
import { HttpError, type HttpResponse } from "../core/http";
import {
  edgeKey,
  nodeKey,
  normalizeValue,
  type Entity,
  type EntityRef,
  type Evidence,
  type NodeType,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import { formatIPv4, formatIPv6, isBlockedIp, parseIPv4, parseIPv6 } from "../core/ssrf";
import type { Provider, ProviderContext } from "./types";

/**
 * urlscan.io SEARCH API only (read of historical, already-public scans).
 * This provider never submits a scan (no POST, no /scan endpoint): doing so would probe the target.
 */
const SOURCE = "urlscan";
const API_BASE = "https://urlscan.io/api/v1/search/";
const MAX_ENTITIES = 500;
const MAX_RELATED_DOMAINS = 25;
const PAGE_SIZE = 100;

// ---- local validators (providers may not import node:net) ----
const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function cleanHost(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const host = normalizeValue("subdomain", raw);
  return HOST_RE.test(host) ? host : null;
}

/** Which addresses may become graph nodes. The default is the real strict policy from core/ssrf; tests may lift it. */
export interface AddressPolicy {
  isBlockedIp(ip: string): boolean;
}
export const strictAddressPolicy: AddressPolicy = { isBlockedIp };

/** Strict literal parsing only (no policy): canonical IPv4 or RFC 5952 IPv6, or null for anything malformed. */
function canonicalIp(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const text = raw.trim();
  const v4 = parseIPv4(text);
  if (v4 !== null) return formatIPv4(v4);
  const v6 = parseIPv6(text);
  return v6 === null ? null : formatIPv6(v6);
}

/** Canonical routable IP according to `policy`, or null (malformed, non-canonical IPv4 forms, blocked space). */
function cleanPublicIp(raw: string | null | undefined, policy: AddressPolicy): string | null {
  const ip = canonicalIp(raw);
  return ip !== null && !policy.isBlockedIp(ip) ? ip : null;
}

function cleanText(raw: string | null | undefined, max: number): string | null {
  if (!raw) return null;
  const text = raw.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  return text ? text.slice(0, max) : null;
}

function compact(attrs: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(attrs).filter(([, v]) => v !== null && v !== undefined));
}

function isoOrNull(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? null : new Date(ms).toISOString();
}

// ---- schemas (remote data) ----
const text = z.string().nullish();
const ScanRowSchema = z.object({
  task: z.object({ domain: text, time: text }).nullish(),
  page: z.object({ domain: text, ip: text, asn: text, asnname: text, server: text, country: text }).nullish(),
  meta: z
    .object({
      processors: z
        .object({ wappa: z.object({ data: z.array(z.object({ app: z.string() })).nullish() }).nullish() })
        .nullish(),
    })
    .nullish(),
});
export type UrlscanRow = z.infer<typeof ScanRowSchema>;
const SearchEnvelopeSchema = z.object({ results: z.array(z.unknown()) });

// ---- output accumulation ----
class Collector {
  private readonly entities = new Map<string, Entity>();
  private readonly edges = new Map<string, ProviderEdge>();
  private readonly evidence: Evidence[] = [];

  constructor(private readonly observedAt: string, private readonly apiUrl: string) {}

  entity(type: NodeType, value: string, attrs: Record<string, unknown>, confidence: number, snippet: string): EntityRef | null {
    const ref: EntityRef = { type, value: normalizeValue(type, value) };
    const key = nodeKey(ref);
    if (this.entities.has(key)) return ref;
    if (this.entities.size >= MAX_ENTITIES) return null;
    this.entities.set(key, { ...ref, attrs: compact(attrs), confidence });
    this.note(key, snippet);
    return ref;
  }

  edge(type: ProviderEdge["type"], from: EntityRef, to: EntityRef, attrs: Record<string, unknown>, confidence: number, snippet: string): void {
    const key = edgeKey(type, from, to);
    if (this.edges.has(key)) return;
    this.edges.set(key, { type, from, to, attrs: compact(attrs), confidence });
    this.note(key, snippet);
  }

  private note(about: string, snippet: string): void {
    this.evidence.push({ about: [about], source: SOURCE, observedAt: this.observedAt, snippet: snippet.slice(0, 400), apiUrl: this.apiUrl });
  }

  output(): ProviderOutput {
    return { entities: [...this.entities.values()], edges: [...this.edges.values()], evidence: this.evidence };
  }
}

// ---- parsing ----
type Scope = "seed" | "sub" | "foreign";
function scopeOf(host: string, seed: string): Scope {
  if (host === seed) return "seed";
  return host.endsWith(`.${seed}`) ? "sub" : "foreign";
}

export function buildUrlscanQuery(domain: string): string {
  return `${API_BASE}?q=${encodeURIComponent(`domain:${domain}`)}&size=${PAGE_SIZE}`;
}

/**
 * Turns a urlscan search response into entities/edges/evidence for `seedDomain`.
 * Returns null when the response envelope is unusable; malformed rows are dropped.
 * Hosts outside the seed domain are NOT emitted as nodes (scope safety); they are listed on the seed as `relatedDomains`.
 */
export function parseUrlscanSearch(
  json: unknown,
  seedDomain: string,
  meta: { observedAt: string; apiUrl: string },
  policy: AddressPolicy = strictAddressPolicy,
): ProviderOutput | null {
  const envelope = SearchEnvelopeSchema.safeParse(json);
  if (!envelope.success) return null;
  const seed = normalizeValue("domain", seedDomain);
  const seedRef: EntityRef = { type: "domain", value: seed };
  const out = new Collector(meta.observedAt, meta.apiUrl);
  const related = new Set<string>();

  for (const raw of envelope.data.results) {
    const parsed = ScanRowSchema.safeParse(raw);
    if (!parsed.success) continue;
    const row = parsed.data;
    const scanTime = isoOrNull(row.task?.time);
    const pageHost = cleanHost(row.page?.domain);
    const taskHost = cleanHost(row.task?.domain);

    const refs = new Map<string, EntityRef>();
    for (const host of new Set([pageHost, taskHost])) {
      if (!host) continue;
      const scope = scopeOf(host, seed);
      if (scope === "foreign") {
        if (related.size < MAX_RELATED_DOMAINS) related.add(host);
        continue;
      }
      if (scope === "seed") {
        refs.set(host, seedRef);
        continue;
      }
      const ref = out.entity("subdomain", host, { lastScan: scanTime }, 0.6, `urlscan.io historical scan${scanTime ? ` (${scanTime.slice(0, 10)})` : ""} observed host ${host}`);
      if (!ref) continue;
      out.edge("subdomain_of", ref, seedRef, {}, 0.9, `${host} is a subdomain of ${seed}`);
      refs.set(host, ref);
    }

    const hostRef = pageHost ? refs.get(pageHost) : undefined;
    if (!pageHost || !hostRef) continue;

    const ip = cleanPublicIp(row.page?.ip, policy);
    if (ip) {
      const asn = cleanText(row.page?.asn, 20);
      const asnName = cleanText(row.page?.asnname, 100);
      const ipRef = out.entity("ip", ip, { asn, asnName, country: cleanText(row.page?.country, 4) }, 0.6, `urlscan.io scan: ${pageHost} served from ${ip}${asn ? ` (${asn})` : ""}`);
      if (ipRef) out.edge("resolves_to", hostRef, ipRef, { lastScan: scanTime }, 0.6, `urlscan.io scan: ${pageHost} -> ${ip}`);
    }

    const techs = new Set<string>();
    const server = cleanText(row.page?.server, 100);
    if (server) techs.add(server);
    for (const item of row.meta?.processors?.wappa?.data ?? []) {
      const app = cleanText(item.app, 100);
      if (app) techs.add(app);
    }
    for (const tech of techs) {
      const techRef = out.entity("technology", tech, {}, 0.5, `urlscan.io scan: ${pageHost} reports technology ${tech}`);
      if (techRef) out.edge("runs_technology", hostRef, techRef, {}, 0.5, `${pageHost} runs ${tech} (urlscan.io)`);
    }
  }

  if (related.size > 0) {
    out.entity("domain", seed, { relatedDomains: [...related].sort() }, 0.5, `urlscan.io scans of ${seed} also touched: ${[...related].sort().slice(0, 10).join(", ")}`);
  }
  return out.output();
}

// ---- http ----
function assertOk(res: HttpResponse): void {
  if (res.status === 429) throw new HttpError("urlscan.io rate limit reached", "rate_limited", 429, true);
  if (res.status >= 500) throw new HttpError(`urlscan.io returned HTTP ${res.status}`, "status", res.status, true);
  if (res.status >= 400) throw new HttpError(`urlscan.io returned HTTP ${res.status}`, "status", res.status, false);
}

async function* runUrlscan(entity: EntityRef, ctx: ProviderContext, policy: AddressPolicy): AsyncGenerator<ProviderOutput> {
  if (entity.type !== "domain") return;
  const domain = cleanHost(entity.value);
  if (!domain) return;
  const apiUrl = buildUrlscanQuery(domain);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (ctx.apiKey) headers["API-Key"] = ctx.apiKey;
  const res = await ctx.http.get(apiUrl, { headers, signal: ctx.signal });
  assertOk(res);
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new HttpError("urlscan.io returned a non-JSON body", "status", res.status, false);
  }
  const output = parseUrlscanSearch(body, domain, { observedAt: ctx.now().toISOString(), apiUrl }, policy);
  if (!output) throw new HttpError("urlscan.io returned an unexpected response shape", "status", res.status, false);
  ctx.log("urlscan: parsed search results", { entities: output.entities?.length ?? 0 });
  yield output;
}

export interface UrlscanOptions {
  /** Which addresses may become ip nodes. Defaults to the strict core/ssrf policy; tests lift it for documentation ranges. */
  policy?: AddressPolicy;
}

export function createUrlscanProvider(options: UrlscanOptions = {}): Provider {
  const policy = options.policy ?? strictAddressPolicy;
  return {
    id: SOURCE,
    label: "urlscan.io",
    attribution: { name: "urlscan.io", url: "https://urlscan.io" },
    allowedHosts: ["urlscan.io"],
    rateLimit: { requests: 30, perMs: 60_000, burst: 5 },
    ttlMs: 6 * 60 * 60 * 1000,
    keyEnv: "URLSCAN_API_KEY",
    keyRequired: false,
    supports: (type) => type === "domain",
    run: (entity, ctx) => runUrlscan(entity, ctx, policy),
  };
}

export const urlscanProvider: Provider = createUrlscanProvider();

