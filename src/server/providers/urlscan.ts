// @part W04 Providers C: URLScan.io | author: writer-04 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import { normalizeValue, type EntityRef, type ProviderOutput } from "../core/types";
import { Collector, assertHttpOk, cleanHost, cleanPublicIp, cleanText, isoOrNull, strictAddressPolicy } from "./shared";
import type { AddressPolicy } from "./shared";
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
  const out = new Collector({ source: SOURCE, observedAt: meta.observedAt, apiUrl: meta.apiUrl, maxEntities: MAX_ENTITIES });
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
async function* runUrlscan(entity: EntityRef, ctx: ProviderContext, policy: AddressPolicy): AsyncGenerator<ProviderOutput> {
  if (entity.type !== "domain") return;
  const domain = cleanHost(entity.value);
  if (!domain) return;
  const apiUrl = buildUrlscanQuery(domain);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (ctx.apiKey) headers["API-Key"] = ctx.apiKey;
  const res = await ctx.http.get(apiUrl, { headers, signal: ctx.signal });
  assertHttpOk(res, "urlscan.io");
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

