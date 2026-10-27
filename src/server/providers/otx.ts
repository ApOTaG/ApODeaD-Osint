// @part W04 Providers C: AlienVault OTX | author: writer-04 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import { normalizeValue, type EntityRef, type ProviderOutput } from "../core/types";
import {
  Collector,
  assertHttpOk,
  canonicalIp,
  classifyHost,
  cleanHost,
  cleanPublicIp,
  isoOrNull as isoOrNullShared,
  strictAddressPolicy,
} from "./shared";
import type { AddressPolicy } from "./shared";
import type { Provider, ProviderContext } from "./types";

/**
 * AlienVault OTX, infrastructure indicators only: passive DNS (A/AAAA/CNAME) and hostnames seen in url_list.
 * Pulses, adversary/threat-actor attribution and any person data are deliberately never read or stored.
 */
const SOURCE = "otx";
const API_BASE = "https://otx.alienvault.com/api/v1/indicators";
const MAX_ENTITIES = 500;
const URL_LIST_LIMIT = 100;
const MAX_REVERSE_HOSTS = 25;
const REVERSE_WINDOW_MS = 365 * 24 * 60 * 60 * 1000;
const MAX_PARSED_ROWS = 5000;

/** OTX timestamps are UTC without a zone designator. */
const isoOrNull = (raw: string | null | undefined): string | null => isoOrNullShared(raw, true);

// ---- schemas (remote data) ----
const text = z.string().nullish();
const PassiveDnsRowSchema = z.object({ address: z.string(), hostname: z.string(), record_type: z.string(), first: text, last: text });
const UrlRowSchema = z.object({ hostname: text, url: text, httpcode: z.number().nullish(), date: text });
const PassiveDnsEnvelopeSchema = z.object({ passive_dns: z.array(z.unknown()) });
const UrlListEnvelopeSchema = z.object({ url_list: z.array(z.unknown()) });

export type OtxTarget = { type: "domain" | "subdomain" | "ip"; value: string };
export interface OtxMeta { observedAt: string; apiUrl: string }

/** Resolves a host seen under a domain/subdomain seed. Returns null for hosts outside the seed's scope. */
function scopedHost(out: Collector, host: string, seed: EntityRef, attrs: Record<string, unknown>, snippet: string): EntityRef | null {
  if (host === seed.value) return seed;
  if (!host.endsWith(`.${seed.value}`)) return null;
  const ref = out.entity("subdomain", host, attrs, 0.6, snippet);
  if (ref) out.edge("subdomain_of", ref, seed, {}, 0.9, `${host} is a subdomain of ${seed.value}`);
  return ref;
}

/**
 * Reverse passive DNS (IP seeds). Shared-hosting and CDN addresses carry hundreds of unrelated, possibly personal
 * domains, so this view is deliberately narrow: only A/AAAA rows seen within the last 12 months (relative to the run
 * time), the 25 most recent distinct hostnames, flagged `viaReverse` and given low confidence so the engine can
 * treat them as hints rather than scope.
 */
function parseReverse(rows: unknown[], seed: EntityRef, out: Collector, meta: OtxMeta, policy: AddressPolicy): ProviderOutput {
  const cutoff = Date.parse(meta.observedAt) - REVERSE_WINDOW_MS;
  const latest = new Map<string, { lastSeen: string; firstSeen: string | null; recordType: string }>();
  for (const raw of rows.slice(0, MAX_PARSED_ROWS)) {
    const parsed = PassiveDnsRowSchema.safeParse(raw);
    if (!parsed.success) continue;
    const row = parsed.data;
    const type = row.record_type.toUpperCase();
    const host = cleanHost(row.hostname);
    const lastSeen = isoOrNull(row.last);
    if (!host || !lastSeen || (type !== "A" && type !== "AAAA") || cleanPublicIp(row.address, policy) !== seed.value) continue;
    if (Date.parse(lastSeen) < cutoff) continue;
    const prev = latest.get(host);
    if (!prev || lastSeen > prev.lastSeen) latest.set(host, { lastSeen, firstSeen: isoOrNull(row.first), recordType: type });
  }
  const recent = [...latest.entries()].sort((a, b) => (a[1].lastSeen < b[1].lastSeen ? 1 : a[1].lastSeen > b[1].lastSeen ? -1 : a[0].localeCompare(b[0]))).slice(0, MAX_REVERSE_HOSTS);
  for (const [host, span] of recent) {
    const snippet = `OTX reverse passive DNS: ${host} ${span.recordType} ${seed.value} (last seen ${span.lastSeen.slice(0, 10)})`;
    const hostRef = out.entity(classifyHost(host), host, { viaReverse: true, lastSeen: span.lastSeen }, 0.35, snippet);
    if (hostRef) out.edge("resolves_to", hostRef, seed, { ...span, viaReverse: true }, 0.4, snippet);
  }
  return out.output();
}

// ---- parsing ----
export function parseOtxPassiveDns(json: unknown, target: OtxTarget, meta: OtxMeta, policy: AddressPolicy = strictAddressPolicy): ProviderOutput | null {
  const envelope = PassiveDnsEnvelopeSchema.safeParse(json);
  if (!envelope.success) return null;
  const out = new Collector({ source: SOURCE, observedAt: meta.observedAt, apiUrl: meta.apiUrl, maxEntities: MAX_ENTITIES });
  if (target.type === "ip") {
    // A non-canonical seed spelling ("2001:0DB8::1") must still match the canonical addresses we emit.
    const ip = canonicalIp(target.value);
    return ip ? parseReverse(envelope.data.passive_dns, { type: "ip", value: ip }, out, meta, policy) : out.output();
  }
  const seed: EntityRef = { type: target.type, value: normalizeValue(target.type, target.value) };

  for (const raw of envelope.data.passive_dns.slice(0, MAX_PARSED_ROWS)) {
    const parsed = PassiveDnsRowSchema.safeParse(raw);
    if (!parsed.success) continue;
    const row = parsed.data;
    const type = row.record_type.toUpperCase();
    const host = cleanHost(row.hostname);
    if (!host || (type !== "A" && type !== "AAAA" && type !== "CNAME")) continue;
    const span = { firstSeen: isoOrNull(row.first), lastSeen: isoOrNull(row.last), recordType: type };
    const period = span.lastSeen ? ` (last seen ${span.lastSeen.slice(0, 10)})` : "";

    const hostRef = scopedHost(out, host, seed, span, `OTX passive DNS lists host ${host}${period}`);
    if (!hostRef) continue;
    if (type === "CNAME") {
      const targetHost = cleanHost(row.address);
      if (!targetHost || targetHost === host) continue;
      const inScope = targetHost === seed.value || targetHost.endsWith(`.${seed.value}`);
      const targetRef = inScope
        ? scopedHost(out, targetHost, seed, {}, `OTX passive DNS CNAME target ${targetHost}`)
        : out.entity(classifyHost(targetHost), targetHost, {}, 0.55, `OTX passive DNS CNAME target ${targetHost}`);
      if (targetRef) out.edge("cname_to", hostRef, targetRef, span, 0.65, `OTX passive DNS: ${host} CNAME ${targetHost}${period}`);
      continue;
    }
    const addr = cleanPublicIp(row.address, policy);
    if (!addr) continue;
    const ipRef = out.entity("ip", addr, {}, 0.6, `OTX passive DNS: ${host} ${type} ${addr}${period}`);
    if (ipRef) out.edge("resolves_to", hostRef, ipRef, span, 0.65, `OTX passive DNS: ${host} ${type} ${addr}${period}`);
  }
  return out.output();
}

/** Only the HOSTNAME of each listed URL is used; URLs themselves are never stored from OTX. */
export function parseOtxUrlList(json: unknown, target: OtxTarget, meta: OtxMeta): ProviderOutput | null {
  const envelope = UrlListEnvelopeSchema.safeParse(json);
  if (!envelope.success) return null;
  const out = new Collector({ source: SOURCE, observedAt: meta.observedAt, apiUrl: meta.apiUrl, maxEntities: MAX_ENTITIES });
  if (target.type === "ip") return out.output();
  const seed: EntityRef = { type: target.type, value: normalizeValue(target.type, target.value) };

  for (const raw of envelope.data.url_list) {
    const parsed = UrlRowSchema.safeParse(raw);
    if (!parsed.success) continue;
    const host = cleanHost(parsed.data.hostname) ?? hostFromUrl(parsed.data.url);
    if (!host) continue;
    const seen = isoOrNull(parsed.data.date);
    const code = parsed.data.httpcode ? ` HTTP ${parsed.data.httpcode}` : "";
    scopedHost(out, host, seed, { lastSeen: seen }, `OTX url_list shows host ${host}${code}${seen ? ` (${seen.slice(0, 10)})` : ""}`);
  }
  return out.output();
}

function hostFromUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.username || u.password ? null : cleanHost(u.hostname);
  } catch {
    return null;
  }
}

// ---- http ----
interface Endpoint { url: string; parse: (json: unknown, meta: OtxMeta) => ProviderOutput | null }

export function buildOtxEndpoints(target: OtxTarget, policy: AddressPolicy = strictAddressPolicy): Endpoint[] {
  const value = encodeURIComponent(target.value);
  if (target.type === "ip") {
    const family = target.value.includes(":") ? "IPv6" : "IPv4";
    return [{ url: `${API_BASE}/${family}/${value}/passive_dns`, parse: (j, m) => parseOtxPassiveDns(j, target, m, policy) }];
  }
  const section = target.type === "domain" ? "domain" : "hostname";
  return [
    { url: `${API_BASE}/${section}/${value}/passive_dns`, parse: (j, m) => parseOtxPassiveDns(j, target, m, policy) },
    { url: `${API_BASE}/${section}/${value}/url_list?limit=${URL_LIST_LIMIT}&page=1`, parse: (j, m) => parseOtxUrlList(j, target, m) },
  ];
}

function toTarget(entity: EntityRef, policy: AddressPolicy): OtxTarget | null {
  if (entity.type === "ip") {
    const ip = cleanPublicIp(entity.value, policy);
    return ip ? { type: "ip", value: ip } : null;
  }
  if (entity.type !== "domain" && entity.type !== "subdomain") return null;
  const host = cleanHost(entity.value);
  return host ? { type: entity.type, value: host } : null;
}

async function* runOtx(entity: EntityRef, ctx: ProviderContext, policy: AddressPolicy): AsyncGenerator<ProviderOutput> {
  const target = toTarget(entity, policy);
  if (!target) return;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (ctx.apiKey) headers["X-OTX-API-KEY"] = ctx.apiKey;

  for (const endpoint of buildOtxEndpoints(target, policy)) {
    const res = await ctx.http.get(endpoint.url, { headers, signal: ctx.signal });
    if (res.status === 404) continue; // indicator unknown to OTX: nothing to report
    assertHttpOk(res, "OTX");
    let body: unknown;
    try {
      body = await res.json();
    } catch {
      throw new HttpError("OTX returned a non-JSON body", "status", res.status, false);
    }
    const output = endpoint.parse(body, { observedAt: ctx.now().toISOString(), apiUrl: endpoint.url });
    if (!output) throw new HttpError("OTX returned an unexpected response shape", "status", res.status, false);
    yield output;
  }
}

export interface OtxOptions {
  /** Which addresses may become ip nodes. Defaults to the strict core/ssrf policy; tests lift it for documentation ranges. */
  policy?: AddressPolicy;
}

export function createOtxProvider(options: OtxOptions = {}): Provider {
  const policy = options.policy ?? strictAddressPolicy;
  return {
    id: SOURCE,
    label: "AlienVault OTX",
    attribution: { name: "AlienVault OTX", url: "https://otx.alienvault.com" },
    allowedHosts: ["otx.alienvault.com"],
    rateLimit: { requests: 30, perMs: 60_000, burst: 5 },
    ttlMs: 6 * 60 * 60 * 1000,
    keyEnv: "OTX_API_KEY",
    keyRequired: false,
    supports: (type) => type === "domain" || type === "subdomain" || type === "ip",
    run: (entity, ctx) => runOtx(entity, ctx, policy),
  };
}

export const otxProvider: Provider = createOtxProvider();

