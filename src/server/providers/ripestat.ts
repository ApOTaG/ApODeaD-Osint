// @part W03 Providers B: RIPEstat | author: writer-03
import { z } from "zod";
import { HttpError } from "../core/http";
import {
  formatIPv4,
  formatIPv6,
  ipv4RangeTouchesBlocked,
  ipv6PrefixTouchesBlocked,
  isBlockedIp,
  maskIPv6,
  parseIPv4,
  parseIPv6,
} from "../core/ssrf";
import { edgeKey, nodeKey } from "../core/types";
import type { EdgeType, EntityRef, Evidence, ProviderOutput } from "../core/types";
import type { Provider, ProviderContext } from "./types";

/*
 * RIPEstat (stat.ripe.net) provider.
 *   ip       -> network-info            : within_netblock (ip -> netblock), announced_by (netblock -> asn)
 *   netblock -> prefix-overview + geoloc: announced_by (netblock -> asn), country attribute
 *   asn      -> as-overview             : registered_by (asn -> organization)
 *               announced-prefixes      : announced_by (netblock -> asn)
 *
 * This module also exports a few small helpers (address validation, output builder, JSON fetch)
 * that the other W03 providers (bgpview, internetdb, localbin) reuse.
 */

const ID = "ripestat";
const BASE = "https://stat.ripe.net/data";
const SOURCE_APP = "apodead-osint";
const DEADLINE_MS = 10_000;
const MAX_ENTITIES = 500;
const MAX_EDGES = 1000;
const MAX_PREFIXES = 200;

// ---------------------------------------------------------------------------------------------
// Shared helpers (exported for the sibling W03 providers)
// ---------------------------------------------------------------------------------------------

/** Canonical text of an IPv4/IPv6 literal (RFC 5952 for IPv6), or null when it is not a strict literal. */
export function canonicalIp(value: string): string | null {
  if (parseIPv4(value) !== null) return value;
  const v6 = parseIPv6(value);
  return v6 ? formatIPv6(v6) : null;
}

export function isIpAddress(value: string): boolean {
  return canonicalIp(value) !== null;
}

export type ParsedCidr =
  | { cidr: string; bits: number; family: 4; start: number }
  | { cidr: string; bits: number; family: 6; groups: number[] };

/**
 * Strict CIDR parser that yields ONE canonical spelling per network: host bits are masked off,
 * the prefix length loses leading zeros and IPv6 uses RFC 5952 text. Anything else is rejected
 * (including IPv4 octets with leading zeros), so a prefix cannot become two netblock nodes.
 */
export function parseCidr(value: string): ParsedCidr | null {
  const slash = value.indexOf("/");
  if (slash <= 0) return null;
  const addr = value.slice(0, slash);
  const bitsText = value.slice(slash + 1);
  if (!/^\d{1,3}$/.test(bitsText)) return null;
  const bits = Number(bitsText);
  const v4 = parseIPv4(addr);
  if (v4 !== null) {
    if (bits > 32) return null;
    const size = 2 ** (32 - bits);
    const start = Math.floor(v4 / size) * size;
    return { cidr: `${formatIPv4(start)}/${bits}`, bits, family: 4, start };
  }
  const v6 = parseIPv6(addr);
  if (!v6 || bits > 128) return null;
  const groups = maskIPv6(v6, bits);
  return { cidr: `${formatIPv6(groups)}/${bits}`, bits, family: 6, groups };
}

export function isCidr(value: string): boolean {
  return parseCidr(value) !== null;
}

/** Canonical CIDR text for any untrusted value, or null. Shared by ripestat and bgpview. */
export function canonicalPrefix(value: unknown): string | null {
  return typeof value === "string" ? (parseCidr(value.trim())?.cidr ?? null) : null;
}

/** What a provider may query: public addresses and networks only (third parties never see private space). */
export interface AddressPolicy {
  isBlockedIp(ip: string): boolean;
  isBlockedPrefix(cidr: string): boolean;
}

export const publicAddressPolicy: AddressPolicy = {
  isBlockedIp,
  isBlockedPrefix(cidr) {
    const c = parseCidr(cidr);
    if (!c) return true;
    if (c.family === 6) return ipv6PrefixTouchesBlocked(c.groups, c.bits);
    return ipv4RangeTouchesBlocked(c.start, c.start + 2 ** (32 - c.bits) - 1);
  },
};

/** Normalizes "64496", 64496 or "AS64496" to "AS64496"; null when not a valid ASN. */
export function parseAsn(value: unknown): string | null {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const m = /^(?:AS)?(\d{1,10})$/i.exec(String(value).trim());
  if (!m?.[1]) return null;
  const n = Number(m[1]);
  return n > 0 && n <= 4_294_967_295 ? `AS${n}` : null;
}

/** Collapses whitespace and bounds length; null when nothing meaningful remains. */
export function cleanName(value: string | null | undefined, max = 200): string | null {
  if (!value) return null;
  const v = value.replace(/\s+/g, " ").trim();
  return v.length >= 2 ? v.slice(0, max) : null;
}

/** RIR holder strings look like "HANDLE - Organization Name"; keep the organization part. */
export function organizationFromHolder(holder: string | null | undefined): string | null {
  const v = cleanName(holder, 400);
  if (!v) return null;
  const idx = v.indexOf(" - ");
  return cleanName(idx > 0 ? v.slice(idx + 3) : v);
}

export function clip(text: string, max = 300): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

type OutEntities = NonNullable<ProviderOutput["entities"]>;
type OutEdges = NonNullable<ProviderOutput["edges"]>;
type OutEvidence = Evidence[];

export interface Described {
  confidence: number;
  snippet: string;
  apiUrl?: string;
  label?: string;
  attrs?: Record<string, unknown>;
}

/**
 * Accumulates entities/edges with matching Evidence. Enforces the per-run entity cap and only
 * accepts edges whose endpoints are the seed or entities emitted earlier in the same run.
 */
export class OutputBuilder {
  private readonly known = new Set<string>();
  private readonly emitted = new Set<string>();
  private readonly edgeKeys = new Set<string>();
  private entities: OutEntities = [];
  private edges: OutEdges = [];
  private evidence: OutEvidence = [];

  constructor(
    private readonly source: string,
    private readonly observedAt: string,
    seed?: EntityRef,
    private readonly maxEntities = MAX_ENTITIES,
  ) {
    if (seed) this.known.add(nodeKey(seed));
  }

  get entityCount(): number {
    return this.emitted.size;
  }

  get full(): boolean {
    return this.emitted.size >= this.maxEntities;
  }

  /** Returns true when the entity is part of this run's output (new or already emitted). */
  entity(ref: EntityRef, d: Described): boolean {
    const key = nodeKey(ref);
    if (this.emitted.has(key)) return true;
    if (this.full) return false;
    this.emitted.add(key);
    this.known.add(key);
    this.entities.push({
      type: ref.type,
      value: ref.value,
      ...(d.label ? { label: d.label.slice(0, 256) } : {}),
      attrs: d.attrs ?? {},
      confidence: d.confidence,
    });
    this.evidence.push(this.makeEvidence(key, d));
    return true;
  }

  /** Returns true when the edge is part of this run's output. */
  edge(type: EdgeType, from: EntityRef, to: EntityRef, d: Described): boolean {
    if (!this.known.has(nodeKey(from)) || !this.known.has(nodeKey(to))) return false;
    const key = edgeKey(type, from, to);
    if (this.edgeKeys.has(key)) return true;
    if (this.edgeKeys.size >= MAX_EDGES) return false;
    this.edgeKeys.add(key);
    this.edges.push({ type, from, to, attrs: d.attrs ?? {}, confidence: d.confidence });
    this.evidence.push(this.makeEvidence(key, d));
    return true;
  }

  /** Returns what was accumulated since the last flush, or null when nothing new. */
  flush(): ProviderOutput | null {
    if (this.entities.length === 0 && this.edges.length === 0) return null;
    const out: ProviderOutput = { entities: this.entities, edges: this.edges, evidence: this.evidence };
    this.entities = [];
    this.edges = [];
    this.evidence = [];
    return out;
  }

  private makeEvidence(about: string, d: Described): Evidence {
    return {
      about: [about],
      source: this.source,
      observedAt: this.observedAt,
      snippet: clip(d.snippet),
      ...(d.apiUrl ? { apiUrl: d.apiUrl } : {}),
    };
  }
}

export interface JsonRequest {
  provider: string;
  deadlineMs: number;
  /** Treat HTTP 404 as "no data" (returns null) instead of an error. */
  notFoundIsEmpty?: boolean;
  /** Whether an unreadable/non-JSON 2xx body should be reported as retryable. */
  badBodyRetryable?: boolean;
}

function abortable<T>(work: Promise<T>, signal: AbortSignal, onAbort: () => Error): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const fail = (): void => reject(onAbort());
    if (signal.aborted) {
      fail();
      return;
    }
    signal.addEventListener("abort", fail, { once: true });
    work.then(resolve, reject).finally(() => signal.removeEventListener("abort", fail));
  });
}

/**
 * GET + JSON via ctx.http with a hard deadline: the call is raced against the deadline and the
 * run's abort signal, so an unresponsive upstream can never hang a run. Failures are typed
 * HttpErrors carrying a retryable flag.
 */
export async function getJson(ctx: ProviderContext, url: string, req: JsonRequest): Promise<unknown> {
  const signal = AbortSignal.any([ctx.signal, AbortSignal.timeout(req.deadlineMs)]);
  const work = (async (): Promise<unknown> => {
    const res = await ctx.http.get(url, { signal, timeoutMs: req.deadlineMs });
    if (res.status === 404 && req.notFoundIsEmpty) return null;
    if (res.status < 200 || res.status >= 300) {
      // The HTTP client already throws retryable HttpErrors for 429/5xx; any other status is final.
      throw new HttpError(`${req.provider} responded with HTTP ${res.status}`, "status", res.status, false);
    }
    try {
      return await res.json();
    } catch {
      throw new HttpError(
        `${req.provider} returned an unreadable body`,
        "status",
        res.status,
        req.badBodyRetryable ?? false,
      );
    }
  })();
  return abortable(work, signal, () =>
    ctx.signal.aborted
      ? new DOMException("aborted", "AbortError")
      : new HttpError(`${req.provider} request timed out`, "timeout", undefined, true),
  );
}

// ---------------------------------------------------------------------------------------------
// Parsing (pure; malformed rows are dropped)
// ---------------------------------------------------------------------------------------------

const Envelope = z.object({ status: z.string().optional(), data: z.unknown().optional() });

/**
 * Unwraps a `{ status, data }` envelope and validates `data`; null when the response is unusable.
 * `requireOk` demands status === "ok" (BGPView); otherwise a missing status is accepted (RIPEstat).
 */
export function unwrapEnvelope<T>(json: unknown, schema: z.ZodType<T>, requireOk = false): T | null {
  const env = Envelope.safeParse(json);
  if (!env.success) return null;
  if (env.data.status === undefined ? requireOk : env.data.status !== "ok") return null;
  const data = schema.safeParse(env.data.data);
  return data.success ? data.data : null;
}

const NetworkInfoData = z.object({ asns: z.array(z.unknown()).default([]), prefix: z.unknown().optional() });
export interface NetworkInfo {
  prefix: string | null;
  asns: string[];
}
export function parseNetworkInfo(json: unknown): NetworkInfo | null {
  const d = unwrapEnvelope(json, NetworkInfoData);
  if (!d) return null;
  const asns = [...new Set(d.asns.map(parseAsn).filter((a): a is string => a !== null))];
  return { prefix: canonicalPrefix(d.prefix), asns };
}

const PrefixAsnRow = z.object({ asn: z.union([z.string(), z.number()]), holder: z.string().optional() });
const PrefixOverviewData = z.object({
  announced: z.boolean().optional(),
  asns: z.array(z.unknown()).default([]),
});
export interface PrefixOverview {
  announced: boolean | null;
  asns: { asn: string; holder: string | null }[];
}
export function parsePrefixOverview(json: unknown): PrefixOverview | null {
  const d = unwrapEnvelope(json, PrefixOverviewData);
  if (!d) return null;
  const asns: PrefixOverview["asns"] = [];
  for (const row of d.asns) {
    const r = PrefixAsnRow.safeParse(row);
    const asn = r.success ? parseAsn(r.data.asn) : null;
    if (r.success && asn) asns.push({ asn, holder: cleanName(r.data.holder, 400) });
  }
  return { announced: d.announced ?? null, asns };
}

const AsOverviewData = z.object({ holder: z.string().optional(), announced: z.boolean().optional() });
export interface AsOverview {
  holder: string | null;
  organization: string | null;
  announced: boolean | null;
}
export function parseAsOverview(json: unknown): AsOverview | null {
  const d = unwrapEnvelope(json, AsOverviewData);
  if (!d) return null;
  return {
    holder: cleanName(d.holder, 400),
    organization: organizationFromHolder(d.holder),
    announced: d.announced ?? null,
  };
}

const AnnouncedPrefixesData = z.object({ prefixes: z.array(z.unknown()).default([]) });
const PrefixRow = z.object({ prefix: z.string() });
export function parseAnnouncedPrefixes(json: unknown): string[] | null {
  const d = unwrapEnvelope(json, AnnouncedPrefixesData);
  if (!d) return null;
  const out = new Set<string>();
  for (const row of d.prefixes) {
    const r = PrefixRow.safeParse(row);
    const prefix = r.success ? canonicalPrefix(r.data.prefix) : null;
    if (prefix) out.add(prefix);
    if (out.size >= MAX_PREFIXES) break;
  }
  return [...out];
}

const GeolocData = z.object({ located_resources: z.array(z.unknown()).default([]) });
const LocatedResource = z.object({ locations: z.array(z.unknown()).default([]) });
const Location = z.object({ country: z.string() });
/** Distinct ISO-3166 alpha-2 country codes (country attribute only; no city or coordinates). */
export function parseGeolocCountries(json: unknown): string[] | null {
  const d = unwrapEnvelope(json, GeolocData);
  if (!d) return null;
  const out = new Set<string>();
  for (const res of d.located_resources) {
    const lr = LocatedResource.safeParse(res);
    if (!lr.success) continue;
    for (const loc of lr.data.locations) {
      const l = Location.safeParse(loc);
      if (l.success && /^[A-Za-z]{2}$/.test(l.data.country)) out.add(l.data.country.toUpperCase());
    }
  }
  return [...out].sort().slice(0, 10);
}

// ---------------------------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------------------------

const REQ: JsonRequest = { provider: ID, deadlineMs: DEADLINE_MS };

function callUrl(call: string, resource: string): string {
  return `${BASE}/${call}/data.json?resource=${encodeURIComponent(resource)}&sourceapp=${SOURCE_APP}`;
}

function unusable(call: string): HttpError {
  return new HttpError(`${ID} ${call} response had an unexpected shape`, "status", 200, false);
}

const asnRef = (asn: string): EntityRef => ({ type: "asn", value: asn });
const orgRef = (name: string): EntityRef => ({ type: "organization", value: name });
const netblockRef = (cidr: string): EntityRef => ({ type: "netblock", value: cidr });

async function* runIp(
  entity: EntityRef,
  ctx: ProviderContext,
  b: OutputBuilder,
): AsyncGenerator<ProviderOutput> {
  const url = callUrl("network-info", entity.value);
  const info = parseNetworkInfo(await getJson(ctx, url, REQ));
  if (!info) throw unusable("network-info");
  if (info.prefix) {
    const nb = netblockRef(info.prefix);
    b.entity(nb, {
      confidence: 0.9,
      snippet: `network-info: ${entity.value} is in ${info.prefix}`,
      apiUrl: url,
    });
    b.edge("within_netblock", entity, nb, {
      confidence: 0.9,
      snippet: `${entity.value} within ${info.prefix}`,
      apiUrl: url,
    });
    for (const asn of info.asns) {
      const a = asnRef(asn);
      b.entity(a, {
        confidence: 0.9,
        snippet: `network-info: ${info.prefix} announced by ${asn}`,
        apiUrl: url,
      });
      b.edge("announced_by", nb, a, {
        confidence: 0.9,
        snippet: `${info.prefix} announced by ${asn}`,
        apiUrl: url,
      });
    }
  }
  const out = b.flush();
  if (out) yield out;
}

async function* runNetblock(
  entity: EntityRef,
  ctx: ProviderContext,
  b: OutputBuilder,
): AsyncGenerator<ProviderOutput> {
  const cidr = entity.value;
  const url = callUrl("prefix-overview", cidr);
  const overview = parsePrefixOverview(await getJson(ctx, url, REQ));
  if (!overview) throw unusable("prefix-overview");

  // Geolocation is optional enrichment: a failure here must not discard the routing data.
  let countries: string[] = [];
  const geoUrl = callUrl("geoloc", cidr);
  try {
    countries = parseGeolocCountries(await getJson(ctx, geoUrl, REQ)) ?? [];
  } catch (err) {
    if (ctx.signal.aborted) throw err;
    ctx.log("ripestat geoloc skipped", { reason: err instanceof HttpError ? err.kind : "error" });
  }

  const attrs: Record<string, unknown> = {};
  if (overview.announced !== null) attrs.announced = overview.announced;
  if (countries.length > 0) attrs.countries = countries;
  b.entity(entity, {
    confidence: 0.9,
    snippet: `prefix-overview: announced=${String(overview.announced)}${countries.length ? `; countries=${countries.join(",")}` : ""}`,
    apiUrl: url,
    attrs,
  });
  for (const row of overview.asns) {
    const a = asnRef(row.asn);
    b.entity(a, {
      confidence: 0.9,
      snippet: `prefix-overview: ${cidr} originated by ${row.asn}${row.holder ? ` (${row.holder})` : ""}`,
      apiUrl: url,
      attrs: row.holder ? { holder: row.holder } : {},
    });
    b.edge("announced_by", entity, a, {
      confidence: 0.9,
      snippet: `${cidr} announced by ${row.asn}`,
      apiUrl: url,
    });
  }
  const out = b.flush();
  if (out) yield out;
}

async function* runAsn(
  entity: EntityRef,
  ctx: ProviderContext,
  b: OutputBuilder,
): AsyncGenerator<ProviderOutput> {
  const asn = parseAsn(entity.value);
  if (!asn) {
    ctx.log("ripestat skipped invalid ASN");
    return;
  }
  const self = asnRef(asn);

  const overviewUrl = callUrl("as-overview", asn);
  const overview = parseAsOverview(await getJson(ctx, overviewUrl, REQ));
  if (!overview) throw unusable("as-overview");
  const attrs: Record<string, unknown> = {};
  if (overview.holder) attrs.holder = overview.holder;
  if (overview.announced !== null) attrs.announced = overview.announced;
  b.entity(self, {
    confidence: 0.9,
    snippet: `as-overview: holder=${overview.holder ?? "unknown"}`,
    apiUrl: overviewUrl,
    attrs,
  });
  if (overview.organization) {
    const org = orgRef(overview.organization);
    b.entity(org, {
      confidence: 0.8,
      label: overview.organization,
      snippet: `as-overview: ${asn} holder ${overview.holder ?? overview.organization}`,
      apiUrl: overviewUrl,
      attrs: { name: overview.organization },
    });
    b.edge("registered_by", self, org, {
      confidence: 0.8,
      snippet: `${asn} registered by ${overview.organization}`,
      apiUrl: overviewUrl,
    });
  }
  const first = b.flush();
  if (first) yield first;

  const prefixUrl = callUrl("announced-prefixes", asn);
  const prefixes = parseAnnouncedPrefixes(await getJson(ctx, prefixUrl, REQ));
  if (!prefixes) throw unusable("announced-prefixes");
  for (const prefix of prefixes) {
    const nb = netblockRef(prefix);
    if (
      !b.entity(nb, {
        confidence: 0.9,
        snippet: `announced-prefixes: ${asn} announces ${prefix}`,
        apiUrl: prefixUrl,
      })
    )
      break;
    b.edge("announced_by", nb, self, {
      confidence: 0.9,
      snippet: `${prefix} announced by ${asn}`,
      apiUrl: prefixUrl,
    });
  }
  const second = b.flush();
  if (second) yield second;
}

export interface RipestatOptions {
  /** Which addresses may be sent to RIPEstat. Defaults to public space only (see core/ssrf). */
  policy?: AddressPolicy;
}

export function createRipestatProvider(options: RipestatOptions = {}): Provider {
  const policy = options.policy ?? publicAddressPolicy;
  return {
    id: ID,
    label: "RIPEstat",
    attribution: { name: "RIPEstat (RIPE NCC)", url: "https://stat.ripe.net" },
    allowedHosts: ["stat.ripe.net"],
    rateLimit: { requests: 5, perMs: 1000, burst: 8 },
    ttlMs: 3_600_000,
    supports: (type) => type === "ip" || type === "netblock" || type === "asn",
    async *run(entity, ctx) {
      const observedAt = ctx.now().toISOString();
      if (entity.type === "ip") {
        const ip = canonicalIp(entity.value.trim());
        if (!ip) {
          ctx.log("ripestat skipped invalid IP");
          return;
        }
        if (policy.isBlockedIp(ip)) {
          ctx.log("ripestat skipped non-public IP");
          return;
        }
        const seed: EntityRef = { type: "ip", value: ip };
        yield* runIp(seed, ctx, new OutputBuilder(ID, observedAt, seed));
      } else if (entity.type === "netblock") {
        const cidr = canonicalPrefix(entity.value);
        if (!cidr) {
          ctx.log("ripestat skipped invalid CIDR");
          return;
        }
        if (policy.isBlockedPrefix(cidr)) {
          ctx.log("ripestat skipped non-public netblock");
          return;
        }
        const seed: EntityRef = { type: "netblock", value: cidr };
        yield* runNetblock(seed, ctx, new OutputBuilder(ID, observedAt, seed));
      } else if (entity.type === "asn") {
        yield* runAsn(entity, ctx, new OutputBuilder(ID, observedAt, entity));
      }
    },
  };
}

export const ripestatProvider: Provider = createRipestatProvider();
