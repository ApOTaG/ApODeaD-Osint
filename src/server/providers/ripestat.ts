// @part W03 Providers B: RIPEstat | author: writer-03 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import type { EntityRef, ProviderOutput } from "../core/types";
import {
  OutputBuilder,
  canonicalIp,
  canonicalPrefix,
  cleanName,
  getJson,
  organizationFromHolder,
  parseAsn,
  strictAddressPolicy,
  unwrapEnvelope,
} from "./shared";
import type { JsonRequest, PrefixAddressPolicy } from "./shared";
import type { Provider, ProviderContext } from "./types";

/*
 * RIPEstat (stat.ripe.net) provider.
 *   ip       -> network-info            : within_netblock (ip -> netblock), announced_by (netblock -> asn)
 *   netblock -> prefix-overview + geoloc: announced_by (netblock -> asn), country attribute
 *   asn      -> as-overview             : registered_by (asn -> organization)
 *               announced-prefixes      : announced_by (netblock -> asn)
 *
 * Address validation, the output builder and the JSON fetch live in ./shared.
 */

const ID = "ripestat";
const BASE = "https://stat.ripe.net/data";
const SOURCE_APP = "apodead-osint";
const DEADLINE_MS = 10_000;
const MAX_PREFIXES = 200;

// ---------------------------------------------------------------------------------------------
// Parsing (pure; malformed rows are dropped)
// ---------------------------------------------------------------------------------------------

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
  policy?: PrefixAddressPolicy;
}

export function createRipestatProvider(options: RipestatOptions = {}): Provider {
  const policy = options.policy ?? strictAddressPolicy;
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
