// @part W03 Providers B: BGPView | author: writer-03 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import type { EntityRef, ProviderOutput } from "../core/types";
import type { Provider, ProviderContext } from "./types";
import {
  OutputBuilder,
  canonicalIp,
  canonicalPrefix,
  cleanName,
  getJson,
  parseAsn,
  strictAddressPolicy,
  unwrapEnvelope,
} from "./shared";
import type { JsonRequest, PrefixAddressPolicy } from "./shared";

/*
 * @fix Q1-11 | author: fixer-01
 * DEPRECATED / OFF BY DEFAULT: api.bgpview.io no longer resolves in a live run (DNS failure on every lookup, then an open
 * circuit), so leaving it on only produced failures. It is "disabled" in the registry unless ENABLE_BGPVIEW=1; RIPEstat
 * carries ASN attribution (ip -> netblock -> asn -> organization) on its own.
 *
 * BGPView (api.bgpview.io) provider. An independent corroborating source for the same graph shape
 * as RIPEstat (ip -> netblock -> asn -> organization), so merged confidence rises when both agree.
 * BGPView is known to be flaky: every call has a hard deadline and fails with a typed, retryable
 * HttpError (timeout / 429 / 5xx / unreadable body / upstream "error" status) instead of hanging.
 */

const ID = "bgpview";
const BASE = "https://api.bgpview.io";
const DEFAULT_DEADLINE_MS = 8000;
const MAX_PREFIXES = 200;
const MAX_IP_PREFIXES = 20;
const TRANSIENT_MESSAGE = /rate|limit|too many|timeout|timed out|unavailable|try again|overload/i;

// ---------------------------------------------------------------------------------------------
// Parsing (pure; malformed rows are dropped)
// ---------------------------------------------------------------------------------------------

const Envelope = z.object({
  status: z.string().optional(),
  status_message: z.string().optional(),
  data: z.unknown().optional(),
});

const unwrap = <T>(json: unknown, schema: z.ZodType<T>): T | null => unwrapEnvelope(json, schema, true);

const AsnData = z.object({
  name: z.string().nullish(),
  description_short: z.string().nullish(),
  description_full: z.array(z.unknown()).nullish(),
  country_code: z.string().nullish(),
});
export interface AsnDetails {
  name: string | null;
  organization: string | null;
  country: string | null;
}
export function parseAsnDetails(json: unknown): AsnDetails | null {
  const d = unwrap(json, AsnData);
  if (!d) return null;
  const full = (d.description_full ?? []).find(
    (x): x is string => typeof x === "string" && cleanName(x) !== null,
  );
  return {
    name: cleanName(d.name, 100),
    organization: cleanName(d.description_short) ?? cleanName(full),
    country: country(d.country_code),
  };
}

function country(value: string | null | undefined): string | null {
  return value && /^[A-Za-z]{2}$/.test(value) ? value.toUpperCase() : null;
}

const AsnPrefixesData = z.object({
  ipv4_prefixes: z.array(z.unknown()).default([]),
  ipv6_prefixes: z.array(z.unknown()).default([]),
});
const AsnPrefixRow = z.object({
  prefix: z.string(),
  name: z.string().nullish(),
  description: z.string().nullish(),
  country_code: z.string().nullish(),
});
export interface PrefixInfo {
  prefix: string;
  name: string | null;
  description: string | null;
  country: string | null;
}
export function parseAsnPrefixes(json: unknown): PrefixInfo[] | null {
  const d = unwrap(json, AsnPrefixesData);
  if (!d) return null;
  const out = new Map<string, PrefixInfo>();
  for (const row of [...d.ipv4_prefixes, ...d.ipv6_prefixes]) {
    const r = AsnPrefixRow.safeParse(row);
    const prefix = r.success ? canonicalPrefix(r.data.prefix) : null;
    if (!r.success || !prefix || out.has(prefix)) continue;
    out.set(prefix, {
      prefix,
      name: cleanName(r.data.name, 100),
      description: cleanName(r.data.description),
      country: country(r.data.country_code),
    });
    if (out.size >= MAX_PREFIXES) break;
  }
  return [...out.values()];
}

const IpData = z.object({ prefixes: z.array(z.unknown()).default([]) });
const IpPrefixRow = z.object({
  prefix: z.string(),
  asn: z.object({ asn: z.union([z.string(), z.number()]), description: z.string().nullish() }).optional(),
  name: z.string().nullish(),
  description: z.string().nullish(),
  country_code: z.string().nullish(),
});
export interface IpPrefix extends PrefixInfo {
  asn: string | null;
  organization: string | null;
}
export function parseIpLookup(json: unknown): IpPrefix[] | null {
  const d = unwrap(json, IpData);
  if (!d) return null;
  const out = new Map<string, IpPrefix>();
  for (const row of d.prefixes) {
    const r = IpPrefixRow.safeParse(row);
    const prefix = r.success ? canonicalPrefix(r.data.prefix) : null;
    if (!r.success || !prefix || out.has(prefix)) continue;
    out.set(prefix, {
      prefix,
      name: cleanName(r.data.name, 100),
      description: cleanName(r.data.description),
      country: country(r.data.country_code),
      asn: r.data.asn ? parseAsn(r.data.asn.asn) : null,
      organization: cleanName(r.data.asn?.description),
    });
    if (out.size >= MAX_IP_PREFIXES) break;
  }
  return [...out.values()];
}

// ---------------------------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------------------------

export interface BgpviewOptions {
  /** Hard per-request deadline in ms (overridable for tests). */
  deadlineMs?: number;
  /** Which addresses may be sent to BGPView. Defaults to public space only (see core/ssrf). */
  policy?: PrefixAddressPolicy;
  /** @fix Q1-11 | author: fixer-01 Whether the provider is switched on; defaults to ENABLE_BGPVIEW=1. */
  enabled?: () => boolean;
}

/** @fix Q1-11 | author: fixer-01 A provider that the registry can report as "disabled". */
export type BgpviewProvider = Provider & { isAvailable(): Promise<boolean> };

const ENABLED_VALUES: ReadonlySet<string> = new Set(["1", "true", "yes", "on"]);
const enabledByEnv = (): boolean => ENABLED_VALUES.has((process.env.ENABLE_BGPVIEW ?? "").trim().toLowerCase());

const asnRef = (asn: string): EntityRef => ({ type: "asn", value: asn });
const orgRef = (name: string): EntityRef => ({ type: "organization", value: name });
const netblockRef = (cidr: string): EntityRef => ({ type: "netblock", value: cidr });

export function createBgpviewProvider(options: BgpviewOptions = {}): BgpviewProvider {
  const policy = options.policy ?? strictAddressPolicy;
  const req: JsonRequest = {
    provider: ID,
    deadlineMs: options.deadlineMs ?? DEFAULT_DEADLINE_MS,
    badBodyRetryable: true,
  };

  /** GET + upstream status check. BGPView reports some failures as HTTP 200 with status "error". */
  async function call(ctx: ProviderContext, url: string): Promise<unknown> {
    const json = await getJson(ctx, url, req);
    const env = Envelope.safeParse(json);
    if (env.success && env.data.status === "error") {
      const message = env.data.status_message ?? "";
      throw new HttpError(`${ID} reported an error`, "status", 200, TRANSIENT_MESSAGE.test(message));
    }
    return json;
  }

  const unusable = (what: string): HttpError =>
    new HttpError(`${ID} ${what} response had an unexpected shape`, "status", 200, true);

  async function* runAsn(
    entity: EntityRef,
    ctx: ProviderContext,
    b: OutputBuilder,
  ): AsyncGenerator<ProviderOutput> {
    const asn = parseAsn(entity.value);
    if (!asn) {
      ctx.log("bgpview skipped invalid ASN");
      return;
    }
    const self = asnRef(asn);
    const num = asn.slice(2);

    const detailsUrl = `${BASE}/asn/${num}`;
    const details = parseAsnDetails(await call(ctx, detailsUrl));
    if (!details) throw unusable("asn");
    const attrs: Record<string, unknown> = {};
    if (details.name) attrs.name = details.name;
    if (details.country) attrs.country = details.country;
    b.entity(self, {
      confidence: 0.85,
      snippet: `asn: ${details.name ?? asn}${details.organization ? ` (${details.organization})` : ""}`,
      apiUrl: detailsUrl,
      attrs,
    });
    if (details.organization) {
      const org = orgRef(details.organization);
      b.entity(org, {
        confidence: 0.75,
        label: details.organization,
        snippet: `asn: ${asn} description ${details.organization}`,
        apiUrl: detailsUrl,
        attrs: { name: details.organization },
      });
      b.edge("registered_by", self, org, {
        confidence: 0.75,
        snippet: `${asn} registered by ${details.organization}`,
        apiUrl: detailsUrl,
      });
    }
    const first = b.flush();
    if (first) yield first;

    const prefixesUrl = `${BASE}/asn/${num}/prefixes`;
    const prefixes = parseAsnPrefixes(await call(ctx, prefixesUrl));
    if (!prefixes) throw unusable("asn prefixes");
    for (const p of prefixes) {
      const pAttrs: Record<string, unknown> = {};
      if (p.name) pAttrs.name = p.name;
      if (p.country) pAttrs.country = p.country;
      const nb = netblockRef(p.prefix);
      if (
        !b.entity(nb, {
          confidence: 0.85,
          snippet: `asn prefixes: ${asn} announces ${p.prefix}`,
          apiUrl: prefixesUrl,
          attrs: pAttrs,
        })
      )
        break;
      b.edge("announced_by", nb, self, {
        confidence: 0.85,
        snippet: `${p.prefix} announced by ${asn}`,
        apiUrl: prefixesUrl,
      });
    }
    const second = b.flush();
    if (second) yield second;
  }

  async function* runIp(
    entity: EntityRef,
    ctx: ProviderContext,
    b: OutputBuilder,
  ): AsyncGenerator<ProviderOutput> {
    const url = `${BASE}/ip/${encodeURIComponent(entity.value)}`;
    const rows = parseIpLookup(await call(ctx, url));
    if (!rows) throw unusable("ip");
    for (const row of rows) {
      const attrs: Record<string, unknown> = {};
      if (row.name) attrs.name = row.name;
      if (row.country) attrs.country = row.country;
      const nb = netblockRef(row.prefix);
      b.entity(nb, {
        confidence: 0.85,
        snippet: `ip lookup: ${entity.value} in ${row.prefix}`,
        apiUrl: url,
        attrs,
      });
      b.edge("within_netblock", entity, nb, {
        confidence: 0.85,
        snippet: `${entity.value} within ${row.prefix}`,
        apiUrl: url,
      });
      if (!row.asn) continue;
      const a = asnRef(row.asn);
      b.entity(a, {
        confidence: 0.85,
        snippet: `ip lookup: ${row.prefix} announced by ${row.asn}`,
        apiUrl: url,
      });
      b.edge("announced_by", nb, a, {
        confidence: 0.85,
        snippet: `${row.prefix} announced by ${row.asn}`,
        apiUrl: url,
      });
      if (row.organization) {
        const org = orgRef(row.organization);
        b.entity(org, {
          confidence: 0.75,
          label: row.organization,
          snippet: `ip lookup: ${row.asn} description ${row.organization}`,
          apiUrl: url,
          attrs: { name: row.organization },
        });
        b.edge("registered_by", a, org, {
          confidence: 0.75,
          snippet: `${row.asn} registered by ${row.organization}`,
          apiUrl: url,
        });
      }
    }
    const out = b.flush();
    if (out) yield out;
  }

  return {
    id: ID,
    label: "BGPView",
    attribution: { name: "BGPView", url: "https://bgpview.io" },
    allowedHosts: ["api.bgpview.io"],
    rateLimit: { requests: 1, perMs: 1000, burst: 3 },
    ttlMs: 6 * 3_600_000,
    isAvailable: async () => (options.enabled ?? enabledByEnv)(),
    supports: (type) => type === "ip" || type === "asn",
    async *run(entity, ctx) {
      if (entity.type === "ip") {
        const ip = canonicalIp(entity.value.trim());
        if (!ip) {
          ctx.log("bgpview skipped invalid IP");
          return;
        }
        if (policy.isBlockedIp(ip)) {
          ctx.log("bgpview skipped non-public IP");
          return;
        }
        const seed: EntityRef = { type: "ip", value: ip };
        yield* runIp(seed, ctx, new OutputBuilder(ID, ctx.now().toISOString(), seed));
      } else if (entity.type === "asn") {
        yield* runAsn(entity, ctx, new OutputBuilder(ID, ctx.now().toISOString(), entity));
      }
    },
  };
}

export const bgpviewProvider: BgpviewProvider = createBgpviewProvider();
