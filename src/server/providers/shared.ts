// @part I1 Providers shared helpers | author: integrator-01
import { z } from "zod";
import { HttpError } from "../core/http";
import type { HttpResponse } from "../core/http";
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
import { ccOrKnownTwoLabel } from "../core/publicSuffix";
import { edgeKey, nodeKey, normalizeValue } from "../core/types";
import type {
  EdgeType,
  Entity,
  EntityRef,
  Evidence,
  NodeType,
  ProviderEdge,
  ProviderOutput,
} from "../core/types";
import type { ProviderContext } from "./types";

/*
 * Helpers shared by the provider modules. Providers import from here and never from each other.
 * This file only depends on core/* (no node:net, no fetch): address handling is built on core/ssrf, the
 * network is reached through ctx.http only.
 *
 *   hosts / IPs   normalizeHostname, cleanHost, classifyHost, canonicalIp(+Info), cleanPublicIp, isGlobalUnicastV6
 *   prefixes/ASNs parseCidr, isCidr, canonicalPrefix, parseAsn
 *   policy        AddressPolicy, PrefixAddressPolicy, createStrictAddressPolicy, strictAddressPolicy
 *   text          cleanName, cleanText, clip, compact, isoOrNull, organizationFromHolder
 *   output        OutputBuilder (seed-anchored, one Evidence per entity/edge), Collector (map based)
 *   http          getJson (deadline + abort), assertHttpOk, unwrapEnvelope
 */

// ---------------------------------------------------------------------------------------------
// Hostnames
// ---------------------------------------------------------------------------------------------

const LABEL = "[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?";
const HOSTNAME_RE = new RegExp(`^(?=.{1,253}$)(?:${LABEL}\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`);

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

/**
 * Hostname as it is stored on a node (`normalizeValue`: a leading `*.` is dropped) and then validated like
 * `normalizeHostname`. Unlike `normalizeHostname` this accepts a wildcard spelling (`*.example.com`), which is
 * how third-party indexes often return a name. Null/undefined/empty input yields null.
 */
export function cleanHost(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const host = normalizeValue("subdomain", raw);
  return HOSTNAME_RE.test(host) ? host : null;
}

// @fix F1-1, N3 | author: fixer-01 The public-suffix helpers live in core/publicSuffix.ts; re-exported for the providers.
export { isPlatformHost, isPublicSuffix, platformSuffix, publicSuffix, registrableDomain } from "../core/publicSuffix";

/**
 * Heuristic node type for a bare hostname: a name with exactly one label above a known two-label suffix, or at most
 * two labels otherwise, is a `domain`; anything deeper is a `subdomain`.
 */
export function classifyHost(host: string): "domain" | "subdomain" {
  const labels = host.split(".");
  if (labels.length <= 2) return "domain";
  return ccOrKnownTwoLabel(labels.slice(-2).join(".")) && labels.length === 3 ? "domain" : "subdomain";
}

// ---------------------------------------------------------------------------------------------
// IP addresses, prefixes, ASNs
// ---------------------------------------------------------------------------------------------

/** Canonical text (RFC 5952 for IPv6) and family of a strict IPv4/IPv6 literal, or null for anything else. */
export function canonicalIpInfo(raw: string | null | undefined): { ip: string; family: 4 | 6 } | null {
  if (!raw) return null;
  const text = raw.trim();
  const v4 = parseIPv4(text);
  if (v4 !== null) return { ip: formatIPv4(v4), family: 4 };
  const v6 = parseIPv6(text);
  return v6 ? { ip: formatIPv6(v6), family: 6 } : null;
}

/** Canonical text of an IPv4/IPv6 literal, or null when it is not a strict literal (no policy applied). */
export function canonicalIp(raw: string | null | undefined): string | null {
  return canonicalIpInfo(raw)?.ip ?? null;
}

export function isIpAddress(value: string): boolean {
  return canonicalIp(value) !== null;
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

/** Canonical CIDR text for any untrusted value, or null. */
export function canonicalPrefix(value: unknown): string | null {
  return typeof value === "string" ? (parseCidr(value.trim())?.cidr ?? null) : null;
}

/** Normalizes "64496", 64496 or "AS64496" to "AS64496"; null when not a valid ASN. */
export function parseAsn(value: unknown): string | null {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const m = /^(?:AS)?(\d{1,10})$/i.exec(String(value).trim());
  if (!m?.[1]) return null;
  const n = Number(m[1]);
  return n > 0 && n <= 4_294_967_295 ? `AS${n}` : null;
}

// ---------------------------------------------------------------------------------------------
// Address policy
// ---------------------------------------------------------------------------------------------

/** What a provider may place in the graph: public addresses only (third parties never see private space). */
export interface AddressPolicy {
  isBlockedIp(ip: string): boolean;
}

/** An `AddressPolicy` that also judges whole prefixes (netblock lookups). */
export interface PrefixAddressPolicy extends AddressPolicy {
  isBlockedPrefix(cidr: string): boolean;
}

/** The real policy: core/ssrf's blocked-space rules for addresses, and "touches blocked space" for prefixes. */
export function createStrictAddressPolicy(): PrefixAddressPolicy {
  return {
    isBlockedIp,
    isBlockedPrefix(cidr) {
      const c = parseCidr(cidr);
      if (!c) return true;
      if (c.family === 6) return ipv6PrefixTouchesBlocked(c.groups, c.bits);
      return ipv4RangeTouchesBlocked(c.start, c.start + 2 ** (32 - c.bits) - 1);
    },
  };
}

/** Default policy used by every registered provider. Tests lift it to reach documentation ranges. */
export const strictAddressPolicy: PrefixAddressPolicy = createStrictAddressPolicy();

/** Canonical routable IP according to `policy`, or null (malformed, non-canonical IPv4 forms, blocked space). */
export function cleanPublicIp(raw: string | null | undefined, policy: AddressPolicy): string | null {
  const ip = canonicalIp(raw);
  return ip !== null && !policy.isBlockedIp(ip) ? ip : null;
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/** Collapses whitespace and bounds length; null when nothing meaningful remains. */
export function cleanName(value: string | null | undefined, max = 200): string | null {
  if (!value) return null;
  const v = value.replace(/\s+/g, " ").trim();
  return v.length >= 2 ? v.slice(0, max) : null;
}

/** Replaces control characters, collapses whitespace and bounds length; null when empty. */
export function cleanText(raw: string | null | undefined, max: number): string | null {
  if (!raw) return null;
  const text = raw.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  return text ? text.slice(0, max) : null;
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

/** Drops null/undefined attribute values. */
export function compact(attrs: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(attrs).filter(([, v]) => v !== null && v !== undefined));
}

/** ISO-8601 UTC text of a timestamp, or null. `assumeUtc` treats a zone-less timestamp as UTC (OTX). */
export function isoOrNull(raw: string | null | undefined, assumeUtc = false): string | null {
  if (!raw) return null;
  const ms = Date.parse(assumeUtc && !/(?:Z|[+-]\d{2}:?\d{2})$/.test(raw) ? `${raw}Z` : raw);
  return Number.isNaN(ms) ? null : new Date(ms).toISOString();
}

// ---------------------------------------------------------------------------------------------
// Output accumulation
// ---------------------------------------------------------------------------------------------

const MAX_ENTITIES = 500;
const MAX_EDGES = 1000;

type OutEntities = NonNullable<ProviderOutput["entities"]>;
type OutEdges = NonNullable<ProviderOutput["edges"]>;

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
  private evidence: Evidence[] = [];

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

export interface CollectorOptions {
  source: string;
  observedAt: string;
  /** The public API URL every Evidence of this run points at (never carries a key). */
  apiUrl: string;
  maxEntities?: number;
  snippetMax?: number;
}

/**
 * Map-based accumulator for providers that parse ONE response into one output: entities and edges are deduplicated by
 * key (first writer wins), `attrs` lose null values, each entity/edge gets one Evidence, and the entity cap is hard.
 */
export class Collector {
  private readonly entities = new Map<string, Entity>();
  private readonly edges = new Map<string, ProviderEdge>();
  private readonly evidence: Evidence[] = [];
  private readonly maxEntities: number;
  private readonly snippetMax: number;

  constructor(private readonly opts: CollectorOptions) {
    this.maxEntities = opts.maxEntities ?? MAX_ENTITIES;
    this.snippetMax = opts.snippetMax ?? 400;
  }

  /** Returns the canonical ref, or null when the entity cap prevented the entity from being accepted. */
  entity(type: NodeType, value: string, attrs: Record<string, unknown>, confidence: number, snippet: string): EntityRef | null {
    const ref: EntityRef = { type, value: normalizeValue(type, value) };
    const key = nodeKey(ref);
    if (this.entities.has(key)) return ref;
    if (this.entities.size >= this.maxEntities) return null;
    this.entities.set(key, { ...ref, attrs: compact(attrs), confidence });
    this.note(key, snippet);
    return ref;
  }

  edge(type: EdgeType, from: EntityRef, to: EntityRef, attrs: Record<string, unknown>, confidence: number, snippet: string): void {
    const key = edgeKey(type, from, to);
    if (this.edges.has(key)) return;
    this.edges.set(key, { type, from, to, attrs: compact(attrs), confidence });
    this.note(key, snippet);
  }

  /** @fix U-4 | author: fixer-01 Adds one more Evidence record about an entity that was already accepted. */
  annotate(ref: EntityRef, snippet: string): void {
    if (this.entities.has(nodeKey(ref))) this.note(nodeKey(ref), snippet);
  }

  output(): ProviderOutput {
    return { entities: [...this.entities.values()], edges: [...this.edges.values()], evidence: this.evidence };
  }

  private note(about: string, snippet: string): void {
    this.evidence.push({
      about: [about],
      source: this.opts.source,
      observedAt: this.opts.observedAt,
      snippet: snippet.slice(0, this.snippetMax),
      apiUrl: this.opts.apiUrl,
    });
  }
}

// ---------------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------------

/**
 * Throws a typed HttpError for a non-2xx status of a client that does not throw itself (a custom HttpClient, or a
 * 4xx): 429 is retryable "rate_limited", 5xx is retryable, any other 4xx is final. `what` names the upstream.
 */
export function assertHttpOk(res: HttpResponse, what: string): void {
  if (res.status === 429) throw new HttpError(`${what} rate limit reached`, "rate_limited", 429, true);
  if (res.status >= 500) throw new HttpError(`${what} returned HTTP ${res.status}`, "status", res.status, true);
  if (res.status >= 400) throw new HttpError(`${what} returned HTTP ${res.status}`, "status", res.status, false);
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
