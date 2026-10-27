// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02
import { z } from "zod";
import { HttpError } from "../core/http";
import {
  edgeKey,
  nodeKey,
  normalizeValue,
  type EdgeType,
  type Entity,
  type EntityRef,
  type Evidence,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import { parseIPv4, parseIPv6 } from "../core/ssrf";
import { canonicalIp, isGlobalUnicastV6, normalizeHostname, publicAddressPolicy, type AddressPolicy } from "./doh";
import type { Provider, ProviderContext } from "./types";

// ---------------------------------------------------------------------------
// Allow-list. Exact hosts only; bootstrap targets outside this list are skipped.
// ---------------------------------------------------------------------------

export const RDAP_ALLOWED_HOSTS = [
  "data.iana.org",
  "rdap.org",
  "rdap.verisign.com",
  "rdap.arin.net",
  "rdap.db.ripe.net",
  "rdap.apnic.net",
  "rdap.lacnic.net",
  "rdap.afrinic.net",
  "rdap.publicinterestregistry.org",
  "rdap.identitydigital.services",
  "rdap.donuts.co",
  "rdap.nominet.uk",
  "rdap.sidn.nl",
  "rdap.denic.de",
  "rdap.nic.fr",
  "rdap.nic.ch",
  "rdap.centralnic.com",
  "pubapi.registry.google",
] as const;

const ALLOWED: ReadonlySet<string> = new Set(RDAP_ALLOWED_HOSTS);
const BOOTSTRAP_BASE = "https://data.iana.org/rdap";
const FALLBACK_BASE = "https://rdap.org/";
/** Bootstrap files are ~100-200 KB and registry answers are small; refuse anything beyond this. */
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
/** Failures of the bootstrap fetch that justify the rdap.org fallback (never `blocked`, rate limits or open circuits). */
const FALLBACK_KINDS: ReadonlySet<string> = new Set(["network", "timeout", "status"]);

// ---------------------------------------------------------------------------
// IANA bootstrap
// ---------------------------------------------------------------------------

export interface BootstrapService {
  keys: string[];
  urls: string[];
}

const BootstrapEnvelopeSchema = z.object({ services: z.array(z.unknown()) });
const BootstrapServiceSchema = z.tuple([z.array(z.string().max(256)).max(20_000), z.array(z.string().max(2048)).max(20)]);

/** Zod-parses an IANA RDAP bootstrap file; malformed service rows are dropped. */
export function parseBootstrap(raw: unknown): BootstrapService[] | null {
  const envelope = BootstrapEnvelopeSchema.safeParse(raw);
  if (!envelope.success) return null;
  const out: BootstrapService[] = [];
  for (const row of envelope.data.services) {
    const parsed = BootstrapServiceSchema.safeParse(row);
    if (parsed.success) out.push({ keys: parsed.data[0], urls: parsed.data[1] });
  }
  return out;
}

/** First https URL whose host is on the static allow-list, normalized to end with "/". */
export function pickRegistryBase(urls: readonly string[]): string | null {
  for (const raw of urls) {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      continue;
    }
    if (u.protocol !== "https:" || u.username || u.password || u.port || !ALLOWED.has(u.hostname)) continue;
    return `${u.origin}${u.pathname.endsWith("/") ? u.pathname : `${u.pathname}/`}`;
  }
  return null;
}

function ipv6ToBigInt(ip: string): bigint | null {
  const groups = parseIPv6(ip);
  if (!groups) return null;
  return groups.reduce((n, g) => (n << 16n) | BigInt(g), 0n);
}

/** Prefix length if `cidr` (v4 or v6) contains `ip`, else -1. */
function cidrMatch(cidr: string, ip: string, version: 4 | 6): number {
  const [net, lenRaw] = cidr.split("/");
  const len = Number(lenRaw);
  if (!net || lenRaw === undefined || !Number.isInteger(len)) return -1;
  if (version === 4) {
    const a = parseIPv4(net);
    const b = parseIPv4(ip);
    if (a === null || b === null || len < 0 || len > 32) return -1;
    const shift = 32 - len;
    return Math.floor(a / 2 ** shift) === Math.floor(b / 2 ** shift) ? len : -1;
  }
  const a = ipv6ToBigInt(net);
  const b = ipv6ToBigInt(ip);
  if (a === null || b === null || len < 0 || len > 128) return -1;
  const shift = BigInt(128 - len);
  return a >> shift === b >> shift ? len : -1;
}

function asnInKey(key: string, asn: number): boolean {
  const m = /^(\d{1,10})(?:-(\d{1,10}))?$/.exec(key);
  if (!m?.[1]) return false;
  const lo = Number(m[1]);
  const hi = m[2] ? Number(m[2]) : lo;
  return asn >= lo && asn <= hi;
}

export type RdapTarget =
  | { kind: "domain"; domain: string }
  | { kind: "ip"; ip: string; version: 4 | 6 }
  | { kind: "asn"; asn: number };

/**
 * Selects the registry base URL for a target from a parsed bootstrap file. The authoritative service is
 * the best (longest-prefix) match; if it has no allow-listed https URL the lookup is skipped (null) rather
 * than falling back to a less specific registry that is not authoritative.
 */
export function selectRegistry(target: RdapTarget, services: readonly BootstrapService[]): string | null {
  let best: { svc: BootstrapService; score: number } | null = null;
  for (const svc of services) {
    let score = -1;
    for (const key of svc.keys) {
      let s = -1;
      if (target.kind === "domain") s = key.toLowerCase() === target.domain.split(".").pop() ? 0 : -1;
      else if (target.kind === "ip") s = cidrMatch(key, target.ip, target.version);
      else s = asnInKey(key, target.asn) ? 0 : -1;
      score = Math.max(score, s);
    }
    if (score >= 0 && (!best || score > best.score)) best = { svc, score };
  }
  return best ? pickRegistryBase(best.svc.urls) : null;
}

/** Maps an entity to an RDAP lookup target, or null if RDAP does not apply or the address is refused by `policy`. */
export function toTarget(entity: EntityRef, policy: AddressPolicy = publicAddressPolicy): RdapTarget | null {
  if (entity.type === "domain") {
    const domain = normalizeHostname(entity.value);
    return domain ? { kind: "domain", domain } : null;
  }
  if (entity.type === "ip") {
    const addr = canonicalIp(entity.value);
    if (!addr || (addr.family === 6 && !isGlobalUnicastV6(addr.ip)) || policy.isBlockedIp(addr.ip)) return null;
    return { kind: "ip", ip: addr.ip, version: addr.family };
  }
  if (entity.type === "asn") {
    const m = /^AS(\d{1,10})$/.exec(normalizeValue("asn", entity.value));
    const asn = m?.[1] ? Number(m[1]) : NaN;
    return Number.isSafeInteger(asn) && asn <= 4_294_967_295 ? { kind: "asn", asn } : null;
  }
  return null;
}

function bootstrapUrl(target: RdapTarget): string {
  const file = target.kind === "domain" ? "dns" : target.kind === "asn" ? "asn" : target.version === 4 ? "ipv4" : "ipv6";
  return `${BOOTSTRAP_BASE}/${file}.json`;
}

function queryUrl(base: string, target: RdapTarget): string {
  if (target.kind === "domain") return `${base}domain/${encodeURIComponent(target.domain)}`;
  if (target.kind === "ip") return `${base}ip/${target.ip}`;
  return `${base}autnum/${target.asn}`;
}

// ---------------------------------------------------------------------------
// RDAP response parsing. ORGANIZATION-LEVEL DATA ONLY.
// ---------------------------------------------------------------------------

const REDACTED_RE =
  /redact|privacy|protected|withheld|not disclosed|data protection|gdpr|anonymi[sz]ed|statutory masking|identity protect|private person|domain (?:admin|manager)|whois|proxy|^registrant$|^n\/?a$|^none$|^unknown$|not applicable/i;

/** Corporate-form suffixes that are rarely anything else (compared on the last word, letters only). */
const LEGAL_FORMS: ReadonlySet<string> = new Set([
  "inc", "incorporated", "llc", "ltd", "limited", "gmbh", "mbh", "corp", "corporation", "company", "plc", "llp", "srl", "spa",
  "pty", "oyj", "sarl", "aps", "asa", "ltda", "pvt", "ohg", "bhd", "jsc", "pjsc", "ooo", "kft", "zrt", "doo", "sro", "ehf", "vof", "gbr",
]);

/**
 * Short suffixes that are also common given names / surnames ("Wei Ou", "Anna Se", "Maria Garcia Co"). Same rule
 * as core/seed.ts: they only count when written in capitals ("AG", "SA") or with a dot ("S.A.", "B.V.", "Co.").
 */
const AMBIGUOUS_LEGAL_FORMS: ReadonlySet<string> = new Set([
  "ag", "co", "sa", "sas", "bv", "nv", "lp", "oy", "ab", "kk", "ug", "kg", "sl", "ou", "se", "cv", "eg", "ev",
]);

/** Words that mark an institution rather than a person, matched anywhere in the name. */
const INSTITUTION_WORDS: ReadonlySet<string> = new Set([
  "foundation", "university", "institute", "telecom", "telecommunications", "ministry", "department",
  "agency", "association", "council", "hospital", "college", "authority",
]);

/**
 * Generic business descriptors ("Google Cloud", "Comcast Cable Communications"). They never prove an organization on
 * their own: they only stop an explicit `kind: org` registry assertion from being discarded as person-like.
 */
const BUSINESS_WORDS: ReadonlySet<string> = new Set([
  "cloud", "cable", "communications", "industries", "industry", "systems", "technologies", "technology", "networks", "network",
  "hosting", "services", "solutions", "software", "digital", "media", "group", "holdings", "partners", "labs", "laboratories",
  "enterprises", "international", "global", "online", "internet", "data", "web", "mobile", "wireless", "broadband", "energy",
  "logistics", "capital", "ventures", "studios", "interactive", "security", "computing", "electronics", "telecommunication",
]);

const letters = (token: string): string => token.toLowerCase().replace(/[^\p{L}]/gu, "");
const words = (name: string): string[] => name.trim().split(/\s+/).filter((t) => t.length > 0);

function isLegalFormToken(rawToken: string): boolean {
  const token = rawToken.replace(/,+$/, "");
  const l = letters(token);
  if (LEGAL_FORMS.has(l)) return true;
  return AMBIGUOUS_LEGAL_FORMS.has(l) && (token.includes(".") || token === token.toUpperCase());
}

/**
 * True when the name carries an unambiguous organization form: a legal-form suffix as the last word (ambiguous short
 * forms only as abbreviations), an institution word, or "Bank" as the first word ("Bank of Example", not "Charles Bank").
 */
export function hasOrgMarker(name: string): boolean {
  const tokens = words(name);
  const last = tokens[tokens.length - 1];
  if (last !== undefined && tokens.length > 1 && isLegalFormToken(last)) return true;
  if (tokens.some((t) => INSTITUTION_WORDS.has(letters(t)))) return true;
  return tokens.length > 1 && letters(tokens[0] ?? "") === "bank";
}

/** True when the name contains a generic business descriptor (see BUSINESS_WORDS). */
export function hasBusinessWord(name: string): boolean {
  return words(name).some((t) => BUSINESS_WORDS.has(letters(t)));
}

/** Two to four alphabetic words and no organization marker: "Jane Doe", "Private Person", "Jane Doe Consulting". */
export function looksLikePersonName(name: string): boolean {
  const tokens = name.trim().split(/\s+/);
  return tokens.length >= 2 && tokens.length <= 4 && tokens.every((t) => /^\p{L}[\p{L}'’.-]*$/u.test(t)) && !hasOrgMarker(name);
}

export const RdapEntitySchema = z.object({
  roles: z.array(z.string().max(64)).max(20).default([]),
  vcardArray: z.unknown().optional(),
  publicIds: z.array(z.object({ type: z.string().max(128), identifier: z.string().max(128) })).max(20).optional(),
});
export type RdapEntity = z.infer<typeof RdapEntitySchema>;

const RdapEventSchema = z.object({ eventAction: z.string().max(64), eventDate: z.string().max(64) });

const RdapObjectSchema = z.object({
  handle: z.string().max(128).optional(),
  name: z.string().max(256).optional(),
  type: z.string().max(128).optional(),
  country: z.string().max(8).optional(),
  status: z.array(z.string().max(64)).max(30).optional(),
  ldhName: z.string().max(253).optional(),
  startAddress: z.string().max(64).optional(),
  endAddress: z.string().max(64).optional(),
  ipVersion: z.string().max(4).optional(),
  startAutnum: z.number().int().nonnegative().optional(),
  endAutnum: z.number().int().nonnegative().optional(),
  secureDNS: z.object({ delegationSigned: z.boolean().optional() }).optional(),
  cidr0_cidrs: z.array(z.unknown()).max(64).optional(),
  events: z.array(z.unknown()).max(100).optional(),
  entities: z.array(z.unknown()).max(100).optional(),
});
export type RdapObject = z.infer<typeof RdapObjectSchema>;

const CidrSchema = z.union([
  z.object({ v4prefix: z.string(), length: z.number().int().min(0).max(32) }).transform((c) => `${c.v4prefix}/${c.length}`),
  z.object({ v6prefix: z.string(), length: z.number().int().min(0).max(128) }).transform((c) => `${c.v6prefix}/${c.length}`),
]);

function vcardValue(value: unknown): string | undefined {
  const first = Array.isArray(value) ? value[0] : value;
  return typeof first === "string" && first.trim() ? first.trim() : undefined;
}

/**
 * Reads ONLY `kind`, `fn` and `org` from a vCard. Email, phone, address and every other
 * property are never touched, so they cannot leak into the graph.
 */
function readVcard(vcard: unknown): { kind?: string; fn?: string; org?: string } {
  const out: { kind?: string; fn?: string; org?: string } = {};
  if (!Array.isArray(vcard) || vcard[0] !== "vcard" || !Array.isArray(vcard[1])) return out;
  for (const prop of vcard[1] as unknown[]) {
    if (!Array.isArray(prop)) continue;
    const name = typeof prop[0] === "string" ? prop[0].toLowerCase() : "";
    if (name !== "kind" && name !== "fn" && name !== "org") continue;
    const value = vcardValue(prop[3]);
    if (value) out[name] = name === "kind" ? value.toLowerCase() : value;
  }
  return out;
}

/**
 * Organization name of an RDAP entity, or null. Fail-closed for privacy:
 * - a vCard `kind` other than "org" (individual, group, ...) is dropped outright;
 * - a registrar is an organization by role, so its `fn` is accepted;
 * - for everyone else the name comes from the `org` property (or `fn` when kind is "org"); with an explicit
 *   `kind: org` a person-like name is dropped unless it has a business descriptor, without `kind` the name must
 *   carry an unambiguous organization marker (legal form / institution word);
 * - redaction placeholders and anything containing "@" are rejected.
 */
export function organizationName(entity: RdapEntity, role: "registrar" | "registrant"): string | null {
  const v = readVcard(entity.vcardArray);
  if (v.kind !== undefined && v.kind !== "org") return null;
  let name: string | undefined;
  if (role === "registrar") {
    name = v.kind === "org" ? (v.org ?? v.fn) : (v.fn ?? v.org);
  } else if (v.kind === "org") {
    // The registry asserts an organization: keep it unless it still reads like a person ("Jane Doe") without any
    // business descriptor ("Google Cloud", "Comcast Cable Communications").
    name = v.org ?? v.fn;
    if (name && looksLikePersonName(name) && !hasBusinessWord(name)) return null;
  } else {
    // No kind: only an unambiguous organization form is accepted.
    name = v.org;
    if (name && !hasOrgMarker(name)) return null;
  }
  if (!name || name.length < 2 || name.length > 200 || name.includes("@") || REDACTED_RE.test(name)) return null;
  return name;
}

function parseEntities(obj: RdapObject): RdapEntity[] {
  const out: RdapEntity[] = [];
  for (const raw of obj.entities ?? []) {
    const parsed = RdapEntitySchema.safeParse(raw);
    if (parsed.success) out.push(parsed.data);
  }
  return out;
}

function eventDates(obj: RdapObject): { created?: string; expires?: string; updated?: string } {
  const out: { created?: string; expires?: string; updated?: string } = {};
  for (const raw of obj.events ?? []) {
    const parsed = RdapEventSchema.safeParse(raw);
    if (!parsed.success) continue;
    const ms = Date.parse(parsed.data.eventDate);
    if (Number.isNaN(ms)) continue;
    const iso = new Date(ms).toISOString();
    const action = parsed.data.eventAction.toLowerCase();
    if (action === "registration") out.created = iso;
    else if (action === "expiration") out.expires = iso;
    else if (action === "last changed") out.updated = iso;
  }
  return out;
}

function definedAttrs(attrs: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(attrs).filter(([, v]) => v !== undefined && !(Array.isArray(v) && v.length === 0)));
}

/** Smallest CIDR for an aligned IPv4 start/end pair; null otherwise. */
function v4RangeToCidr(start: string, end: string): string | null {
  const a = parseIPv4(start);
  const b = parseIPv4(end);
  if (a === null || b === null || b < a) return null;
  const size = b - a + 1;
  const bits = Math.log2(size);
  if (!Number.isInteger(bits) || a % size !== 0) return null;
  return `${start}/${32 - bits}`;
}

function netblockCidr(obj: RdapObject, ip: string, version: 4 | 6): string | null {
  const cidrs: string[] = [];
  for (const raw of obj.cidr0_cidrs ?? []) {
    const parsed = CidrSchema.safeParse(raw);
    if (parsed.success) cidrs.push(parsed.data);
  }
  const containing = cidrs.find((c) => cidrMatch(c, ip, version) >= 0);
  if (containing) return containing.toLowerCase();
  if (version === 4 && obj.startAddress && obj.endAddress) return v4RangeToCidr(obj.startAddress, obj.endAddress);
  return null;
}

class Out {
  readonly entities: Entity[] = [];
  readonly edges: ProviderEdge[] = [];
  readonly evidence: Evidence[] = [];

  constructor(
    private readonly observedAt: string,
    private readonly apiUrl: string,
  ) {}

  private ev(about: string, snippet: string): void {
    this.evidence.push({ about: [about], source: "rdap", observedAt: this.observedAt, snippet: snippet.slice(0, 500), apiUrl: this.apiUrl });
  }

  entity(ref: EntityRef, attrs: Record<string, unknown>, confidence: number, snippet: string): void {
    this.entities.push({ type: ref.type, value: ref.value, attrs: definedAttrs(attrs), confidence });
    this.ev(nodeKey(ref), snippet);
  }

  edge(type: EdgeType, from: EntityRef, to: EntityRef, attrs: Record<string, unknown>, confidence: number, snippet: string): void {
    this.edges.push({ type, from, to, attrs, confidence });
    this.ev(edgeKey(type, from, to), snippet);
  }

  output(): ProviderOutput {
    return { entities: this.entities, edges: this.edges, evidence: this.evidence };
  }
}

function orgRef(name: string): EntityRef {
  return { type: "organization", value: name };
}

/** Domain registration data: registrar, registrant organization (if any), lifecycle dates. */
export function buildDomainOutput(domain: string, raw: unknown, observedAt: string, apiUrl: string): ProviderOutput | null {
  const parsed = RdapObjectSchema.safeParse(raw);
  if (!parsed.success) return null;
  const obj = parsed.data;
  if (obj.ldhName && obj.ldhName.toLowerCase().replace(/\.$/, "") !== domain) return null;

  const ref: EntityRef = { type: "domain", value: domain };
  const out = new Out(observedAt, apiUrl);
  const dates = eventDates(obj);
  const entities = parseEntities(obj);

  let registrar: string | null = null;
  let registrarId: string | undefined;
  let registrant: string | null = null;
  for (const e of entities) {
    const roles = e.roles.map((r) => r.toLowerCase());
    if (!registrar && roles.includes("registrar")) {
      registrar = organizationName(e, "registrar");
      registrarId = e.publicIds?.find((p) => p.type.toLowerCase() === "iana registrar id")?.identifier;
    } else if (!registrant && roles.includes("registrant")) {
      registrant = organizationName(e, "registrant");
    }
  }

  out.entity(
    ref,
    {
      created: dates.created,
      expires: dates.expires,
      rdapUpdated: dates.updated,
      rdapStatus: obj.status,
      dnssecSigned: obj.secureDNS?.delegationSigned,
      registrar: registrar ?? undefined,
    },
    0.95,
    `RDAP ${domain}: registered ${dates.created ?? "n/a"}, expires ${dates.expires ?? "n/a"}${registrar ? `, registrar ${registrar}` : ""}`,
  );
  if (registrar) {
    const org = orgRef(registrar);
    out.entity(org, { ianaRegistrarId: registrarId }, 0.95, `Registrar of ${domain} per RDAP`);
    out.edge("registered_by", ref, org, { role: "registrar" }, 0.95, `${domain} registrar: ${registrar}`);
  }
  if (registrant) {
    const org = orgRef(registrant);
    out.entity(org, {}, 0.85, `Registrant organization of ${domain} per RDAP`);
    out.edge("registered_by", ref, org, { role: "registrant" }, 0.85, `${domain} registrant organization: ${registrant}`);
  }
  return out.output();
}

/** Netblock allocation: CIDR, name, holder organization. */
export function buildIpOutput(ip: string, version: 4 | 6, raw: unknown, observedAt: string, apiUrl: string): ProviderOutput | null {
  const parsed = RdapObjectSchema.safeParse(raw);
  if (!parsed.success) return null;
  const obj = parsed.data;
  const cidr = netblockCidr(obj, ip, version);
  if (!cidr) return null;

  const ipRef: EntityRef = { type: "ip", value: ip };
  const netRef: EntityRef = { type: "netblock", value: cidr };
  const out = new Out(observedAt, apiUrl);
  const dates = eventDates(obj);
  let holder: string | null = null;
  for (const e of parseEntities(obj)) {
    if (e.roles.some((r) => r.toLowerCase() === "registrant")) {
      holder = organizationName(e, "registrant");
      if (holder) break;
    }
  }

  out.entity(
    netRef,
    {
      netName: obj.name,
      handle: obj.handle,
      netType: obj.type,
      country: obj.country,
      startAddress: obj.startAddress,
      endAddress: obj.endAddress,
      holder: holder ?? undefined,
      created: dates.created,
      rdapUpdated: dates.updated,
    },
    0.95,
    `RDAP ${ip}: ${cidr}${obj.name ? ` (${obj.name})` : ""}${holder ? `, holder ${holder}` : ""}`,
  );
  out.edge("within_netblock", ipRef, netRef, {}, 0.95, `${ip} is within ${cidr} per RDAP`);
  if (holder) {
    const org = orgRef(holder);
    out.entity(org, {}, 0.85, `Holder of ${cidr} per RDAP`);
    out.edge("registered_by", netRef, org, { role: "registrant" }, 0.85, `${cidr} registrant organization: ${holder}`);
  }
  return out.output();
}

/** ASN record: name, country, holder organization. */
export function buildAsnOutput(asn: number, raw: unknown, observedAt: string, apiUrl: string): ProviderOutput | null {
  const parsed = RdapObjectSchema.safeParse(raw);
  if (!parsed.success) return null;
  const obj = parsed.data;
  if (obj.startAutnum !== undefined && obj.endAutnum !== undefined && (asn < obj.startAutnum || asn > obj.endAutnum)) return null;

  const ref: EntityRef = { type: "asn", value: `AS${asn}` };
  const out = new Out(observedAt, apiUrl);
  const dates = eventDates(obj);
  let holder: string | null = null;
  for (const e of parseEntities(obj)) {
    if (e.roles.some((r) => r.toLowerCase() === "registrant")) {
      holder = organizationName(e, "registrant");
      if (holder) break;
    }
  }

  out.entity(
    ref,
    { asName: obj.name, handle: obj.handle, country: obj.country, holder: holder ?? undefined, created: dates.created, rdapUpdated: dates.updated },
    0.95,
    `RDAP AS${asn}${obj.name ? `: ${obj.name}` : ""}${holder ? `, holder ${holder}` : ""}`,
  );
  if (holder) {
    const org = orgRef(holder);
    out.entity(org, {}, 0.85, `Holder of AS${asn} per RDAP`);
    out.edge("registered_by", ref, org, { role: "registrant" }, 0.85, `AS${asn} registrant organization: ${holder}`);
  }
  return out.output();
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

function statusError(what: string, status: number): HttpError {
  if (status === 429) return new HttpError(`${what} rate limit reached`, "rate_limited", status, true);
  return new HttpError(`${what} returned HTTP ${status}`, "status", status, status >= 500);
}

async function fetchJson(ctx: ProviderContext, url: string, what: string): Promise<unknown | null> {
  const res = await ctx.http.get(url, {
    headers: { accept: "application/rdap+json, application/json" },
    timeoutMs: 15_000,
    maxBytes: MAX_RESPONSE_BYTES,
    signal: ctx.signal,
  });
  if (res.status === 404) return null;
  // safeFetch itself throws on 429/5xx after retries; the status mapping below guards a custom HttpClient.
  if (res.status !== 200) throw statusError(what, res.status);
  try {
    return await res.json();
  } catch {
    throw new HttpError(`${what} returned an unreadable body`, "status", res.status, true);
  }
}

async function resolveRegistry(ctx: ProviderContext, target: RdapTarget): Promise<string | null> {
  let services: BootstrapService[] | null = null;
  try {
    services = parseBootstrap(await fetchJson(ctx, bootstrapUrl(target), "IANA RDAP bootstrap"));
  } catch (err) {
    if (!(err instanceof HttpError) || !FALLBACK_KINDS.has(err.kind)) throw err;
    ctx.log("rdap bootstrap unavailable, using rdap.org", { error: err.message });
    return FALLBACK_BASE;
  }
  if (!services) return FALLBACK_BASE;
  const base = selectRegistry(target, services);
  if (!base) ctx.log("rdap: no allow-listed registry for target", { kind: target.kind });
  return base;
}

async function* runRdap(entity: EntityRef, ctx: ProviderContext, policy: AddressPolicy): AsyncGenerator<ProviderOutput> {
  const target = toTarget(entity, policy);
  if (!target) return;
  const base = await resolveRegistry(ctx, target);
  if (!base) return;

  const url = queryUrl(base, target);
  const raw = await fetchJson(ctx, url, "RDAP registry");
  if (raw === null) return;

  const observedAt = ctx.now().toISOString();
  const out =
    target.kind === "domain"
      ? buildDomainOutput(target.domain, raw, observedAt, url)
      : target.kind === "ip"
        ? buildIpOutput(target.ip, target.version, raw, observedAt, url)
        : buildAsnOutput(target.asn, raw, observedAt, url);
  if (out) yield out;
}

export interface RdapOptions {
  /** Which IP addresses may be looked up. Defaults to public space only (core/ssrf). */
  policy?: AddressPolicy;
}

export function createRdapProvider(options: RdapOptions = {}): Provider {
  const policy = options.policy ?? publicAddressPolicy;
  return {
    id: "rdap",
    label: "RDAP",
    attribution: { name: "IANA RDAP bootstrap and regional registries", url: "https://about.rdap.org/" },
    allowedHosts: RDAP_ALLOWED_HOSTS,
    rateLimit: { requests: 30, perMs: 60_000, burst: 5 },
    ttlMs: 6 * 60 * 60_000,
    supports: (type) => type === "domain" || type === "ip" || type === "asn",
    run: (entity, ctx) => runRdap(entity, ctx, policy),
  };
}

export const rdapProvider: Provider = createRdapProvider();
