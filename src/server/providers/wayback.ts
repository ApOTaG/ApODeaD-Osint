// @part W04 Providers C: Wayback CDX | author: writer-04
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
import type { Provider, ProviderContext } from "./types";

/**
 * Internet Archive CDX index: historical URLs for a domain. Only the Archive's index is queried
 * (never the target). URLs are privacy-sanitized before they become nodes.
 */
const SOURCE = "wayback";
const CDX_BASE = "https://web.archive.org/cdx/search/cdx";
const MAX_ENTITIES = 500;
const MAX_URL_LENGTH = 512;
const FETCH_LIMIT = 1000;
const REQUEST_TIMEOUT_MS = 30_000;

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function cleanHost(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const host = normalizeValue("subdomain", raw);
  return HOST_RE.test(host) ? host : null;
}

export interface SanitizedUrl { url: string; host: string }

const MAX_PATH_DEPTH = 5;

/**
 * Person words. STRICT ones match as any token of a segment ("our-team", "Meet The Team", "OurTeam", "team-jane").
 * WEAK ones are common in ordinary documentation/product paths ("user-guide", "author-guidelines", "board-games"), so
 * they only count when they are the whole segment (/users/jdoe, /author/x, /u/x) or appear in the FIRST path segment.
 */
const STRICT_PERSON_TOKENS = new Set([
  "team", "teams", "staff", "people", "person", "persons", "leadership", "management", "bio", "bios", "executives", "executive",
  "faculty", "attorneys", "attorney", "lawyers", "lawyer", "doctors", "doctor", "advisors", "advisor", "experts", "expert",
  "employee", "employees", "speaker", "speakers", "contributor", "contributors", "alumni", "mentors", "volunteers", "fellows",
  "ourteam", "meettheteam", "theteam", "ourstaff", "ourpeople", "whoweare", "leadershipteam", "managementteam", "boardofdirectors",
]);
const WEAK_PERSON_TOKENS = new Set([
  "user", "users", "u", "profile", "profiles", "member", "members", "author", "authors", "by", "account", "accounts", "customer", "customers",
  "student", "students", "candidate", "candidates", "owner", "owners", "board", "directors", "director", "partners", "press", "writers", "writer",
]);
/** Index pages that may appear as the LAST segment (e.g. /team/): they list people but name nobody. Anything else with a person token is dropped. */
const INDEX_PAGES = new Set([
  "team", "teams", "staff", "people", "leadership", "management", "board", "directors", "executives", "faculty", "attorneys",
  "lawyers", "doctors", "advisors", "experts", "partners", "authors", "members", "users", "profiles", "speakers",
  "contributors", "employees", "bios", "press", "alumni", "mentors", "volunteers", "fellows", "writers",
]);
/** Company/about sections: only the section index itself is kept, any deeper segment is dropped (it is usually a person or a bio). */
const ABOUT_SECTIONS = new Set(["about", "about-us", "aboutus", "company", "who-we-are", "whoweare", "our-company", "our-story", "our-people", "meet-us", "careers"]);
/** Segments that are normally followed by a secret or per-person identifier. */
const SENSITIVE_PREFIXES = new Set(["reset", "invite", "invitation", "share", "shared", "token", "tokens", "verify", "confirm", "activate", "unsubscribe", "magic", "session", "sessions", "password", "auth", "login-link", "claim", "redeem"]);
const KNOWN_EXTENSIONS = new Set([
  "html", "htm", "shtml", "php", "asp", "aspx", "jsp", "cfm", "pdf", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "mjs", "json",
  "xml", "txt", "csv", "md", "map", "rss", "atom", "zip", "gz", "tar", "mp3", "mp4", "webm", "woff", "woff2", "ttf", "eot", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** Lower-cased word tokens: camelCase boundaries and every non-letter/digit character (space, - _ . + ...) separate tokens. */
function tokensOf(segment: string): string[] {
  return segment
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
}

/** The segment without a trailing KNOWN file extension ("<hex>.pdf" -> "<hex>"). */
function stripKnownExtension(segment: string): string {
  const dot = segment.lastIndexOf(".");
  return dot > 0 && KNOWN_EXTENSIONS.has(segment.slice(dot + 1).toLowerCase()) ? segment.slice(0, dot) : segment;
}

/** UUID, long hex (also split by - _), long digit run, or a long letter+digit blob (hyphens and underscores allowed). */
function looksLikeToken(segment: string): boolean {
  const base = stripKnownExtension(segment);
  const joined = base.replace(/[-_]/g, "");
  if (UUID_RE.test(base) || /^\d{9,}$/.test(joined)) return true;
  if (/^[0-9a-f]{16,}$/i.test(joined) && /\d/.test(joined)) return true;
  if (base.length < 20 || !/^[A-Za-z0-9_=-]+$/.test(base) || !/\d/.test(base) || !/[A-Za-z]/.test(base)) return false;
  const tokens = base.split(/[-_]+/).filter(Boolean);
  if (tokens.length === 1) return true;
  const mixedLetterDigit = tokens.filter((t) => /[A-Za-z]/.test(t) && /\d/.test(t)).length;
  return /[a-z][A-Z]/.test(base) || mixedLetterDigit >= 3;
}

/** "john.smith"-style names: purely alphabetic dotted parts whose last part is not a known file extension. */
function looksLikeDottedName(segment: string): boolean {
  return /^[a-z]+(?:\.[a-z]+)+$/i.test(segment) && !KNOWN_EXTENSIONS.has(segment.slice(segment.lastIndexOf(".") + 1).toLowerCase());
}

function isPersonBearing(segment: string, index: number, isLast: boolean): boolean {
  if (segment.startsWith("~")) return true;
  const tokens = tokensOf(segment).map((t) => t.replace(/\d+$/, "")); // "user123" and "profile42" match
  const strict = tokens.some((t) => STRICT_PERSON_TOKENS.has(t));
  const weak = tokens.length === 1 ? WEAK_PERSON_TOKENS.has(tokens[0] ?? "") : index === 0 && tokens.some((t) => WEAK_PERSON_TOKENS.has(t));
  if (strict || weak) return !isLast || !INDEX_PAGES.has(tokens.join(" "));
  return looksLikeDottedName(segment);
}

const INVISIBLE_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

/** Percent-decoding (bounded, so %252F is seen as "/") interleaved with NFKC (fullwidth forms, compatibility characters). */
function decodePath(path: string): string | null {
  let current = path;
  for (let i = 0; i < 4; i++) {
    const next = safeDecode(current).normalize("NFKC");
    if (next === current) break;
    current = next;
  }
  return current.includes("%") ? null : current; // still encoded/malformed after decoding: unsure, drop
}

/** Latin mixed with another script inside one segment is a homoglyph pattern (Cyrillic "е" in "tеam"). */
function mixesScripts(segment: string): boolean {
  let latin = false;
  let other = false;
  for (const ch of segment) {
    if (/\p{Script=Latin}/u.test(ch)) latin = true;
    else if (/\p{L}/u.test(ch)) other = true;
  }
  return latin && other;
}

/** Decoded, normalized path segments (re-split on `/` and `\`, `+` read as a space), or null when the path is unsafe to judge. */
function pathSegments(path: string): string[] | null {
  const decoded = decodePath(path);
  if (decoded === null) return null;
  const segments = decoded
    .replace(INVISIBLE_RE, "")
    .replace(/\+/g, " ")
    .replace(/[\\]/g, "/")
    .split("/")
    .map((s) => s.trim())
    .filter(Boolean);
  return segments.some((s) => s === "." || s === ".." || mixesScripts(s)) ? null : segments;
}

/**
 * Privacy sanitizer for archived URLs. Best-effort and fail-closed: when unsure it DROPS the URL. A denylist cannot
 * catch every spelling (e.g. a bare root slug such as /jane-doe passes), which is why `url` nodes carry only 0.6 confidence.
 *
 * Dropped: non-http(s); userinfo; invalid hosts; `@` in the path; encoded/malformed paths; paths over 512 chars or deeper
 * than 5 segments; Latin-mixed-with-other-script segments; person words (see STRICT/WEAK_PERSON_TOKENS: team, staff,
 * people, leadership, management, bio, ourteam ...; user(s), author(s), profile(s), member(s), by, press ... as a whole
 * segment or first segment) unless it is the bare index page (`/team/`); anything deeper than the index of an
 * about/company/who-we-are section; `john.smith`-style names; token-like segments (UUID, hex, digit runs, letter+digit
 * blobs, with or without a file extension); and anything after reset/invite/share/verify-style prefixes.
 * Over-blocking is accepted and documented: /customer-support, /press-releases, /by-laws, /owner-manual and
 * /people-and-culture are dropped; /products/user-guide, /docs/user-guide and /accounting/ are kept.
 * Query string and fragment are always removed; `;param` path segments (session ids) are removed.
 */
export function sanitizeArchivedUrl(raw: string): SanitizedUrl | null {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  if (u.username !== "" || u.password !== "") return null;
  const host = cleanHost(u.hostname);
  if (!host) return null;
  const path = u.pathname.replace(/;[^/]*/g, "");
  if (path.length > MAX_URL_LENGTH) return null; // also bounds all work below
  const segments = pathSegments(path);
  if (!segments || segments.length > MAX_PATH_DEPTH) return null;
  for (const [i, segment] of segments.entries()) {
    if (segment.includes("@")) return null;
    const isLast = i === segments.length - 1;
    const slug = tokensOf(segment).join("-");
    if (looksLikeToken(segment) || isPersonBearing(segment, i, isLast)) return null;
    if (!isLast && (SENSITIVE_PREFIXES.has(slug) || ABOUT_SECTIONS.has(slug))) return null;
  }
  const url = `${u.protocol}//${host}${u.port ? `:${u.port}` : ""}${path}`;
  return url.length > MAX_URL_LENGTH ? null : { url, host };
}

/** "20260115083000" -> ISO string, or null when malformed (every field range-checked). */
export function parseCdxTimestamp(raw: string): string | null {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/.exec(raw);
  if (!m) return null;
  const [y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0] = m.slice(1).map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null;
  const date = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  return date.getUTCFullYear() === y && date.getUTCMonth() + 1 === mo && date.getUTCDate() === d ? date.toISOString() : null;
}

const CdxRowSchema = z.tuple([z.string().max(2048), z.string().max(14), z.string().regex(/^(?:\d{3}|-|original|statuscode)$/)]);

const CdxEnvelopeSchema = z.array(z.unknown());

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
    this.entities.set(key, { ...ref, attrs: Object.fromEntries(Object.entries(attrs).filter(([, v]) => v !== null && v !== undefined)), confidence });
    this.note(key, snippet);
    return ref;
  }

  edge(type: ProviderEdge["type"], from: EntityRef, to: EntityRef, confidence: number, snippet: string): void {
    const key = edgeKey(type, from, to);
    if (this.edges.has(key)) return;
    this.edges.set(key, { type, from, to, attrs: {}, confidence });
    this.note(key, snippet);
  }

  private note(about: string, snippet: string): void {
    this.evidence.push({ about: [about], source: SOURCE, observedAt: this.observedAt, snippet: snippet.slice(0, 400), apiUrl: this.apiUrl });
  }

  output(): ProviderOutput {
    return { entities: [...this.entities.values()], edges: [...this.edges.values()], evidence: this.evidence };
  }
}

interface Candidate { url: string; host: string; status: string; archivedAt: string | null }

export function buildCdxUrl(domain: string): string {
  return `${CDX_BASE}?url=${encodeURIComponent(`*.${domain}`)}&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=${FETCH_LIMIT}`;
}

/** Lower rank = kept first when the cap bites: live pages (2xx/3xx) before errors and revisit rows. */
const statusRank = (status: string) => (/^[23]\d\d$/.test(status) ? 0 : 1);

/**
 * Parses CDX JSON (`[[header], [original, timestamp, statuscode], ...]`) for `seedDomain`.
 * Returns null when the body is not a JSON array. Malformed and unsafe rows are dropped.
 */
export function parseWaybackCdx(json: unknown, seedDomain: string, meta: { observedAt: string; apiUrl: string }): ProviderOutput | null {
  const envelope = CdxEnvelopeSchema.safeParse(json);
  if (!envelope.success) return null;
  const seed = normalizeValue("domain", seedDomain);
  const seedRef: EntityRef = { type: "domain", value: seed };

  const seen = new Map<string, Candidate>();
  for (const raw of envelope.data) {
    const row = CdxRowSchema.safeParse(raw);
    if (!row.success || row.data[0] === "original") continue;
    const clean = sanitizeArchivedUrl(row.data[0]);
    if (!clean || (clean.host !== seed && !clean.host.endsWith(`.${seed}`))) continue;
    const archivedAt = parseCdxTimestamp(row.data[1]);
    const prev = seen.get(clean.url);
    if (!prev || (archivedAt && (!prev.archivedAt || archivedAt > prev.archivedAt))) {
      seen.set(clean.url, { ...clean, status: row.data[2], archivedAt });
    }
  }

  const ordered = [...seen.values()].sort((a, b) => statusRank(a.status) - statusRank(b.status));
  const hosts = new Set<string>();
  const picked: Candidate[] = [];
  for (const cand of ordered) {
    const newHost = cand.host !== seed && !hosts.has(cand.host);
    if (hosts.size + picked.length + (newHost ? 2 : 1) > MAX_ENTITIES) continue;
    if (newHost) hosts.add(cand.host);
    picked.push(cand);
  }

  const out = new Collector(meta.observedAt, meta.apiUrl);
  const hostRefs = new Map<string, EntityRef>([[seed, seedRef]]);
  for (const host of hosts) {
    const ref = out.entity("subdomain", host, {}, 0.6, `Wayback Machine has archived URLs on host ${host}`);
    if (!ref) continue;
    out.edge("subdomain_of", ref, seedRef, 0.9, `${host} is a subdomain of ${seed}`);
    hostRefs.set(host, ref);
  }
  for (const cand of picked) {
    const hostRef = hostRefs.get(cand.host);
    if (!hostRef) continue;
    const when = cand.archivedAt ? ` (last capture ${cand.archivedAt.slice(0, 10)})` : "";
    const urlRef = out.entity("url", cand.url, { lastArchived: cand.archivedAt, status: cand.status }, 0.6, `Wayback Machine: ${cand.url} archived, HTTP ${cand.status}${when}`);
    if (urlRef) out.edge("references", hostRef, urlRef, 0.7, `${cand.host} served ${cand.url} (Wayback Machine)${when}`);
  }
  return out.output();
}

function assertOk(res: HttpResponse): void {
  if (res.status === 429) throw new HttpError("Wayback CDX rate limit reached", "rate_limited", 429, true);
  if (res.status >= 500) throw new HttpError(`Wayback CDX returned HTTP ${res.status}`, "status", res.status, true);
  if (res.status >= 400) throw new HttpError(`Wayback CDX returned HTTP ${res.status}`, "status", res.status, false);
}

async function* runWayback(entity: EntityRef, ctx: ProviderContext): AsyncGenerator<ProviderOutput> {
  if (entity.type !== "domain") return;
  const domain = cleanHost(entity.value);
  if (!domain) return;
  const apiUrl = buildCdxUrl(domain);
  const res = await ctx.http.get(apiUrl, { headers: { Accept: "application/json" }, timeoutMs: REQUEST_TIMEOUT_MS, signal: ctx.signal });
  assertOk(res);
  let body: unknown;
  try {
    // The CDX endpoint answers an empty result set with an empty body.
    const raw = await res.text();
    body = raw.trim() === "" ? [] : JSON.parse(raw);
  } catch {
    throw new HttpError("Wayback CDX returned a non-JSON body", "status", res.status, false);
  }
  const output = parseWaybackCdx(body, domain, { observedAt: ctx.now().toISOString(), apiUrl });
  if (!output) throw new HttpError("Wayback CDX returned an unexpected response shape", "status", res.status, false);
  yield output;
}

export const waybackProvider: Provider = {
  id: SOURCE,
  label: "Wayback Machine",
  attribution: { name: "Internet Archive Wayback Machine", url: "https://web.archive.org" },
  allowedHosts: ["web.archive.org"],
  rateLimit: { requests: 15, perMs: 60_000, burst: 3 },
  ttlMs: 24 * 60 * 60 * 1000,
  supports: (type) => type === "domain",
  run: (entity, ctx) => runWayback(entity, ctx),
};
