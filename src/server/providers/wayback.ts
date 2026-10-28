// @part W04 Providers C: Wayback CDX | author: writer-04 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import { normalizeValue, type EntityRef, type ProviderOutput } from "../core/types";
import { Collector, assertHttpOk, cleanHost } from "./shared";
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
  "cgi", "pl", "py", "rb", "exe", "dll", "bin",
]);
/** Filler words of a person-section phrase ("our-team", "meet-the-team", "the-leadership-team"); see isPersonPhrase. */
const PHRASE_FILLER = new Set(["our", "the", "meet", "of", "and", "a", "with"]);
/** Platform path prefixes that are followed by a handle (/c/jdoe, /in/jdoe, /pub/jane-doe). */
const HANDLE_PREFIXES = new Set(["c", "in", "pub"]);
/** Words that may follow team/staff/people inside one concatenated slug without naming a person (teamwork, staffing). */
const BENIGN_COMPOUND_REMAINDERS = new Set(["work", "wide", "viewer", "speak", "city", "site", "lead", "ing", "ed", "soft", "sport", "sports", "player", "players"]);
const COMPOUND_PERSON_WORDS = ["team", "staff", "people"];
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

/** Lower-cased tokens split on non-alphanumerics only (no camelCase splitting): "TeAm" stays "team", "Our.Team" is "our team". */
function unsplitTokensOf(segment: string): string[] {
  return segment.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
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

/**
 * A person-section phrase: only strict person words and filler ("our-team", "meet-the-team", "management", "team-and-staff"),
 * so a topical slug that merely mentions a word ("team-collaboration", "management-api", "how-to-build-a-team") is not one.
 */
function isPersonPhrase(tokens: readonly string[]): boolean {
  return tokens.some((t) => STRICT_PERSON_TOKENS.has(t)) && tokens.every((t) => STRICT_PERSON_TOKENS.has(t) || PHRASE_FILLER.has(t));
}

/** One camelCase-glued slug such as "teamjane" / "staffbob": a person word followed by letters that are not a benign compound. */
function isPersonCompound(tokens: readonly string[]): boolean {
  const flat = tokens.length === 1 ? (tokens[0] ?? "") : "";
  return COMPOUND_PERSON_WORDS.some((word) => {
    const rest = flat.slice(word.length);
    return flat.startsWith(word) && /^\p{L}{2,}$/u.test(rest) && !BENIGN_COMPOUND_REMAINDERS.has(rest);
  });
}

/**
 * Whether a segment names or leads to a person. Strict person words count as ANY token only in the first path segment;
 * from the second segment on only a whole person-section phrase counts (so /products/team-collaboration and
 * /docs/management-api survive while /en-us/people/jdoe and /investor-relations/management/jane do not). Both the
 * camelCase-split and the unsplit lower-cased token lists are judged, so "TeAm" cannot dodge the splitter.
 */
function isPersonBearing(segment: string, index: number, isLast: boolean): boolean {
  if (segment.startsWith("~")) return true;
  const split = tokensOf(segment).map((t) => t.replace(/\d+$/, "")); // "user123" and "profile42" match
  const unsplit = unsplitTokensOf(segment).map((t) => t.replace(/\d+$/, ""));
  for (const tokens of [split, unsplit]) {
    const strict = index === 0 ? tokens.some((t) => STRICT_PERSON_TOKENS.has(t)) : isPersonPhrase(tokens);
    const weak = tokens.length === 1 ? WEAK_PERSON_TOKENS.has(tokens[0] ?? "") : index === 0 && tokens.some((t) => WEAK_PERSON_TOKENS.has(t));
    if ((strict || weak) && (!isLast || !INDEX_PAGES.has(tokens.join(" ")))) return true;
  }
  if (index === 0 && !isLast && unsplit.length === 1 && HANDLE_PREFIXES.has(unsplit[0] ?? "")) return true;
  if (index <= 1 && isPersonCompound(unsplit)) return true;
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
 * Privacy sanitizer for archived URLs. Best-effort and fail-closed: when unsure it DROPS the URL.
 *
 * Dropped: non-http(s); userinfo; invalid hosts; `@` in the path; encoded/malformed paths; paths over 512 chars or deeper
 * than 5 segments; Latin-mixed-with-other-script segments; person words (see STRICT/WEAK_PERSON_TOKENS) unless the
 * segment is a bare index page (`/team/`); anything deeper than the index of an about/company/who-we-are section;
 * `john.smith`-style names; token-like segments (UUID, hex, digit runs, letter+digit blobs, with or without a file
 * extension); handle prefixes at the root (/c/x, /in/x, /pub/x); and anything after reset/invite/share/verify-style prefixes.
 *
 * Person-word scope (narrowed after R2): a STRICT word counts as ANY token only in the first path segment; from the
 * second segment on only a whole person-section phrase counts (words from STRICT plus our/the/meet/of/and: "people",
 * "our-team", "meet-the-team"), so /products/team-collaboration, /docs/management-api and /blog/team-building-tips are
 * kept while /en-us/people/jdoe and /investor-relations/management/jane are dropped. Every segment is judged twice,
 * camelCase-split and unsplit lower-cased, so "TeAm" and "TEAM" cannot dodge the splitter; concatenated slugs such as
 * /teamjane or /staffbob (team/staff/people + letters, first two segments) are dropped unless the remainder is a benign
 * compound (teamwork, teamviewer, staffing). File extensions cgi/pl/py/rb/exe/dll/bin are known, so /cgi-bin/script.cgi is kept.
 *
 * Residual risk (documented, accepted by review R2): a denylist cannot reach zero. A bare root slug that is just a name
 * (/jane-doe, /blog/jane-doe, /news/2024/jane-doe-joins) passes, and so does a person word buried in a later multi-word
 * segment (/about-the-company/our-founder-jane). The value is a path on the investigated organization's own public
 * website, already published and archived; the node holds only the URL (no profile or account data) and carries 0.6
 * confidence. The narrow follow-up rule, if ever wanted, is: drop a LAST segment with no known extension made of exactly
 * two or three purely alphabetic tokens and no functional word (about, contact, pricing, docs, blog, api ...).
 * Still over-blocked on purpose: /customer-support, /press-releases, /by-laws, /owner-manual, /people-and-culture and
 * /api/management/v2 (a second-segment `management` directory looks like a person section); /accounting/ and
 * /products/user-guide are kept.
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

interface Candidate { url: string; host: string; status: string; archivedAt: string | null }

export function buildCdxUrl(domain: string): string {
  return `${CDX_BASE}?url=${encodeURIComponent(`*.${domain}`)}&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=${FETCH_LIMIT}`;
}

/** @fix U-4 | author: fixer-01 Caps for URL-derived output: URL nodes, sampled URLs listed on the domain, extra hosts. */
export const MAX_URL_NODES = 10;
export const MAX_URL_SAMPLE = 10;
const MAX_HOSTS = 200;

const STATIC_ASSET_EXTENSION = /\.(?:png|jpe?g|gif|webp|avif|bmp|svg|ico|tiff?|css|scss|less|js|mjs|map|woff2?|ttf|otf|eot|mp[34]|webm|mov|avi|wmv|m4a|ogg|wav|zip|gz|rar|7z|swf|xml|rss|atom|txt|csv|xls|xlsx|doc|docx|pdf)$/i;
const NOISE_DIRECTORIES: ReadonlySet<string> = new Set([
  "wp-content", "wp-includes", "uploads", "upload", "images", "image", "img", "imgs", "static", "assets", "media", "files", "css", "js",
  "fonts", "font", "cdn-cgi", "thumbs", "thumb", "photo", "photos", "gallery", "video", "videos", "download", "downloads", "cache",
  "product", "products", "catalog", "catalogue", "shop", "store", "item", "items", "category", "categories", "collection", "collections",
  "tag", "tags", "cart", "checkout", "search", "brand", "brands", "blog", "news", "articles", "article", "post", "posts", "page",
  "tovar", "tovary", "katalog", "produkt", "produkty", "magazin",
]);
const INFRASTRUCTURE_SEGMENT = /^(?:login|signin|sign-in|logon|admin|administrator|wp-admin|wp-login\.php|phpmyadmin|pma|cpanel|webmail|owa|portal|dashboard|console|manager|api|graphql|swagger|openapi|docs|status|health|metrics|jenkins|gitlab|git|svn|ci|sso|auth|oauth|vpn|staging|stage|dev|test|backup|backups|config|\.well-known|robots\.txt|sitemap\.xml)(?:\.[a-z]+)?$/i;

/** Static assets (images, styles, scripts, fonts, media, documents) and catalog / product / content paths: never worth a node. */
export function isNoiseUrl(url: string): boolean {
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    return true;
  }
  if (/\/(?:robots\.txt|sitemap\.xml|\.well-known\/[^/]+)$/i.test(path)) return false;
  if (STATIC_ASSET_EXTENSION.test(path)) return true;
  const first = path.split("/").find((segment) => segment !== "")?.toLowerCase();
  return first !== undefined && NOISE_DIRECTORIES.has(first);
}

/** True for paths that say something about infrastructure: logins, admin panels, APIs, docs, status pages, CI, staging. */
export function isInfrastructureUrl(url: string): boolean {
  try {
    return new URL(url).pathname.split("/").some((segment) => segment !== "" && INFRASTRUCTURE_SEGMENT.test(segment));
  } catch {
    return false;
  }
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

  // @fix U-4 | author: fixer-01
  // Archived URLs are mostly page, product and image links, not infrastructure. Hosts are kept (they are subdomains); URLs
  // are folded into ONE summary on the domain node (count, a sample and evidence), static assets and catalog paths are
  // dropped, and only a handful of infrastructure-relevant URLs (login, admin, api, docs ...) become `url` nodes.
  let skippedNoise = 0;
  const pages: Candidate[] = [];
  const hosts = new Set<string>();
  const ordered = [...seen.values()].sort((a, b) => statusRank(a.status) - statusRank(b.status) || a.url.length - b.url.length);
  for (const cand of ordered) {
    if (cand.host !== seed && hosts.size < MAX_HOSTS) hosts.add(cand.host);
    if (isNoiseUrl(cand.url)) skippedNoise += 1;
    else pages.push(cand);
  }
  const interesting = pages.filter((cand) => isInfrastructureUrl(cand.url)).slice(0, MAX_URL_NODES);

  const out = new Collector({ source: SOURCE, observedAt: meta.observedAt, apiUrl: meta.apiUrl, maxEntities: MAX_ENTITIES });
  const hostRefs = new Map<string, EntityRef>([[seed, seedRef]]);
  for (const host of hosts) {
    const ref = out.entity("subdomain", host, {}, 0.6, `Wayback Machine has archived URLs on host ${host}`);
    if (!ref) continue;
    out.edge("subdomain_of", ref, seedRef, {}, 0.9, `${host} is a subdomain of ${seed}`);
    hostRefs.set(host, ref);
  }
  for (const cand of interesting) {
    const hostRef = hostRefs.get(cand.host);
    if (!hostRef) continue;
    const when = cand.archivedAt ? ` (last capture ${cand.archivedAt.slice(0, 10)})` : "";
    const urlRef = out.entity("url", cand.url, { lastArchived: cand.archivedAt, status: cand.status }, 0.6, `Wayback Machine: ${cand.url} archived, HTTP ${cand.status}${when}`);
    if (urlRef) out.edge("references", hostRef, urlRef, {}, 0.7, `${cand.host} served ${cand.url} (Wayback Machine)${when}`);
  }
  if (pages.length > 0 || skippedNoise > 0) {
    const sample = pages.slice(0, MAX_URL_SAMPLE);
    const summary = `Wayback Machine archived ${pages.length} page URL(s) under ${seed}${skippedNoise > 0 ? ` (${skippedNoise} static asset or catalog URL(s) ignored)` : ""}; ${interesting.length} infrastructure-relevant one(s) kept as nodes, the rest summarised here`;
    const ref = out.entity("domain", seed, { archivedUrlCount: pages.length, archivedUrlsIgnored: skippedNoise, archivedUrlSample: sample.map((c) => c.url) }, 0.5, summary);
    if (ref) {
      for (const cand of sample) out.annotate(ref, `Wayback sample: ${cand.url} (HTTP ${cand.status}${cand.archivedAt ? `, ${cand.archivedAt.slice(0, 10)}` : ""})`);
      if (pages.length > sample.length) out.annotate(ref, `Wayback: ${pages.length - sample.length} more archived page URL(s) not listed`);
    }
  }
  return out.output();
}

async function* runWayback(entity: EntityRef, ctx: ProviderContext): AsyncGenerator<ProviderOutput> {
  if (entity.type !== "domain") return;
  const domain = cleanHost(entity.value);
  if (!domain) return;
  const apiUrl = buildCdxUrl(domain);
  const res = await ctx.http.get(apiUrl, { headers: { Accept: "application/json" }, timeoutMs: REQUEST_TIMEOUT_MS, signal: ctx.signal });
  assertHttpOk(res, "Wayback CDX");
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
