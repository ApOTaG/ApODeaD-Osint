// @part W04 Providers C: GitHub | author: writer-04
import { z } from "zod";
import { HttpError, type HttpResponse } from "../core/http";
import {
  edgeKey,
  nodeKey,
  normalizeValue,
  type Entity,
  type EntityRef,
  type Evidence,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import type { Provider, ProviderContext } from "./types";

/**
 * GitHub public search, organization-owned repositories only.
 * Individual user accounts, their repositories and commit author data are never read or emitted.
 * Endpoints: /search/repositories and /search/users (type:org). /search/code is deliberately not used.
 *
 * Limitations: in domain mode the query is `in:readme` but the README text is not in the response, so repositories are
 * kept only when their name/description/homepage mention the domain (lower recall, higher precision). A mention in the
 * name/description alone (confidence 0.55) can be a third-party integration rather than an asset of the target.
 */
const SOURCE = "github";
const API_BASE = "https://api.github.com/search";
const MAX_ENTITIES = 500;
const REPOS_PER_PAGE = 30;
const MAX_ORGS = 2;

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const FULL_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9_.-]{1,100}$/;
const ORG_SUFFIXES = new Set([
  "inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "company", "sa", "ag", "plc", "limited", "bv", "nv", "oy", "ab", "srl", "spa", "pty", "llp", "lp",
]);

function cleanHost(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const host = normalizeValue("subdomain", raw);
  return HOST_RE.test(host) ? host : null;
}

function cleanText(raw: string | null | undefined, max: number): string | null {
  if (!raw) return null;
  const text = raw.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  return text ? text.slice(0, max) : null;
}

/** Removes e-mail addresses and @handles from third-party free text before it is stored. */
export function scrubPersonalText(raw: string | null | undefined): string | null {
  if (!raw) return null;
  return cleanText(raw.replace(/[^\s@<>()]+@[^\s@<>()]+/g, " ").replace(/(^|[\s(<])@[\w-]+/g, "$1 ").replace(/[<(\[]\s*[>)\]]/g, " "), 200);
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** True when `text` mentions `domain` as a whole hostname (not as part of a longer name). */
function mentionsDomain(text: string | null | undefined, domain: string): boolean {
  if (!text) return false;
  return new RegExp(`(?<![a-z0-9-])${escapeRegExp(domain)}(?![a-z0-9-]|\\.[a-z])`, "i").test(text);
}

function homepageHost(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw.trim()) ? raw.trim() : `https://${raw.trim()}`);
    return u.username || u.password ? null : cleanHost(u.hostname);
  } catch {
    return null;
  }
}

/** Lower-cased alphanumerics only, with legal-form suffixes removed unless `keepSuffix`. */
function squashOrgName(name: string, keepSuffix: boolean): string {
  const tokens = name.toLowerCase().replace(/^org:/, "").split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const kept = keepSuffix ? tokens : tokens.filter((t, i) => !(i > 0 && ORG_SUFFIXES.has(t)));
  return kept.join("");
}

/** Safe free-text for the users query: no qualifiers, quotes or operators can survive. */
export function sanitizeOrgQuery(name: string): string | null {
  const cleaned = name.replace(/^org:/i, "").replace(/[^\p{L}\p{N} .&-]/gu, " ").replace(/\s+/g, " ").trim().slice(0, 60);
  return cleaned.length >= 3 ? cleaned : null;
}

// ---- schemas (remote data) ----
const text = z.string().nullish();
const RepoSchema = z.object({
  full_name: z.string().regex(FULL_NAME_RE),
  html_url: text,
  description: text,
  homepage: text,
  fork: z.boolean().nullish(),
  private: z.boolean().nullish(),
  archived: z.boolean().nullish(),
  stargazers_count: z.number().nullish(),
  language: text,
  pushed_at: text,
  owner: z.object({ login: z.string(), type: z.string() }),
});
const UserSchema = z.object({ login: z.string().regex(LOGIN_RE), type: z.string() });
const ItemsEnvelopeSchema = z.object({ items: z.array(z.unknown()) });

// ---- parsing ----
export type RepoMode = { kind: "domain" } | { kind: "org"; login: string };
export interface GithubMeta { observedAt: string; apiUrl: string }

function isoOrNull(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? null : new Date(ms).toISOString();
}

/**
 * Turns a repository search response into `repository` nodes + `references` edges from `seed`.
 * Kept only: public, non-fork repos owned by an Organization account that (domain mode) mention the seed
 * domain in the name/description/homepage or (org mode) belong to the matched org login.
 */
export function parseGithubRepos(json: unknown, seed: EntityRef, mode: RepoMode, meta: GithubMeta): ProviderOutput | null {
  const envelope = ItemsEnvelopeSchema.safeParse(json);
  if (!envelope.success) return null;
  const entities = new Map<string, Entity>();
  const edges: ProviderEdge[] = [];
  const evidence: Evidence[] = [];
  const seedRef: EntityRef = { type: seed.type, value: normalizeValue(seed.type, seed.value) };

  for (const raw of envelope.data.items) {
    if (entities.size >= MAX_ENTITIES) break;
    const parsed = RepoSchema.safeParse(raw);
    if (!parsed.success) continue;
    const repo = parsed.data;
    if (repo.private === true || repo.fork === true || repo.owner.type !== "Organization") continue;

    const matchedOn: string[] = [];
    let confidence = 0.7;
    if (mode.kind === "org") {
      if (repo.owner.login.toLowerCase() !== mode.login.toLowerCase()) continue;
      matchedOn.push("org-owner");
    } else {
      const host = homepageHost(repo.homepage);
      if (host && (host === seedRef.value || host.endsWith(`.${seedRef.value}`))) {
        matchedOn.push("homepage");
        confidence = 0.75;
      }
      if (mentionsDomain(repo.description, seedRef.value)) matchedOn.push("description");
      if (mentionsDomain(repo.full_name, seedRef.value)) matchedOn.push("name");
      if (matchedOn.length === 0) continue;
      if (!matchedOn.includes("homepage")) confidence = 0.55;
    }

    const ref: EntityRef = { type: "repository", value: repo.full_name };
    const key = nodeKey(ref);
    if (entities.has(key)) continue;
    const attrs: Record<string, unknown> = {
      url: `https://github.com/${repo.full_name}`,
      owner: repo.owner.login,
      matchedOn,
      archived: repo.archived ?? false,
      stars: repo.stargazers_count ?? 0,
    };
    const description = scrubPersonalText(repo.description);
    const language = cleanText(repo.language, 50);
    const pushedAt = isoOrNull(repo.pushed_at);
    const home = homepageHost(repo.homepage);
    if (description) attrs.description = description;
    if (language) attrs.language = language;
    if (pushedAt) attrs.pushedAt = pushedAt;
    if (home) attrs.homepageHost = home;

    entities.set(key, { ...ref, attrs, confidence });
    const snippet = `GitHub public repository ${repo.full_name}${description ? `: ${description}` : ""} (matched on ${matchedOn.join(", ")})`.slice(0, 400);
    evidence.push({ about: [key], source: SOURCE, observedAt: meta.observedAt, snippet, apiUrl: meta.apiUrl });
    edges.push({ type: "references", from: seedRef, to: ref, attrs: { matchedOn }, confidence });
    evidence.push({ about: [edgeKey("references", seedRef, ref)], source: SOURCE, observedAt: meta.observedAt, snippet: `${seedRef.value} is referenced by ${repo.full_name} (${matchedOn.join(", ")})`, apiUrl: meta.apiUrl });
  }
  return { entities: [...entities.values()], edges, evidence };
}

/**
 * From a /search/users?type:org response, returns logins of Organization accounts whose login
 * equals the organization name (with or without its legal-form suffix). Individuals are never returned.
 */
export function parseGithubOrgSearch(json: unknown, orgName: string): string[] | null {
  const envelope = ItemsEnvelopeSchema.safeParse(json);
  if (!envelope.success) return null;
  const core = squashOrgName(orgName, false);
  const full = squashOrgName(orgName, true);
  const logins: string[] = [];
  for (const raw of envelope.data.items) {
    const parsed = UserSchema.safeParse(raw);
    if (!parsed.success || parsed.data.type !== "Organization") continue;
    const login = squashOrgName(parsed.data.login, true);
    if (login.length >= 3 && (login === core || login === full) && !logins.includes(parsed.data.login)) logins.push(parsed.data.login);
  }
  return logins;
}

// ---- http ----
const plus = (q: string) => encodeURIComponent(q).replace(/%20/g, "+");

export function buildRepoSearchByDomainUrl(domain: string): string {
  return `${API_BASE}/repositories?q=${plus(`${domain} in:readme`)}&per_page=${REPOS_PER_PAGE}`;
}
export function buildOrgSearchUrl(name: string): string {
  return `${API_BASE}/users?q=${plus(`${name} type:org`)}&per_page=10`;
}
export function buildRepoSearchByOrgUrl(login: string): string {
  return `${API_BASE}/repositories?q=${plus(`org:${login}`)}&per_page=${REPOS_PER_PAGE}`;
}

function header(res: HttpResponse, name: string): string | undefined {
  const wanted = name.toLowerCase();
  for (const [k, v] of Object.entries(res.headers)) if (k.toLowerCase() === wanted) return v;
  return undefined;
}

function rateLimitError(res: HttpResponse): HttpError {
  const reset = Number(header(res, "x-ratelimit-reset"));
  const when = Number.isFinite(reset) && reset > 0 ? `; resets at ${new Date(reset * 1000).toISOString()}` : "";
  return new HttpError(`GitHub API rate limit reached${when}`, "rate_limited", res.status, true);
}

function assertOk(res: HttpResponse): void {
  const exhausted = header(res, "x-ratelimit-remaining") === "0" || header(res, "retry-after") !== undefined;
  if (res.status === 429 || (res.status === 403 && exhausted)) throw rateLimitError(res);
  if (res.status >= 500) throw new HttpError(`GitHub returned HTTP ${res.status}`, "status", res.status, true);
  if (res.status >= 400) throw new HttpError(`GitHub returned HTTP ${res.status}`, "status", res.status, false);
}

const isExhausted = (res: HttpResponse) => header(res, "x-ratelimit-remaining") === "0";

async function getJson(ctx: ProviderContext, url: string): Promise<{ res: HttpResponse; body: unknown }> {
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  if (ctx.apiKey) headers.Authorization = `Bearer ${ctx.apiKey}`;
  const res = await ctx.http.get(url, { headers, signal: ctx.signal });
  assertOk(res);
  try {
    return { res, body: await res.json() };
  } catch {
    throw new HttpError("GitHub returned a non-JSON body", "status", res.status, false);
  }
}

function unexpected(res: HttpResponse): HttpError {
  return new HttpError("GitHub returned an unexpected response shape", "status", res.status, false);
}

async function* runGithub(entity: EntityRef, ctx: ProviderContext): AsyncGenerator<ProviderOutput> {
  const observedAt = ctx.now().toISOString();

  if (entity.type === "domain") {
    const domain = cleanHost(entity.value);
    if (!domain) return;
    const apiUrl = buildRepoSearchByDomainUrl(domain);
    const { res, body } = await getJson(ctx, apiUrl);
    const output = parseGithubRepos(body, { type: "domain", value: domain }, { kind: "domain" }, { observedAt, apiUrl });
    if (!output) throw unexpected(res);
    yield output;
    return;
  }

  if (entity.type !== "organization") return;
  const query = sanitizeOrgQuery(entity.value);
  if (!query) return;
  const usersUrl = buildOrgSearchUrl(query);
  const users = await getJson(ctx, usersUrl);
  const logins = parseGithubOrgSearch(users.body, entity.value);
  if (!logins) throw unexpected(users.res);
  const targets = logins.slice(0, MAX_ORGS);
  if (targets.length > 0 && isExhausted(users.res)) throw rateLimitError(users.res);

  for (const [i, login] of targets.entries()) {
    const apiUrl = buildRepoSearchByOrgUrl(login);
    const { res, body } = await getJson(ctx, apiUrl);
    const output = parseGithubRepos(body, entity, { kind: "org", login }, { observedAt, apiUrl });
    if (!output) throw unexpected(res);
    yield output;
    if (i < targets.length - 1 && isExhausted(res)) throw rateLimitError(res);
  }
}

export const githubProvider: Provider = {
  id: SOURCE,
  label: "GitHub",
  attribution: { name: "GitHub", url: "https://github.com" },
  allowedHosts: ["api.github.com"],
  rateLimit: { requests: 10, perMs: 60_000, burst: 3 },
  ttlMs: 12 * 60 * 60 * 1000,
  keyEnv: "GITHUB_TOKEN",
  keyRequired: false,
  supports: (type) => type === "domain" || type === "organization",
  run: (entity, ctx) => runGithub(entity, ctx),
};
