// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02
import { z } from "zod";
import { HttpError } from "../core/http";
import {
  edgeKey,
  nodeKey,
  type Entity,
  type EntityRef,
  type Evidence,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import { normalizeHostname } from "./doh";
import type { Provider, ProviderContext } from "./types";

// ---------------------------------------------------------------------------
// Certificate-transparency graph builder (shared with certspotter.ts)
// ---------------------------------------------------------------------------

/** Per-run budget: at most MAX_CERTS + MAX_HOSTS = 500 entities and MAX_EDGES edges (one evidence record each). */
const MAX_CERTS = 150;
const MAX_HOSTS = 350;
const MAX_EDGES = 2000;
const MAX_NAMES_IN_SNIPPET = 5;

/** One CT certificate, source-agnostic. `names` are raw SAN / CN strings. */
export interface CertRecord {
  /** sha256 fingerprint hex, or `crtsh:<id>`. */
  value: string;
  label: string;
  attrs: Record<string, unknown>;
  names: string[];
  /** not_before as epoch ms; used to prefer recent certificates. */
  sortKey: number;
}

/** Converts CT timestamps (with or without zone designator) to ISO-8601 UTC, or undefined if unparsable. */
export function toIsoUtc(raw: string | undefined | null): string | undefined {
  if (!raw) return undefined;
  const s = raw.trim();
  const withZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(s) ? s : `${s.replace(" ", "T")}Z`;
  const ms = Date.parse(withZone);
  return Number.isNaN(ms) ? undefined : new Date(ms).toISOString();
}

/**
 * Issuer attr: a CA subject string. Anything that could carry a mailbox or an oversized blob is
 * omitted rather than stored.
 */
export function sanitizeIssuer(raw: string | undefined | null): string | undefined {
  const v = raw?.trim();
  return v && v.length <= 200 && !v.includes("@") ? v : undefined;
}

export interface ScopedName {
  host: string;
  wildcard: boolean;
}

/**
 * Normalizes a SAN/CN. Wildcards collapse to their base (`*.a.example` -> `a.example`, flagged),
 * mailboxes and anything that is not a hostname at or below `domain` are dropped.
 */
export function scopeCertName(raw: string, domain: string): ScopedName | null {
  const v = raw.trim().toLowerCase();
  if (v.includes("@") || /\s/.test(v)) return null;
  const wildcard = v.startsWith("*.");
  const base = wildcard ? v.slice(2) : v;
  if (base.includes("*")) return null;
  const host = normalizeHostname(base);
  if (!host) return null;
  if (host !== domain && !host.endsWith(`.${domain}`)) return null;
  return { host, wildcard };
}

interface HostInfo {
  explicit: boolean;
  certCount: number;
  firstCert: CertRecord;
}

export interface BuildArgs {
  source: string;
  domain: string;
  certs: CertRecord[];
  apiUrl: string;
  observedAt: string;
  /** Wording for evidence snippets, e.g. "crt.sh". */
  sourceLabel: string;
}

/**
 * Builds subdomain / certificate nodes and `subdomain_of` + `issued_for` edges.
 * Names are deduped, wildcard-only names are kept as their base (flagged), and output is capped.
 */
export function buildCertificateOutput(args: BuildArgs): ProviderOutput {
  const { source, domain, apiUrl, observedAt, sourceLabel } = args;
  const domainRef: EntityRef = { type: "domain", value: domain };
  const certs = [...args.certs].sort((a, b) => b.sortKey - a.sortKey);

  // Pass 1: distinct in-scope hosts (newest certificates first), capped.
  const hosts = new Map<string, HostInfo>();
  const certHosts = new Map<CertRecord, Map<string, boolean>>();
  for (const cert of certs) {
    const named = new Map<string, boolean>();
    for (const raw of cert.names) {
      const scoped = scopeCertName(raw, domain);
      if (!scoped) continue;
      // explicit mention beats wildcard for the same host within one certificate
      named.set(scoped.host, (named.get(scoped.host) ?? true) && scoped.wildcard);
    }
    for (const [host, wildcardOnly] of named) {
      const known = hosts.get(host);
      if (known) {
        known.certCount++;
        known.explicit ||= !wildcardOnly;
      } else if (host === domain || hosts.size < MAX_HOSTS) {
        hosts.set(host, { explicit: !wildcardOnly, certCount: 1, firstCert: cert });
      } else {
        named.delete(host);
      }
    }
    if (named.size > 0) certHosts.set(cert, named);
  }

  const entities: Entity[] = [];
  const edges: ProviderEdge[] = [];
  const evidence: Evidence[] = [];
  const ev = (about: string, snippet: string): void => {
    evidence.push({ about: [about], source, observedAt, snippet: snippet.slice(0, 500), apiUrl });
  };

  const refFor = (host: string): EntityRef => (host === domain ? domainRef : { type: "subdomain", value: host });

  for (const [host, info] of hosts) {
    if (host === domain) continue;
    const ref = refFor(host);
    const confidence = info.explicit ? 0.85 : 0.6;
    const attrs: Record<string, unknown> = { ctCertificates: info.certCount };
    if (!info.explicit) attrs.wildcardOnly = true;
    entities.push({ type: ref.type, value: ref.value, attrs, confidence });
    ev(nodeKey(ref), `${host} listed in ${info.certCount} ${sourceLabel} certificate(s), e.g. ${info.firstCert.value}${info.explicit ? "" : " (wildcard base)"}`);
    edges.push({ type: "subdomain_of", from: ref, to: domainRef, attrs: {}, confidence });
    ev(edgeKey("subdomain_of", ref, domainRef), `${host} is a name under ${domain} in ${sourceLabel} (${info.certCount} certificate(s))`);
  }

  // Pass 2: newest certificates first, capped; only edges to hosts that were kept. The edge budget is
  // shared; the apex is always listed first so it keeps its edge, and a certificate that lost edges is flagged.
  let certCount = 0;
  for (const cert of certs) {
    const named = certHosts.get(cert);
    if (!named || certCount >= MAX_CERTS) continue;
    const budget = MAX_EDGES - edges.length;
    if (budget <= 0) break;
    const ordered = [...named.entries()].sort(([a], [b]) => Number(b === domain) - Number(a === domain));
    const kept = ordered.slice(0, budget);
    certCount++;
    const certRef: EntityRef = { type: "certificate", value: cert.value };
    const attrs = kept.length < ordered.length ? { ...cert.attrs, truncated: true } : cert.attrs;
    entities.push({ type: "certificate", value: cert.value, label: cert.label.slice(0, 256), attrs, confidence: 0.9 });
    const shown = ordered.slice(0, MAX_NAMES_IN_SNIPPET).map(([h]) => h).join(", ");
    ev(nodeKey(certRef), `${sourceLabel} certificate ${cert.value}: ${named.size} name(s) under ${domain}, e.g. ${shown}`);
    for (const [host, wildcardOnly] of kept) {
      const hostRef = refFor(host);
      edges.push({
        type: "issued_for",
        from: certRef,
        to: hostRef,
        attrs: wildcardOnly ? { wildcard: true } : {},
        confidence: wildcardOnly ? 0.7 : 0.9,
      });
      ev(edgeKey("issued_for", certRef, hostRef), `${cert.value} covers ${wildcardOnly ? `*.${host}` : host}`);
    }
  }

  return { entities, edges, evidence };
}

// ---------------------------------------------------------------------------
// crt.sh response parsing
// ---------------------------------------------------------------------------

export const CrtshRowSchema = z.object({
  id: z.number().int().positive(),
  issuer_name: z.string().max(1024).optional(),
  common_name: z.string().max(1024).nullish(),
  name_value: z.string().max(200_000),
  not_before: z.string().max(64).optional(),
  not_after: z.string().max(64).optional(),
  serial_number: z.string().max(256).optional(),
});
export type CrtshRow = z.infer<typeof CrtshRowSchema>;

function retryableBodyError(detail: string): HttpError {
  return new HttpError(`crt.sh returned an unusable response (${detail}); it is often overloaded, retry later`, "status", undefined, true);
}

/**
 * Parses a crt.sh JSON body. HTML error pages, empty bodies and truncated JSON throw a retryable
 * HttpError; individual malformed rows are dropped.
 */
export function parseCrtshBody(body: string): CrtshRow[] {
  const text = body.trim();
  if (text.length === 0) throw retryableBodyError("empty body");
  if (text.startsWith("<")) throw retryableBodyError("HTML instead of JSON");
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw retryableBodyError("invalid JSON");
  }
  if (!Array.isArray(raw)) throw retryableBodyError("unexpected JSON shape");
  const rows: CrtshRow[] = [];
  for (const item of raw) {
    const parsed = CrtshRowSchema.safeParse(item);
    if (parsed.success) rows.push(parsed.data);
  }
  return rows;
}

/**
 * Collapses crt.sh rows into one CertRecord per certificate id. The common name is only kept (in attrs
 * and label) when it is a hostname at or below `domain`: S/MIME and client certificates carry mailboxes
 * and person names there, which must never reach the graph.
 */
export function crtshRowsToCerts(rows: CrtshRow[], domain: string): CertRecord[] {
  const byId = new Map<number, CertRecord>();
  for (const row of rows) {
    if (byId.has(row.id)) continue;
    const notBefore = toIsoUtc(row.not_before);
    const notAfter = toIsoUtc(row.not_after);
    const commonName = row.common_name ? scopeCertName(row.common_name, domain) : null;
    const issuer = sanitizeIssuer(row.issuer_name);
    const attrs: Record<string, unknown> = {};
    if (notBefore) attrs.notBefore = notBefore;
    if (notAfter) attrs.notAfter = notAfter;
    if (issuer) attrs.issuer = issuer;
    if (row.serial_number) attrs.serial = row.serial_number;
    if (commonName) attrs.commonName = commonName.wildcard ? `*.${commonName.host}` : commonName.host;
    const names = row.name_value.split("\n");
    if (row.common_name) names.push(row.common_name);
    byId.set(row.id, {
      value: `crtsh:${row.id}`,
      label: `crt.sh #${row.id}${commonName ? ` (${commonName.wildcard ? "*." : ""}${commonName.host})` : ""}`,
      attrs,
      names,
      sortKey: notBefore ? Date.parse(notBefore) : 0,
    });
  }
  return [...byId.values()];
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

async function* runCrtsh(entity: EntityRef, ctx: ProviderContext): AsyncGenerator<ProviderOutput> {
  const domain = normalizeHostname(entity.value);
  if (entity.type !== "domain" || !domain) return;

  const apiUrl = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
  const res = await ctx.http.get(apiUrl, {
    headers: { accept: "application/json" },
    timeoutMs: 30_000,
    maxBytes: 16 * 1024 * 1024,
    signal: ctx.signal,
  });
  // safeFetch itself throws on 429/5xx after retries; this branch guards a custom HttpClient.
  if (res.status !== 200) {
    throw new HttpError(`crt.sh returned HTTP ${res.status}`, "status", res.status, res.status === 429 || res.status >= 500);
  }
  const certs = crtshRowsToCerts(parseCrtshBody(await res.text()), domain);
  if (certs.length === 0) return;
  const out = buildCertificateOutput({ source: "crtsh", domain, certs, apiUrl, observedAt: ctx.now().toISOString(), sourceLabel: "crt.sh" });
  if ((out.entities?.length ?? 0) > 0) yield out;
}

export const crtshProvider: Provider = {
  id: "crtsh",
  label: "crt.sh",
  attribution: { name: "crt.sh Certificate Search (Sectigo)", url: "https://crt.sh" },
  allowedHosts: ["crt.sh"],
  rateLimit: { requests: 1, perMs: 5_000 },
  ttlMs: 60 * 60_000,
  supports: (type) => type === "domain",
  run: runCrtsh,
};
