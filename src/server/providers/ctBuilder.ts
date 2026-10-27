// @part I1 Certificate-transparency graph builder (shared by crtsh and certspotter) | author: integrator-01
import {
  edgeKey,
  nodeKey,
  type Entity,
  type EntityRef,
  type Evidence,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import { normalizeHostname } from "./shared";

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
