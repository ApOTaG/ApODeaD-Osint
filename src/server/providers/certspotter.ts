// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import type { EntityRef, ProviderOutput } from "../core/types";
import { buildCertificateOutput, sanitizeIssuer, toIsoUtc, type CertRecord } from "./ctBuilder";
import { normalizeHostname } from "./shared";
import type { Provider, ProviderContext } from "./types";

const PAGE_SIZE = 100;
const MAX_PAGES = 3;

const Sha256Schema = z.string().regex(/^[a-fA-F0-9]{64}$/);

export const CertspotterIssuanceSchema = z.object({
  id: z.union([z.string().max(64), z.number().int()]).transform(String),
  tbs_sha256: Sha256Schema.optional(),
  cert_sha256: Sha256Schema.optional(),
  dns_names: z.array(z.string().max(1024)).max(5000).default([]),
  not_before: z.string().max(64).optional(),
  not_after: z.string().max(64).optional(),
  revoked: z.boolean().optional(),
  cert: z.object({ sha256: Sha256Schema.optional() }).optional(),
  issuer: z.object({ friendly_name: z.string().max(512).optional() }).optional(),
});
export type CertspotterIssuance = z.infer<typeof CertspotterIssuanceSchema>;

/** Zod-parses an issuances page; non-array bodies yield null, malformed rows are dropped. */
export function parseIssuances(raw: unknown): CertspotterIssuance[] | null {
  if (!Array.isArray(raw)) return null;
  const rows: CertspotterIssuance[] = [];
  for (const item of raw) {
    const parsed = CertspotterIssuanceSchema.safeParse(item);
    if (parsed.success) rows.push(parsed.data);
  }
  return rows;
}

/** Maps issuances to CertRecords keyed by sha256 fingerprint. Rows without a fingerprint are dropped. */
export function issuancesToCerts(rows: CertspotterIssuance[]): CertRecord[] {
  const byFingerprint = new Map<string, CertRecord>();
  for (const row of rows) {
    const fingerprint = (row.cert?.sha256 ?? row.cert_sha256)?.toLowerCase();
    if (!fingerprint || byFingerprint.has(fingerprint)) continue;
    const notBefore = toIsoUtc(row.not_before);
    const notAfter = toIsoUtc(row.not_after);
    const attrs: Record<string, unknown> = { certspotterId: row.id };
    if (notBefore) attrs.notBefore = notBefore;
    if (notAfter) attrs.notAfter = notAfter;
    const issuer = sanitizeIssuer(row.issuer?.friendly_name);
    if (issuer) attrs.issuer = issuer;
    if (row.revoked) attrs.revoked = true;
    byFingerprint.set(fingerprint, {
      value: fingerprint,
      label: `Certificate ${fingerprint.slice(0, 16)}`,
      attrs,
      names: row.dns_names,
      sortKey: notBefore ? Date.parse(notBefore) : 0,
    });
  }
  return [...byFingerprint.values()];
}

function issuancesUrl(domain: string, after?: string): string {
  const base =
    `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}` +
    "&include_subdomains=true&expand=dns_names&expand=cert&expand=issuer";
  return after ? `${base}&after=${encodeURIComponent(after)}` : base;
}

// safeFetch throws on 429/5xx after its own retries; these branches guard a custom HttpClient.
function statusError(status: number): HttpError {
  if (status === 429) return new HttpError("Certspotter rate limit reached; retry later or configure an API key", "rate_limited", status, true);
  if (status === 401 || status === 403) return new HttpError(`Certspotter rejected the request (HTTP ${status}); check the configured API key`, "status", status, false);
  return new HttpError(`Certspotter returned HTTP ${status}`, "status", status, status >= 500);
}

async function* runCertspotter(entity: EntityRef, ctx: ProviderContext): AsyncGenerator<ProviderOutput> {
  const domain = normalizeHostname(entity.value);
  if (entity.type !== "domain" || !domain) return;

  // The key travels only in this header; it never reaches URLs, evidence or log metadata.
  const headers: Record<string, string> = { accept: "application/json" };
  if (ctx.apiKey) headers.authorization = `Bearer ${ctx.apiKey}`;

  const rows: CertspotterIssuance[] = [];
  let after: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    if (ctx.signal.aborted) return;
    const res = await ctx.http.get(issuancesUrl(domain, after), { headers, timeoutMs: 20_000, signal: ctx.signal });
    if (res.status !== 200) throw statusError(res.status);
    const parsed = parseIssuances(await res.json().catch(() => null));
    if (!parsed) throw new HttpError("Certspotter returned an unreadable body", "status", res.status, true);
    rows.push(...parsed);
    const last = parsed[parsed.length - 1];
    if (parsed.length < PAGE_SIZE || !last) break;
    after = last.id;
  }

  const certs = issuancesToCerts(rows);
  if (certs.length === 0) return;
  const out = buildCertificateOutput({
    source: "certspotter",
    domain,
    certs,
    apiUrl: issuancesUrl(domain),
    observedAt: ctx.now().toISOString(),
    sourceLabel: "Cert Spotter",
  });
  if ((out.entities?.length ?? 0) > 0) yield out;
}

export const certspotterProvider: Provider = {
  id: "certspotter",
  label: "Cert Spotter",
  attribution: { name: "SSLMate Cert Spotter", url: "https://sslmate.com/certspotter/" },
  allowedHosts: ["api.certspotter.com"],
  rateLimit: { requests: 100, perMs: 3_600_000, burst: 5 },
  ttlMs: 60 * 60_000,
  keyEnv: "CERTSPOTTER_API_KEY",
  keyRequired: false,
  supports: (type) => type === "domain",
  run: runCertspotter,
};
