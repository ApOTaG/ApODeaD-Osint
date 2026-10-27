// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02 | integrated: I1
import { z } from "zod";
import { HttpError } from "../core/http";
import type { EntityRef, ProviderOutput } from "../core/types";
import { buildCertificateOutput, sanitizeIssuer, scopeCertName, toIsoUtc, type CertRecord } from "./ctBuilder";
import { normalizeHostname } from "./shared";
import type { Provider, ProviderContext } from "./types";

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
