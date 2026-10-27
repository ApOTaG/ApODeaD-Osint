// @part W03 Providers B: Shodan InternetDB | author: writer-03
import { z } from "zod";
import { HttpError } from "../core/http";
import type { EntityRef } from "../core/types";
import type { Provider } from "./types";
import { OutputBuilder, canonicalIp, getJson, publicAddressPolicy } from "./ripestat";
import type { AddressPolicy, JsonRequest } from "./ripestat";

/*
 * Shodan InternetDB (internetdb.shodan.io), keyless and read-only. Passive lookup only: the
 * request goes to Shodan's API, never to the IP itself. HTTP 404 means "no data" (no output, no
 * error). The result is attached to the ip node as attrs (ports, vulns, tags, cpes), technologies
 * derived from CPEs become `technology` nodes, and hostnames become a few low-confidence resolves_to
 * edges flagged attrs.viaReverse (hostnames come from reverse/associated names, not a forward DNS observation).
 */

const ID = "internetdb";
const BASE = "https://internetdb.shodan.io";
const REQ: JsonRequest = { provider: ID, deadlineMs: 10_000, notFoundIsEmpty: true };
const MAX_PORTS = 100;
const MAX_VULNS = 200;
const MAX_TAGS = 20;
const MAX_TECHNOLOGIES = 50;
// Shodan's hostnames are reverse/associated names, not forward DNS of the target. On shared hosting
// they belong to unrelated parties, so only a handful are kept, flagged and given low confidence.
const MAX_HOSTNAMES = 10;
const REVERSE_CONFIDENCE = 0.3;
// Common two-label public suffixes, so "example.co.uk" is a domain and not a subdomain of "co.uk".
// This is a deliberately small heuristic, not the Public Suffix List; unlisted suffixes fall back to
// "two labels = domain, otherwise subdomain".
const TWO_LABEL_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "me.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.jp",
  "co.in",
  "com.br",
  "com.cn",
  "com.mx",
  "co.za",
  "com.tr",
  "com.sg",
  "com.hk",
  "co.kr",
  "com.ar",
]);

const CVE = /^CVE-\d{4}-\d{4,}$/;
const CPE_COMPONENT = /^[a-z0-9][a-z0-9._~%+-]{0,63}$/i;
const TAG = /^[a-z0-9][a-z0-9 _.-]{0,31}$/i;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface Technology {
  cpe: string;
  part: "a" | "o" | "h";
  vendor: string;
  product: string;
  version: string | null;
  /** Canonical node value: vendor:product[:version]. */
  value: string;
  label: string;
}

export interface InternetDbResult {
  ports: number[];
  vulns: string[];
  tags: string[];
  technologies: Technology[];
  hostnames: string[];
}

const Raw = z.object({
  ports: z.array(z.unknown()).default([]),
  vulns: z.array(z.unknown()).default([]),
  tags: z.array(z.unknown()).default([]),
  cpes: z.array(z.unknown()).default([]),
  hostnames: z.array(z.unknown()).default([]),
});

/** Parses a CPE 2.2 URI (cpe:/a:vendor:product:version) or CPE 2.3 string; null when malformed. */
export function parseCpe(cpe: string): Technology | null {
  let parts: string[];
  if (cpe.startsWith("cpe:2.3:")) parts = cpe.slice("cpe:2.3:".length).split(":");
  else if (cpe.startsWith("cpe:/")) parts = cpe.slice("cpe:/".length).split(":");
  else return null;
  const [part, vendor, product, rawVersion] = parts;
  if (part !== "a" && part !== "o" && part !== "h") return null;
  if (!vendor || !product || !CPE_COMPONENT.test(vendor) || !CPE_COMPONENT.test(product)) return null;
  const version =
    rawVersion && rawVersion !== "*" && rawVersion !== "-" && CPE_COMPONENT.test(rawVersion)
      ? rawVersion.toLowerCase()
      : null;
  const v = vendor.toLowerCase();
  const p = product.toLowerCase();
  return {
    cpe: cpe.slice(0, 200),
    part,
    vendor: v,
    product: p,
    version,
    value: `${v}:${p}${version ? `:${version}` : ""}`,
    label: `${p.replace(/_/g, " ")}${version ? ` ${version}` : ""}`,
  };
}

function normalizeHostname(raw: string): string | null {
  const h = raw.trim().toLowerCase().replace(/\.$/, "");
  if (h.length > 253) return null;
  const labels = h.split(".");
  if (labels.length < 2 || !labels.every((l) => HOST_LABEL.test(l))) return null;
  return /^[a-z]/.test(labels[labels.length - 1] ?? "") ? h : null;
}

/** "domain" when the host is exactly one label above a public suffix (heuristic, see above). */
export function hostNodeType(host: string): "domain" | "subdomain" {
  const labels = host.split(".");
  if (labels.length === 2) return "domain";
  return labels.length === 3 && TWO_LABEL_SUFFIXES.has(labels.slice(1).join(".")) ? "domain" : "subdomain";
}

const uniq = <T>(items: T[]): T[] => [...new Set(items)];

/** Pure parser; malformed rows are dropped. Returns null when the body is not an InternetDB record. */
export function parseInternetDb(json: unknown): InternetDbResult | null {
  const raw = Raw.safeParse(json);
  if (!raw.success) return null;
  const d = raw.data;

  const ports = uniq(
    d.ports.filter((p): p is number => typeof p === "number" && Number.isInteger(p) && p >= 1 && p <= 65535),
  )
    .sort((a, b) => a - b)
    .slice(0, MAX_PORTS);
  const vulns = uniq(
    d.vulns
      .filter((v): v is string => typeof v === "string")
      .map((v) => v.trim().toUpperCase())
      .filter((v) => CVE.test(v)),
  )
    .sort()
    .slice(0, MAX_VULNS);
  const tags = uniq(
    d.tags.filter((t): t is string => typeof t === "string" && TAG.test(t)).map((t) => t.toLowerCase()),
  ).slice(0, MAX_TAGS);

  const technologies = new Map<string, Technology>();
  for (const c of d.cpes) {
    const t = typeof c === "string" ? parseCpe(c.trim()) : null;
    if (t && !technologies.has(t.value)) technologies.set(t.value, t);
    if (technologies.size >= MAX_TECHNOLOGIES) break;
  }
  const hostnames = uniq(
    d.hostnames
      .filter((h): h is string => typeof h === "string")
      .map(normalizeHostname)
      .filter((h): h is string => h !== null),
  ).slice(0, MAX_HOSTNAMES);

  return { ports, vulns, tags, technologies: [...technologies.values()], hostnames };
}

export interface InternetDbOptions {
  /** Which addresses may be sent to Shodan. Defaults to public space only (see core/ssrf). */
  policy?: AddressPolicy;
}

export function createInternetdbProvider(options: InternetDbOptions = {}): Provider {
  const policy = options.policy ?? publicAddressPolicy;
  return {
    id: ID,
    label: "Shodan InternetDB",
    attribution: { name: "Shodan InternetDB", url: "https://internetdb.shodan.io" },
    allowedHosts: ["internetdb.shodan.io"],
    rateLimit: { requests: 1, perMs: 1000, burst: 3 },
    ttlMs: 6 * 3_600_000,
    supports: (type) => type === "ip",
    async *run(rawEntity: EntityRef, ctx) {
      if (rawEntity.type !== "ip") return;
      const ip = canonicalIp(rawEntity.value.trim());
      if (!ip) {
        ctx.log("internetdb skipped invalid IP");
        return;
      }
      if (policy.isBlockedIp(ip)) {
        ctx.log("internetdb skipped non-public IP");
        return;
      }
      const entity: EntityRef = { type: "ip", value: ip };
      const url = `${BASE}/${encodeURIComponent(ip)}`;
      const json = await getJson(ctx, url, REQ);
      if (json === null) return; // 404: Shodan has no data for this IP.
      const result = parseInternetDb(json);
      if (!result) throw new HttpError(`${ID} response had an unexpected shape`, "status", 200, false);

      const b = new OutputBuilder(ID, ctx.now().toISOString(), entity);
      const attrs: Record<string, unknown> = {};
      if (result.ports.length) attrs.ports = result.ports;
      if (result.vulns.length) attrs.vulns = result.vulns;
      if (result.tags.length) attrs.tags = result.tags;
      if (result.technologies.length) attrs.cpes = result.technologies.map((t) => t.cpe);
      if (Object.keys(attrs).length > 0) {
        const summary = [
          result.ports.length ? `ports ${result.ports.join(",")}` : "",
          result.vulns.length ? `${result.vulns.length} CVE id(s)` : "",
          result.tags.length ? `tags ${result.tags.join(",")}` : "",
        ].filter(Boolean);
        b.entity(entity, {
          confidence: 0.8,
          snippet: `InternetDB: ${summary.join("; ") || "technologies only"}`,
          apiUrl: url,
          attrs,
        });
      }

      for (const t of result.technologies) {
        const ref: EntityRef = { type: "technology", value: t.value };
        b.entity(ref, {
          confidence: 0.5,
          label: t.label,
          snippet: `InternetDB cpe: ${t.cpe}`,
          apiUrl: url,
          attrs: {
            cpe: t.cpe,
            part: t.part,
            vendor: t.vendor,
            product: t.product,
            ...(t.version ? { version: t.version } : {}),
          },
        });
        b.edge("runs_technology", entity, ref, {
          confidence: 0.5,
          snippet: `InternetDB: ${ip} exposes ${t.cpe}`,
          apiUrl: url,
        });
      }

      for (const host of result.hostnames) {
        const ref: EntityRef = { type: hostNodeType(host), value: host };
        b.entity(ref, {
          confidence: REVERSE_CONFIDENCE,
          snippet: `InternetDB hostname: ${host}`,
          apiUrl: url,
          attrs: { viaReverse: true },
        });
        b.edge("resolves_to", ref, entity, {
          confidence: REVERSE_CONFIDENCE,
          snippet: `InternetDB lists ${host} for ${ip}`,
          apiUrl: url,
          attrs: { viaReverse: true },
        });
      }

      const out = b.flush();
      if (out) yield out;
    },
  };
}

export const internetdbProvider: Provider = createInternetdbProvider();
