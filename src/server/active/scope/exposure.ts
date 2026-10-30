// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Exposure classifier (skeleton of design section C2.4): "what is behind this IP", asked for ACTIVE use.
 *
 * This is a different question from the passive engine's "do not expand this node" (`graph/sharedInfra.ts`, untouched):
 * a Hetzner VPS is shared infrastructure for passive expansion (its reverse neighbours are strangers) but a legitimate
 * port-scan target for its tenant once ownership of that IP is proven. Only `dedicated` and `iaas` can ever be port
 * scanned (and then only with an origin or PTR proof, checked elsewhere); every other class, and every doubt, is excluded.
 *
 * @fix RA-M7 | author: writer-A2
 * Fails closed: ALL evidence inputs are required (PTR result, CNAME targets, co-host count, RDAP holder match; an empty
 * list / 0 / false means "looked up, nothing found"). A missing, undefined, NaN or otherwise malformed input gives
 * `unknown`, never a permissive class. The result is `unknown` unless the evidence positively supports something else,
 * and the restrictive classes (cdn, paas, cohosted) always win over the permissive ones (iaas, dedicated). A VPS-provider
 * ASN alone is NOT evidence of `iaas` (shared hosting lives in the same ASNs): `iaas` needs an instance-style PTR that
 * encodes this very IP.
 *
 * Class names differ from the design table: edge -> `cdn`, shared-platform -> `paas` (also managed DNS and parking),
 * co-hosted -> `cohosted`. Pure; no I/O. The caller gathers the evidence (graph node, PTR, CNAME chain, reverse-IP count).
 */
import { isBlockedIp, parseIPv4, parseIPv6, formatIPv4, formatIPv6 } from "../../core/ssrf";
import type { GraphNode } from "../../core/types";
import { classifySharedInfra } from "../../graph/sharedInfra";
import { classifyPlatformName, matchInstancePtr } from "./platforms";

export const EXPOSURE_CLASSES = ["dedicated", "iaas", "cdn", "paas", "cohosted", "unknown"] as const;
export type ExposureClass = (typeof EXPOSURE_CLASSES)[number];

/** Distinct unrelated registrable domains on one IP from which we call it co-hosted (design: >= 10). */
export const COHOSTED_MIN_DOMAINS = 10;

export interface ExposureInput {
  /** The address being classified. */
  ip: string;
  /** Graph node of the IP, when there is one: its `attrs.asn`, `attrs.tags` and node tags are used. */
  node?: GraphNode;
  /** ASN when known without a node ("AS16509", "16509" or 16509). */
  asn?: number | string;
  /** Extra provider tags ("cdn", "cloud", "asn-unknown"). */
  tags?: readonly string[];
  /** REQUIRED. PTR names of the IP; `[]` means "looked up, none". */
  ptr: readonly string[];
  /** REQUIRED. CNAME chain targets of every host that points at this IP; `[]` means "looked up, none". */
  cnameTargets: readonly string[];
  /** REQUIRED. Distinct unrelated registrable domains observed on the IP (reverse-IP / graph); 0 means "looked up, none". */
  foreignDomainCount: number;
  /** REQUIRED. RDAP says the ASN / netblock holder is the investigating organization; false means "checked, it is not". */
  holderIsOwner: boolean;
}

export interface ExposureVerdict {
  exposure: ExposureClass;
  provider?: string;
  /** Short, human-readable evidence lines (for the audit trail and the exclusion text). */
  reasons: string[];
  /** True for `dedicated` and `iaas`: port scanning is conceivable (still needs ownership proof). */
  portScanEligible: boolean;
}

const done = (exposure: ExposureClass, reasons: string[], provider?: string): ExposureVerdict => ({
  exposure,
  reasons,
  ...(provider ? { provider } : {}),
  portScanEligible: exposure === "dedicated" || exposure === "iaas",
});

function canonicalIp(raw: string): string | null {
  const t = typeof raw === "string" ? raw.trim() : "";
  const v4 = parseIPv4(t);
  if (v4 !== null) return formatIPv4(v4);
  const v6 = parseIPv6(t);
  return v6 ? formatIPv6(v6) : null;
}

function tagsOf(input: ExposureInput): string[] {
  const out: string[] = [];
  const attrTags: unknown = input.node?.attrs["tags"];
  if (Array.isArray(attrTags)) for (const t of attrTags) if (typeof t === "string") out.push(t.trim().toLowerCase());
  for (const t of [...(input.node?.tags ?? []), ...(input.tags ?? [])]) out.push(t.trim().toLowerCase());
  return out;
}

function syntheticIpNode(ip: string, asn: unknown, tags: readonly string[]): GraphNode {
  const t = "1970-01-01T00:00:00.000Z";
  return { id: ip, key: `ip:${ip}`, type: "ip", value: ip, label: ip, firstSeen: t, lastSeen: t, sources: [], confidence: 1, attrs: asn === undefined ? {} : { asn }, tags: [...tags], depth: 0, evidenceCount: 0 };
}

const isNameList = (v: unknown): v is readonly string[] => Array.isArray(v) && v.length <= 1000 && v.every((x) => typeof x === "string");

/** Names the evidence inputs that are missing or malformed (runtime check: callers may be untyped). */
function missingEvidence(input: ExposureInput): string[] {
  const missing: string[] = [];
  if (!isNameList(input.ptr)) missing.push("ptr");
  if (!isNameList(input.cnameTargets)) missing.push("cnameTargets");
  const n: unknown = input.foreignDomainCount;
  if (typeof n !== "number" || !Number.isFinite(n) || n < 0) missing.push("foreignDomainCount");
  if (typeof input.holderIsOwner !== "boolean") missing.push("holderIsOwner");
  return missing;
}

export function classifyExposure(input: ExposureInput): ExposureVerdict {
  const ip = canonicalIp(input.ip);
  if (ip === null || isBlockedIp(ip)) return done("unknown", ["not a public unicast address"]);
  const missing = missingEvidence(input);
  if (missing.length > 0) return done("unknown", [`missing or invalid evidence: ${missing.join(", ")}`]);

  const tags = tagsOf(input);
  const asn = input.asn ?? input.node?.attrs["asn"];
  const byInfra = classifySharedInfra(syntheticIpNode(ip, asn, tags));

  const cdn: string[] = [];
  const paas: string[] = [];
  let cdnProvider: string | undefined;
  let paasProvider: string | undefined;

  if (byInfra.shared && byInfra.kind === "cdn") {
    cdn.push(byInfra.reason ?? "network belongs to a CDN");
    cdnProvider = byInfra.provider;
  }
  if (byInfra.shared && (byInfra.kind === "dns-provider" || byInfra.kind === "parking")) {
    paas.push(byInfra.reason ?? "shared service address");
    paasProvider = byInfra.provider;
  }
  for (const name of [...input.cnameTargets, ...input.ptr]) {
    const m = classifyPlatformName(name);
    if (!m) continue;
    const line = `${name} is ${m.provider} (${m.class})`;
    if (m.class === "cdn") {
      cdn.push(line);
      cdnProvider ??= m.provider;
    } else {
      paas.push(line);
      paasProvider ??= m.provider;
    }
  }

  if (cdn.length > 0) return done("cdn", cdn, cdnProvider);
  if (paas.length > 0) return done("paas", paas, paasProvider);

  if (input.foreignDomainCount >= COHOSTED_MIN_DOMAINS) {
    return done("cohosted", [`${input.foreignDomainCount} unrelated domains share this address`]);
  }

  if (tags.includes("asn-unknown")) return done("unknown", ["ASN could not be determined"]);

  // IaaS needs positive evidence: an instance-style PTR that encodes this very IP (the CNAME and co-host checks were
  // supplied and found nothing above). An ASN of a VPS provider is not enough: shared hosting lives in the same ASNs.
  const instance = input.ptr.map((n) => ({ n, m: matchInstancePtr(n, ip) })).find((x) => x.m !== null);
  if (instance?.m) return done("iaas", [`PTR ${instance.n} names this address as a customer instance (${instance.m.provider})`], instance.m.provider);
  if (byInfra.shared && byInfra.kind === "cloud") {
    return done("unknown", [`${byInfra.reason ?? "cloud network"}; provider space mixes VMs and shared services and no instance PTR names this address`], byInfra.provider);
  }

  if (asn !== undefined && input.holderIsOwner) return done("dedicated", ["network holder matches the investigating organization"]);
  return done("unknown", ["no positive evidence about who operates this address"]);
}
