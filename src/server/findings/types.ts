// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Findings model (design section E1): the first-class record shared by passive observations and active results.
 *
 * - `FindingSchema` is the zod contract of one finding. Free text is length-capped here; escaping for HTML / Markdown /
 *   CSV is the renderers' job and redaction of evidence values is the producers' job (core/redact), this schema only
 *   bounds sizes.
 * - `fingerprintFinding` gives the stable identity: it depends on the rule, the primary asset and the key evidence, and on
 *   nothing that changes between scans (scan id, severity, wording, time, confidence), so a finding that persists keeps
 *   its id and triage state, and a diff between two scans is a set comparison.
 * - Triage state (`FindingState`) lives apart from the finding: it belongs to the owner, not to a scan.
 */
import { createHash } from "node:crypto";
import { z } from "zod";
import { cleanText } from "./text";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = ["exposure", "tls", "headers", "email", "dns", "takeover", "vulnerability", "hygiene", "inventory"] as const;
export type Category = (typeof CATEGORIES)[number];

export const CONFIDENCES = ["low", "medium", "high"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const FINDING_STATUSES = ["open", "acknowledged", "accepted_risk", "fixed", "false_positive"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

/** Highest first: `SEVERITY_RANK.critical` is 4, `info` is 0. */
export const SEVERITY_RANK: Readonly<Record<Severity, number>> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export const compareSeverity = (a: Severity, b: Severity): number => SEVERITY_RANK[b] - SEVERITY_RANK[a];

export const FINGERPRINT_LENGTH = 16;

/** `family.topic.detail`, lowercase, e.g. `tls.cert.expiring`, `net.port.rdp-exposed`, `headers.hsts.missing`. */
export const RULE_ID_PATTERN = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+$/;

/**
 * @fix RA-m17 | author: writer-A2
 * Free text in a finding: cleaned (escapes, control, bidi and zero-width characters removed) BEFORE the length bound, so the
 * bound applies to what is stored. The pre-clean cap only limits work on hostile input.
 */
function text(max: number, min = 0, multiline = false) {
  return z
    .string()
    .max(max * 4)
    .transform((v) => cleanText(v, { multiline }))
    .pipe(z.string().min(min).max(max));
}

/** https links only: `javascript:`, `data:` and plain http are not valid references. */
const HttpsUrlSchema = z.url({ protocol: /^https$/ });

/** Graph node keys are identifiers: no control characters. */
const NODE_KEY_PATTERN = /^[^\u0000-\u001f\u007f-\u009f]+$/;

export const FindingIdSchema = z.string().regex(new RegExp(`^[0-9a-f]{${FINGERPRINT_LENGTH}}$`), "must be a finding fingerprint");

export const EvidenceItemSchema = z.object({
  label: text(60, 1),
  value: text(500),
});
export type EvidenceItem = z.infer<typeof EvidenceItemSchema>;

export const RemediationSchema = z.object({
  summary: text(400),
  steps: z.array(text(300)).max(8),
  refs: z.array(HttpsUrlSchema).max(4),
});
export type Remediation = z.infer<typeof RemediationSchema>;

export const FindingAssetSchema = z.object({
  nodeId: z.string().optional(),
  /** Graph node key (`type:value`), the stable handle used for fingerprints and diffs. */
  key: z.string().min(1).max(512).regex(NODE_KEY_PATTERN),
  type: text(40, 1),
  label: text(300),
});
export type FindingAsset = z.infer<typeof FindingAssetSchema>;

export const FindingSourceSchema = z.object({
  tool: text(80, 1),
  mode: z.enum(["passive", "active"]),
  version: text(80).optional(),
});
export type FindingSource = z.infer<typeof FindingSourceSchema>;

export const FindingSchema = z.object({
  /** Fingerprint: `fingerprintFinding(...)`; stable across scans. */
  id: FindingIdSchema,
  /** Null for findings derived from passive observations. */
  scanId: z.string().nullable(),
  ruleId: z.string().regex(RULE_ID_PATTERN).max(80),
  severity: z.enum(SEVERITIES),
  category: z.enum(CATEGORIES),
  title: text(160, 1),
  description: text(1000, 0, true),
  evidence: z.array(EvidenceItemSchema).max(10),
  remediation: RemediationSchema,
  confidence: z.enum(CONFIDENCES),
  /** The first asset is the primary one: it is part of the fingerprint. */
  assets: z.array(FindingAssetSchema).min(1).max(20),
  source: FindingSourceSchema,
  cwe: z.array(z.string().regex(/^CWE-\d+$/)).max(3).default([]),
  cve: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)).max(20).default([]),
  /** Scan in which this fingerprint was first seen; null when this is the first (or not tracked yet). */
  firstSeenScan: z.string().nullable(),
  observedAt: z.string().datetime(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const FindingStateSchema = z.object({
  fingerprint: FindingIdSchema,
  status: z.enum(FINDING_STATUSES),
  note: z.string().max(1000).nullable(),
  updatedAt: z.string().datetime(),
  /** While in the future, the finding is left out of the risk score; afterwards it counts again. */
  snoozeUntil: z.string().datetime().nullable(),
});
export type FindingState = z.infer<typeof FindingStateSchema>;

// ---------------------------------------------------------------------------
// Risk score types (formula: ./score.ts)
// ---------------------------------------------------------------------------

export const RISK_GRADES = ["A", "B", "C", "D", "F"] as const;
export type RiskGrade = (typeof RISK_GRADES)[number];

export const AssetRiskSchema = z.object({
  key: z.string(),
  score: z.number().int().min(0).max(100),
  findings: z.number().int().min(0),
});
export type AssetRisk = z.infer<typeof AssetRiskSchema>;

export const RiskScoreSchema = z.object({
  /** 0..100, higher is worse. Always shown together with the grade. */
  score: z.number().int().min(0).max(100),
  grade: z.enum(RISK_GRADES),
  assets: z.array(AssetRiskSchema),
  /** Findings that entered the score / were left out (accepted risk, false positive, fixed, snoozed). */
  counted: z.number().int().min(0),
  excluded: z.number().int().min(0),
  formulaVersion: z.literal(1),
});
export type RiskScore = z.infer<typeof RiskScoreSchema>;

// ---------------------------------------------------------------------------
// Fingerprint
// ---------------------------------------------------------------------------

export interface FingerprintParts {
  ruleId: string;
  /** Graph node key of the primary asset, e.g. `ip:93.184.216.34`, `subdomain:www.example.com`. */
  assetKey: string;
  /**
   * Key evidence that distinguishes two findings of the same rule on the same asset (a port number, a certificate
   * fingerprint, a header name). A list is order-insensitive. Omit when the rule can fire once per asset.
   */
  discriminator?: string | readonly string[];
}

const HOST_LIKE_TYPES: ReadonlySet<string> = new Set(["domain", "subdomain", "nameserver", "mailserver", "ip", "netblock"]);

/**
 * @fix RA-m18 | author: writer-A2
 * Asset keys are `type:value`. The type is lowercased; for host-like and address types the value is lowercased and loses one
 * trailing dot, so `subdomain:WWW.Example.com.` and `subdomain:www.example.com` are the same asset. Other values (urls,
 * certificate ids, organizations) are kept verbatim: their case can be significant.
 */
export function canonicalAssetKey(key: string): string {
  const trimmed = key.trim();
  const i = trimmed.indexOf(":");
  if (i <= 0) return trimmed;
  const type = trimmed.slice(0, i).toLowerCase();
  const value = trimmed.slice(i + 1);
  return HOST_LIKE_TYPES.has(type) ? `${type}:${value.toLowerCase().replace(/\.$/, "")}` : `${type}:${value}`;
}

function canonicalDiscriminator(d: FingerprintParts["discriminator"]): string[] {
  if (d === undefined) return [];
  return (typeof d === "string" ? [d] : [...d]).map((p) => p.trim()).sort();
}

/**
 * `sha256(ruleId | assetKey | discriminator)`, first 16 hex characters. The preimage is the JSON encoding of
 * `[ruleId, assetKey, [sorted trimmed discriminators]]`, so no field value, and no element of the discriminator list, can
 * shift into a neighbour (an asset key may contain `|`, a discriminator may contain anything). Rule id is trimmed and
 * lowercased, the asset key is canonicalized (`canonicalAssetKey`). Throws on an invalid rule id or an empty asset key.
 */
export function fingerprintFinding(parts: FingerprintParts): string {
  const ruleId = parts.ruleId.trim().toLowerCase();
  const assetKey = canonicalAssetKey(parts.assetKey);
  if (!RULE_ID_PATTERN.test(ruleId)) throw new TypeError(`invalid rule id: ${parts.ruleId}`);
  if (assetKey === "") throw new TypeError("asset key must not be empty");
  const preimage = JSON.stringify([ruleId, assetKey, canonicalDiscriminator(parts.discriminator)]);
  return createHash("sha256").update(preimage, "utf8").digest("hex").slice(0, FINGERPRINT_LENGTH);
}

/** Everything a producer supplies; the id is derived. */
export type FindingDraft = Omit<z.input<typeof FindingSchema>, "id"> & { discriminator?: FingerprintParts["discriminator"] };

/** Validates a draft against the schema and derives its fingerprint from the rule, primary asset and discriminator. */
export function makeFinding(draft: FindingDraft): Finding {
  const { discriminator, ...rest } = draft;
  const primary = rest.assets[0];
  if (!primary) throw new TypeError("a finding needs at least one asset");
  const id = fingerprintFinding({ ruleId: rest.ruleId, assetKey: primary.key, ...(discriminator !== undefined ? { discriminator } : {}) });
  return FindingSchema.parse({ ...rest, ruleId: rest.ruleId.trim().toLowerCase(), id });
}
