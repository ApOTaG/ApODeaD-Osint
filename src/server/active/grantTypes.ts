// @part A1 Active-mode foundation | author: writer-A1
import { z } from "zod";
import { ID_PATTERN } from "../core/ids";
import { normalizeVerifyHostname } from "../core/pinnedHttp";
import { formatIPv6, isBlockedIp, parseIPv4, parseIPv6 } from "../core/ssrf";
import type { ActiveAuditLog } from "./audit";
import { HARD_CAPS, type ActiveConfig } from "./config";
import { digestOf } from "./digest";
import { ActiveDeniedError, type DenyReason } from "./errors";
import type { KillSwitch } from "./killswitch";

/**
 * Shared vocabulary of the grant capability: types, zod schemas, the scope digest and the dependency interfaces.
 * It contains no state and no way to create or recognise a grant, so any module may import it. The constructor lives in
 * `grant.ts` (importable only by the orchestration layer, see boundaries.test.ts), the recogniser in `assertGrant.ts`.
 */

export type Tier = "L" | "O" | "P";
/** Identifier of an active tool or built-in check (for example `httpx`, `portscan`). */
export type ActiveToolId = string;

export const TOOL_ID = /^[a-z][a-z0-9_-]{0,31}$/;
const MAX_PORTS = 1_000;

/** @fix RA-m5 | author: writer-A1 Compares by UTF-16 code unit, so the digest never depends on ICU or the locale. */
export const compareCodeUnits = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

const ISO_STRICT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

/** @fix RA-m5 | author: writer-A1 Strict `YYYY-MM-DDTHH:mm:ss(.sss)Z` only (no `"1"`, `"Jan 1 2999"`, offsets); NaN otherwise. */
export function parseIsoStrict(value: unknown): number {
  if (typeof value !== "string" || !ISO_STRICT.test(value)) return Number.NaN;
  const ms = Date.parse(value);
  if (Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 10) !== value.slice(0, 10)) return Number.NaN;
  return ms;
}

const isoTime = z.string().refine((v) => !Number.isNaN(parseIsoStrict(v)), "must be an ISO-8601 UTC timestamp");

/**
 * @fix RA-M3 | author: writer-A1
 * A host is accepted only if it is already in the canonical form `normalizeVerifyHostname` produces (the same rules the
 * verification layer applies): lowercase ASCII LDH, at least two labels, no trailing dot, no IDN spelling, no public
 * suffix, no internal TLD (.local, .lan, .corp, .internal, .test ...), and never an IP in any spelling (hex, octal, short).
 */
const HostSchema = z.string().refine((v) => normalizeVerifyHostname(v) === v, "invalid or non-canonical public hostname");

/** @fix RA-m6 | author: writer-A1 Canonical text form of an IP literal, or null (IPv4 is already strict; IPv6 is compressed). */
function canonicalIp(value: string): string | null {
  if (parseIPv4(value) !== null) return value;
  const groups = parseIPv6(value);
  return groups ? formatIPv6(groups) : null;
}
/** A public unicast address written in its one canonical spelling, so the same address cannot appear under two keys. */
const IpSchema = z.string().refine((v) => canonicalIp(v) === v && !isBlockedIp(v), "not a canonical public unicast address");
const PortSchema = z.number().int().min(1).max(65_535);

export const ProofRefSchema = z.strictObject({ kind: z.enum(["domain", "host", "ip"]), value: z.string().min(1).max(253) });
export type ProofRef = z.infer<typeof ProofRefSchema>;

const proofs = z.array(ProofRefSchema).min(1).max(8);
const ScopeHostSchema = z.strictObject({
  host: HostSchema,
  /** Hosts only ever carry the web/DNS/TLS tiers; port scanning is a property of an IP. */
  tiers: z.array(z.enum(["L", "O"])).min(1).max(2),
  proofs,
});
const ScopeIpSchema = z.strictObject({
  ip: IpSchema,
  tiers: z.array(z.literal("P")).min(1).max(1),
  ports: z.array(PortSchema).max(MAX_PORTS),
  proofs,
});

/** The frozen result of the scope computation (A4), reduced to what the grant needs to check. */
export const ScopeSnapshotSchema = z
  .strictObject({
    scanId: z.string().regex(ID_PATTERN),
    investigationId: z.string().regex(ID_PATTERN),
    ownerId: z.string().min(1).max(128),
    computedAt: isoTime,
    expiresAt: isoTime,
    hosts: z.array(ScopeHostSchema).max(500),
    ips: z.array(ScopeIpSchema).max(100),
    digest: z.string().regex(/^[0-9a-f]{64}$/),
  })
  .refine((s) => new Set(s.hosts.map((h) => h.host)).size === s.hosts.length, "duplicate host")
  .refine((s) => new Set(s.ips.map((i) => i.ip)).size === s.ips.length, "duplicate ip");
export type ScopeSnapshot = z.infer<typeof ScopeSnapshotSchema>;

const proofKey = (p: ProofRef): string => `${p.kind}|${p.value}`;
const byProof = (a: ProofRef, b: ProofRef): number => compareCodeUnits(proofKey(a), proofKey(b));

/** Canonical digest of a scope: the order of hosts, ips, tiers, ports and proofs does not matter. */
export function computeScopeDigest(body: Omit<ScopeSnapshot, "digest">): string {
  return digestOf({
    v: 1,
    ...body,
    hosts: body.hosts
      .map((h) => ({ ...h, tiers: [...h.tiers].sort(), proofs: [...h.proofs].sort(byProof) }))
      .sort((a, b) => compareCodeUnits(a.host, b.host)),
    ips: body.ips
      .map((i) => ({ ...i, tiers: [...i.tiers].sort(), ports: [...i.ports].sort((a, b) => a - b), proofs: [...i.proofs].sort(byProof) }))
      .sort((a, b) => compareCodeUnits(a.ip, b.ip)),
  });
}

export const TargetSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("host"), host: HostSchema }),
  z.strictObject({ kind: z.literal("ip"), ip: IpSchema, ports: z.array(PortSchema).max(MAX_PORTS).optional() }),
]);
export type ActiveTarget = z.infer<typeof TargetSchema>;

/** Stable key of a target for ledgers and de-duplication. */
export const targetKey = (t: ActiveTarget): string => (t.kind === "host" ? `h:${t.host}` : `i:${t.ip}`);

/**
 * What one grant may spend. `maxRequests` and `maxUses` are enforced by `assertGrant`, `ratePerSec` by a token bucket in
 * `assertGrant` (burst of two seconds), and the sum over all grants of a scan and of a target by the ledger.
 */
export const BudgetSchema = z.strictObject({
  maxUses: z.number().int().min(1).max(HARD_CAPS.maxUsesPerGrant),
  maxRequests: z.number().int().min(1).max(HARD_CAPS.maxRequestsPerGrant),
  ratePerSec: z.number().min(0.1).max(HARD_CAPS.maxRatePerSec),
  timeoutMs: z.number().int().min(1_000).max(HARD_CAPS.maxGrantMs),
});
export type Budget = z.infer<typeof BudgetSchema>;

export interface VerificationRecord {
  status: "verified" | "lapsed" | "revoked";
  lastCheckedAt: string;
  expiresAt: string;
}
/** Read access to the ownership records (A3). Synchronous: the asynchronous re-check happens before a grant is requested. */
export interface VerificationLookup {
  find(ownerId: string, ref: ProofRef): VerificationRecord | undefined;
}
/** Read access to scan state (A8). */
export interface ScanLookup {
  isCancelled(scanId: string): boolean;
  /** The digest stored when the scope was frozen, undefined for an unknown scan. */
  scopeDigest(scanId: string): string | undefined;
}

export interface LedgerReservation {
  /** Gives the reservation back (used when the audit row for the grant could not be written). */
  refund(): void;
}
/**
 * @fix RA-M5 | author: writer-A1
 * Cumulative spend per scan and per target, so minting many grants cannot multiply the caps. `reserve` is all-or-nothing and
 * returns undefined when the grant count of the scan or the request total of the scan or of any target would be exceeded.
 */
export interface GrantLedger {
  reserve(req: { scanId: string; targetKeys: readonly string[]; maxRequests: number }): LedgerReservation | undefined;
  /** Forgets a finished scan. */
  release(scanId: string): void;
}

export interface GrantDeps {
  config: () => Pick<ActiveConfig, "enabled" | "caps">;
  killSwitch: KillSwitch;
  scans: ScanLookup;
  verifications: VerificationLookup;
  /** The tier a tool needs, undefined for a tool that is not registered. */
  toolTier: (tool: ActiveToolId) => Tier | undefined;
  audit: ActiveAuditLog;
  ledger: GrantLedger;
  /** Wall clock. */
  now?: () => Date;
  /** Monotonic milliseconds (default `performance.now`), immune to NTP steps; grant lifetime and rate use it. */
  monotonic?: () => number;
}

declare const grantBrand: unique symbol;
export interface ActiveGrant {
  readonly [grantBrand]: true;
  readonly scanId: string;
  readonly investigationId: string;
  readonly ownerId: string;
  readonly scopeDigest: string;
  readonly tool: ActiveToolId;
  readonly tier: Tier;
  readonly targets: readonly ActiveTarget[];
  readonly budget: Readonly<Budget>;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

export function deny(reason: DenyReason): never {
  throw new ActiveDeniedError(reason);
}

export const wallMs = (deps: Pick<GrantDeps, "now">): number => (deps.now ? deps.now() : new Date()).getTime();
export const monoMs = (deps: Pick<GrantDeps, "monotonic">): number => (deps.monotonic ? deps.monotonic() : performance.now());
