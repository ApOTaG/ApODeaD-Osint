// @part W01 Security core + HTTP resilience | author: writer-01
import { z } from "zod";
import { parseIPv4, parseIPv6 } from "./ssrf";

export interface Env {
  /** DEMO_MODE=1: run entirely from fixtures, no network. */
  demoMode: boolean;
  databasePath: string;
  redisUrl?: string;
  /** Per-client API requests per minute. */
  rateLimitPerMin: number;
  /** ENABLE_LOCAL_BINARIES=1: allow passive local tools (subfinder/amass) when present. */
  enableLocalBinaries: boolean;
  /** TRUSTED_PROXY=1: honour the first X-Forwarded-For hop for client identification. */
  trustedProxy: boolean;
  /** @fix U-1 | author: fixer-01 PUBLIC_HISTORY=1: every visitor sees every investigation (single-user self-host). Default off. */
  publicHistory: boolean;
  /** @part A1 Active-mode foundation | author: writer-A1 Active-mode ("Verified Scan") switches and caps. Everything is off by default. */
  active: ActiveEnv;
}

/** @part A1 Active-mode foundation | author: writer-A1 */
export interface ActiveEnv {
  /** ACTIVE_MODE_ENABLED=1. Default off; there is no other way to turn the active surface on. */
  enabled: boolean;
  /** ACTIVE_KILL_FILE: while this path exists, no grant is minted and running scans stop. */
  killFile: string;
  /** ACTIVE_VERIFY_SECRET: HMAC key for ownership challenges. Required (>= 32 chars) when enabled; never defaulted. */
  verifySecret?: string;
  /** ACTIVE_SCANNER_IP: the address scans come from (shown to users for allowlisting, joins the own-host denylist). */
  scannerIp?: string;
  /** ACTIVE_SCANNER_INFO_URL: public https page that explains the scanner to the people who see it in their logs. */
  scannerInfoUrl?: string;
  maxConcurrentScans: number;
  maxHosts: number;
  maxIps: number;
  maxPortsPerIp: number;
  /** @fix RA3-N3 | author: writer-A1 ACTIVE_AUDIT_ACCEPT_KEYS: audit chain key ids (8 hex) or "none" the verifier accepts besides the current key. Default empty. */
  auditAcceptKeys: string[];
}

/** Thrown for unusable configuration. Lists variable names and reasons, never values. */
export class EnvConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EnvConfigError";
  }
}

const blankToUndefined = (v: unknown): unknown => (typeof v === "string" && v.trim() === "" ? undefined : v);

/**
 * Strict boolean flag: 1/true/yes/on or 0/false/no/off (case-insensitive, surrounding whitespace ignored); unset or blank
 * means OFF. Anything else is a configuration error, so a typo in DEMO_MODE can never silently mean "live".
 */
const flag = z.preprocess(blankToUndefined, z.string().optional()).transform((v, ctx) => {
  if (v === undefined) return false;
  const s = v.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(s)) return true;
  if (["0", "false", "no", "off"].includes(s)) return false;
  ctx.addIssue({ code: "custom", message: "must be one of 1, true, yes, on, 0, false, no, off" });
  return z.NEVER;
});

const ipLiteral = z
  .string()
  .trim()
  .refine((v) => parseIPv4(v) !== null || parseIPv6(v) !== null, "must be an IPv4 or IPv6 literal");

const httpsUrl = z
  .string()
  .trim()
  .max(2048)
  .refine((v) => {
    try {
      const u = new URL(v);
      return u.protocol === "https:" && u.username === "" && u.password === "";
    } catch {
      return false;
    }
  }, "must be an https:// URL without credentials");

/** @fix RA-m9 | author: writer-A1 Whole decimal numbers only (z.coerce would also accept 0x10 and 1e2). */
const intRange = (min: number, max: number, fallback: number) =>
  z
    .preprocess(
      blankToUndefined,
      z
        .string()
        .trim()
        .regex(/^\d{1,6}$/, "must be a whole decimal number")
        .transform(Number)
        .pipe(z.number().min(min).max(max))
        .optional(),
    )
    .transform((v) => (v as number | undefined) ?? fallback);

/** @fix RA-m8 | author: writer-A1 A kill file must name a file: reject ".", "..", roots and anything ending in a separator. */
const killFilePath = z
  .string()
  .trim()
  .max(1024)
  .refine((v) => !/(^|[\\/])\.{1,2}$/.test(v) && !/[\\/]$/.test(v) && !/^[A-Za-z]:$/.test(v), "must be a file path, not a directory");

/** @fix RA-m9 | author: writer-A1 32+ characters, no whitespace, at least 12 distinct characters (rejects "xxxx..." and short cycles). */
export function verifySecretProblem(secret: string): string | null {
  if (secret.length < 32) return "must be at least 32 characters";
  if (/\s/.test(secret)) return "must not contain whitespace";
  if (new Set(secret).size < 12) return "must contain at least 12 different characters";
  return null;
}

/**
 * @fix RA3-N3 | author: writer-A1 Comma-separated chain key ids (8 lowercase hex, printed at startup as "audit chain key id") and/or the word none.
 * Rows under any other key id, or unkeyed rows, make the audit integrity check fail. Ids only, never secrets.
 */
const acceptKeyList = z
  .string()
  .trim()
  .max(256)
  .transform((v) =>
    v
      .split(",")
      .map((x) => x.trim().toLowerCase())
      .filter((x) => x.length > 0),
  )
  .refine((list) => list.length <= 16 && list.every((x) => /^(?:[0-9a-f]{8}|none)$/.test(x)), "must be a comma-separated list of 8-hex key ids and/or none");

/** Hard ceilings for the operator-tunable active caps (the code never accepts more, whatever the environment says). */
export const ACTIVE_ENV_LIMITS = { maxConcurrentScans: 16, maxHosts: 500, maxIps: 100, maxPortsPerIp: 1000 } as const;

const EnvSchema = z
  .object({
    DEMO_MODE: flag,
    DATABASE_PATH: z.preprocess(blankToUndefined, z.string().trim().max(1024).default("./data/apodead.db")),
    REDIS_URL: z.preprocess(
      blankToUndefined,
      z
        .string()
        .trim()
        .max(2048)
        .refine((v) => /^rediss?:\/\/\S+$/i.test(v), "must be a redis:// or rediss:// URL")
        .optional(),
    ),
    RATE_LIMIT_PER_MIN: z.preprocess(blankToUndefined, z.coerce.number().int().min(1).max(100_000).default(60)),
    ENABLE_LOCAL_BINARIES: flag,
    TRUSTED_PROXY: flag,
    PUBLIC_HISTORY: flag,
    ACTIVE_MODE_ENABLED: flag,
    ACTIVE_KILL_FILE: z.preprocess(blankToUndefined, killFilePath.default("./data/ACTIVE_DISABLED")),
    ACTIVE_VERIFY_SECRET: z.preprocess(blankToUndefined, z.string().trim().max(512).optional()),
    ACTIVE_SCANNER_IP: z.preprocess(blankToUndefined, ipLiteral.optional()),
    ACTIVE_SCANNER_INFO_URL: z.preprocess(blankToUndefined, httpsUrl.optional()),
    ACTIVE_MAX_CONCURRENT_SCANS: intRange(1, ACTIVE_ENV_LIMITS.maxConcurrentScans, 2),
    ACTIVE_MAX_HOSTS: intRange(1, ACTIVE_ENV_LIMITS.maxHosts, 25),
    ACTIVE_MAX_IPS: intRange(1, ACTIVE_ENV_LIMITS.maxIps, 10),
    ACTIVE_MAX_PORTS_PER_IP: intRange(1, ACTIVE_ENV_LIMITS.maxPortsPerIp, 1000),
    ACTIVE_AUDIT_ACCEPT_KEYS: z.preprocess(blankToUndefined, acceptKeyList.optional()),
  })
  .superRefine((e, ctx) => {
    // @fix RA-m9 | author: writer-A1 The secret is only looked at when active mode is on; a stray value never takes passive mode down.
    if (!e.ACTIVE_MODE_ENABLED) return;
    const problem =
      e.ACTIVE_VERIFY_SECRET === undefined ? "required (at least 32 characters) when ACTIVE_MODE_ENABLED is on" : verifySecretProblem(e.ACTIVE_VERIFY_SECRET);
    if (problem) ctx.addIssue({ code: "custom", path: ["ACTIVE_VERIFY_SECRET"], message: problem });
  })
  .transform(
    (e): Env => ({
      demoMode: e.DEMO_MODE,
      databasePath: e.DATABASE_PATH,
      ...(e.REDIS_URL !== undefined ? { redisUrl: e.REDIS_URL } : {}),
      rateLimitPerMin: e.RATE_LIMIT_PER_MIN,
      enableLocalBinaries: e.ENABLE_LOCAL_BINARIES,
      trustedProxy: e.TRUSTED_PROXY,
      publicHistory: e.PUBLIC_HISTORY,
      active: {
        enabled: e.ACTIVE_MODE_ENABLED,
        killFile: e.ACTIVE_KILL_FILE,
        ...(e.ACTIVE_MODE_ENABLED && e.ACTIVE_VERIFY_SECRET !== undefined ? { verifySecret: e.ACTIVE_VERIFY_SECRET } : {}),
        ...(e.ACTIVE_SCANNER_IP !== undefined ? { scannerIp: e.ACTIVE_SCANNER_IP } : {}),
        ...(e.ACTIVE_SCANNER_INFO_URL !== undefined ? { scannerInfoUrl: e.ACTIVE_SCANNER_INFO_URL } : {}),
        maxConcurrentScans: e.ACTIVE_MAX_CONCURRENT_SCANS,
        maxHosts: e.ACTIVE_MAX_HOSTS,
        maxIps: e.ACTIVE_MAX_IPS,
        maxPortsPerIp: e.ACTIVE_MAX_PORTS_PER_IP,
        auditAcceptKeys: e.ACTIVE_AUDIT_ACCEPT_KEYS ?? [],
      },
    }),
  );

/** Parses an environment-like object. Exposed for tests and for callers that need a non-process source. */
export function parseEnv(source: Readonly<Record<string, string | undefined>>): Env {
  const result = EnvSchema.safeParse(source);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `${i.path.map(String).join(".") || "env"} (${i.message})`);
    throw new EnvConfigError(`Invalid environment configuration: ${problems.join(", ")}`);
  }
  return result.data;
}

let cached: Env | undefined;
let failureLogged = false;

/**
 * Zod-parsed process.env, memoized for the process lifetime. A configuration error is logged once (variable names and
 * reasons only, never values) and rethrown on every call, so operators can see why every route fails.
 */
export function getEnv(): Env {
  if (cached) return cached;
  try {
    cached = parseEnv(process.env);
  } catch (error) {
    if (error instanceof EnvConfigError && !failureLogged) {
      failureLogged = true;
      console.error(`[config] ${error.message}`);
    }
    throw error;
  }
  return cached;
}

export function resetEnvForTests(): void {
  cached = undefined;
  failureLogged = false;
}

const ENV_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;

/** Reads an optional API key from the environment. Server-side only; blank values count as unset. */
export function getApiKey(envName: string): string | undefined {
  if (typeof envName !== "string" || !ENV_NAME.test(envName)) return undefined;
  const value = process.env[envName]?.trim();
  return value ? value : undefined;
}
