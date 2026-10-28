// @part W01 Security core + HTTP resilience | author: writer-01
import { z } from "zod";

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
