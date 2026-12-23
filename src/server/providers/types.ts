// @part F0 — FOUNDATION CONTRACT (frozen). Shared by every module: change deliberately and update all users.
import type { EntityRef, NodeType, ProviderOutput } from "../core/types";
import type { HttpClient } from "../core/http";

export interface RateLimitSpec {
  requests: number;
  perMs: number;
  burst?: number;
}

export interface ProviderContext {
  /** Allowlist-bound, SSRF-safe, rate-limited, cached, breaker-wrapped HTTP. Never use global fetch. */
  http: HttpClient;
  signal: AbortSignal;
  now(): Date;
  /** Optional API key from env (server-side only). undefined if not configured. */
  apiKey?: string;
  log(msg: string, meta?: Record<string, unknown>): void;
}

export interface Provider {
  readonly id: string; // e.g. "crtsh"
  readonly label: string; // "crt.sh"
  readonly attribution: { name: string; url: string };
  /** Hostnames this provider may contact (exact match). Enforced by safeFetch. */
  readonly allowedHosts: readonly string[];
  readonly rateLimit: RateLimitSpec;
  readonly ttlMs: number; // response cache TTL
  /**
   * @fix U-11 | author: fixer-01 (optional, backward compatible; authorized by the lead)
   * Deadline of ONE lookup in ms, overriding the engine default (120 s). For providers that run several slow local tools.
   */
  readonly lookupTimeoutMs?: number;
  /** env var holding an optional/required API key, if any. */
  readonly keyEnv?: string;
  readonly keyRequired?: boolean;
  supports(type: NodeType): boolean;
  /** Passive lookup only. Yield partial results as they stream in. */
  run(entity: EntityRef, ctx: ProviderContext): AsyncIterable<ProviderOutput>;
}

/** Fixture-backed data for DEMO_MODE / tests: fixtures/<provider-id>/<sanitized-entity>.json */
export interface FixtureStore {
  load(providerId: string, entity: EntityRef): Promise<ProviderOutput[] | null>;
}
