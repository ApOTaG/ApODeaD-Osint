// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { randomUUID } from "node:crypto";
import { getApiKey, getEnv } from "../core/env";
import { HttpError, type HttpClient } from "../core/http";
import { redact } from "../core/redact";
import { createSafeHttp } from "../core/safeFetch";
import { classifySeed } from "../core/seed";
import { createAuditLog } from "../db/audit";
import { getDb } from "../db/client";
import { createRepos, SqliteResponseCache, type CacheRepo } from "../db/repos";
import { classifySharedInfra, detectWildcard } from "../graph/sharedInfra";
import { GraphStore } from "../graph/merge";
import { getRegistry } from "../providers/registry";
import type { Provider, ProviderContext } from "../providers/types";
import { CircuitBreaker } from "../resilience/circuitBreaker";
import { TokenBucket } from "../resilience/rateLimiter";
import { DiskFixtureStore } from "./fixtures";
import { BullMQQueue } from "./queue/bullmq";
import { InProcessQueue } from "./queue/inprocess";
import type { Queue } from "./queue/types";
import type { ServiceDeps } from "./service";

export interface ProviderContextInit {
  http: HttpClient;
  signal: AbortSignal;
  apiKey?: string;
  now?: () => Date;
  log?: (message: string, meta?: Record<string, unknown>) => void;
}

/** Builds the only object a provider ever sees: allowlisted HTTP, an abort signal and an optional key. */
export function createProviderContext(init: ProviderContextInit): ProviderContext {
  return {
    http: init.http,
    signal: init.signal,
    now: init.now ?? (() => new Date()),
    ...(init.apiKey ? { apiKey: init.apiKey } : {}),
    log: init.log ?? (() => {}),
  };
}

const BREAKER = { failureThreshold: 5, cooldownMs: 30_000 } as const;

/**
 * Factory for per-lookup HTTP clients. The rate limiter, breaker and cache are created once per provider and
 * shared by every client, so rate limits hold across concurrent lookups and investigations.
 */
export function createProviderHttpFactory(cacheRepo?: CacheRepo): (provider: Provider) => HttpClient {
  const shared = new Map<string, { limiter: TokenBucket; breaker: CircuitBreaker; cache?: SqliteResponseCache }>();
  return (provider) => {
    // @fix U-10 | author: lead Providers without allowed hosts (local tools) never use HTTP: give them a client that
    // refuses every request instead of failing the whole lookup on "allowedHosts must not be empty".
    if (provider.allowedHosts.length === 0) {
      return {
        get: () => Promise.reject(new HttpError(`${provider.id} makes no network requests`, "blocked")),
      };
    }
    let parts = shared.get(provider.id);
    if (!parts) {
      parts = {
        limiter: new TokenBucket(provider.rateLimit),
        breaker: new CircuitBreaker(BREAKER),
        ...(cacheRepo ? { cache: new SqliteResponseCache(cacheRepo, provider.id) } : {}),
      };
      shared.set(provider.id, parts);
    }
    return createSafeHttp({
      providerId: provider.id,
      allowedHosts: provider.allowedHosts,
      rateLimit: provider.rateLimit,
      ttlMs: provider.ttlMs,
      limiter: parts.limiter,
      breaker: parts.breaker,
      ...(parts.cache ? { cache: parts.cache } : {}),
    });
  };
}

/** BullMQ when REDIS_URL is set, otherwise the in-process queue. bullmq is only imported on first use. */
export function createQueue(redisUrl: string | undefined, onWarn?: (message: string) => void): Queue {
  return redisUrl ? new BullMQQueue({ redisUrl, onWarn }) : new InProcessQueue();
}

function logger(message: string, meta?: Record<string, unknown>): void {
  if (process.env.LOG_LEVEL !== "debug") return;
  console.debug(`[osint] ${redact(message)}`, meta ? redact(meta) : "");
}

/** Production wiring of the service: real database, providers, W01 security core and W05 graph store. */
export function createDefaultServiceDeps(): ServiceDeps {
  const env = getEnv();
  const handle = getDb();
  const repos = createRepos(handle);
  return {
    repos,
    audit: createAuditLog(handle),
    queue: createQueue(env.redisUrl, (message) => console.warn(`[osint] ${message}`)),
    registry: getRegistry(),
    fixtures: new DiskFixtureStore(),
    classifySeed,
    createGraph: () => new GraphStore(),
    graphFromSnapshot: (snapshot) => GraphStore.fromSnapshot(snapshot),
    createHttp: createProviderHttpFactory(repos.cache),
    getApiKey,
    classifySharedInfra,
    detectWildcard,
    redact,
    demoMode: () => getEnv().demoMode,
    now: () => new Date(),
    newId: () => randomUUID(),
    logger,
  };
}
