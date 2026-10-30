// @part A1 Active-mode foundation | author: writer-A1
import { resolve } from "node:path";
import { getEnv, type Env } from "../core/env";

/**
 * Ceilings that no environment variable can raise. They bound what a single grant may do, independent of the tool
 * flags the executor passes on (the executor enforces them, see grant.ts `Budget`).
 */
export const HARD_CAPS = {
  /** Calls to assertGrant one grant survives (an executor calls it once per chunk / batch). */
  maxUsesPerGrant: 1_000,
  /** Requests (HTTP requests, connection attempts, handshakes) one grant may account for. */
  maxRequestsPerGrant: 50_000,
  /** Requests per second ceiling (design: 100 connects/s per IP for the built-in port scan). */
  maxRatePerSec: 200,
  /** Lifetime of one grant; one chunk is far shorter. */
  maxGrantMs: 30 * 60_000,
  /** A verification re-check older than this does not authorise a new grant. */
  verificationFreshMs: 10 * 60_000,
  /** @fix RA-M5 | author: writer-A1 Cumulative ceilings enforced by the grant ledger, whatever the number of grants minted. */
  maxGrantsPerScan: 500,
  maxRequestsPerScan: 200_000,
  maxRequestsPerTarget: 20_000,
  /** Tolerated clock skew when a stored timestamp lies in the future. */
  clockSkewMs: 60_000,
} as const;

export interface ActiveCaps {
  maxConcurrentScans: number;
  maxHosts: number;
  maxIps: number;
  maxPortsPerIp: number;
}

export interface ActiveConfig {
  /** ACTIVE_MODE_ENABLED. False means: no grant, no verification endpoint, no scan. */
  enabled: boolean;
  /** Absolute path of the kill file. */
  killFile: string;
  scannerIp?: string;
  scannerInfoUrl?: string;
  caps: ActiveCaps;
}

/** Pure projection of the parsed environment. The verification secret is deliberately not part of it. */
export function activeConfigFromEnv(env: Env): ActiveConfig {
  const a = env.active;
  return {
    enabled: a.enabled,
    killFile: resolve(a.killFile),
    ...(a.scannerIp !== undefined ? { scannerIp: a.scannerIp } : {}),
    ...(a.scannerInfoUrl !== undefined ? { scannerInfoUrl: a.scannerInfoUrl } : {}),
    caps: { maxConcurrentScans: a.maxConcurrentScans, maxHosts: a.maxHosts, maxIps: a.maxIps, maxPortsPerIp: a.maxPortsPerIp },
  };
}

/** Active configuration of this process (memoized through getEnv). */
export function getActiveConfig(): ActiveConfig {
  return activeConfigFromEnv(getEnv());
}

export function isActiveEnabled(): boolean {
  return getEnv().active.enabled;
}
