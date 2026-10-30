// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Resolve-and-validate: turns a hostname into the set of public unicast addresses it may be contacted at, or a coarse
 * refusal. The address policy is `OwnHostGuard.isForbiddenAddress` (core/ssrf `isBlockedIp` + metadata + own addresses).
 *
 * Rules (design A4 / B6.2 / C2.3):
 *  - the name must be a plain public hostname (no IP literal, no internal-only TLD, not one of the app's own hosts);
 *  - the SYSTEM resolver and DoH are both asked; DoH must have an answer, otherwise the name is internal-only
 *    (split-horizon) and refused;
 *  - EVERY address from either source must pass the policy: a mixed public + private answer is an attack signature, so
 *    the whole name is refused instead of silently dropping the bad address;
 *  - the first system-resolver address is the pin (see `core/pinnedHttp`); `recheckResolution` resolves again and
 *    reports whether the answer is stable, merely rotated (still public) or shows rebinding (a forbidden address
 *    appeared).
 */
import { defaultLookup } from "../../core/safeFetch";
import type { DohClient } from "../../core/dohQuery";
import type { PinnedResolveResult } from "../../core/pinnedHttp";
import { formatIPv4, formatIPv6, parseIPv4, parseIPv6 } from "../../core/ssrf";
import type { ForbiddenReason, OwnHostGuard } from "./ownHost";

export type ResolveFailureCode = "invalid_host" | "own_host" | "dns_unresolved" | "split_horizon" | "blocked_address";

export interface BlockedAddress {
  ip: string;
  reason: ForbiddenReason;
}

export interface ResolvedHost {
  host: string;
  /** Public unicast addresses from the system resolver (canonical text, de-duplicated, resolver order). The first is the pin. */
  addresses: string[];
  /** Addresses DoH returned for the same name (all public as well). */
  dohAddresses: string[];
  cnameChain: string[];
  /** True when at least one system address also appears in the DoH answer. */
  corroborated: boolean;
  resolvedAt: number;
}

export type ResolveResult =
  | { ok: true; value: ResolvedHost }
  | { ok: false; code: ResolveFailureCode; host: string; blocked: BlockedAddress[] };

export interface ResolverDeps {
  guard: OwnHostGuard;
  doh: Pick<DohClient, "addresses">;
  /** System resolver: all addresses of a name. Defaults to `dns.lookup(host, { all: true, verbatim: true })`. */
  systemLookup?: (host: string) => Promise<string[]>;
  now?: () => number;
}

export interface ResolveOptions {
  signal?: AbortSignal;
}

const MAX_ADDRESSES = 16;

function canonicalAddress(raw: string): string | null {
  const t = typeof raw === "string" ? raw.trim() : "";
  const v4 = parseIPv4(t);
  if (v4 !== null) return formatIPv4(v4);
  const v6 = parseIPv6(t);
  return v6 ? formatIPv6(v6) : null;
}

function raceAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  promise.catch(() => undefined);
  if (!signal) return promise;
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(new DOMException("aborted", "AbortError"));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

export interface Resolver {
  resolvePublic(host: string, opts?: ResolveOptions): Promise<ResolveResult>;
  recheck(prev: ResolvedHost, opts?: ResolveOptions): Promise<RebindingReport>;
  /** Adapter for `core/pinnedHttp` (`PinnedDeps.resolve`). */
  forPinnedHttp(): (hostname: string, signal: AbortSignal) => Promise<PinnedResolveResult>;
}

export function createResolver(deps: ResolverDeps): Resolver {
  const systemLookup = deps.systemLookup ?? defaultLookup;
  const now = deps.now ?? Date.now;
  const { guard } = deps;

  async function resolvePublic(rawHost: string, opts: ResolveOptions = {}): Promise<ResolveResult> {
    const verdict = guard.checkHostname(rawHost);
    const hostForReport = typeof rawHost === "string" ? rawHost.slice(0, 253) : "";
    if (verdict.forbidden) {
      return { ok: false, code: verdict.reason === "own_host" ? "own_host" : "invalid_host", host: hostForReport, blocked: [] };
    }
    const host = verdict.host;
    const fail = (code: ResolveFailureCode, blocked: BlockedAddress[] = []): ResolveResult => ({ ok: false, code, host, blocked });

    const [system, doh] = await Promise.all([
      raceAbort(systemLookup(host), opts.signal).catch((e: unknown) => {
        if (opts.signal?.aborted) throw e;
        return [] as string[];
      }),
      raceAbort(deps.doh.addresses(host, opts.signal ? { signal: opts.signal } : {}), opts.signal),
    ]);

    // Anything that is not a strict literal is treated as forbidden, never skipped.
    const blocked: BlockedAddress[] = [];
    const block = (ip: string, reason: ForbiddenReason): void => {
      if (!blocked.some((b) => b.ip === ip && b.reason === reason)) blocked.push({ ip, reason });
    };
    const addresses: string[] = [];
    for (const raw of system) {
      const ip = canonicalAddress(raw);
      const check = guard.checkAddress(ip ?? raw);
      if (ip === null || check.forbidden) {
        block(String(raw).slice(0, 64), check.forbidden ? check.reason : "invalid");
        continue;
      }
      if (!addresses.includes(ip)) addresses.push(ip);
    }
    const dohAddresses: string[] = [];
    for (const raw of doh.values) {
      const ip = canonicalAddress(raw);
      const check = guard.checkAddress(ip ?? raw);
      if (ip === null || check.forbidden) {
        block(String(raw).slice(0, 64), check.forbidden ? check.reason : "invalid");
        continue;
      }
      if (!dohAddresses.includes(ip)) dohAddresses.push(ip);
    }

    if (blocked.length > 0) return fail("blocked_address", blocked);
    if (addresses.length === 0) return fail("dns_unresolved");
    if (doh.outcome === "nxdomain" || doh.outcome === "empty") return fail("split_horizon");
    if (doh.outcome !== "answer") return fail("dns_unresolved");
    // @fix RA-m13 | author: writer-A2  A name CNAMEd to one of the app's own hosts is the app itself.
    if (doh.cnameChain.some((c) => guard.isOwnHostname(c))) return fail("own_host");

    return {
      ok: true,
      value: {
        host,
        addresses: addresses.slice(0, MAX_ADDRESSES),
        dohAddresses: dohAddresses.slice(0, MAX_ADDRESSES),
        cnameChain: doh.cnameChain,
        corroborated: addresses.some((a) => dohAddresses.includes(a)),
        resolvedAt: now(),
      },
    };
  }

  async function recheck(prev: ResolvedHost, opts: ResolveOptions = {}): Promise<RebindingReport> {
    let again: ResolveResult;
    try {
      again = await resolvePublic(prev.host, opts);
    } catch {
      return { verdict: "failed", added: [], removed: [...prev.addresses], forbidden: [] };
    }
    if (!again.ok) {
      if (again.code === "blocked_address") {
        const forbidden = again.blocked.map((b) => b.ip);
        return { verdict: "rebinding", added: forbidden, removed: [], forbidden };
      }
      return { verdict: "failed", added: [], removed: [...prev.addresses], forbidden: [] };
    }
    return compareAddressSets(prev.addresses, again.value.addresses);
  }

  return {
    resolvePublic,
    recheck,
    forPinnedHttp: () => async (hostname, signal) => {
      const r = await resolvePublic(hostname, { signal });
      if (r.ok) {
        // @fix RA-m13 | author: writer-A2  Ownership proof is the root of trust: pin only addresses that the system resolver
        // AND DoH agree on. Disagreement (including geo-DNS differences) fails closed; the DNS TXT method still works.
        const agreed = r.value.addresses.filter((a) => r.value.dohAddresses.includes(a));
        return agreed.length > 0 ? { ok: true, addresses: agreed } : { ok: false, code: "dns_unresolved" };
      }
      return { ok: false, code: r.code === "blocked_address" || r.code === "own_host" ? "blocked_address" : "dns_unresolved" };
    },
  };
}

// ---------------------------------------------------------------------------
// Re-resolution comparison
// ---------------------------------------------------------------------------

/**
 * stable: nothing new (the new set is a non-empty subset, round-robin DNS may return fewer);
 * changed: new addresses, all public (legitimate rotation: re-validate scope, do not reuse the old pin);
 * rebinding: a forbidden address appeared;
 * failed: no usable answer.
 */
export interface RebindingReport {
  verdict: "stable" | "changed" | "rebinding" | "failed";
  added: string[];
  removed: string[];
  forbidden: string[];
}

/** Compares two ALREADY VALIDATED address sets (callers validate first; `Resolver.recheck` does both). */
export function compareAddressSets(before: readonly string[], after: readonly string[]): RebindingReport {
  const b = new Set(before.map((x) => canonicalAddress(x) ?? x));
  const a = [...new Set(after.map((x) => canonicalAddress(x) ?? x))];
  const added = a.filter((x) => !b.has(x));
  const removed = [...b].filter((x) => !a.includes(x));
  if (a.length === 0) return { verdict: "failed", added, removed, forbidden: [] };
  return { verdict: added.length === 0 ? "stable" : "changed", added, removed, forbidden: [] };
}

// ---------------------------------------------------------------------------
// Own-host learning
// ---------------------------------------------------------------------------

/** Resolves the app's own hostnames and adds their addresses to the guard (call once at boot, ignore failures). */
export async function learnOwnHostAddresses(guard: OwnHostGuard, lookup: (host: string) => Promise<string[]> = defaultLookup): Promise<number> {
  let learned = 0;
  for (const host of guard.ownHostnames()) {
    try {
      const ips = await lookup(host);
      guard.learnOwnAddresses(ips);
      learned += ips.length;
    } catch {
      // An own hostname that does not resolve contributes nothing; the interface list still applies.
    }
  }
  return learned;
}
