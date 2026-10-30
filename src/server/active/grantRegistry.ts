// @part A1 Active-mode foundation | author: writer-A1
import type { GrantDeps, ProofRef } from "./grantTypes";

/**
 * INTERNAL. The module-private registry that makes a grant a grant: identity in this WeakMap is the only thing
 * `assertGrant` trusts. Only `grant.ts` (registers) and `assertGrant.ts` (looks up) may import this file; the
 * boundaries test enforces it. The registry deliberately does NOT live on `globalThis`: that would let any code in the
 * process register or forge a grant. A duplicated module instance (hot reload, a second route bundle,
 * `vi.resetModules()`) therefore has its own empty registry and refuses grants minted elsewhere with `not_a_grant`
 * (fail closed, covered by a test).
 */

export interface GrantState {
  readonly deps: GrantDeps;
  readonly scanId: string;
  readonly ownerId: string;
  readonly scopeDigest: string;
  readonly proofs: readonly ProofRef[];
  /** Wall-clock deadline (absolute). */
  readonly expiresAtMs: number;
  /** Monotonic start and allowed lifetime; either clock expiring ends the grant. */
  readonly startedMono: number;
  readonly lifetimeMs: number;
  /** @fix RA2-n6 | author: writer-A1 Per-target accounting by use: each target may consume at most its share of maxRequests. */
  readonly targetShare: number;
  readonly used: Map<string, number>;
  uses: number;
  requests: number;
  tokens: number;
  tokensAtMono: number;
}

const issued = new WeakMap<object, GrantState>();

export function registerGrant(grant: object, state: GrantState): void {
  issued.set(grant, state);
}

export function grantStateOf(grant: unknown): GrantState | undefined {
  return typeof grant === "object" && grant !== null ? issued.get(grant) : undefined;
}
