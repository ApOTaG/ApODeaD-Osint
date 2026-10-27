// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { ApiClientError } from "@/lib/api-client";
import type { ScopeConfirmation } from "@/server/core/types";

export type ScopeBasis = ScopeConfirmation["basis"];

export const MIN_STATEMENT_LENGTH = 10;
export const MAX_STATEMENT_LENGTH = 1000;

export interface ScopeOption {
  value: ScopeBasis;
  title: string;
  description: string;
  /** Example of an acceptable authorization reference for this basis. */
  placeholder: string;
}

export const SCOPE_OPTIONS: readonly ScopeOption[] = [
  {
    value: "own_asset",
    title: "My own asset",
    description: "I own or operate this domain, network or organization.",
    placeholder: "e.g. Registrant of acme.com, account owner since 2019",
  },
  {
    value: "employer",
    title: "My employer",
    description: "I am assessing my employer's infrastructure as part of my role.",
    placeholder: "e.g. Ticket SEC-1423, approved by the CISO",
  },
  {
    value: "bug_bounty",
    title: "Bug bounty program",
    description: "The target is in scope of a published program.",
    placeholder: "e.g. https://hackerone.com/acme, asset listed as in scope",
  },
  {
    value: "signed_engagement",
    title: "Signed engagement",
    description: "I hold written authorization from the asset owner.",
    placeholder: "e.g. SoW 2026-044 with Acme Corp, signed 2026-03-02",
  },
];

export function isStatementValid(statement: string): boolean {
  // @fix Q1-7 | author: fixer-01 Same rule as the server: invisible characters do not count, 5 letters or digits are needed.
  const visible = statement.replace(/[\p{Cf}\p{Cc}]/gu, "").replace(/[\p{Z}\s]+/gu, " ").trim();
  const n = visible.length;
  return n >= MIN_STATEMENT_LENGTH && statement.length <= MAX_STATEMENT_LENGTH && (visible.match(/[\p{L}\p{N}]/gu)?.length ?? 0) >= 5;
}

export function isScopeComplete(basis: ScopeBasis | null, statement: string, confirmed: boolean): boolean {
  return basis !== null && confirmed && isStatementValid(statement);
}

/** Human-readable text for a failed createInvestigation call. Server messages are contract-safe to display. */
export function describeCreateError(error: unknown): string {
  if (error instanceof ApiClientError) {
    switch (error.status) {
      case 422:
        return `This target was refused: ${error.message}`;
      case 429:
        return error.retryAfterSec !== undefined
          ? `Rate limit reached. Try again in ${error.retryAfterSec} second${error.retryAfterSec === 1 ? "" : "s"}.`
          : "Rate limit reached. Wait a moment and try again.";
      case 400:
        return `The request was invalid: ${error.message}`;
      case 0:
        return error.message;
      default:
        return `Could not start the investigation (${error.message}). Please try again.`;
    }
  }
  return "Could not start the investigation. Please try again.";
}

/** Whole seconds left until `blockedUntilMs` (never negative). */
export function remainingSeconds(blockedUntilMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((blockedUntilMs - nowMs) / 1000));
}

/** Timestamp until which resubmitting is pointless: set only for 429 responses that carry a Retry-After. */
export function retryBlockedUntil(error: unknown, nowMs: number): number | null {
  if (error instanceof ApiClientError && error.status === 429 && error.retryAfterSec !== undefined) {
    return nowMs + error.retryAfterSec * 1000;
  }
  return null;
}

/** 422 means the target itself was refused, so the useful recovery is editing it, not retrying. */
export function isTargetRefusal(error: unknown): boolean {
  return error instanceof ApiClientError && error.status === 422;
}
