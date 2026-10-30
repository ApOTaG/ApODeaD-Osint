// @part A1 Active-mode foundation | author: writer-A1
import { AppError } from "../core/errors";

/** Why an active action was refused. Coarse on purpose: these codes may reach API clients and the audit trail. */
export const DENY_REASONS = [
  "disabled",
  "kill_switch",
  "invalid_request",
  "scan_cancelled",
  "scope_mismatch",
  "scope_expired",
  "unknown_tool",
  "target_not_in_scope",
  "tier_insufficient",
  "verification_missing",
  "verification_stale",
  "budget_invalid",
  "budget_exceeded",
  "rate_limited",
  "batch_too_large",
  "grant_expired",
  "not_a_grant",
  "audit_failed",
] as const;
export type DenyReason = (typeof DENY_REASONS)[number];

/** Thrown whenever the active surface refuses to act. Nothing has been sent to any target when this is thrown. */
export class ActiveDeniedError extends AppError {
  readonly reason: DenyReason;

  constructor(reason: DenyReason, options?: { cause?: unknown }) {
    super(reason === "disabled" ? "active_disabled" : "active_denied", `Active action refused: ${reason}.`, reason === "disabled" ? 404 : 403, options);
    this.name = "ActiveDeniedError";
    this.reason = reason;
  }
}
