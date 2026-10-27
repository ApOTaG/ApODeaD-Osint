// @part Q1 fixes | author: fixer-01
import { CREATE_LIMIT_PER_MIN, SlidingWindowLimiter, type LimitResult } from "./clientRateLimit";

/**
 * @fix F1-3 | author: fixer-01
 * Budget of VALID investigation creations per client (5 per minute). The middleware only counts attempts against a looser
 * bucket, because it cannot tell whether a request will be accepted; this budget is checked before the service runs and
 * charged only after the service accepted the investigation, so refused seeds, bad scope statements, malformed bodies and
 * "too many active" answers never use it up. Per process, like the other limiters.
 */
export interface CreateBudget {
  /** Whether the client may start another investigation now (does not count). */
  check(clientId: string): LimitResult;
  /** Charge one accepted creation. */
  record(clientId: string): void;
}

export function createCreateBudget(limit: number = CREATE_LIMIT_PER_MIN, now: () => number = Date.now): CreateBudget {
  const table = new SlidingWindowLimiter(now, 10_000);
  return {
    check: (clientId) => table.peek(clientId, limit),
    record: (clientId) => {
      table.hit(clientId, limit, { reserved: true });
    },
  };
}

let shared: CreateBudget | undefined;

export function getCreateBudget(): CreateBudget {
  shared ??= createCreateBudget();
  return shared;
}

/** Tests only. */
export function resetCreateBudgetForTests(): void {
  shared = undefined;
}
