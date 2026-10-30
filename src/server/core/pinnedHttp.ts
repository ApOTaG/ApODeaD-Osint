// @part A2 Net primitives and findings types | author: writer-A2
/**
 * pinnedHttp - production facade (see `./pinnedHttp.core` for the specification and implementation).
 *
 * @fix RA-m11, RA-m12 | author: writer-A2
 * `createPinnedHttp` always uses the real transport: port 443, the system trust store, no caller-supplied transport. The
 * test hooks (alternative port / CA / transport) are not reachable from here; they live in `./pinnedHttp.testing`, which
 * only test files may import (enforced by `pinnedHttp.guard.test.ts`). The `rateLimit` hook is mandatory.
 */
import { buildPinnedHttp, createTransport, type PinnedDeps, type PinnedHttp } from "./pinnedHttp.core";

export {
  bodyMatches,
  DEFAULT_PINNED_USER_AGENT,
  ipIdentityKey,
  normalizeVerifyHostname,
  PINNED_LIMITS,
  PinnedTransportError,
  sameIpAddress,
  VERIFY_PATH,
} from "./pinnedHttp.core";
export type {
  PinnedCheckRequest,
  PinnedCode,
  PinnedDeps,
  PinnedFailureCode,
  PinnedHttp,
  PinnedRateKey,
  PinnedResolveResult,
  PinnedResult,
} from "./pinnedHttp.core";

export function createPinnedHttp(deps: PinnedDeps): PinnedHttp {
  return buildPinnedHttp(deps, createTransport());
}
