// @part A1 Active-mode foundation | author: writer-A1
import { getActiveAuditLog } from "./audit";
import { getActiveConfig } from "./config";
import { ActiveDeniedError } from "./errors";
import { mintGrant } from "./grant";
import type { ActiveGrant, ActiveTarget, ActiveToolId, Budget, GrantDeps, GrantLedger, ScanLookup, ScopeSnapshot, Tier, VerificationLookup } from "./grantTypes";
import { getKillSwitch } from "./killswitch";
import { createMemoryLedger } from "./ledger";

/**
 * @fix RA-M4 | author: writer-A1
 * The single place where `GrantDeps` are built for production. Everything that can be taken from a process singleton
 * is taken here (configuration from the environment, the kill switch on ACTIVE_KILL_FILE, the audit log on the real
 * database, one shared ledger); the three lookups that need other work packages (ownership records, scan state, the
 * tool registry) are registered ONCE at start-up by the service layer through `configureGrantBackends`. Nothing else
 * may construct `GrantDeps`, and only the orchestration layer may import this module (boundaries.test.ts). Unit tests
 * that need other behaviour call `mintGrant` with stubs directly.
 *
 * @fix RA2-n10 | author: writer-A1 Trust boundary, stated plainly: the capability protects against executors, routes and
 * built-in checks, NOT against the orchestration layer. `configureGrantBackends` trusts the lookups the service layer
 * supplies, and `getGrantDeps()` returns an ordinary object that the orchestrator could copy or extend. That layer is the
 * trusted computing base; the importer rule in boundaries.test.ts keeps everything else out of it.
 */

export interface GrantBackends {
  verifications: VerificationLookup;
  scans: ScanLookup;
  toolTier: (tool: ActiveToolId) => Tier | undefined;
}

// Module-level on purpose (not globalThis): a global slot would let any code in the process install its own backends.
let backendsSlot: GrantBackends | undefined;
let depsSlot: GrantDeps | undefined;
let ledgerSlot: GrantLedger | undefined;

/** Registers the backends once. A second call is a programming error and throws, so they cannot be swapped at run time. */
export function configureGrantBackends(backends: GrantBackends): void {
  if (backendsSlot) throw new Error("grant backends are already configured");
  backendsSlot = backends;
}

/** The shared ledger; the orchestrator calls `release(scanId)` when a scan ends. */
export function getGrantLedger(): GrantLedger {
  return (ledgerSlot ??= createMemoryLedger());
}

/** Dependencies for `mintGrant`, built on first use from the real singletons. Throws `disabled` while backends are missing. */
export function getGrantDeps(): GrantDeps {
  if (depsSlot) return depsSlot;
  if (!backendsSlot) throw new ActiveDeniedError("disabled");
  depsSlot = {
    config: getActiveConfig,
    killSwitch: getKillSwitch(),
    audit: getActiveAuditLog(),
    ledger: getGrantLedger(),
    ...backendsSlot,
  };
  return depsSlot;
}

/** Mints a grant with the production dependencies. */
export function requestGrant(scope: ScopeSnapshot, tool: ActiveToolId, targets: readonly ActiveTarget[], budget: Budget): ActiveGrant {
  return mintGrant(scope, tool, targets, budget, getGrantDeps());
}

export function resetGrantRuntimeForTests(): void {
  backendsSlot = undefined;
  depsSlot = undefined;
  ledgerSlot = undefined;
}
