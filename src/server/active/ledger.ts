// @part A1 Active-mode foundation | author: writer-A1
import { HARD_CAPS } from "./config";
import type { GrantLedger, LedgerReservation } from "./grantTypes";

export interface LedgerLimits {
  maxGrantsPerScan: number;
  maxRequestsPerScan: number;
  maxRequestsPerTarget: number;
  /** Scans tracked at once. A scan is never forgotten before `release`: when the table is full, new scans are refused. */
  maxScans: number;
}

export const DEFAULT_LEDGER_LIMITS: LedgerLimits = {
  maxGrantsPerScan: HARD_CAPS.maxGrantsPerScan,
  maxRequestsPerScan: HARD_CAPS.maxRequestsPerScan,
  maxRequestsPerTarget: HARD_CAPS.maxRequestsPerTarget,
  maxScans: 1_000,
};

interface ScanSpend {
  grants: number;
  requests: number;
  perTarget: Map<string, number>;
}

/**
 * @fix RA-M5 | author: writer-A1
 * In-memory ledger. A grant's `maxRequests` is reserved up front (worst case) and split evenly over its targets; the
 * reservation is never reduced by actual use, so the ceilings hold even if an executor under-reports. A restart empties
 * it, which is acceptable because a restart also ends every scan (crash recovery marks them failed). A persistent
 * implementation can replace it behind the same interface.
 */
export function createMemoryLedger(limits: LedgerLimits = DEFAULT_LEDGER_LIMITS): GrantLedger {
  const scans = new Map<string, ScanSpend>();

  // @fix RA2-n7 | author: writer-A1 Never evict a scan that was not released (that would silently reset its spend): refuse new scans instead.
  const spendOf = (scanId: string): ScanSpend | undefined => {
    let spend = scans.get(scanId);
    if (!spend) {
      if (scans.size >= limits.maxScans) return undefined;
      spend = { grants: 0, requests: 0, perTarget: new Map() };
      scans.set(scanId, spend);
    }
    return spend;
  };

  return {
    reserve({ scanId, targetKeys, maxRequests }): LedgerReservation | undefined {
      if (targetKeys.length === 0 || !Number.isSafeInteger(maxRequests) || maxRequests < 1) return undefined;
      const share = Math.ceil(maxRequests / targetKeys.length);
      const spend = spendOf(scanId);
      if (!spend) return undefined;
      const fits =
        spend.grants + 1 <= limits.maxGrantsPerScan &&
        spend.requests + maxRequests <= limits.maxRequestsPerScan &&
        targetKeys.every((key) => (spend.perTarget.get(key) ?? 0) + share <= limits.maxRequestsPerTarget);
      if (!fits) {
        if (spend.grants === 0) scans.delete(scanId); // a refused first reservation must not occupy a slot
        return undefined;
      }
      spend.grants += 1;
      spend.requests += maxRequests;
      for (const key of targetKeys) spend.perTarget.set(key, (spend.perTarget.get(key) ?? 0) + share);
      let refunded = false;
      return {
        refund() {
          if (refunded) return;
          refunded = true;
          spend.grants -= 1;
          spend.requests -= maxRequests;
          for (const key of targetKeys) spend.perTarget.set(key, (spend.perTarget.get(key) ?? 0) - share);
        },
      };
    },
    release(scanId) {
      scans.delete(scanId);
    },
  };
}
