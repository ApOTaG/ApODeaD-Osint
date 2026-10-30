// @part A1 Active-mode foundation | author: writer-A1
import { parseEnv } from "../core/env";

const OFF = new Set(["", "0", "false", "no", "off"]);

/**
 * @fix RA-m22 | author: writer-A1
 * Eager configuration check, called from `instrumentation.ts` when the server starts. `getEnv()` is lazy (the first
 * route that reads configuration reports a problem), which is acceptable for passive mode but not for a switch that
 * allows scans of third parties. So whenever ACTIVE_MODE_ENABLED is set to anything but a clear "off" value, the whole
 * environment is parsed now and an invalid configuration (missing or weak ACTIVE_VERIFY_SECRET, a typo in the flag,
 * a bad cap) throws, which stops the server from starting. With active mode off nothing changes: configuration stays
 * lazily validated, and a stray ACTIVE_* value cannot stop passive mode.
 */
export function activeStartupCheck(source: Readonly<Record<string, string | undefined>>): void {
  const raw = (source["ACTIVE_MODE_ENABLED"] ?? "").trim().toLowerCase();
  if (OFF.has(raw)) return;
  parseEnv(source);
}

/**
 * @fix RA2-n2, RA3-N3, RA3-n6 | author: writer-A1
 * Integrity gate, run after `activeStartupCheck` when active mode is requested: opens the database (which re-asserts the
 * append-only guards and removes unexpected triggers) and verifies the whole audit chain. A failing chain, a forged row id, a
 * row under a key id the operator has not accepted (ACTIVE_AUDIT_ACCEPT_KEYS), unkeyed rows under a keyed verifier, or a
 * newest row that is not under the current key stops the server from starting. NOTE: it stops the WHOLE server, passive
 * mode included, but only when active mode is requested; with it off the database is not touched here.
 *
 * Key rotation: when ACTIVE_VERIFY_SECRET changes, the previous key id (printed at every start as "audit chain key id")
 * must be listed in ACTIVE_AUDIT_ACCEPT_KEYS. The first start with the new key finds the newest row under an accepted older
 * key and no row under the current key yet, and appends a `key_rotated` row under the new key. If current-key rows already
 * exist and the newest row is not one of them, that is tampering and the start fails.
 */
export async function activeStartupIntegrity(source: Readonly<Record<string, string | undefined>>): Promise<void> {
  const raw = (source["ACTIVE_MODE_ENABLED"] ?? "").trim().toLowerCase();
  if (OFF.has(raw)) return;
  const env = parseEnv(source);
  const { openDatabase } = await import("../db/client");
  const { createActiveAuditLog } = await import("./audit");
  const handle = openDatabase(env.databasePath);
  try {
    const log = createActiveAuditLog(handle, { ...(env.active.verifySecret ? { chainSecret: env.active.verifySecret } : {}), acceptKeys: env.active.auditAcceptKeys });
    if (log.chainKeyId) {
      console.info(`[apodead] audit chain key id: ${log.chainKeyId} (list the id of a retired key in ACTIVE_AUDIT_ACCEPT_KEYS after a secret rotation)`);
    }
    log.flushHealNotices(); // a repair whose row could not be written at repair time leaves it now
    let result = log.verifyIntegrity({ allowForeignTail: true });
    if (result.ok && log.chainKeyId && result.checked > 0 && result.tailKeyId !== log.chainKeyId) {
      if (result.currentKeyRows > 0) throw new Error("active_audit integrity check failed (stale_tail: the newest row is not under the current key); refusing to enable active mode");
      log.recordKeyRotation([result.tailKeyId ?? "none"]);
      result = log.verifyIntegrity();
    }
    if (!result.ok) {
      const where = result.brokenAtId === undefined ? "" : ` at row ${result.brokenAtId}`;
      const hint = result.reason === "unaccepted_key" ? `; if key id ${result.offendingKeyId} is a retired key of yours, list it in ACTIVE_AUDIT_ACCEPT_KEYS` : "";
      throw new Error(`active_audit integrity check failed (${result.reason ?? "unknown"}${where})${hint}; refusing to enable active mode`);
    }
  } finally {
    handle.close();
  }
}
