// @part Q1 fixes | author: fixer-01
import { sessionSecretProblem } from "@/server/security/clientCookie";
import { parseFlag } from "@/server/security/clientRateLimit";

/**
 * @fix F1-5, U-1 | author: fixer-01
 * Runs once when the server starts. A SESSION_SECRET that is too short is ignored by the cookie signer, so say so loudly
 * instead of letting a misconfiguration look like success. Because each visitor's history is keyed by the signed session
 * cookie, an unset secret also means every restart starts everyone with an empty history: warn about that too.
 */
export async function register(): Promise<void> {
  const problem = sessionSecretProblem(process.env.SESSION_SECRET);
  if (problem) console.warn(`[apodead] WARNING: ${problem}`);
  const secret = process.env.SESSION_SECRET?.trim() ?? "";
  if (secret.length < 16 && !parseFlag(process.env.PUBLIC_HISTORY)) {
    console.warn(
      "[apodead] WARNING: SESSION_SECRET is not set (or too short) and PUBLIC_HISTORY is off: session cookies stop verifying " +
        "after every restart, so visitors lose access to their earlier investigations. Set SESSION_SECRET to a long random " +
        "value (or PUBLIC_HISTORY=1 for a single-user install).",
    );
  }
  // @fix RA-m22 | author: writer-A1 Active mode (scans of third parties) refuses to start with an invalid configuration.
  // Loaded only outside the edge runtime so the configuration parser does not grow the middleware bundle; the check runs last
  // so the synchronous session warnings above keep their timing.
  if (process.env.NEXT_RUNTIME !== "edge") {
    try {
      const { activeStartupCheck, activeStartupIntegrity } = await import("@/server/active/startup");
      activeStartupCheck(process.env);
      await activeStartupIntegrity(process.env);
    } catch (error) {
      console.error(`[apodead] ${(error as Error).message}`);
      throw error;
    }
  }
}
