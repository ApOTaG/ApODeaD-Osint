// @part Q1 fixes | author: fixer-01
import { sessionSecretProblem } from "@/server/security/clientCookie";

/**
 * @fix F1-5 | author: fixer-01
 * Runs once when the server starts. A SESSION_SECRET that is too short is ignored by the cookie signer, so say so loudly
 * instead of letting a misconfiguration look like success.
 */
export function register(): void {
  const problem = sessionSecretProblem(process.env.SESSION_SECRET);
  if (problem) console.warn(`[apodead] WARNING: ${problem}`);
}
