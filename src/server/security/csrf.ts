// @part W10 export/report/diff/security headers | author: writer-10
/**
 * Cross-site request protection for state-changing /api calls (Edge-safe, pure).
 *
 * Policy for POST/PUT/PATCH/DELETE:
 *  1. `Sec-Fetch-Site` present (all current browsers, always on cross-site requests): only `same-origin` and `none`
 *     (user-initiated) pass. `same-site` is refused too, since sibling subdomains are not trusted.
 *  2. Else `Origin` present (older browsers send it on cross-site POST): its host must equal the request host
 *     (`Host`, or `X-Forwarded-Host` when TRUSTED_PROXY is on). `Origin: null` is refused.
 *  3. Both absent: allowed. Browsers always send one of the two on a cross-site POST, so the remaining callers
 *     are non-browser clients (curl, scripts, server-to-server), which cannot be driven by a victim's browser.
 *  4. A request that carries a body must be `Content-Type: application/json`, otherwise 415. This blocks the
 *     "simple request" form posts (`text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data`)
 *     which never trigger a CORS preflight. Body-less calls (expand/retry/cancel) are exempt.
 * GET/HEAD/OPTIONS (including the SSE stream) are never affected.
 */
import type { ApiError } from "@/server/core/types";

const STATE_CHANGING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export interface CsrfInput {
  method: string;
  headers: Pick<Headers, "get">;
  /** Honour X-Forwarded-Host (only when a trusted proxy sets it). */
  trustedProxy: boolean;
}

export interface CsrfRejection {
  status: 403 | 415;
  body: ApiError;
}

const reject = (status: 403 | 415, code: string, message: string): CsrfRejection => ({
  status,
  body: { error: { code, message } },
});

function allowedHosts(headers: Pick<Headers, "get">, trustedProxy: boolean): string[] {
  const hosts: string[] = [];
  const host = headers.get("host");
  if (host) hosts.push(host.trim().toLowerCase());
  if (trustedProxy) {
    // Rightmost entry: the one appended by our own proxy.
    const forwarded = headers.get("x-forwarded-host")?.split(",").pop()?.trim().toLowerCase();
    if (forwarded) hosts.push(forwarded);
  }
  return hosts;
}

function hasBody(headers: Pick<Headers, "get">): boolean {
  if (headers.get("transfer-encoding")) return true;
  const length = headers.get("content-length");
  return length !== null && length.trim() !== "" && length.trim() !== "0";
}

export function isJsonContentType(value: string | null): boolean {
  if (!value) return false;
  const media = (value.split(";")[0] ?? "").trim().toLowerCase();
  return media === "application/json";
}

/** Returns a rejection, or null when the request may proceed. */
export function checkCrossSite({ method, headers, trustedProxy }: CsrfInput): CsrfRejection | null {
  if (!STATE_CHANGING.has(method.toUpperCase())) return null;

  const fetchSite = headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite) {
    if (fetchSite !== "same-origin" && fetchSite !== "none") {
      return reject(403, "forbidden_origin", "Cross-site requests are not allowed.");
    }
  } else {
    const origin = headers.get("origin");
    if (origin !== null) {
      let originHost: string | null = null;
      try {
        originHost = new URL(origin).host.toLowerCase();
      } catch {
        // "null" and malformed origins are refused below.
      }
      if (!originHost || !allowedHosts(headers, trustedProxy).includes(originHost)) {
        return reject(403, "forbidden_origin", "Cross-site requests are not allowed.");
      }
    }
  }

  if (hasBody(headers) && !isJsonContentType(headers.get("content-type"))) {
    return reject(415, "unsupported_media_type", "Content-Type must be application/json.");
  }
  return null;
}
