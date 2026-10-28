// @part W10 export/report/diff/security headers | author: writer-10 | integrated: I1
import { NextResponse, type NextRequest } from "next/server";
import {
  ANONYMOUS_KEY, CLIENT_ID_COOKIE, CLIENT_ID_HEADER, createApiRateLimiter, isApiPath, newClientId, parseFlag, rateLimitedResponseBody,
} from "@/server/security/clientRateLimit";
import { cookieSecret, signClientId, verifyClientCookie } from "@/server/security/clientCookie";
import { checkCrossSite } from "@/server/security/csrf";
import { isAllowedHost, misdirectedBody } from "@/server/security/hostGuard";
import { buildApiCsp, buildCsp, buildSecurityHeaders, generateNonce, type SecurityHeaderOptions } from "@/server/security/csp";

// Module-level state: one limiter per Edge runtime instance (see clientRateLimit.ts for the details).
const apiLimiter = createApiRateLimiter();

/**
 * @fix F1-2 | author: fixer-01
 * Request headers for the route handlers: any client-supplied internal identity header is dropped and replaced by the
 * identity this middleware verified (the signed-cookie id, or "anon"). Routes key the stream cap, the create budget and
 * the audit client id on it and never look at the raw cookie.
 */
function withVerifiedClient(request: NextRequest, verifiedId: string | undefined): Headers {
  const headers = new Headers(request.headers);
  headers.delete(CLIENT_ID_HEADER);
  headers.set(CLIENT_ID_HEADER, verifiedId ?? ANONYMOUS_KEY);
  return headers;
}

/**
 * @fix F1-5 | author: fixer-01
 * Whether the browser reached us over https: the request URL, a trusted proxy's x-forwarded-proto, or an https APP_URL
 * (a TLS-terminating proxy makes the app itself see plain http).
 */
function isHttps(request: NextRequest): boolean {
  if (request.nextUrl.protocol === "https:") return true;
  if (parseFlag(process.env.TRUSTED_PROXY)) {
    const proto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
    if (proto === "https") return true;
  }
  return (process.env.APP_URL ?? "").trim().toLowerCase().startsWith("https://");
}

function applySecurityHeaders(response: NextResponse, csp: string, options: SecurityHeaderOptions): NextResponse {
  for (const [name, value] of Object.entries(buildSecurityHeaders(options))) response.headers.set(name, value);
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export function middleware(request: NextRequest): NextResponse {
  const { pathname } = request.nextUrl;
  // Literal `process.env.X` reads so the Edge bundler can inline/resolve them.
  const headerOptions: SecurityHeaderOptions = { hstsIncludeSubdomains: parseFlag(process.env.HSTS_INCLUDE_SUBDOMAINS) };
  // @fix Q1-3 | author: fixer-01 Only a cookie with a valid signature counts as a client identity.
  const secret = cookieSecret(process.env.SESSION_SECRET);
  const cookie = verifyClientCookie(request.cookies.get(CLIENT_ID_COOKIE)?.value, secret);

  // DNS-rebinding defence: every request (pages and API) must carry a recognised Host.
  if (
    !isAllowedHost({
      host: request.headers.get("host") ?? request.nextUrl.host,
      allowedHosts: process.env.ALLOWED_HOSTS,
      appUrl: process.env.APP_URL,
      trustedProxy: parseFlag(process.env.TRUSTED_PROXY),
    })
  ) {
    const misdirected = NextResponse.json(misdirectedBody(), { status: 421 });
    misdirected.headers.set("Cache-Control", "no-store");
    return applySecurityHeaders(misdirected, buildApiCsp(), headerOptions);
  }

  if (isApiPath(pathname)) {
    // Cross-site / non-JSON state-changing requests are refused before they can consume rate-limit budget.
    const rejection = checkCrossSite({
      method: request.method,
      headers: request.headers,
      trustedProxy: parseFlag(process.env.TRUSTED_PROXY),
    });
    if (rejection) {
      const refused = NextResponse.json(rejection.body, { status: rejection.status });
      refused.headers.set("Cache-Control", "no-store");
      return applySecurityHeaders(refused, buildApiCsp(), headerOptions);
    }
    const decision = apiLimiter.check(
      { method: request.method, pathname, headers: request.headers, cookie },
      {
        RATE_LIMIT_PER_MIN: process.env.RATE_LIMIT_PER_MIN,
        TRUSTED_PROXY: process.env.TRUSTED_PROXY,
        TRUSTED_PROXY_HOPS: process.env.TRUSTED_PROXY_HOPS,
      },
    );
    if (decision.limited) {
      const limited = NextResponse.json(rateLimitedResponseBody(), { status: 429 });
      limited.headers.set("Retry-After", String(decision.retryAfterSec));
      limited.headers.set("Cache-Control", "no-store");
      return applySecurityHeaders(limited, buildApiCsp(), headerOptions);
    }
    return applySecurityHeaders(NextResponse.next({ request: { headers: withVerifiedClient(request, cookie) } }), buildApiCsp(), headerOptions);
  }

  const nonce = generateNonce();
  const csp = buildCsp({ nonce, dev: process.env.NODE_ENV !== "production" });
  // Next.js reads the nonce ONLY from the *request* Content-Security-Policy header and stamps it onto its own
  // scripts at render time. `x-nonce` is an app-level hook (the shell sets window.__webpack_nonce__ from it).
  const requestHeaders = withVerifiedClient(request, cookie);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = applySecurityHeaders(NextResponse.next({ request: { headers: requestHeaders } }), csp, headerOptions);
  const issueAllowed = !cookie && apiLimiter.allowCookieIssue({ RATE_LIMIT_PER_MIN: process.env.RATE_LIMIT_PER_MIN });
  if (issueAllowed) {
    // Signed first-party identifier used only to give each browser its own rate-limit bucket (no tracking). When the
    // process-wide issuance budget is spent the caller simply stays anonymous (shared bucket) until it is refilled.
    response.cookies.set(CLIENT_ID_COOKIE, signClientId(newClientId(), secret), {
      httpOnly: true,
      sameSite: "strict",
      secure: isHttps(request), // @fix F1-5 | author: fixer-01
      path: "/",
      // @fix U-1 | author: fixer-01 About one year: the cookie is also the key to the visitor's own investigation history, so
      // it must survive closing the browser. It is a strictly-necessary first-party identifier, not used for tracking.
      maxAge: 60 * 60 * 24 * 365,
    });
  }
  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
