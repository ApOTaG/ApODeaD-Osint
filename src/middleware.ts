// @part W10 export/report/diff/security headers | author: writer-10
import { NextResponse, type NextRequest } from "next/server";
import {
  CLIENT_ID_COOKIE, createApiRateLimiter, isApiPath, isValidClientId, newClientId, parseFlag, rateLimitedResponseBody,
} from "@/server/security/clientRateLimit";
import { checkCrossSite } from "@/server/security/csrf";
import { isAllowedHost, misdirectedBody } from "@/server/security/hostGuard";
import { buildApiCsp, buildCsp, buildSecurityHeaders, generateNonce, type SecurityHeaderOptions } from "@/server/security/csp";

// Module-level state: one limiter per Edge runtime instance (see clientRateLimit.ts for the details).
const apiLimiter = createApiRateLimiter();

function applySecurityHeaders(response: NextResponse, csp: string, options: SecurityHeaderOptions): NextResponse {
  for (const [name, value] of Object.entries(buildSecurityHeaders(options))) response.headers.set(name, value);
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export function middleware(request: NextRequest): NextResponse {
  const { pathname } = request.nextUrl;
  // Literal `process.env.X` reads so the Edge bundler can inline/resolve them.
  const headerOptions: SecurityHeaderOptions = { hstsIncludeSubdomains: process.env.HSTS_INCLUDE_SUBDOMAINS === "1" };
  const cookie = request.cookies.get(CLIENT_ID_COOKIE)?.value;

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
    return applySecurityHeaders(NextResponse.next(), buildApiCsp(), headerOptions);
  }

  const nonce = generateNonce();
  const csp = buildCsp({ nonce, dev: process.env.NODE_ENV !== "production" });
  // Next.js reads the nonce ONLY from the *request* Content-Security-Policy header and stamps it onto its own
  // scripts at render time. `x-nonce` is an app-level hook (the shell sets window.__webpack_nonce__ from it).
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = applySecurityHeaders(NextResponse.next({ request: { headers: requestHeaders } }), csp, headerOptions);
  if (!isValidClientId(cookie)) {
    // Random first-party identifier used only to give each browser its own rate-limit bucket (no tracking).
    response.cookies.set(CLIENT_ID_COOKIE, newClientId(), {
      httpOnly: true,
      sameSite: "strict",
      secure: request.nextUrl.protocol === "https:",
      path: "/",
      // Session cookie (no Max-Age): a strictly-necessary rate-limit identifier that dies with the browser session.
    });
  }
  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
