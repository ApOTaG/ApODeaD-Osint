// @part W10 export/report/diff/security headers | author: writer-10
// Edge-runtime safe: only Web Crypto + btoa, no node:* imports.

/** 128-bit random nonce, base64 encoded. */
export function generateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export interface CspOptions {
  nonce: string;
  /**
   * Development only (NODE_ENV !== "production"). React's dev build reconstructs call stacks with eval()
   * and Next's HMR talks over a websocket, so dev adds `'unsafe-eval'` to script-src and ws:/wss: to
   * connect-src. These are NEVER emitted in production.
   */
  dev?: boolean;
}

/**
 * Document CSP.
 *
 * - Scripts: nonce + 'strict-dynamic' (Next.js stamps its own scripts with the nonce it reads from this header).
 * - Next.js 15 reads the nonce ONLY from the request `Content-Security-Policy` header and stamps it on its scripts
 *   at render time, so the middleware forwards this exact string on the request and pages must render per request
 *   (root layout `dynamic = "force-dynamic"`); a statically prerendered page would carry no nonces and
 *   `'strict-dynamic'` would block all of its scripts.
 * - Styles: <style>/<link> elements need the nonce. Inline `style="..."` ATTRIBUTES cannot carry a nonce, and
 *   React server-rendered style props, framer-motion and Radix positioning all emit them, so `style-src-attr`
 *   is the one documented relaxation ('unsafe-inline'). Style attributes cannot execute script; the residual
 *   risk is limited to CSS-based UI redress/exfiltration, which `connect-src`/`img-src`/`font-src` 'self'
 *   additionally constrain. `style-src-elem` stays strict: libraries that inject a <style> element at runtime
 *   (react-remove-scroll-bar, used by Radix dialogs) read `window.__webpack_nonce__`, which the app shell sets
 *   from the `x-nonce` request header that the middleware forwards for exactly that purpose.
 */
export function buildCsp({ nonce, dev = false }: CspOptions): string {
  const scriptSrc = ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'", ...(dev ? ["'unsafe-eval'"] : [])];
  const connectSrc = ["'self'", ...(dev ? ["ws:", "wss:"] : [])];
  const directives: [string, string[]][] = [
    ["default-src", ["'self'"]],
    ["script-src", scriptSrc],
    ["style-src", ["'self'", `'nonce-${nonce}'`]],
    ["style-src-elem", ["'self'", `'nonce-${nonce}'`]],
    ["style-src-attr", ["'unsafe-inline'"]],
    ["worker-src", ["'self'", "blob:"]],
    ["connect-src", connectSrc],
    ["img-src", ["'self'", "data:", "blob:"]],
    ["font-src", ["'self'"]],
    ["object-src", ["'none'"]],
    ["base-uri", ["'none'"]],
    ["frame-ancestors", ["'none'"]],
    ["form-action", ["'self'"]],
  ];
  return directives.map(([name, values]) => `${name} ${values.join(" ")}`).join("; ");
}

/** CSP for /api/* responses (JSON, downloads, SSE): nothing may load or embed. */
export function buildApiCsp(): string {
  return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
}

export interface SecurityHeaderOptions {
  /**
   * HSTS `includeSubDomains` is opt-in (HSTS_INCLUDE_SUBDOMAINS=1): over https it pins EVERY subdomain of the
   * host's registrable domain to https for two years, which is wrong for a tool hosted on a shared domain.
   */
  hstsIncludeSubdomains?: boolean;
}

/**
 * Headers applied to every response (pages and API).
 *
 * `upgrade-insecure-requests` is deliberately not part of the CSP: this app is commonly self-hosted over plain
 * http on a LAN (docker compose), where the directive would rewrite same-origin subresources to https and break
 * the page. Deployments behind TLS get the same effect from HSTS.
 */
export function buildSecurityHeaders({ hstsIncludeSubdomains = false }: SecurityHeaderOptions = {}): Record<string, string> {
  return {
    "Strict-Transport-Security": `max-age=63072000${hstsIncludeSubdomains ? "; includeSubDomains" : ""}`,
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    // @fix Q1-10 | author: fixer-01 A private tool: never indexed or followed, even if an instance is published.
    "X-Robots-Tag": "noindex, nofollow",
  };
}
