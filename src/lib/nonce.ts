// @part W07 Design system, landing, scope gate, shell | author: writer-07

/** The middleware nonce is base64 (see generateNonce in server/security/csp.ts); anything else is not trusted. */
const NONCE_RE = /^[A-Za-z0-9+/_-]{16,128}={0,2}$/;

export function isValidNonce(value: string | null | undefined): value is string {
  return typeof value === "string" && NONCE_RE.test(value);
}

/**
 * Source of the tiny inline script that hands the request nonce to webpack (`__webpack_nonce__`) so that runtime
 * injected <style>/<script> elements (Next chunks, react-remove-scroll-bar in Radix dialogs) satisfy the strict CSP.
 * Returns null without a usable nonce. The value is validated first, so it can never break out of the string literal.
 */
export function nonceBootstrapScript(nonce: string | null | undefined): string | null {
  return isValidNonce(nonce) ? `window.__webpack_nonce__=${JSON.stringify(nonce)};` : null;
}
