// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { isValidNonce } from "./nonce";

// Webpack compiles reads and writes of this free variable to `__webpack_require__.nc`, which is exactly what
// `get-nonce` (used by react-style-singleton / react-remove-scroll inside Radix dialogs) and webpack's chunk loader read.
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- written via assignment below; webpack rewrites it
declare let __webpack_nonce__: string | undefined;

/**
 * Hands the per-request CSP nonce to the client bundle so runtime-injected <style>/<script> elements carry it.
 * Ignores anything that is not a well-formed nonce. Safe to call repeatedly.
 */
export function applyWebpackNonce(nonce: string | null | undefined): void {
  if (isValidNonce(nonce)) __webpack_nonce__ = nonce;
}
