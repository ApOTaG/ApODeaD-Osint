// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { afterEach, describe, expect, it } from "vitest";
import { applyWebpackNonce } from "./nonce-client";

const holder = globalThis as unknown as { __webpack_nonce__?: string };

afterEach(() => {
  delete holder.__webpack_nonce__;
});

describe("applyWebpackNonce", () => {
  it("publishes a valid nonce to the webpack global", () => {
    holder.__webpack_nonce__ = undefined;
    applyWebpackNonce("YWJjZGVmZ2hpamtsbW5vcA==");
    expect(holder.__webpack_nonce__).toBe("YWJjZGVmZ2hpamtsbW5vcA==");
  });

  it("ignores missing or malformed nonces", () => {
    holder.__webpack_nonce__ = undefined;
    for (const bad of [null, undefined, "", "short", 'abcdefghijklmnop";x//']) applyWebpackNonce(bad);
    expect(holder.__webpack_nonce__).toBeUndefined();
  });
});
