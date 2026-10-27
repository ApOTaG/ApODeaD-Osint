// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { generateNonce } from "@/server/security/csp";
import { isValidNonce, nonceBootstrapScript } from "./nonce";

describe("nonce bootstrap", () => {
  it("accepts nonces produced by the middleware generator", () => {
    for (let i = 0; i < 20; i++) expect(isValidNonce(generateNonce())).toBe(true);
  });

  it("emits an assignment for a valid nonce", () => {
    expect(nonceBootstrapScript("YWJjZGVmZ2hpamtsbW5vcA==")).toBe('window.__webpack_nonce__="YWJjZGVmZ2hpamtsbW5vcA==";');
  });

  it("emits nothing when there is no nonce", () => {
    expect(nonceBootstrapScript(null)).toBeNull();
    expect(nonceBootstrapScript(undefined)).toBeNull();
    expect(nonceBootstrapScript("")).toBeNull();
  });

  it("refuses values that could break out of the script", () => {
    for (const bad of ['abcdefghijklmnop";alert(1)//', "abcdefghijklmnop</script>", "short", "abc def ghi jkl mno pqr", "a".repeat(129)]) {
      expect(nonceBootstrapScript(bad)).toBeNull();
    }
  });
});
