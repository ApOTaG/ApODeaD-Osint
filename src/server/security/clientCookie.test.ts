// @part Q1 fixes | author: fixer-01
import { createHash, createHmac, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { newClientId } from "./clientRateLimit";
import { cookieSecret, hmacSha256, resetCookieSecretForTests, sessionSecretProblem, sha256, signClientId, verifyClientCookie } from "./clientCookie";

// @fix Q1-3 | author: fixer-01
afterEach(() => resetCookieSecretForTests());

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

describe("sha256 / hmacSha256", () => {
  it("match node:crypto across padding boundaries", () => {
    for (const length of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1000]) {
      const data = randomBytes(length);
      expect(hex(sha256(data)), `sha256 length ${length}`).toBe(createHash("sha256").update(data).digest("hex"));
    }
    expect(hex(sha256(new TextEncoder().encode("abc")))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("match node:crypto HMAC for short, block-sized and over-long keys, and the RFC 4231 case 1 vector", () => {
    for (const keyLength of [1, 16, 32, 64, 65, 131]) {
      const key = randomBytes(keyLength);
      const msg = randomBytes(77);
      expect(hex(hmacSha256(key, msg)), `key length ${keyLength}`).toBe(createHmac("sha256", key).update(msg).digest("hex"));
    }
    const key = new Uint8Array(20).fill(0x0b);
    expect(hex(hmacSha256(key, new TextEncoder().encode("Hi There")))).toBe(
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    );
  });
});

describe("signed client cookie", () => {
  const secret = cookieSecret("an-operator-chosen-session-secret");

  it("round-trips an id and is 45 characters of cookie-safe text", () => {
    const id = newClientId();
    const cookie = signClientId(id, secret);
    expect(cookie).toMatch(/^[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}$/);
    expect(verifyClientCookie(cookie, secret)).toBe(id);
  });

  it("rejects missing, malformed, tampered, signed-with-another-key and bare-id cookies", () => {
    const id = newClientId();
    const cookie = signClientId(id, secret);
    const other = cookieSecret("a-completely-different-secret-value");
    const flipped = `${cookie.slice(0, -1)}${cookie.endsWith("A") ? "B" : "A"}`;
    const bad = [
      undefined,
      "",
      id,
      `${id}.`,
      `${id}.${"A".repeat(22)}`,
      flipped,
      signClientId(id, other),
      `${newClientId()}.${cookie.slice(23)}`,
      `${cookie}x`,
      "x".repeat(45),
    ];
    for (const value of bad) expect(verifyClientCookie(value, secret), String(value)).toBeUndefined();
  });

  it("uses a stable random per-process secret when SESSION_SECRET is unset or too short", () => {
    const a = cookieSecret(undefined);
    expect(cookieSecret("short")).toBe(a);
    expect(a).toHaveLength(32);
    const cookie = signClientId(newClientId(), a);
    expect(verifyClientCookie(cookie, cookieSecret(undefined))).toBeDefined();
    resetCookieSecretForTests();
    expect(verifyClientCookie(cookie, cookieSecret(undefined))).toBeUndefined(); // stale after a "restart"
  });
});

// @fix F1-5 | author: fixer-01
describe("sessionSecretProblem", () => {
  it("is silent for unset, blank and long-enough secrets, and explains a too-short one", () => {
    expect(sessionSecretProblem(undefined)).toBeNull();
    expect(sessionSecretProblem("   ")).toBeNull();
    expect(sessionSecretProblem("0123456789abcdef")).toBeNull();
    expect(sessionSecretProblem("short-secret")).toMatch(/SESSION_SECRET.*shorter than 16.*IGNORED/);
  });
});
