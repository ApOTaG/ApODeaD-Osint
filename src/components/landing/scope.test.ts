// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { ApiClientError } from "@/lib/api-client";
import { SCOPE_BASES } from "@/server/core/types";
import {
  describeCreateError,
  isScopeComplete,
  isStatementValid,
  isTargetRefusal,
  remainingSeconds,
  retryBlockedUntil,
  SCOPE_OPTIONS,
} from "./scope";

describe("scope options", () => {
  it("cover exactly the four contract bases, in order", () => {
    expect(SCOPE_OPTIONS.map((o) => o.value)).toEqual([...SCOPE_BASES]);
  });
});

describe("statement validation", () => {
  it("requires at least 10 trimmed characters", () => {
    expect(isStatementValid("")).toBe(false);
    expect(isStatementValid("         x         ")).toBe(false);
    expect(isStatementValid("123456789")).toBe(false);
    expect(isStatementValid("1234567890")).toBe(true);
  });
  // @fix Q1-7 | author: fixer-01
  it("ignores invisible characters and needs five letters or digits", () => {
    expect(isStatementValid("\u00a0\u200b".repeat(10))).toBe(false);
    expect(isStatementValid("..........")).toBe(false);
    expect(isStatementValid("ab\u200bcd\u200b")).toBe(false);
    expect(isStatementValid("Ticket\u00a0SEC-1")).toBe(true);
  });
  it("caps at 1000 characters", () => {
    expect(isStatementValid("a".repeat(1000))).toBe(true);
    expect(isStatementValid("a".repeat(1001))).toBe(false);
  });
});

describe("isScopeComplete", () => {
  const ok = "Ticket SEC-1423 approved";
  it("needs a basis, a valid statement and the confirmation", () => {
    expect(isScopeComplete("employer", ok, true)).toBe(true);
    expect(isScopeComplete(null, ok, true)).toBe(false);
    expect(isScopeComplete("employer", "short", true)).toBe(false);
    expect(isScopeComplete("employer", ok, false)).toBe(false);
  });
});

describe("describeCreateError", () => {
  it("explains refused seeds", () => {
    expect(describeCreateError(new ApiClientError("Individuals are out of scope.", 422, "person_name"))).toBe(
      "This target was refused: Individuals are out of scope.",
    );
  });
  it("includes the retry delay for rate limits", () => {
    expect(describeCreateError(new ApiClientError("x", 429, "rate_limited", 30))).toBe("Rate limit reached. Try again in 30 seconds.");
    expect(describeCreateError(new ApiClientError("x", 429, "rate_limited", 1))).toBe("Rate limit reached. Try again in 1 second.");
    expect(describeCreateError(new ApiClientError("x", 429, "rate_limited"))).toBe("Rate limit reached. Wait a moment and try again.");
  });
  it("passes transport errors through and wraps server faults", () => {
    expect(describeCreateError(new ApiClientError("Network error.", 0, "network_error"))).toBe("Network error.");
    expect(describeCreateError(new ApiClientError("boom", 500, "internal"))).toContain("Could not start");
  });
  it("handles unknown error values", () => {
    expect(describeCreateError("weird")).toBe("Could not start the investigation. Please try again.");
  });
});

describe("retry gating", () => {
  it("computes whole seconds remaining and clamps at zero", () => {
    expect(remainingSeconds(10_000, 7_500)).toBe(3);
    expect(remainingSeconds(10_000, 9_999)).toBe(1);
    expect(remainingSeconds(10_000, 10_000)).toBe(0);
    expect(remainingSeconds(10_000, 20_000)).toBe(0);
  });
  it("blocks resubmission only for 429 with Retry-After", () => {
    expect(retryBlockedUntil(new ApiClientError("x", 429, "rate_limited", 30), 1_000)).toBe(31_000);
    expect(retryBlockedUntil(new ApiClientError("x", 429, "rate_limited"), 1_000)).toBeNull();
    expect(retryBlockedUntil(new ApiClientError("x", 500, "internal", 30), 1_000)).toBeNull();
    expect(retryBlockedUntil(new Error("x"), 1_000)).toBeNull();
  });
  it("recognizes refused targets", () => {
    expect(isTargetRefusal(new ApiClientError("x", 422, "private_target"))).toBe(true);
    expect(isTargetRefusal(new ApiClientError("x", 429, "rate_limited"))).toBe(false);
  });
});
