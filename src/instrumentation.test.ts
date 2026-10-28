// @part Q1 fixes | author: fixer-01
import { afterEach, describe, expect, it, vi } from "vitest";
import { register } from "./instrumentation";

// @fix F1-5 | author: fixer-01
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("instrumentation register()", () => {
  it("warns loudly at startup when SESSION_SECRET is too short, and stays quiet otherwise", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubEnv("SESSION_SECRET", "too-short");
    register();
    expect(warn).toHaveBeenCalledTimes(2); // too short + history would not survive a restart
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/SESSION_SECRET.*IGNORED/);
    expect(String(warn.mock.calls[0]?.[0])).not.toContain("too-short");
    warn.mockClear();
    vi.stubEnv("SESSION_SECRET", "a-long-enough-session-secret");
    register();
    vi.stubEnv("SESSION_SECRET", "");
    vi.stubEnv("PUBLIC_HISTORY", "1");
    register();
    expect(warn).not.toHaveBeenCalled();
    // @fix U-1 | author: fixer-01 private history without a secret: say that history will not survive restarts
    vi.stubEnv("PUBLIC_HISTORY", "0");
    register();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/lose access to their earlier investigations/);
  });
});
