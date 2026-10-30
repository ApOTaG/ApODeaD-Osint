// @part Q1 fixes | author: fixer-01
import { afterEach, describe, expect, it, vi } from "vitest";
import { register } from "./instrumentation";

// @fix F1-5 | author: fixer-01
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("instrumentation register()", () => {
  it("warns loudly at startup when SESSION_SECRET is too short, and stays quiet otherwise", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubEnv("SESSION_SECRET", "too-short");
    await register();
    expect(warn).toHaveBeenCalledTimes(2); // too short + history would not survive a restart
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/SESSION_SECRET.*IGNORED/);
    expect(String(warn.mock.calls[0]?.[0])).not.toContain("too-short");
    warn.mockClear();
    vi.stubEnv("SESSION_SECRET", "a-long-enough-session-secret");
    await register();
    vi.stubEnv("SESSION_SECRET", "");
    vi.stubEnv("PUBLIC_HISTORY", "1");
    await register();
    expect(warn).not.toHaveBeenCalled();
    // @fix U-1 | author: fixer-01 private history without a secret: say that history will not survive restarts
    vi.stubEnv("PUBLIC_HISTORY", "0");
    await register();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/lose access to their earlier investigations/);
  });
});

// @fix RA-m22 | author: writer-A1
describe("instrumentation register(): active mode", () => {
  it("rejects (and logs the variable names) when active mode is requested with an invalid configuration", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.stubEnv("ACTIVE_MODE_ENABLED", "1");
    vi.stubEnv("ACTIVE_VERIFY_SECRET", "short-secret");
    await expect(register()).rejects.toThrow(/ACTIVE_VERIFY_SECRET/);
    expect(String(error.mock.calls[0]?.[0])).not.toContain("short-secret");
  });

  it("starts normally with active mode off, even if a stray ACTIVE_* value is present", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubEnv("ACTIVE_MODE_ENABLED", "0");
    vi.stubEnv("ACTIVE_VERIFY_SECRET", "x");
    await expect(register()).resolves.toBeUndefined();
  });
});
