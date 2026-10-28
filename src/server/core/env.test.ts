// @part W01 Security core + HTTP resilience | author: writer-01
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EnvConfigError, getApiKey, getEnv, parseEnv, resetEnvForTests } from "./env";

const SAVED = { ...process.env };

afterEach(() => {
  for (const k of Object.keys(process.env)) if (!(k in SAVED)) delete process.env[k];
  Object.assign(process.env, SAVED);
  resetEnvForTests();
});

describe("parseEnv", () => {
  it("applies safe defaults for an empty environment", () => {
    expect(parseEnv({})).toEqual({
      demoMode: false,
      databasePath: "./data/apodead.db",
      rateLimitPerMin: 60,
      enableLocalBinaries: false,
      trustedProxy: false,
      publicHistory: false, // @fix U-1 | author: fixer-01 private history is the default
    });
  });

  // @fix U-1 | author: fixer-01
  it("PUBLIC_HISTORY is a strict boolean flag, off by default", () => {
    expect(parseEnv({ PUBLIC_HISTORY: "1" }).publicHistory).toBe(true);
    expect(parseEnv({ PUBLIC_HISTORY: "off" }).publicHistory).toBe(false);
    expect(() => parseEnv({ PUBLIC_HISTORY: "maybe" })).toThrow(/PUBLIC_HISTORY/);
  });

  it("treats blank values as unset", () => {
    expect(parseEnv({ DEMO_MODE: "", DATABASE_PATH: "  ", REDIS_URL: "", RATE_LIMIT_PER_MIN: "", ENABLE_LOCAL_BINARIES: " ", TRUSTED_PROXY: "" })).toEqual(
      parseEnv({}),
    );
  });

  it("parses flags strictly and case-insensitively", () => {
    for (const on of ["1", "true", "TRUE", " True ", "yes", "On", "YES"]) {
      const e = parseEnv({ DEMO_MODE: on, TRUSTED_PROXY: on, ENABLE_LOCAL_BINARIES: on });
      expect([e.demoMode, e.trustedProxy, e.enableLocalBinaries], on).toEqual([true, true, true]);
    }
    for (const off of ["0", "false", "FALSE", " No ", "off", "OFF"]) {
      const e = parseEnv({ DEMO_MODE: off, TRUSTED_PROXY: off, ENABLE_LOCAL_BINARIES: off });
      expect([e.demoMode, e.trustedProxy, e.enableLocalBinaries], off).toEqual([false, false, false]);
    }
  });

  it.each(["2", "yess", "enabled", "y", "tru", "demo"])("rejects the typo %j instead of silently meaning OFF", (bad) => {
    for (const name of ["DEMO_MODE", "TRUSTED_PROXY", "ENABLE_LOCAL_BINARIES"]) {
      let thrown: unknown;
      try {
        parseEnv({ [name]: bad });
      } catch (e) {
        thrown = e;
      }
      expect(thrown, name).toBeInstanceOf(EnvConfigError);
      expect((thrown as Error).message).toContain(name);
      expect((thrown as Error).message).not.toContain(`"${bad}"`);
    }
  });

  it("reads database path, redis URL and rate limit", () => {
    const e = parseEnv({ DATABASE_PATH: " /var/lib/apo/x.db ", REDIS_URL: "redis://localhost:6379", RATE_LIMIT_PER_MIN: "120" });
    expect(e).toMatchObject({ databasePath: "/var/lib/apo/x.db", redisUrl: "redis://localhost:6379", rateLimitPerMin: 120 });
    expect(parseEnv({ REDIS_URL: "rediss://h:1" }).redisUrl).toBe("rediss://h:1");
    expect("redisUrl" in parseEnv({})).toBe(false);
  });

  it.each([
    [{ RATE_LIMIT_PER_MIN: "0" }, "RATE_LIMIT_PER_MIN"],
    [{ RATE_LIMIT_PER_MIN: "abc" }, "RATE_LIMIT_PER_MIN"],
    [{ RATE_LIMIT_PER_MIN: "1.5" }, "RATE_LIMIT_PER_MIN"],
    [{ RATE_LIMIT_PER_MIN: "-3" }, "RATE_LIMIT_PER_MIN"],
    [{ RATE_LIMIT_PER_MIN: "1000000" }, "RATE_LIMIT_PER_MIN"],
    [{ REDIS_URL: "http://localhost" }, "REDIS_URL"],
    [{ REDIS_URL: "localhost:6379" }, "REDIS_URL"],
  ])("rejects invalid %j without echoing values", (source, name) => {
    let thrown: unknown;
    try {
      parseEnv(source);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(EnvConfigError);
    const message = (thrown as Error).message;
    expect(message).toContain(name);
    for (const v of Object.values(source)) expect(message).not.toContain(v);
  });
});

describe("getEnv", () => {
  beforeEach(() => resetEnvForTests());

  it("parses process.env and memoizes until reset", () => {
    process.env["DEMO_MODE"] = "1";
    const first = getEnv();
    expect(first.demoMode).toBe(true);
    process.env["DEMO_MODE"] = "0";
    expect(getEnv()).toBe(first);
    resetEnvForTests();
    expect(getEnv().demoMode).toBe(false);
  });

  it("throws EnvConfigError on invalid configuration", () => {
    process.env["RATE_LIMIT_PER_MIN"] = "nope";
    expect(() => getEnv()).toThrow(EnvConfigError);
  });

  it("logs the failing variable name once (never the value) and keeps throwing", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      process.env["DEMO_MODE"] = "maybe-sekret";
      expect(() => getEnv()).toThrow(EnvConfigError);
      expect(() => getEnv()).toThrow(EnvConfigError);
      expect(() => getEnv()).toThrow(EnvConfigError);
      expect(spy).toHaveBeenCalledTimes(1);
      const logged = String(spy.mock.calls[0]?.[0]);
      expect(logged).toContain("DEMO_MODE");
      expect(logged).not.toContain("maybe-sekret");
      resetEnvForTests();
      expect(() => getEnv()).toThrow(EnvConfigError);
      expect(spy).toHaveBeenCalledTimes(2);
    } finally {
      spy.mockRestore();
    }
  });

  it("recovers once the configuration is fixed", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      process.env["TRUSTED_PROXY"] = "perhaps";
      expect(() => getEnv()).toThrow(EnvConfigError);
      process.env["TRUSTED_PROXY"] = "1";
      expect(getEnv().trustedProxy).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });
});

describe("getApiKey", () => {
  it("returns trimmed values and undefined for unset/blank", () => {
    process.env["OTX_API_KEY"] = "  abc123  ";
    process.env["URLSCAN_API_KEY"] = "   ";
    delete process.env["CERTSPOTTER_API_KEY"];
    expect(getApiKey("OTX_API_KEY")).toBe("abc123");
    expect(getApiKey("URLSCAN_API_KEY")).toBeUndefined();
    expect(getApiKey("CERTSPOTTER_API_KEY")).toBeUndefined();
  });

  it("reads at call time (not memoized)", () => {
    process.env["GITHUB_TOKEN"] = "one";
    expect(getApiKey("GITHUB_TOKEN")).toBe("one");
    process.env["GITHUB_TOKEN"] = "two";
    expect(getApiKey("GITHUB_TOKEN")).toBe("two");
  });

  it("refuses malformed variable names", () => {
    expect(getApiKey("")).toBeUndefined();
    expect(getApiKey("lower_case")).toBeUndefined();
    expect(getApiKey("A B")).toBeUndefined();
    expect(getApiKey("__proto__")).toBeUndefined();
    expect(getApiKey(undefined as unknown as string)).toBeUndefined();
  });
});
