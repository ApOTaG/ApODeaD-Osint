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
      // @part A1 Active-mode foundation | author: writer-A1 active mode is off by default
      active: { enabled: false, killFile: "./data/ACTIVE_DISABLED", maxConcurrentScans: 2, maxHosts: 25, maxIps: 10, maxPortsPerIp: 1000, auditAcceptKeys: [] },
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

// @part A1 Active-mode foundation | author: writer-A1
describe("parseEnv: active mode", () => {
  const SECRET = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";

  it("is off by default and a blank value does not turn it on", () => {
    expect(parseEnv({}).active.enabled).toBe(false);
    expect(parseEnv({ ACTIVE_MODE_ENABLED: "  " }).active.enabled).toBe(false);
    expect(parseEnv({ ACTIVE_MODE_ENABLED: "0" }).active.enabled).toBe(false);
  });

  it("is a strict boolean: a typo is a configuration error, never silently live", () => {
    expect(() => parseEnv({ ACTIVE_MODE_ENABLED: "enabled", ACTIVE_VERIFY_SECRET: SECRET })).toThrow(/ACTIVE_MODE_ENABLED/);
  });

  it("requires a verification secret of at least 32 characters when enabled", () => {
    expect(() => parseEnv({ ACTIVE_MODE_ENABLED: "1" })).toThrow(/ACTIVE_VERIFY_SECRET/);
    expect(() => parseEnv({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: "short-secret-value" })).toThrow(/ACTIVE_VERIFY_SECRET/);
    const e = parseEnv({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: SECRET });
    expect(e.active).toMatchObject({ enabled: true, verifySecret: SECRET });
  });

  it("ignores the secret entirely while active mode is off, so a stray value cannot take passive mode down", () => {
    expect(parseEnv({ ACTIVE_VERIFY_SECRET: SECRET }).active.verifySecret).toBeUndefined();
    expect(() => parseEnv({ ACTIVE_VERIFY_SECRET: "tiny-secret" })).not.toThrow();
    expect(() => parseEnv({ ACTIVE_MODE_ENABLED: "0", ACTIVE_VERIFY_SECRET: "x" })).not.toThrow();
  });

  // @fix RA-m9 | author: writer-A1
  it.each([
    ["32 identical characters", "x".repeat(32)],
    ["a short cycle", "ab".repeat(16)],
    ["11 distinct characters", "abcdefghijk".repeat(4)],
    ["internal whitespace", "aB3dE5gH7jK9mN1p Q3sT5vX7zC9fL2wY"],
    ["31 characters", "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY".slice(0, 31)],
  ])("rejects a weak secret when enabled (%s) without echoing it", (_name, secret) => {
    let message = "";
    try {
      parseEnv({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: secret });
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toContain("ACTIVE_VERIFY_SECRET");
    expect(message).not.toContain(secret);
  });

  it("trims the secret before judging it", () => {
    expect(parseEnv({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: "  " + SECRET + "\n" }).active.verifySecret).toBe(SECRET);
    expect(() => parseEnv({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: "x".repeat(31) + " " })).toThrow(/ACTIVE_VERIFY_SECRET/);
  });

  it("reads kill file, scanner identity and caps", () => {
    const e = parseEnv({
      ACTIVE_KILL_FILE: " /data/STOP ",
      ACTIVE_SCANNER_IP: "203.0.113.7",
      ACTIVE_SCANNER_INFO_URL: "https://scanner.example.org/about",
      ACTIVE_MAX_CONCURRENT_SCANS: "4",
      ACTIVE_MAX_HOSTS: "40",
      ACTIVE_MAX_IPS: "5",
      ACTIVE_MAX_PORTS_PER_IP: "100",
    });
    expect(e.active).toEqual({
      enabled: false,
      killFile: "/data/STOP",
      scannerIp: "203.0.113.7",
      scannerInfoUrl: "https://scanner.example.org/about",
      maxConcurrentScans: 4,
      maxHosts: 40,
      maxIps: 5,
      maxPortsPerIp: 100,
      auditAcceptKeys: [],
    });
    expect(parseEnv({ ACTIVE_SCANNER_IP: "2001:db8::7" }).active.scannerIp).toBe("2001:db8::7");
  });

  // @fix RA3-N3 | author: writer-A1
  it("parses ACTIVE_AUDIT_ACCEPT_KEYS as key ids and none, empty by default, ids only", () => {
    expect(parseEnv({}).active.auditAcceptKeys).toEqual([]);
    expect(parseEnv({ ACTIVE_AUDIT_ACCEPT_KEYS: " " }).active.auditAcceptKeys).toEqual([]);
    expect(parseEnv({ ACTIVE_AUDIT_ACCEPT_KEYS: "AB12cd34, none ,0f0f0f0f" }).active.auditAcceptKeys).toEqual(["ab12cd34", "none", "0f0f0f0f"]);
    for (const bad of ["abc", "zzzzzzzz", "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY", "ab12cd34;none", "all"]) {
      expect(() => parseEnv({ ACTIVE_AUDIT_ACCEPT_KEYS: bad }), bad).toThrow(/ACTIVE_AUDIT_ACCEPT_KEYS/);
    }
  });

  it.each([
    [{ ACTIVE_MAX_CONCURRENT_SCANS: "0" }, "ACTIVE_MAX_CONCURRENT_SCANS"],
    [{ ACTIVE_MAX_CONCURRENT_SCANS: "17" }, "ACTIVE_MAX_CONCURRENT_SCANS"],
    [{ ACTIVE_MAX_HOSTS: "501" }, "ACTIVE_MAX_HOSTS"],
    [{ ACTIVE_MAX_IPS: "1.5" }, "ACTIVE_MAX_IPS"],
    [{ ACTIVE_MAX_PORTS_PER_IP: "65535" }, "ACTIVE_MAX_PORTS_PER_IP"],
    [{ ACTIVE_MAX_HOSTS: "0x10" }, "ACTIVE_MAX_HOSTS"],
    [{ ACTIVE_MAX_HOSTS: "1e2" }, "ACTIVE_MAX_HOSTS"],
    [{ ACTIVE_MAX_HOSTS: "-5" }, "ACTIVE_MAX_HOSTS"],
    [{ ACTIVE_MAX_HOSTS: "10 hosts" }, "ACTIVE_MAX_HOSTS"],
    [{ ACTIVE_KILL_FILE: "." }, "ACTIVE_KILL_FILE"],
    [{ ACTIVE_KILL_FILE: ".." }, "ACTIVE_KILL_FILE"],
    [{ ACTIVE_KILL_FILE: "./data/.." }, "ACTIVE_KILL_FILE"],
    [{ ACTIVE_KILL_FILE: "/" }, "ACTIVE_KILL_FILE"],
    [{ ACTIVE_KILL_FILE: "data/" }, "ACTIVE_KILL_FILE"],
    [{ ACTIVE_KILL_FILE: "C:\\" }, "ACTIVE_KILL_FILE"],
    [{ ACTIVE_SCANNER_IP: "scanner.example.org" }, "ACTIVE_SCANNER_IP"],
    [{ ACTIVE_SCANNER_IP: "0x7f.1" }, "ACTIVE_SCANNER_IP"],
    [{ ACTIVE_SCANNER_INFO_URL: "http://scanner.example.org" }, "ACTIVE_SCANNER_INFO_URL"],
    [{ ACTIVE_SCANNER_INFO_URL: "https://user:pw@scanner.example.org" }, "ACTIVE_SCANNER_INFO_URL"],
  ])("rejects invalid %j", (source, name) => {
    expect(() => parseEnv(source)).toThrow(name);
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
