// @part A1 Active-mode foundation | author: writer-A1
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseEnv, resetEnvForTests } from "../core/env";
import { activeConfigFromEnv, getActiveConfig, isActiveEnabled } from "./config";

const SAVED = { ...process.env };
afterEach(() => {
  for (const k of Object.keys(process.env)) if (!(k in SAVED)) delete process.env[k];
  Object.assign(process.env, SAVED);
  resetEnvForTests();
});

describe("active config", () => {
  it("is disabled by default with the documented kill file and caps", () => {
    const c = activeConfigFromEnv(parseEnv({}));
    expect(c).toEqual({
      enabled: false,
      killFile: resolve("./data/ACTIVE_DISABLED"),
      caps: { maxConcurrentScans: 2, maxHosts: 25, maxIps: 10, maxPortsPerIp: 1000 },
    });
  });

  it("never carries the verification secret", () => {
    const c = activeConfigFromEnv(parseEnv({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY", ACTIVE_SCANNER_IP: "198.51.100.1" }));
    expect(c.enabled).toBe(true);
    expect(c.scannerIp).toBe("198.51.100.1");
    expect(JSON.stringify(c)).not.toContain("aB3dE5gH7jK9");
  });

  it("reads the process environment through getEnv", () => {
    delete process.env["ACTIVE_MODE_ENABLED"];
    resetEnvForTests();
    expect(isActiveEnabled()).toBe(false);
    process.env["ACTIVE_MODE_ENABLED"] = "1";
    process.env["ACTIVE_VERIFY_SECRET"] = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";
    process.env["ACTIVE_KILL_FILE"] = "./stop-file";
    resetEnvForTests();
    expect(isActiveEnabled()).toBe(true);
    expect(getActiveConfig().killFile).toBe(resolve("./stop-file"));
  });
});
