// @part A1 Active-mode foundation | author: writer-A1
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { resetEnvForTests } from "../core/env";
import { openDatabase } from "../db/client";
import { createActiveAuditLog } from "./audit";
import { EnvConfigError } from "../core/env";
import { activeStartupCheck, activeStartupIntegrity } from "./startup";

// @fix RA3-n7 | author: writer-A1 These tests open file databases (WAL, fsync); on a loaded Windows machine one open can take seconds.
vi.setConfig({ testTimeout: 60_000 });

const GOOD_SECRET = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";

// @fix RA-m22 | author: writer-A1
describe("activeStartupCheck", () => {
  it("does nothing while active mode is off or unset, whatever else is wrong", () => {
    expect(() => activeStartupCheck({})).not.toThrow();
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: "0", ACTIVE_VERIFY_SECRET: "x", RATE_LIMIT_PER_MIN: "nope" })).not.toThrow();
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: " OFF " })).not.toThrow();
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: "" })).not.toThrow();
  });

  it("passes with a valid active configuration", () => {
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: GOOD_SECRET })).not.toThrow();
  });

  it("refuses to start when active mode is requested without a good secret", () => {
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: "1" })).toThrow(EnvConfigError);
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: "true", ACTIVE_VERIFY_SECRET: "x".repeat(40) })).toThrow(/ACTIVE_VERIFY_SECRET/);
  });

  it("treats a typo in the switch as a request, so it cannot silently mean off or on", () => {
    expect(() => activeStartupCheck({ ACTIVE_MODE_ENABLED: "enabled", ACTIVE_VERIFY_SECRET: GOOD_SECRET })).toThrow(/ACTIVE_MODE_ENABLED/);
  });

  it("does not echo the secret", () => {
    let message = "";
    try {
      activeStartupCheck({ ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: "short-secret" });
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toContain("ACTIVE_VERIFY_SECRET");
    expect(message).not.toContain("short-secret");
  });
});

// @fix RA2-n2 | author: writer-A1
describe("activeStartupIntegrity", () => {
  // The repair hook inside migrate() reads the process environment (like production), so the tests set it for real.
  const withDb = async (fn: (path: string, env: Record<string, string>) => Promise<void>): Promise<void> => {
    const dir = mkdtempSync(join(tmpdir(), "apo-startup-"));
    const env = { ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: GOOD_SECRET, DATABASE_PATH: join(dir, "a.db") };
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    resetEnvForTests();
    try {
      await fn(env.DATABASE_PATH, env);
    } finally {
      vi.unstubAllEnvs();
      resetEnvForTests();
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it("does not touch the database while active mode is off", async () => {
    await withDb(async (path) => {
      await activeStartupIntegrity({ ACTIVE_MODE_ENABLED: "0", DATABASE_PATH: path });
      await activeStartupIntegrity({ DATABASE_PATH: path });
      expect(existsSync(path)).toBe(false);
    });
  });

  it("passes on a fresh database and on one with a valid keyed chain", async () => {
    await withDb(async (path, env) => {
      await activeStartupIntegrity(env);
      const handle = openDatabase(path);
      const log = createActiveAuditLog(handle, { chainSecret: GOOD_SECRET });
      for (let i = 0; i < 3; i += 1) log.record({ action: "consent", ownerId: "o", outcome: "ok" });
      handle.close();
      await activeStartupIntegrity(env);
    });
  });

  it("refuses to start on a forged row id or a tampered chain", async () => {
    await withDb(async (path, env) => {
      const handle = openDatabase(path);
      const log = createActiveAuditLog(handle, { chainSecret: GOOD_SECRET });
      for (let i = 0; i < 3; i += 1) log.record({ action: "consent", ownerId: "o", outcome: "ok" });
      handle.sqlite.exec("DROP TRIGGER active_audit_no_update");
      handle.sqlite.exec("UPDATE active_audit SET owner_id = 'evil' WHERE id = 2");
      handle.close();
      await expect(activeStartupIntegrity(env)).rejects.toThrow(/content at row 2/);
    });
    await withDb(async (path, env) => {
      const handle = openDatabase(path);
      handle.sqlite.prepare("INSERT INTO active_audit (id, ts, action, owner_id, outcome) VALUES (-1, 't', 'consent', 'evil', 'ok')").run();
      handle.close();
      await expect(activeStartupIntegrity(env)).rejects.toThrow(/forged_id at row -1/);
    });
  });

  it("repairs a missing guard and records the repair before the handle is closed", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      await withDb(async (path, env) => {
        const handle = openDatabase(path);
        handle.sqlite.exec("DROP TRIGGER active_audit_no_delete");
        handle.close();
        await activeStartupIntegrity(env);
        const again = openDatabase(path);
        const rows = createActiveAuditLog(again).recent(5);
        expect(rows.map((r) => r.action)).toEqual(["guard_healed"]);
        expect(rows[0]?.detail).toContain("active_audit_no_delete");
        again.close();
      });
    } finally {
      warn.mockRestore();
    }
  });
});
