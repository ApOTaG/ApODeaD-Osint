// @part A1 Active-mode foundation | author: writer-A1
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Worker } from "node:worker_threads";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createActiveAuditLog } from "../active/audit";
import { isBusyError, retryBusy } from "./busy";
import { openDatabase } from "./client";
import { missingActiveAuditGuards } from "./migrate";

// @fix RA2-N1 | author: writer-A1

const SQLITE_MODULE = resolve(import.meta.dirname, "../../../node_modules/better-sqlite3");

/** Another connection (a real thread) that keeps taking and releasing the database write lock. */
const WRITER = `
const { workerData, parentPort } = require("node:worker_threads");
const Database = require(workerData.sqlite);
const db = new Database(workerData.path);
db.pragma("busy_timeout = 15000");
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
parentPort.postMessage("ready");
let commits = 0;
for (let i = 0; i < workerData.rounds; i++) {
  db.exec("BEGIN IMMEDIATE");
  db.prepare("INSERT OR REPLACE INTO cache_entries (key, value, expires_at, created_at) VALUES (?, 'x', 1, 1)").run("w" + workerData.id + "-" + i);
  sleep(workerData.holdMs);
  db.exec("COMMIT");
  commits++;
  sleep(1);
}
db.close();
parentPort.postMessage({ done: commits });
`;

function startWriter(path: string, id: number, rounds: number, holdMs: number): { ready: Promise<void>; done: Promise<number> } {
  const worker = new Worker(WRITER, { eval: true, workerData: { sqlite: SQLITE_MODULE, path, id, rounds, holdMs } });
  let markReady!: () => void;
  const ready = new Promise<void>((r) => (markReady = r));
  const done = new Promise<number>((resolveDone, reject) => {
    worker.on("message", (m: unknown) => {
      if (m === "ready") markReady();
      else if (typeof m === "object" && m !== null && "done" in m) resolveDone((m as { done: number }).done);
    });
    worker.on("error", reject);
  });
  return { ready, done };
}

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "apo-conc-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("migrate() and audit writes under concurrent writers", () => {
  it("never crashes with 'database is locked' and loses no audit row while other connections write", async () => {
    const path = join(dir, "shared.db");
    const seed = openDatabase(path);
    seed.sqlite.exec("DROP TRIGGER active_audit_no_delete"); // the first start below must repair it while the others write
    seed.close();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const writers = [startWriter(path, 1, 60, 3), startWriter(path, 2, 60, 3)];
    await Promise.all(writers.map((w) => w.ready));

    let failures = 0;
    let rows = 0;
    let opened = 0;
    for (let round = 0; round < 3; round += 1) {
      const handle = openDatabase(path); // runs migrate() while the writers hold the lock in turns
      opened += 1;
      const log = createActiveAuditLog(handle);
      for (let i = 0; i < 20; i += 1) {
        try {
          log.record({ action: "consent", ownerId: "owner-" + round, scanId: "scan-conc", outcome: "ok", detail: { round, i } });
          rows += 1;
        } catch {
          failures += 1;
        }
      }
      handle.close();
    }
    const commits = await Promise.all(writers.map((w) => w.done));
    warn.mockRestore();

    expect(commits).toEqual([60, 60]); // the writers really ran concurrently and finished
    expect(opened).toBe(3);
    expect(failures).toBe(0);
    expect(rows).toBe(60);
    const check = openDatabase(path);
    expect(missingActiveAuditGuards(check.sqlite)).toEqual([]);
    const verified = createActiveAuditLog(check).verifyIntegrity();
    expect(verified).toMatchObject({ ok: true, keyed: false });
    // 60 normal rows plus exactly one guard_healed row from the repair (written inside the repair transaction)
    expect(verified.checked).toBe(61);
    check.close();
  }, 90_000);

  it("a healthy start performs no write at all (the database file is not committed to)", () => {
    const path = join(dir, "healthy.db");
    openDatabase(path).close();
    const observer = new Database(path);
    observer.pragma("journal_mode = WAL");
    const before = observer.pragma("data_version", { simple: true });
    for (let i = 0; i < 3; i += 1) openDatabase(path).close();
    expect(observer.pragma("data_version", { simple: true })).toBe(before);
    observer.close();
  });

  it("repairs only what deviates, in one transaction, and a second start is quiet again", () => {
    const path = join(dir, "repair.db");
    const first = openDatabase(path);
    first.sqlite.exec("DROP TRIGGER active_audit_no_update");
    first.close();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    openDatabase(path).close();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toContain("active_audit_no_update");
    warn.mockClear();
    openDatabase(path).close();
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  it("a holder of the write lock delays a repairing start but does not break it", async () => {
    const path = join(dir, "lock.db");
    const first = openDatabase(path);
    first.sqlite.exec("DROP TRIGGER active_audit_no_replace");
    first.close();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const writer = startWriter(path, 9, 25, 20); // ~0.5 s of lock holding
    await writer.ready;
    const handle = openDatabase(path); // BEGIN IMMEDIATE waits for the lock (busy_timeout) instead of failing
    expect(missingActiveAuditGuards(handle.sqlite)).toEqual([]);
    handle.close();
    expect(await writer.done).toBe(25);
    warn.mockRestore();
  }, 30_000);
});

describe("retryBusy", () => {
  const busy = (code: string): Error => Object.assign(new Error("database is locked"), { code });

  it("recognises busy errors by code or message only", () => {
    expect(isBusyError(busy("SQLITE_BUSY"))).toBe(true);
    expect(isBusyError(busy("SQLITE_BUSY_SNAPSHOT"))).toBe(true);
    expect(isBusyError(new Error("database is locked"))).toBe(true);
    expect(isBusyError(Object.assign(new Error("constraint"), { code: "SQLITE_CONSTRAINT" }))).toBe(false);
    expect(isBusyError(null)).toBe(false);
    expect(isBusyError("SQLITE_BUSY")).toBe(false);
  });

  it("retries busy errors with a bounded back-off and returns the first success", () => {
    let calls = 0;
    expect(
      retryBusy(() => {
        calls += 1;
        if (calls < 3) throw busy("SQLITE_BUSY_SNAPSHOT");
        return "ok";
      }),
    ).toBe("ok");
    expect(calls).toBe(3);
  });

  // @fix RA3-n2 | author: writer-A1
  it("never adds to a long wait: an error that already took longer than the budget is not retried, a fast one is", () => {
    const slow = (ms: number): void => {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
    };
    let calls = 0;
    expect(() =>
      retryBusy(
        () => {
          calls += 1;
          slow(80); // stands for busy_timeout having elapsed
          throw busy("SQLITE_BUSY");
        },
        5,
        50,
      ),
    ).toThrow(/locked/);
    expect(calls).toBe(1);
    calls = 0;
    const started = performance.now();
    expect(() =>
      retryBusy(() => {
        calls += 1;
        throw busy("SQLITE_BUSY_SNAPSHOT");
      }),
    ).toThrow(/locked/);
    expect(calls).toBe(5);
    expect(performance.now() - started).toBeLessThan(3000); // 5 + 10 + 20 + 40 ms of back-off, nowhere near 5 x busy_timeout
  });

  it("rethrows other errors at once and the last busy error after the attempts are used up", () => {
    let calls = 0;
    expect(() =>
      retryBusy(() => {
        calls += 1;
        throw new Error("boom");
      }),
    ).toThrow("boom");
    expect(calls).toBe(1);
    calls = 0;
    expect(() =>
      retryBusy(() => {
        calls += 1;
        throw busy("SQLITE_BUSY");
      }, 3),
    ).toThrow(/locked/);
    expect(calls).toBe(3);
  });
});
