// @part A1 Active-mode foundation | author: writer-A1
import { mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createKillSwitch, probeKillFile } from "./killswitch";

afterEach(() => vi.useRealTimers());

describe("probeKillFile", () => {
  it("is true exactly while the file exists", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-kill-"));
    try {
      const path = join(dir, "ACTIVE_DISABLED");
      expect(probeKillFile(path)).toBe(false);
      writeFileSync(path, "");
      expect(probeKillFile(path)).toBe(true);
      unlinkSync(path);
      expect(probeKillFile(path)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("treats a missing parent directory as not tripped", () => {
    expect(probeKillFile(join(tmpdir(), "apo-kill-does-not-exist", "x", "ACTIVE_DISABLED"))).toBe(false);
  });

  it("fails closed when the path cannot be inspected for any other reason", () => {
    expect(probeKillFile("bad\0path")).toBe(true);
  });
});

describe("createKillSwitch", () => {
  it("caches the answer for the ttl and re-probes afterwards", () => {
    let present = false;
    let now = 0;
    const probe = vi.fn(() => present);
    const ks = createKillSwitch({ path: "/k", probe, now: () => now, ttlMs: 1_000 });
    expect(ks.isTripped()).toBe(false);
    present = true;
    now = 999;
    expect(ks.isTripped()).toBe(false);
    expect(probe).toHaveBeenCalledTimes(1);
    now = 1_000;
    expect(ks.isTripped()).toBe(true);
    expect(probe).toHaveBeenCalledTimes(2);
  });

  it("refresh() always probes, and a clock that moves backwards forces a re-probe", () => {
    let present = false;
    let now = 5_000;
    const ks = createKillSwitch({ path: "/k", probe: () => present, now: () => now, ttlMs: 60_000 });
    expect(ks.isTripped()).toBe(false);
    present = true;
    expect(ks.refresh()).toBe(true);
    present = false;
    now = 1_000;
    expect(ks.isTripped()).toBe(false);
  });

  it("polls in the background and reports transitions only", () => {
    vi.useFakeTimers();
    let present = false;
    const seen: boolean[] = [];
    const ks = createKillSwitch({ path: "/k", probe: () => present, ttlMs: 10 });
    const stop = ks.poll(100, (tripped) => seen.push(tripped));
    vi.advanceTimersByTime(300);
    expect(seen).toEqual([]);
    present = true;
    vi.advanceTimersByTime(300);
    expect(seen).toEqual([true]);
    present = false;
    vi.advanceTimersByTime(100);
    expect(seen).toEqual([true, false]);
    stop();
    present = true;
    vi.advanceTimersByTime(1_000);
    expect(seen).toEqual([true, false]);
  });

  it("works against a real file", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-kill-real-"));
    try {
      const path = join(dir, "ACTIVE_DISABLED");
      const ks = createKillSwitch({ path });
      expect(ks.refresh()).toBe(false);
      writeFileSync(path, "stop");
      expect(ks.refresh()).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// @fix RA-m8 | author: writer-A1
describe("probeKillFile: paths", () => {
  it("counts a directory at the path as present (fail closed)", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-kill-dir-"));
    try {
      expect(probeKillFile(dir)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts a dangling symlink as present when the platform lets us create one", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-kill-link-"));
    try {
      const link = join(dir, "ACTIVE_DISABLED");
      try {
        symlinkSync(join(dir, "does-not-exist"), link);
      } catch {
        return; // symlinks are not permitted for this account (common on Windows); lstat semantics are covered by the directory case
      }
      expect(probeKillFile(link)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
