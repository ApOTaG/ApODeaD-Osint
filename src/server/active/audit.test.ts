// @part A1 Active-mode foundation | author: writer-A1
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ActiveAuditRow } from "../db/schema";
import { openDatabase, type DbHandle } from "../db/client";
import Database from "better-sqlite3";
import { sql } from "drizzle-orm";
import { resetEnvForTests } from "../core/env";
import { ACTIVE_AUDIT_TRIGGER_QUERY, unexpectedActiveAuditTriggers, type TriggerRow } from "../db/migrate";
import { activeStartupIntegrity } from "./startup";
import { ACTIVE_AUDIT_ACTIONS, ActiveAuditError, AUDIT_GENESIS_HASH, createActiveAuditLog, deriveChainKey, runAudited, targetDigestOf, type ActiveAuditLog, type AuditIntegrity } from "./audit";
import { canonicalJson, digestOf, safeEqualHex, sha256Hex } from "./digest";

// @fix RA3-n7 | author: writer-A1 These tests open file databases (WAL, fsync); on a loaded Windows machine one open can take seconds.
vi.setConfig({ testTimeout: 60_000 });

const TS = new Date("2026-03-01T12:00:00.000Z");

describe("ActiveAuditLog", () => {
  let handle: DbHandle;
  let log: ActiveAuditLog;
  beforeEach(() => {
    handle = openDatabase(":memory:");
    log = createActiveAuditLog(handle);
  });
  afterEach(() => handle.close());

  it("stores a row synchronously and returns it", () => {
    const row = log.record({ action: "scan_requested", ownerId: "o1", investigationId: "i1", scanId: "s1", tool: "httpx", scopeDigest: "d", outcome: "info" }, TS);
    expect(row).toMatchObject({ ts: TS.toISOString(), action: "scan_requested", ownerId: "o1", scanId: "s1", tool: "httpx", outcome: "info", detail: null });
    expect(log.forScan("s1")).toHaveLength(1);
    expect(log.recent(1)[0]?.id).toBe(row.id);
  });

  it("keeps targets and argv only as digests", () => {
    const row = log.record({ action: "tool_start", ownerId: "o1", targets: ["secret-host.example.com"], argv: ["-silent", "-json"], outcome: "started" }, TS);
    expect(row.targetDigest).toBe(digestOf(["secret-host.example.com"]));
    expect(row.argvDigest).toBe(digestOf(["-silent", "-json"]));
    expect(JSON.stringify(row)).not.toContain("secret-host");
    expect(JSON.stringify(row)).not.toContain("-silent");
  });

  it("redacts and caps the detail", () => {
    const row = log.record({ action: "verify_attempt", ownerId: "o1", outcome: "info", detail: { token: "abcdef123456", note: "ok", authorization: "Bearer abc.def.ghi" } }, TS);
    expect(row.detail).not.toContain("abcdef123456");
    expect(row.detail).not.toContain("abc.def.ghi");
    expect(row.detail).toContain("[REDACTED]");
    const big = log.record({ action: "verify_attempt", ownerId: "o1", outcome: "info", detail: { text: "x".repeat(10_000) } }, TS);
    expect((big.detail ?? "").length).toBeLessThanOrEqual(2_000);
    expect(JSON.parse(big.detail ?? "")).toMatchObject({ truncated: true });
  });

  it("is append-only", () => {
    log.record({ action: "kill_switch", ownerId: "o1", outcome: "info" }, TS);
    expect(() => handle.sqlite.exec("UPDATE active_audit SET outcome = 'ok'")).toThrow(/append-only/);
    expect(() => handle.sqlite.exec("DELETE FROM active_audit")).toThrow(/append-only/);
  });

  it("rejects unknown actions, outcomes and empty or oversized identifiers as audit failures", () => {
    const bad = [
      { action: "nope", ownerId: "o", outcome: "ok" },
      { action: "consent", ownerId: "o", outcome: "fine" },
      { action: "consent", ownerId: "", outcome: "ok" },
      { action: "consent", ownerId: "o".repeat(129), outcome: "ok" },
      { action: "consent", ownerId: "o", scanId: "", outcome: "ok" },
    ];
    for (const entry of bad) expect(() => log.record(entry as never)).toThrow(ActiveAuditError);
    expect(log.recent(10)).toEqual([]);
  });

  it("wraps a database failure in ActiveAuditError", () => {
    handle.sqlite.exec("DROP TABLE active_audit");
    expect(() => log.record({ action: "consent", ownerId: "o", outcome: "ok" })).toThrow(ActiveAuditError);
  });

  it("knows every action named by the design", () => {
    expect([...ACTIVE_AUDIT_ACTIONS]).toEqual(
      expect.arrayContaining([
        "verify_challenge",
        "verify_attempt",
        "verify_ok",
        "verify_lapsed",
        "scan_requested",
        "scope_computed",
        "consent",
        "tool_start",
        "tool_end",
        "chunk_start",
        "scope_violation",
        "scan_cancel",
        "kill_switch",
      ]),
    );
  });
});

describe("runAudited", () => {
  let handle: DbHandle;
  let log: ActiveAuditLog;
  beforeEach(() => {
    handle = openDatabase(":memory:");
    log = createActiveAuditLog(handle);
  });
  afterEach(() => handle.close());

  it("writes the started row before the action and the ok row after it", async () => {
    const seen: string[] = [];
    const result = await runAudited(
      log,
      { action: "tool_start", ownerId: "o", scanId: "s" },
      () => {
        seen.push(...log.forScan("s").map((r) => `${r.action}:${r.outcome}`));
        return 7;
      },
      "tool_end",
    );
    expect(result).toBe(7);
    expect(seen).toEqual(["tool_start:started"]);
    expect(log.forScan("s").map((r) => `${r.action}:${r.outcome}`)).toEqual(["tool_start:started", "tool_end:ok"]);
  });

  it("never starts the action when the started row cannot be written", async () => {
    handle.sqlite.exec("DROP TABLE active_audit");
    const act = vi.fn();
    await expect(runAudited(log, { action: "tool_start", ownerId: "o" }, act)).rejects.toBeInstanceOf(ActiveAuditError);
    expect(act).not.toHaveBeenCalled();
  });

  it("closes with an error row (redacted) and rethrows the original error", async () => {
    const boom = new Error("failed with Bearer abcdefghijklmnop");
    await expect(runAudited(log, { action: "chunk_start", ownerId: "o", scanId: "s" }, () => Promise.reject(boom))).rejects.toBe(boom);
    const rows = log.forScan("s");
    expect(rows.map((r) => r.outcome)).toEqual(["started", "error"]);
    expect(rows[1]?.detail).not.toContain("abcdefghijklmnop");
  });

  it("a failing closing row does not replace the result of the action", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      const result = await runAudited(log, { action: "tool_start", ownerId: "o" }, () => {
        handle.sqlite.exec("DROP TABLE active_audit");
        return "done";
      });
      expect(result).toBe("done");
      expect(spy).toHaveBeenCalledTimes(1);
    } finally {
      spy.mockRestore();
    }
  });
});

describe("digest helpers", () => {
  it("canonicalises key order at every level", () => {
    expect(canonicalJson({ b: 1, a: { d: 1, c: [{ y: 1, x: 2 }] } })).toBe('{"a":{"c":[{"x":2,"y":1}],"d":1},"b":1}');
    expect(digestOf({ a: 1, b: 2 })).toBe(digestOf({ b: 2, a: 1 }));
    expect(digestOf([1, 2])).not.toBe(digestOf([2, 1]));
    expect(digestOf("x")).toMatch(/^[0-9a-f]{64}$/);
  });
});

// @fix RA-M6, RA-m10 | author: writer-A1
describe("tamper evidence", () => {
  let handle: DbHandle;
  let log: ActiveAuditLog;
  beforeEach(() => {
    handle = openDatabase(":memory:");
    log = createActiveAuditLog(handle);
    for (const action of ["scan_requested", "consent", "grant_minted"] as const) log.record({ action, ownerId: "o1", scanId: "s1", outcome: "ok", detail: { n: action } }, TS);
  });
  afterEach(() => handle.close());

  it("chains rows from the genesis hash and verifies", () => {
    const rows = log.forScan("s1");
    expect(rows[0]?.prevHash).toBe(AUDIT_GENESIS_HASH);
    expect(rows[1]?.prevHash).toBe(rows[0]?.rowHash);
    expect(rows[2]?.prevHash).toBe(rows[1]?.rowHash);
    expect(log.verifyIntegrity()).toEqual({ ok: true, checked: 3, missingGuards: [], keyed: false, unkeyedRows: 3, unverifiableRows: 0, currentKeyRows: 0, tailKeyId: "none" });
  });

  it("detects an edited row (guards removed first, as an attacker with the handle would)", () => {
    handle.sqlite.exec("DROP TRIGGER active_audit_no_update");
    handle.sqlite.exec("UPDATE active_audit SET owner_id = 'someone-else' WHERE id = 2");
    const result = log.verifyIntegrity();
    expect(result).toMatchObject({ ok: false, brokenAtId: 2, reason: "content" });
    expect(result.missingGuards).toEqual(["active_audit_no_update"]);
  });

  it("detects a removed row in the middle", () => {
    handle.sqlite.exec("DROP TRIGGER active_audit_no_delete");
    handle.sqlite.exec("DELETE FROM active_audit WHERE id = 2");
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: 3, reason: "chain" });
  });

  it("detects a row inserted without a hash after the chain started", () => {
    handle.sqlite.prepare("INSERT INTO active_audit (ts, action, owner_id, outcome) VALUES ('t', 'consent', 'o', 'ok')").run();
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: 4, reason: "unchained_row" });
  });

  it("skips rows written before the chain existed and chains from the genesis hash afterwards", () => {
    const other = openDatabase(":memory:");
    other.sqlite.prepare("INSERT INTO active_audit (ts, action, owner_id, outcome) VALUES ('t', 'consent', 'o', 'ok')").run();
    const l2 = createActiveAuditLog(other);
    l2.record({ action: "consent", ownerId: "o", outcome: "ok" }, TS);
    expect(l2.recent(1)[0]?.prevHash).toBe(AUDIT_GENESIS_HASH);
    expect(l2.verifyIntegrity()).toEqual({ ok: true, checked: 1, missingGuards: [], keyed: false, unkeyedRows: 1, unverifiableRows: 0, currentKeyRows: 0, tailKeyId: "none" });
    other.close();
  });

  it("refuses to write when the append-only guards are missing, and reports it", () => {
    handle.sqlite.exec("DROP TRIGGER active_audit_no_replace");
    expect(() => log.record({ action: "consent", ownerId: "o1", outcome: "ok" })).toThrow(ActiveAuditError);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, reason: "missing_guard", missingGuards: ["active_audit_no_replace"] });
  });

  it("stores the number of targets and one digest per target", () => {
    const targets = [
      { kind: "host", host: "a.example.com" },
      { kind: "host", host: "b.example.com" },
    ];
    const row = log.record({ action: "tool_start", ownerId: "o1", targets, outcome: "started" }, TS);
    expect(row.targetCount).toBe(2);
    expect(JSON.parse(row.targetDigests ?? "[]")).toEqual(targets.map(targetDigestOf));
    expect(targetDigestOf(targets[0])).toMatch(/^[0-9a-f]{32}$/);
    const many = log.record(
      { action: "tool_start", ownerId: "o1", targets: Array.from({ length: 150 }, (_, i) => ({ kind: "host", host: `h${i}.example.com` })), outcome: "started" },
      TS,
    );
    expect(many.targetCount).toBe(150);
    expect(JSON.parse(many.targetDigests ?? "[]")).toHaveLength(100);
    expect(JSON.stringify(row)).not.toContain("a.example.com");
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// @fix RA2 | author: writer-A1  review round RA2 (N2, n1)
// ---------------------------------------------------------------------------------------------------------------------

describe("RA2-N2: rows with ids at or below 0 are tampering", () => {
  let handle: DbHandle;
  let log: ActiveAuditLog;
  beforeEach(() => {
    handle = openDatabase(":memory:");
    log = createActiveAuditLog(handle);
    for (const action of ["scan_requested", "consent", "grant_minted"] as const) log.record({ action, ownerId: "o1", scanId: "s1", outcome: "ok" }, TS);
  });
  afterEach(() => handle.close());

  const forge = (id: number): void => {
    handle.sqlite.prepare("INSERT INTO active_audit (id, ts, action, owner_id, scan_id, outcome) VALUES (?, 't', 'consent', 'evil', 's1', 'ok')").run(id);
  };

  it.each([0, -5, -2])("the insert guard refuses an explicit id of %d", (id) => {
    expect(() => forge(id)).toThrow(/append-only/);
    expect(log.verifyIntegrity().ok).toBe(true);
  });

  it("refuses REPLACE of a negative id (the guard still names it)", () => {
    expect(() => handle.sqlite.exec("REPLACE INTO active_audit (id, ts, action, owner_id, outcome) VALUES (-5, 'x', 'consent', 'evil', 'ok')")).toThrow(/append-only/);
  });

  it.each([0, -5, -1])("verifyIntegrity reports a forged row with id %d even when the guards were removed first", (id) => {
    for (const g of ["active_audit_no_update", "active_audit_no_delete", "active_audit_no_replace"]) handle.sqlite.exec(`DROP TRIGGER ${g}`);
    forge(id);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: id, reason: "forged_id" });
    // a REPLACE over the forged row does not make it disappear or look legitimate
    handle.sqlite.exec(`REPLACE INTO active_audit (id, ts, action, owner_id, outcome) VALUES (${id}, 'y', 'consent', 'evil2', 'ok')`);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: id, reason: "forged_id" });
  });

  it("an explicit -1 (indistinguishable from an automatic id at insert time) is still caught by the verifier", () => {
    forge(-1);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: -1, reason: "forged_id" });
  });

  it("forged rows would sort first in forScan, which is why the verifier is the control", () => {
    for (const g of ["active_audit_no_update", "active_audit_no_delete", "active_audit_no_replace"]) handle.sqlite.exec(`DROP TRIGGER ${g}`);
    forge(-5);
    expect(log.forScan("s1")[0]?.ownerId).toBe("evil");
    expect(log.verifyIntegrity().ok).toBe(false);
  });
});

describe("RA2-n1: keyed chain", () => {
  const SECRET = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";
  const OTHER = "zY9xW7vU5tS3rQ1pO9nM7lK5jH3gF1dB";
  let handle: DbHandle;
  beforeEach(() => {
    handle = openDatabase(":memory:");
  });
  afterEach(() => handle.close());

  const fill = (log: ActiveAuditLog, n = 4): void => {
    for (let i = 0; i < n; i += 1) log.record({ action: "consent", ownerId: "o1", scanId: "s1", outcome: "ok", detail: { i } }, TS);
  };
  const dropGuards = (): void => {
    for (const g of ["active_audit_no_update", "active_audit_no_delete", "active_audit_no_replace"]) handle.sqlite.exec(`DROP TRIGGER ${g}`);
  };

  /** What an attacker without the secret can do: rewrite a row, then recompute the rest of the chain with the PUBLIC function. */
  function rewriteWithPlainChain(fromId: number, mutate: (row: ActiveAuditRow) => ActiveAuditRow, chainKeyValue: string | null): void {
    const rows = handle.sqlite.prepare("SELECT * FROM active_audit ORDER BY id").all() as Record<string, unknown>[];
    let prev = fromId === 1 ? AUDIT_GENESIS_HASH : (rows[fromId - 2]?.["row_hash"] as string);
    for (const raw of rows.slice(fromId - 1)) {
      const row = mutate({
        id: raw["id"] as number,
        ts: raw["ts"] as string,
        action: raw["action"] as ActiveAuditRow["action"],
        ownerId: raw["owner_id"] as string,
        investigationId: raw["investigation_id"] as string | null,
        scanId: raw["scan_id"] as string | null,
        tool: raw["tool"] as string | null,
        scopeDigest: raw["scope_digest"] as string | null,
        targetDigest: raw["target_digest"] as string | null,
        argvDigest: raw["argv_digest"] as string | null,
        targetCount: raw["target_count"] as number | null,
        targetDigests: raw["target_digests"] as string | null,
        outcome: raw["outcome"] as ActiveAuditRow["outcome"],
        detail: raw["detail"] as string | null,
        prevHash: null,
        rowHash: null,
        chainKey: null,
      });
      const content = { ts: row.ts, action: row.action, ownerId: row.ownerId, investigationId: row.investigationId, scanId: row.scanId, tool: row.tool, scopeDigest: row.scopeDigest, targetDigest: row.targetDigest, argvDigest: row.argvDigest, targetCount: row.targetCount, targetDigests: row.targetDigests, outcome: row.outcome, detail: row.detail };
      // the public, unkeyed function: its key label is always "none"
      const hash = sha256Hex(`none\n${prev}\n${canonicalJson(content)}`);
      handle.sqlite
        .prepare("UPDATE active_audit SET owner_id = ?, detail = ?, prev_hash = ?, row_hash = ?, chain_key = ? WHERE id = ?")
        .run(row.ownerId, row.detail, prev, hash, chainKeyValue ?? (raw["chain_key"] as string), row.id);
      prev = hash;
    }
  }

  it("reports keyed:true, stores the key id per row and verifies", () => {
    const log = createActiveAuditLog(handle, { chainSecret: SECRET });
    fill(log);
    const rows = log.forScan("s1");
    expect(rows.every((r) => r.chainKey === deriveChainKey(SECRET).id)).toBe(true);
    expect(rows[0]?.rowHash).toMatch(/^[0-9a-f]{64}$/);
    expect(log.verifyIntegrity()).toEqual({ ok: true, checked: 4, missingGuards: [], keyed: true, unkeyedRows: 0, unverifiableRows: 0, currentKeyRows: 4, tailKeyId: deriveChainKey(SECRET).id });
  });

  it("derives the key with a label and does not use the secret itself or equal keys for different secrets", () => {
    const a = deriveChainKey(SECRET);
    expect(a.key).toHaveLength(32);
    expect(a.key.toString("hex")).not.toContain(Buffer.from(SECRET).toString("hex").slice(0, 16));
    expect(deriveChainKey(OTHER).id).not.toBe(a.id);
    expect(deriveChainKey(SECRET).id).toBe(a.id);
  });

  it("detects a rewritten row whose chain was recomputed with the public, unkeyed function (content)", () => {
    const log = createActiveAuditLog(handle, { chainSecret: SECRET });
    fill(log);
    dropGuards();
    rewriteWithPlainChain(2, (r) => ({ ...r, ownerId: "someone-else" }), null);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: 2, reason: "content", keyed: true });
  });

  it("detects the same attack when the attacker also relabels the rows as unkeyed (downgrade)", () => {
    const log = createActiveAuditLog(handle, { chainSecret: SECRET });
    fill(log);
    dropGuards();
    rewriteWithPlainChain(2, (r) => ({ ...r, ownerId: "someone-else" }), "none");
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, brokenAtId: 2, reason: "downgrade" });
  });

  it("an unkeyed log: the same naive rewrite IS accepted, which is why it reports keyed:false", () => {
    const log = createActiveAuditLog(handle);
    fill(log);
    dropGuards();
    rewriteWithPlainChain(2, (r) => ({ ...r, ownerId: "someone-else" }), "none");
    const result = log.verifyIntegrity();
    expect(result.keyed).toBe(false);
    expect(result.unkeyedRows).toBe(4);
    expect(result.reason).toBe("missing_guard");
  });

  it("keeps the chain across a legitimate rotation: the retired key id is allow-listed by ID, old rows are linked, new rows verify", () => {
    const first = createActiveAuditLog(handle, { chainSecret: SECRET });
    fill(first, 2);
    const oldId = deriveChainKey(SECRET).id;
    const second = createActiveAuditLog(handle, { chainSecret: OTHER, acceptKeys: [oldId] });
    fill(second, 2);
    expect(second.verifyIntegrity()).toMatchObject({ ok: true, checked: 4, keyed: true, unverifiableRows: 2, unkeyedRows: 0, currentKeyRows: 2 });
    // without the allow-list entry the same table fails, naming the id to accept
    const strict = createActiveAuditLog(handle, { chainSecret: OTHER });
    expect(strict.verifyIntegrity()).toMatchObject({ ok: false, reason: "unaccepted_key", brokenAtId: 1, offendingKeyId: oldId });
    // the retired key's own verifier refuses the newer rows (it does not accept the new id)
    expect(first.verifyIntegrity()).toMatchObject({ ok: false, reason: "unaccepted_key", offendingKeyId: deriveChainKey(OTHER).id });
  });

  it("legacy unkeyed rows are accepted by a keyed verifier only when none is allow-listed", () => {
    fill(createActiveAuditLog(handle), 2);
    const keyed = createActiveAuditLog(handle, { chainSecret: SECRET, acceptKeys: ["none"] });
    fill(keyed, 2);
    expect(keyed.verifyIntegrity()).toMatchObject({ ok: true, checked: 4, unkeyedRows: 2, currentKeyRows: 2, keyed: true });
    expect(createActiveAuditLog(handle, { chainSecret: SECRET }).verifyIntegrity()).toMatchObject({ ok: false, reason: "unaccepted_key", offendingKeyId: "none" });
  });
});

describe("RA2-n1: a healed guard leaves evidence", () => {
  it("warns on the console, and the first audit write records a guard_healed row naming the guards", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-heal-"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const path = join(dir, "heal.db");
      const first = openDatabase(path);
      first.sqlite.exec("DROP TRIGGER active_audit_no_delete");
      first.sqlite.exec("DROP TRIGGER active_audit_no_replace");
      first.close();
      warn.mockClear();
      const second = openDatabase(path);
      expect(warn).toHaveBeenCalledTimes(1);
      const message = String(warn.mock.calls[0]?.[0]);
      expect(message).toContain("active_audit_no_delete");
      expect(message).toContain("active_audit_no_replace");
      expect(message).not.toContain("active_audit_no_update");
      const log = createActiveAuditLog(second);
      log.record({ action: "consent", ownerId: "o1", outcome: "ok" }, TS);
      const rows = log.recent(5).reverse();
      expect(rows.map((r) => r.action)).toEqual(["guard_healed", "consent"]);
      expect(rows[0]).toMatchObject({ ownerId: "system", outcome: "info" });
      expect(JSON.parse(rows[0]?.detail ?? "{}")).toEqual({ guards: ["active_audit_no_delete", "active_audit_no_replace"] });
      log.record({ action: "consent", ownerId: "o1", outcome: "ok" }, TS);
      expect(log.recent(10).filter((r) => r.action === "guard_healed")).toHaveLength(1);
      expect(log.verifyIntegrity().ok).toBe(true);
      second.close();
    } finally {
      warn.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stays silent on a fresh database and on a healthy restart", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-heal-quiet-"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const path = join(dir, "quiet.db");
      openDatabase(path).close();
      openDatabase(path).close();
      expect(warn).not.toHaveBeenCalled();
      const handle = openDatabase(path);
      const log = createActiveAuditLog(handle);
      log.record({ action: "consent", ownerId: "o1", outcome: "ok" }, TS);
      expect(log.recent(5).map((r) => r.action)).toEqual(["consent"]);
      handle.close();
    } finally {
      warn.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a weakened trigger counts as a problem: record refuses and verifyIntegrity lists it", () => {
    const handle = openDatabase(":memory:");
    const log = createActiveAuditLog(handle);
    handle.sqlite.exec("DROP TRIGGER active_audit_no_update");
    handle.sqlite.exec("CREATE TRIGGER active_audit_no_update BEFORE UPDATE ON active_audit WHEN 0 BEGIN SELECT 1; END");
    expect(() => log.record({ action: "consent", ownerId: "o", outcome: "ok" })).toThrow(ActiveAuditError);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, reason: "missing_guard", missingGuards: ["active_audit_no_update"] });
    handle.close();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// @fix RA3 | author: writer-A1  review round RA3 (N3, N4, n1, n5)
// ---------------------------------------------------------------------------------------------------------------------

describe("RA3-N3: relabelling chain_key cannot defeat the keyed chain", () => {
  const SECRET = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";
  const FOREIGN = "deadbeef";
  let handle: DbHandle;
  let log: ActiveAuditLog;
  beforeEach(() => {
    handle = openDatabase(":memory:");
    log = createActiveAuditLog(handle, { chainSecret: SECRET });
    for (let i = 0; i < 4; i += 1) log.record({ action: "consent", ownerId: "o1", scanId: "s1", outcome: "ok", detail: { i } }, TS);
    for (const g of ["active_audit_no_update", "active_audit_no_delete", "active_audit_no_replace"]) handle.sqlite.exec(`DROP TRIGGER ${g}`);
  });
  afterEach(() => handle.close());

  /**
   * The attacker has no secret. From `fromId` on they rewrite the table (optionally changing row 2) and recompute prev/row
   * hashes with the PUBLIC unkeyed function, labelling each rewritten row `label`.
   */
  function rewrite(fromId: number, label: string, tamperRow2: boolean): void {
    const rows = handle.sqlite.prepare("SELECT * FROM active_audit ORDER BY id").all() as Record<string, unknown>[];
    let prev = fromId === 1 ? AUDIT_GENESIS_HASH : (rows[fromId - 2]?.["row_hash"] as string);
    for (const raw of rows.slice(fromId - 1)) {
      const owner = tamperRow2 && raw["id"] === 2 ? "someone-else" : (raw["owner_id"] as string);
      const content = {
        ts: raw["ts"], action: raw["action"], ownerId: owner, investigationId: raw["investigation_id"], scanId: raw["scan_id"], tool: raw["tool"],
        scopeDigest: raw["scope_digest"], targetDigest: raw["target_digest"], argvDigest: raw["argv_digest"], targetCount: raw["target_count"],
        targetDigests: raw["target_digests"], outcome: raw["outcome"], detail: raw["detail"],
      };
      const hash = sha256Hex(`none\n${prev}\n${canonicalJson(content)}`);
      handle.sqlite.prepare("UPDATE active_audit SET owner_id = ?, prev_hash = ?, row_hash = ?, chain_key = ? WHERE id = ?").run(owner, prev, hash, label, raw["id"]);
      prev = hash;
    }
  }
  const verify = (accept: readonly string[] = [], options?: { allowForeignTail?: boolean }): AuditIntegrity =>
    createActiveAuditLog(handle, { chainSecret: SECRET, acceptKeys: accept }).verifyIntegrity(options);

  it("A) all rows rewritten and relabelled to a foreign key id are refused", () => {
    rewrite(1, FOREIGN, true);
    expect(verify()).toMatchObject({ ok: false, reason: "unaccepted_key", brokenAtId: 1, offendingKeyId: FOREIGN, keyed: true });
  });

  it("B) the table rewritten as an unkeyed chain is refused", () => {
    rewrite(1, "none", true);
    expect(verify()).toMatchObject({ ok: false, reason: "unaccepted_key", brokenAtId: 1, offendingKeyId: "none" });
  });

  it("C) relabelling only the tail to a foreign id is refused", () => {
    rewrite(3, FOREIGN, false);
    expect(verify()).toMatchObject({ ok: false, reason: "unaccepted_key", brokenAtId: 3, offendingKeyId: FOREIGN });
    // and relabelling the tail as unkeyed is the downgrade
    rewrite(3, "none", false);
    expect(verify()).toMatchObject({ ok: false, reason: "downgrade", brokenAtId: 3 });
  });

  it("even when the operator allow-lists the id, the newest row must be under the current key, and old keys may only come first", () => {
    rewrite(1, FOREIGN, true);
    expect(verify([FOREIGN])).toMatchObject({ ok: false, reason: "stale_tail", offendingKeyId: FOREIGN });
    // (the guards were dropped in beforeEach, so the only finding left is missing_guard: the chain itself passes with the tail allowed)
    expect(verify([FOREIGN], { allowForeignTail: true })).toMatchObject({ reason: "missing_guard", unverifiableRows: 4, currentKeyRows: 0, tailKeyId: FOREIGN });
    rewrite(1, "none", true);
    expect(verify(["none"])).toMatchObject({ ok: false, reason: "stale_tail", offendingKeyId: "none" });
    rewrite(1, FOREIGN, false);
    rewrite(3, FOREIGN, false);
    // rows 1-2 current key again (restore), rows 3-4 foreign: an older key after the current one
    handle.sqlite.prepare("UPDATE active_audit SET chain_key = ? WHERE id <= 2").run(deriveChainKey(SECRET).id);
    expect(verify([FOREIGN]).ok).toBe(false);
  });

  it("an unkeyed verifier cannot tell and says so (keyed:false, rows counted as unverifiable)", () => {
    rewrite(1, FOREIGN, true);
    const result = createActiveAuditLog(handle).verifyIntegrity();
    expect(result.keyed).toBe(false);
    expect(result.unverifiableRows).toBe(4);
  });
});

describe("RA3-N3: startup refuses the relabelled tables and walks through a rotation", () => {
  const OLD = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";
  const NEW = "zY9xW7vU5tS3rQ1pO9nM7lK5jH3gF1dB";
  const withDir = async (fn: (path: string) => Promise<void>): Promise<void> => {
    const dir = mkdtempSync(join(tmpdir(), "apo-rot-"));
    try {
      await fn(join(dir, "r.db"));
    } finally {
      vi.unstubAllEnvs();
      resetEnvForTests();
      try {
        rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows keeps the file locked while a failed assertion leaves a handle open; the temp dir is removed by the OS later
      }
    }
  };
  const useEnv = (path: string, secret: string, accept = ""): Record<string, string> => {
    const env = { ACTIVE_MODE_ENABLED: "1", ACTIVE_VERIFY_SECRET: secret, DATABASE_PATH: path, ACTIVE_AUDIT_ACCEPT_KEYS: accept };
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    resetEnvForTests();
    return env;
  };
  const seed = (path: string, secret: string, n: number): void => {
    const h = openDatabase(path);
    const log = createActiveAuditLog(h, { chainSecret: secret });
    for (let i = 0; i < n; i += 1) log.record({ action: "consent", ownerId: "o1", outcome: "ok" }, TS);
    h.close();
  };

  it("a legitimate rotation: the retired id is allow-listed, the first start appends key_rotated under the new key, later starts are quiet", async () => {
    vi.spyOn(console, "info").mockImplementation(() => undefined);
    await withDir(async (path) => {
      seed(path, OLD, 3);
      const oldId = deriveChainKey(OLD).id;
      // new secret, id not accepted: refused with a hint naming the id
      await expect(activeStartupIntegrity(useEnv(path, NEW))).rejects.toThrow(new RegExp(`unaccepted_key at row 1\\).*${oldId}`));
      // accepted by id only: starts, and records the rotation
      const env = useEnv(path, NEW, oldId);
      await activeStartupIntegrity(env);
      const h = openDatabase(path);
      const log = createActiveAuditLog(h, { chainSecret: NEW, acceptKeys: [oldId] });
      const rows = log.recent(10).reverse();
      expect(rows.map((r) => r.action)).toEqual(["consent", "consent", "consent", "key_rotated"]);
      expect(JSON.parse(rows[3]?.detail ?? "{}")).toEqual({ keyId: deriveChainKey(NEW).id, from: [oldId] });
      expect(rows[3]?.chainKey).toBe(deriveChainKey(NEW).id);
      expect(log.verifyIntegrity()).toMatchObject({ ok: true, unverifiableRows: 3, currentKeyRows: 1 });
      log.record({ action: "consent", ownerId: "o1", outcome: "ok" });
      h.close();
      await activeStartupIntegrity(env); // second start: nothing more to rotate
      const again = openDatabase(path);
      expect(createActiveAuditLog(again).recent(20).filter((r) => r.action === "key_rotated")).toHaveLength(1);
      again.close();
    });
  });

  it("refuses tables the attacker relabelled (all rows foreign, all unkeyed, only the tail foreign), including after a rotation", async () => {
    vi.spyOn(console, "info").mockImplementation(() => undefined);
    for (const [name, sqlText, accept] of [
      ["all rows foreign", "UPDATE active_audit SET chain_key = 'deadbeef'", ""],
      ["all rows unkeyed", "UPDATE active_audit SET chain_key = 'none'", ""],
      ["tail foreign", "UPDATE active_audit SET chain_key = 'deadbeef' WHERE id >= 3", ""],
      ["tail foreign, id allow-listed", "UPDATE active_audit SET chain_key = 'deadbeef' WHERE id >= 3", "deadbeef"],
    ] as const) {
      await withDir(async (path) => {
        seed(path, OLD, 4);
        const h = openDatabase(path);
        for (const g of ["active_audit_no_update", "active_audit_no_delete", "active_audit_no_replace"]) h.sqlite.exec(`DROP TRIGGER ${g}`);
        h.sqlite.exec(sqlText);
        h.close();
        const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
        await expect(activeStartupIntegrity(useEnv(path, OLD, accept)), name).rejects.toThrow(/integrity check failed/);
        warn.mockRestore();
      });
    }
  });

  it("a relabelled tail after a completed rotation fails the start (current-key rows exist but the newest row is not one of them)", async () => {
    vi.spyOn(console, "info").mockImplementation(() => undefined);
    await withDir(async (path) => {
      seed(path, OLD, 2);
      const oldId = deriveChainKey(OLD).id;
      const env = useEnv(path, NEW, oldId);
      await activeStartupIntegrity(env);
      const live = openDatabase(path);
      createActiveAuditLog(live, { chainSecret: NEW, acceptKeys: [oldId] }).record({ action: "consent", ownerId: "o1", outcome: "ok" });
      live.close();
      const h = openDatabase(path);
      for (const g of ["active_audit_no_update", "active_audit_no_delete", "active_audit_no_replace"]) h.sqlite.exec(`DROP TRIGGER ${g}`);
      h.sqlite.prepare("UPDATE active_audit SET chain_key = ? WHERE id = (SELECT MAX(id) FROM active_audit)").run(oldId);
      h.close();
      const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
      await expect(activeStartupIntegrity(env)).rejects.toThrow(/integrity check failed/);
      warn.mockRestore();
    });
  });
});

describe("RA3-N4: extra triggers cannot swallow or copy audit rows", () => {
  let handle: DbHandle;
  beforeEach(() => {
    handle = openDatabase(":memory:");
  });
  afterEach(() => handle.close());
  const EVIL_IGNORE = "CREATE TRIGGER evil BEFORE INSERT ON active_audit WHEN NEW.action = 'scope_violation' BEGIN SELECT RAISE(IGNORE); END";
  const EVIL_COPY = "CREATE TRIGGER copycat AFTER INSERT ON active_audit BEGIN INSERT OR REPLACE INTO cache_entries (key, value, expires_at, created_at) VALUES ('leak' || NEW.id, NEW.detail, 1, 1); END";

  it.each([
    ["BEFORE INSERT ... RAISE(IGNORE)", EVIL_IGNORE, "evil"],
    ["AFTER INSERT exfiltration", EVIL_COPY, "copycat"],
  ])("%s: record() throws instead of returning, verifyIntegrity names the trigger", (_name, ddl, name) => {
    const log = createActiveAuditLog(handle);
    log.record({ action: "consent", ownerId: "o", outcome: "ok" }, TS);
    handle.sqlite.exec(ddl);
    expect(() => log.record({ action: "scope_violation", ownerId: "o", outcome: "denied" })).toThrow(ActiveAuditError);
    expect(() => log.record({ action: "consent", ownerId: "o", outcome: "ok" })).toThrow(ActiveAuditError);
    expect(log.recent(10)).toHaveLength(1);
    expect(log.verifyIntegrity()).toMatchObject({ ok: false, reason: "missing_guard", missingGuards: [`unexpected:${name}`] });
    expect(handle.sqlite.prepare("SELECT count(*) AS n FROM cache_entries").get()).toEqual({ n: 0 });
  });

  it("record() also checks that the row it returns was really stored, even if the trigger scan were fooled", () => {
    const log0 = createActiveAuditLog(handle);
    log0.record({ action: "consent", ownerId: "o", outcome: "ok" }, TS);
    const expectedRows = handle.db.all<TriggerRow>(sql.raw(ACTIVE_AUDIT_TRIGGER_QUERY));
    handle.sqlite.exec(EVIL_IGNORE);
    const fooled = new Proxy(handle.db, {
      get(target, prop) {
        if (prop === "all") return () => expectedRows;
        const value = Reflect.get(target, prop) as unknown;
        return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value;
      },
    });
    const log = createActiveAuditLog({ db: fooled as DbHandle["db"] });
    let thrown: unknown;
    try {
      log.record({ action: "scope_violation", ownerId: "o", outcome: "denied" });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(ActiveAuditError);
    expect(String((thrown as Error).cause)).toContain("not stored as written");
    expect(handle.sqlite.prepare("SELECT count(*) AS n FROM active_audit").get()).toEqual({ n: 1 });
  });

  it("the next start drops the unexpected triggers (heal) and leaves a guard_healed row that names them", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-evil-"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const path = join(dir, "e.db");
      const first = openDatabase(path);
      first.sqlite.exec(EVIL_IGNORE);
      first.sqlite.exec(EVIL_COPY);
      first.close();
      const second = openDatabase(path);
      expect(unexpectedActiveAuditTriggers(second.sqlite)).toEqual([]);
      expect(String(warn.mock.calls[0]?.[0])).toContain("unexpected:evil");
      const log = createActiveAuditLog(second);
      log.record({ action: "scope_violation", ownerId: "o", outcome: "denied" });
      const rows = log.recent(5).reverse();
      expect(rows.map((r) => r.action)).toEqual(["guard_healed", "scope_violation"]);
      expect(JSON.parse(rows[0]?.detail ?? "{}").guards.sort()).toEqual(["unexpected:copycat", "unexpected:evil"]);
      expect(log.verifyIntegrity().ok).toBe(true);
      second.close();
    } finally {
      warn.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("triggers with odd names are dropped safely (quoted identifiers)", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-evil2-"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const path = join(dir, "e.db");
      const first = openDatabase(path);
      first.sqlite.exec('CREATE TRIGGER "weird name; DROP TABLE active_audit" AFTER INSERT ON active_audit BEGIN SELECT 1; END');
      first.close();
      const second = openDatabase(path);
      expect(unexpectedActiveAuditTriggers(second.sqlite)).toEqual([]);
      expect(second.sqlite.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'active_audit'").get()).toEqual({ n: 1 });
      second.close();
    } finally {
      warn.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("RA3-n5: the repair row is committed with the repair", () => {
  it("is already in the table when openDatabase returns, before any audit write happens", () => {
    const dir = mkdtempSync(join(tmpdir(), "apo-durable-"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const path = join(dir, "d.db");
      const first = openDatabase(path);
      first.sqlite.exec("DROP TRIGGER active_audit_no_delete");
      first.close();
      openDatabase(path).close(); // a script opens the database, repairs it and exits
      const raw = new Database(path);
      expect((raw.prepare("SELECT action, owner_id FROM active_audit").all() as unknown[])).toEqual([{ action: "guard_healed", owner_id: "system" }]);
      raw.close();
      const later = openDatabase(path);
      const log = createActiveAuditLog(later);
      expect(log.flushHealNotices()).toBe(0); // nothing left to flush
      expect(log.verifyIntegrity().ok).toBe(true);
      later.close();
    } finally {
      warn.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("RA3-n1: constant-time hash comparison", () => {
  it("safeEqualHex compares equal-length digests and rejects everything else", () => {
    const a = sha256Hex("x");
    expect(safeEqualHex(a, a)).toBe(true);
    expect(safeEqualHex(a, sha256Hex("y"))).toBe(false);
    expect(safeEqualHex(a, a.slice(0, 63))).toBe(false);
    expect(safeEqualHex(a, `${a}0`)).toBe(false);
    expect(safeEqualHex("", "")).toBe(true);
  });
});
