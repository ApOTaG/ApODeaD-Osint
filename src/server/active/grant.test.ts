// @part A1 Active-mode foundation | author: writer-A1
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { toApiError } from "../core/errors";
import { openDatabase, type DbHandle } from "../db/client";
import { ActiveAuditError, createActiveAuditLog, type ActiveAuditLog } from "./audit";
import { HARD_CAPS, type ActiveConfig } from "./config";
import { ActiveDeniedError, type DenyReason } from "./errors";
import { assertGrant, maxBatchRequests } from "./assertGrant";
import { flushDenialSummaries, mintGrant, resetDenialWindowsForTests } from "./grant";
import {
  computeScopeDigest,
  type ActiveGrant,
  type ActiveTarget,
  type Budget,
  type GrantDeps,
  type ProofRef,
  type ScopeSnapshot,
  type Tier,
  type VerificationRecord,
} from "./grantTypes";
import { createMemoryLedger } from "./ledger";
import { createKillSwitch } from "./killswitch";

const T0 = Date.parse("2026-03-01T12:00:00.000Z");
const iso = (ms: number): string => new Date(ms).toISOString();
const DOMAIN_PROOF: ProofRef = { kind: "domain", value: "example.com" };
const IP_PROOF: ProofRef = { kind: "ip", value: "93.184.216.34" };
const OWNER = "owner-a";

function buildScope(patch: Partial<Omit<ScopeSnapshot, "digest">> = {}): ScopeSnapshot {
  const body: Omit<ScopeSnapshot, "digest"> = {
    scanId: "scan-1",
    investigationId: "inv-1",
    ownerId: OWNER,
    computedAt: iso(T0 - 5 * 60_000),
    expiresAt: iso(T0 + 10 * 60_000),
    hosts: [
      { host: "www.example.com", tiers: ["L", "O"], proofs: [DOMAIN_PROOF] },
      { host: "api.example.com", tiers: ["L"], proofs: [DOMAIN_PROOF] },
    ],
    ips: [{ ip: "93.184.216.34", tiers: ["P"], ports: [22, 80, 443], proofs: [IP_PROOF] }],
    ...patch,
  };
  return { ...body, digest: computeScopeDigest(body) };
}

const BUDGET: Budget = { maxUses: 3, maxRequests: 100, ratePerSec: 50, timeoutMs: 60_000 };
const HOST_WWW: ActiveTarget = { kind: "host", host: "www.example.com" };
const HOST_API: ActiveTarget = { kind: "host", host: "api.example.com" };
const IP_TARGET: ActiveTarget = { kind: "ip", ip: "93.184.216.34", ports: [80, 443] };
const TOOL_TIERS: Record<string, Tier> = { httpx: "L", nuclei: "O", portscan: "P" };

interface Harness {
  deps: GrantDeps;
  handle: DbHandle;
  audit: ActiveAuditLog;
  clock: { ms: number };
  state: { enabled: boolean; killed: boolean; cancelled: Set<string>; stored: Map<string, string>; records: Map<string, VerificationRecord> };
  config: ActiveConfig;
}

function harness(scope: ScopeSnapshot = buildScope()): Harness {
  const handle = openDatabase(":memory:");
  const audit = createActiveAuditLog(handle);
  const clock = { ms: T0 };
  const state: Harness["state"] = {
    enabled: true,
    killed: false,
    cancelled: new Set(),
    stored: new Map([[scope.scanId, scope.digest]]),
    records: new Map([
      [`${OWNER}|domain|example.com`, { status: "verified", lastCheckedAt: iso(T0 - 60_000), expiresAt: iso(T0 + 86_400_000) }],
      [`${OWNER}|ip|93.184.216.34`, { status: "verified", lastCheckedAt: iso(T0 - 60_000), expiresAt: iso(T0 + 86_400_000) }],
    ]),
  };
  const config: ActiveConfig = { enabled: true, killFile: "/unused", caps: { maxConcurrentScans: 2, maxHosts: 25, maxIps: 10, maxPortsPerIp: 1000 } };
  const deps: GrantDeps = {
    config: () => ({ enabled: state.enabled, caps: config.caps }),
    killSwitch: createKillSwitch({ path: "/unused", probe: () => state.killed, now: () => clock.ms, ttlMs: 1_000 }),
    scans: { isCancelled: (id) => state.cancelled.has(id), scopeDigest: (id) => state.stored.get(id) },
    verifications: { find: (owner, ref) => state.records.get(`${owner}|${ref.kind}|${ref.value}`) },
    toolTier: (tool) => TOOL_TIERS[tool],
    audit,
    ledger: createMemoryLedger(),
    now: () => new Date(clock.ms),
    monotonic: () => clock.ms,
  };
  return { deps, handle, audit, clock, state, config };
}

function denial(fn: () => unknown): DenyReason {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(ActiveDeniedError);
    return (error as ActiveDeniedError).reason;
  }
  throw new Error("expected the call to be refused");
}

let h: Harness;
beforeEach(() => {
  h = harness();
  resetDenialWindowsForTests();
});
afterEach(() => h.handle.close());

const mint = (tool = "httpx", targets: readonly ActiveTarget[] = [HOST_WWW], scope = buildScope(), budget: Budget = BUDGET): ActiveGrant =>
  mintGrant(scope, tool, targets, budget, h.deps);

describe("mintGrant: the happy path", () => {
  it("mints a frozen grant bound to scan, scope digest, tool, tier and targets", () => {
    const scope = buildScope();
    const grant = mint("httpx", [HOST_WWW, HOST_API], scope);
    expect(grant).toMatchObject({ scanId: "scan-1", ownerId: OWNER, scopeDigest: scope.digest, tool: "httpx", tier: "L", budget: BUDGET });
    expect(grant.targets).toEqual([HOST_WWW, HOST_API]);
    expect(grant.expiresAt).toBe(iso(T0 + 60_000));
    expect(Object.isFrozen(grant)).toBe(true);
    expect(Object.isFrozen(grant.targets)).toBe(true);
    expect(Object.isFrozen(grant.targets[0])).toBe(true);
    expect(Reflect.set(grant, "tool", "nuclei")).toBe(false);
    expect(grant.tool).toBe("httpx");
  });

  it("mints for a tier O tool on a host that has O, and for a port scan on a proven IP with a port subset", () => {
    expect(mint("nuclei", [HOST_WWW]).tier).toBe("O");
    const grant = mint("portscan", [IP_TARGET]);
    expect(grant.tier).toBe("P");
    const target = grant.targets[0];
    expect(target?.kind === "ip" && Object.isFrozen(target.ports)).toBe(true);
  });

  it("writes the grant_minted audit row first, with digests instead of raw targets", () => {
    const grant = mint("httpx", [HOST_WWW]);
    const rows = h.audit.forScan("scan-1");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ action: "grant_minted", outcome: "ok", ownerId: OWNER, tool: "httpx", scopeDigest: grant.scopeDigest });
    expect(rows[0]?.targetDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(rows[0])).not.toContain("www.example.com");
  });
});

describe("assertGrant: runtime recognition", () => {
  it("accepts a minted grant and narrows its type", () => {
    const grant: unknown = mint();
    assertGrant(grant);
    expect(grant.tool).toBe("httpx");
  });

  it("refuses every forged or copied grant, whatever its fields say", () => {
    const real = mint();
    const forgeries: unknown[] = [
      { ...real },
      structuredClone(real),
      JSON.parse(JSON.stringify(real)) as unknown,
      Object.create(real) as unknown,
      new Proxy(real, {}),
      Object.assign(Object.create(null) as object, real),
      { scanId: "scan-1", tool: "httpx", targets: [HOST_WWW], budget: BUDGET },
      null,
      undefined,
      "grant",
      42,
      [],
    ];
    for (const forged of forgeries) expect(denial(() => assertGrant(forged))).toBe("not_a_grant");
  });

  it("refuses a grant after it expires", () => {
    const grant = mint();
    assertGrant(grant);
    h.clock.ms = T0 + 60_000;
    expect(denial(() => assertGrant(grant))).toBe("grant_expired");
  });

  it("counts uses and refuses beyond the budget", () => {
    const grant = mint();
    for (let i = 0; i < BUDGET.maxUses; i += 1) assertGrant(grant);
    expect(denial(() => assertGrant(grant))).toBe("budget_exceeded");
  });

  it("counts requests against the request budget and does not charge a refused call", () => {
    const grant = mint("httpx", [HOST_WWW], buildScope(), { ...BUDGET, maxRequests: 10 });
    assertGrant(grant, { requests: 6, target: HOST_WWW });
    expect(denial(() => assertGrant(grant, { requests: 5, target: HOST_WWW }))).toBe("budget_exceeded");
    assertGrant(grant, { requests: 4, target: HOST_WWW });
    expect(denial(() => assertGrant(grant, { requests: 1, target: HOST_WWW }))).toBe("budget_exceeded");
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])("refuses a malformed request count %s", (requests) => {
    expect(denial(() => assertGrant(mint(), { requests, target: HOST_WWW }))).toBe("budget_invalid");
  });

  it("stops at once when active mode is switched off, the kill file appears, or the scan is cancelled", () => {
    const grant = mint();
    assertGrant(grant);
    h.state.cancelled.add("scan-1");
    expect(denial(() => assertGrant(grant))).toBe("scan_cancelled");
    h.state.cancelled.clear();
    h.state.killed = true;
    h.clock.ms += 1_001; // the cheap poll re-probes after its ttl
    expect(denial(() => assertGrant(grant))).toBe("kill_switch");
    h.state.killed = false;
    h.clock.ms += 1_001;
    assertGrant(grant);
    h.state.enabled = false;
    expect(denial(() => assertGrant(grant))).toBe("disabled");
  });
});

describe("mintGrant: refusals", () => {
  it("refuses while ACTIVE_MODE_ENABLED is off, with a 404 and without touching the audit table", () => {
    h.state.enabled = false;
    expect(denial(() => mint())).toBe("disabled");
    expect(toApiError(new ActiveDeniedError("disabled")).status).toBe(404);
    expect(h.audit.recent(10)).toEqual([]);
  });

  it("refuses while the kill file exists, even if the cached poll still says clear", () => {
    h.deps.killSwitch.refresh();
    h.state.killed = true;
    expect(h.deps.killSwitch.isTripped()).toBe(false); // cached
    expect(denial(() => mint())).toBe("kill_switch");
    expect(toApiError(new ActiveDeniedError("kill_switch")).status).toBe(403);
  });

  it("refuses a cancelled scan", () => {
    h.state.cancelled.add("scan-1");
    expect(denial(() => mint())).toBe("scan_cancelled");
  });

  it("refuses a scope whose content was changed after the digest was computed", () => {
    const scope = buildScope();
    const tampered: ScopeSnapshot = { ...scope, hosts: [...scope.hosts, { host: "evil.example.net", tiers: ["L"], proofs: [DOMAIN_PROOF] }] };
    expect(denial(() => mint("httpx", [{ kind: "host", host: "evil.example.net" }], tampered))).toBe("scope_mismatch");
    const retiered: ScopeSnapshot = { ...scope, hosts: [{ host: "api.example.com", tiers: ["L", "O"], proofs: [DOMAIN_PROOF] }, scope.hosts[0] as ScopeSnapshot["hosts"][number]] };
    expect(denial(() => mint("nuclei", [HOST_API], retiered))).toBe("scope_mismatch");
  });

  it("refuses a scope whose digest differs from the stored one, or whose scan is unknown", () => {
    const other = buildScope({ hosts: [{ host: "www.example.com", tiers: ["L"], proofs: [DOMAIN_PROOF] }] });
    h.state.stored.set("scan-1", other.digest);
    expect(denial(() => mint())).toBe("scope_mismatch");
    h.state.stored.delete("scan-1");
    expect(denial(() => mint())).toBe("scope_mismatch");
  });

  it("does not depend on the order of hosts, ips, tiers or ports when digesting", () => {
    const a = buildScope();
    const b = buildScope({ hosts: [...a.hosts].reverse().map((x) => ({ ...x, tiers: [...x.tiers].reverse() })) });
    expect(b.digest).toBe(a.digest);
    expect(buildScope({ ownerId: "owner-b" }).digest).not.toBe(a.digest);
  });

  it("refuses an expired or future-dated scope", () => {
    const expired = buildScope({ expiresAt: iso(T0 - 1) });
    h.state.stored.set("scan-1", expired.digest);
    expect(denial(() => mint("httpx", [HOST_WWW], expired))).toBe("scope_expired");
    const future = buildScope({ computedAt: iso(T0 + 10 * 60_000) });
    h.state.stored.set("scan-1", future.digest);
    expect(denial(() => mint("httpx", [HOST_WWW], future))).toBe("scope_expired");
  });

  it("refuses malformed scopes, including a port scan tier on a host and unknown fields", () => {
    const portScanHost = { ...buildScope(), hosts: [{ host: "www.example.com", tiers: ["P"], proofs: [DOMAIN_PROOF] }] } as unknown as ScopeSnapshot;
    expect(denial(() => mint("httpx", [HOST_WWW], portScanHost))).toBe("invalid_request");
    const extra = { ...buildScope(), admin: true } as unknown as ScopeSnapshot;
    expect(denial(() => mint("httpx", [HOST_WWW], extra))).toBe("invalid_request");
    const privateIp = buildScope({ ips: [{ ip: "10.0.0.5", tiers: ["P"], ports: [80], proofs: [IP_PROOF] }] });
    expect(denial(() => mint("portscan", [{ kind: "ip", ip: "10.0.0.5" }], privateIp))).toBe("invalid_request");
    expect(denial(() => mint("httpx", [HOST_WWW], null as unknown as ScopeSnapshot))).toBe("invalid_request");
  });

  it("refuses unknown or malformed tool ids", () => {
    expect(denial(() => mint("nmap"))).toBe("unknown_tool");
    expect(denial(() => mint("../httpx"))).toBe("unknown_tool");
    expect(denial(() => mint("HTTPX"))).toBe("unknown_tool");
    expect(denial(() => mint(42 as unknown as string))).toBe("unknown_tool");
  });

  it("refuses targets that are not in the scope", () => {
    expect(denial(() => mint("httpx", [{ kind: "host", host: "mail.example.com" }]))).toBe("target_not_in_scope");
    expect(denial(() => mint("portscan", [{ kind: "ip", ip: "93.184.216.35" }]))).toBe("target_not_in_scope");
    expect(denial(() => mint("portscan", [{ kind: "ip", ip: "93.184.216.34", ports: [8080] }]))).toBe("target_not_in_scope");
  });

  it("refuses a tier the target does not carry", () => {
    expect(denial(() => mint("nuclei", [HOST_API]))).toBe("tier_insufficient");
    expect(denial(() => mint("nuclei", [HOST_WWW, HOST_API]))).toBe("tier_insufficient");
    expect(denial(() => mint("portscan", [HOST_WWW]))).toBe("tier_insufficient");
    expect(denial(() => mint("httpx", [IP_TARGET]))).toBe("tier_insufficient");
  });

  it.each<[string, unknown]>([
    ["a flag-shaped name", { kind: "host", host: "-oN.example.com" }],
    ["whitespace", { kind: "host", host: "www.example.com -p 1-65535" }],
    ["uppercase", { kind: "host", host: "WWW.example.com" }],
    ["a trailing dot", { kind: "host", host: "www.example.com." }],
    ["an IPv4 literal as host", { kind: "host", host: "93.184.216.34" }],
    ["a single label", { kind: "host", host: "localhost" }],
    ["a unicode name", { kind: "host", host: "wwv.exаmple.com" }],
    ["a loopback ip", { kind: "ip", ip: "127.0.0.1" }],
    ["a private ip", { kind: "ip", ip: "192.168.1.1" }],
    ["a metadata ip", { kind: "ip", ip: "169.254.169.254" }],
    ["a non-canonical ip", { kind: "ip", ip: "0x5d.184.216.34" }],
    ["an unknown kind", { kind: "cidr", cidr: "93.184.216.0/24" }],
    ["an extra field", { kind: "host", host: "www.example.com", args: ["-x"] }],
    ["a port out of range", { kind: "ip", ip: "93.184.216.34", ports: [70000] }],
  ])("refuses a malformed target: %s", (_name, target) => {
    expect(denial(() => mint("httpx", [target as ActiveTarget]))).toBe("invalid_request");
  });

  it("refuses empty, duplicate and over-cap target lists", () => {
    expect(denial(() => mint("httpx", []))).toBe("invalid_request");
    expect(denial(() => mint("httpx", [HOST_WWW, HOST_WWW]))).toBe("invalid_request");
    h.config.caps = { ...h.config.caps, maxHosts: 1 };
    expect(denial(() => mint("httpx", [HOST_WWW, HOST_API]))).toBe("invalid_request");
    h.config.caps = { ...h.config.caps, maxHosts: 25, maxPortsPerIp: 1 };
    expect(denial(() => mint("portscan", [IP_TARGET]))).toBe("target_not_in_scope");
  });

  it("refuses when an ownership proof is missing, lapsed, revoked, expired or not re-checked recently", () => {
    const key = `${OWNER}|domain|example.com`;
    const good = h.state.records.get(key) as VerificationRecord;
    const cases: [string, VerificationRecord | undefined, DenyReason][] = [
      ["missing", undefined, "verification_missing"],
      ["lapsed", { ...good, status: "lapsed" }, "verification_stale"],
      ["revoked", { ...good, status: "revoked" }, "verification_stale"],
      ["expired", { ...good, expiresAt: iso(T0) }, "verification_stale"],
      ["last check too old", { ...good, lastCheckedAt: iso(T0 - HARD_CAPS.verificationFreshMs - 1) }, "verification_stale"],
      ["last check in the future", { ...good, lastCheckedAt: iso(T0 + HARD_CAPS.clockSkewMs + 1) }, "verification_stale"],
      ["unparsable dates", { ...good, lastCheckedAt: "yesterday", expiresAt: "never" }, "verification_stale"],
    ];
    for (const [name, record, reason] of cases) {
      if (record) h.state.records.set(key, record);
      else h.state.records.delete(key);
      expect(denial(() => mint()), name).toBe(reason);
    }
    h.state.records.set(key, good);
    mint();
  });

  it("scopes verification to the owner: another owner's proof does not authorise this scope", () => {
    h.state.records.clear();
    h.state.records.set("owner-b|domain|example.com", { status: "verified", lastCheckedAt: iso(T0), expiresAt: iso(T0 + 86_400_000) });
    expect(denial(() => mint())).toBe("verification_missing");
  });

  it("requires every proof behind a target, not just the first", () => {
    const scope = buildScope({ hosts: [{ host: "www.example.com", tiers: ["L"], proofs: [DOMAIN_PROOF, { kind: "host", value: "www.example.com" }] }] });
    h.state.stored.set("scan-1", scope.digest);
    expect(denial(() => mint("httpx", [HOST_WWW], scope))).toBe("verification_missing");
  });

  it.each<[string, unknown]>([
    ["zero uses", { ...BUDGET, maxUses: 0 }],
    ["uses above the hard cap", { ...BUDGET, maxUses: HARD_CAPS.maxUsesPerGrant + 1 }],
    ["requests above the hard cap", { ...BUDGET, maxRequests: HARD_CAPS.maxRequestsPerGrant + 1 }],
    ["rate above the hard cap", { ...BUDGET, ratePerSec: HARD_CAPS.maxRatePerSec + 1 }],
    ["lifetime above the hard cap", { ...BUDGET, timeoutMs: HARD_CAPS.maxGrantMs + 1 }],
    ["NaN rate", { ...BUDGET, ratePerSec: Number.NaN }],
    ["fractional uses", { ...BUDGET, maxUses: 1.5 }],
    ["unknown field", { ...BUDGET, unlimited: true }],
    ["missing field", { maxUses: 1 }],
    ["not an object", 5],
  ])("refuses an invalid budget: %s", (_name, budget) => {
    expect(denial(() => mint("httpx", [HOST_WWW], buildScope(), budget as Budget))).toBe("budget_invalid");
  });

  it("audits refusals as grant_denied (reason only) but never lets a failing denial row mask the refusal", () => {
    h.state.cancelled.add("scan-1");
    expect(denial(() => mint())).toBe("scan_cancelled");
    const rows = h.audit.forScan("scan-1");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ action: "grant_denied", outcome: "denied", tool: "httpx" });
    expect(JSON.parse(rows[0]?.detail ?? "{}")).toEqual({ reason: "scan_cancelled" });

    h.handle.sqlite.exec("DROP TABLE active_audit");
    expect(denial(() => mint())).toBe("scan_cancelled");
  });
});

describe("write-before-act: a missing audit row blocks the grant", () => {
  it("throws ActiveAuditError and mints nothing when the insert fails", () => {
    h.handle.sqlite.exec("DROP TABLE active_audit");
    let thrown: unknown;
    try {
      mint();
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(ActiveAuditError);
    expect((thrown as ActiveAuditError).reason).toBe("audit_failed");
    expect(thrown).toBeInstanceOf(ActiveDeniedError);
  });

  it("does not hand out a grant when a custom audit log throws, and the throw happens before any grant exists", () => {
    const failing: ActiveAuditLog = {
      record: vi.fn(() => {
        throw new ActiveAuditError(new Error("disk full"));
      }),
      recent: () => [],
      forScan: () => [],
      verifyIntegrity: () => ({ ok: true, checked: 0, missingGuards: [], keyed: false, unkeyedRows: 0, unverifiableRows: 0, currentKeyRows: 0 }),
      flushHealNotices: () => 0,
      recordKeyRotation: () => {
        throw new Error("not used");
      },
      chainKeyId: undefined,
    };
    const deps: GrantDeps = { ...h.deps, audit: failing };
    expect(denial(() => mintGrant(buildScope(), "httpx", [HOST_WWW], BUDGET, deps))).toBe("audit_failed");
    expect(failing.record).toHaveBeenCalledTimes(1);
    expect(failing.record).toHaveBeenCalledWith(expect.objectContaining({ action: "grant_minted" }), expect.any(Date));
  });

  it("records the audit row before the grant becomes usable: a refusal after the row cannot happen", () => {
    const order: string[] = [];
    const real = h.audit;
    const spy: ActiveAuditLog = {
      ...real,
      record: (entry, now) => {
        order.push(`audit:${entry.action}`);
        return real.record(entry, now);
      },
    };
    const grant = mintGrant(buildScope(), "httpx", [HOST_WWW], BUDGET, { ...h.deps, audit: spy });
    order.push("grant-returned");
    assertGrant(grant);
    expect(order).toEqual(["audit:grant_minted", "grant-returned"]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// @fix RA | author: writer-A1  review round RA (M3, M5, m1, m2, m3, m5, m6, m7)
// ---------------------------------------------------------------------------------------------------------------------

describe("RA-M3: hostnames are held to the verification layer's rules", () => {
  it.each([
    "0x7f.0x0.0x0.0x1",
    "0x7f.0x1",
    "127.1",
    "2130706433",
    "0177.0.0.1",
    "metadata.google.internal",
    "foo.local",
    "foo.lan",
    "redis.corp",
    "foo.test",
    "foo.localhost",
    "github.io",
    "co.uk",
    "ex.123",
    "xn--",
    "www.example.com..",
    "Www.example.com",
    "www.example.com.",
  ])("refuses the host %s", (host) => {
    expect(denial(() => mint("httpx", [{ kind: "host", host }]))).toBe("invalid_request");
    const scope = buildScope({ hosts: [{ host, tiers: ["L"], proofs: [DOMAIN_PROOF] }] });
    h.state.stored.set("scan-1", scope.digest);
    expect(denial(() => mint("httpx", [HOST_WWW], scope))).toBe("invalid_request");
  });
});

describe("RA-m6: addresses are canonical", () => {
  it("refuses a second spelling of an IPv6 address (and IPv4 forms) so one address has one key", () => {
    for (const ip of ["2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888%eth0", "2001:4860:4860::8888 ", "::ffff:93.184.216.34", "093.184.216.34"]) {
      expect(denial(() => mint("portscan", [{ kind: "ip", ip, ports: [80] }])), ip).toBe("invalid_request");
    }
  });

  it("accepts the canonical IPv6 spelling when the scope lists it", () => {
    const ip = "2001:4860:4860::8888";
    const scope = buildScope({ ips: [{ ip, tiers: ["P"], ports: [443], proofs: [{ kind: "ip", value: ip }] }] });
    h.state.stored.set("scan-1", scope.digest);
    h.state.records.set(`${OWNER}|ip|${ip}`, { status: "verified", lastCheckedAt: iso(T0 - 1000), expiresAt: iso(T0 + 86_400_000) });
    expect(mint("portscan", [{ kind: "ip", ip, ports: [443] }], scope).tier).toBe("P");
  });
});

describe("RA-m2 / RA-m3: ports are explicit and proofs cover the target", () => {
  it("refuses a port-scan target without an explicit ports list", () => {
    expect(denial(() => mint("portscan", [{ kind: "ip", ip: "93.184.216.34" }]))).toBe("invalid_request");
    expect(denial(() => mint("portscan", [{ kind: "ip", ip: "93.184.216.34", ports: [] }]))).toBe("invalid_request");
  });

  it("refuses a scope whose proofs do not cover the host or the ip", () => {
    const otherDomain = buildScope({ hosts: [{ host: "www.example.com", tiers: ["L"], proofs: [{ kind: "domain", value: "example.org" }] }] });
    h.state.stored.set("scan-1", otherDomain.digest);
    expect(denial(() => mint("httpx", [HOST_WWW], otherDomain))).toBe("scope_mismatch");
    const suffixTrick = buildScope({ hosts: [{ host: "www.notexample.com", tiers: ["L"], proofs: [DOMAIN_PROOF] }] });
    h.state.stored.set("scan-1", suffixTrick.digest);
    expect(denial(() => mint("httpx", [{ kind: "host", host: "www.notexample.com" }], suffixTrick))).toBe("scope_mismatch");
    const wrongIp = buildScope({ ips: [{ ip: "93.184.216.34", tiers: ["P"], ports: [80], proofs: [{ kind: "ip", value: "93.184.216.35" }] }] });
    h.state.stored.set("scan-1", wrongIp.digest);
    expect(denial(() => mint("portscan", [{ kind: "ip", ip: "93.184.216.34", ports: [80] }], wrongIp))).toBe("scope_mismatch");
  });

  it("accepts the apex itself and a host-kind proof", () => {
    const scope = buildScope({
      hosts: [
        { host: "example.com", tiers: ["L"], proofs: [DOMAIN_PROOF] },
        { host: "files.example.net", tiers: ["L"], proofs: [{ kind: "host", value: "files.example.net" }] },
      ],
    });
    h.state.stored.set("scan-1", scope.digest);
    h.state.records.set(`${OWNER}|host|files.example.net`, { status: "verified", lastCheckedAt: iso(T0), expiresAt: iso(T0 + 86_400_000) });
    expect(mint("httpx", [{ kind: "host", host: "example.com" }, { kind: "host", host: "files.example.net" }], scope).targets).toHaveLength(2);
  });
});

describe("RA-m5: strict timestamps and code-unit ordering", () => {
  it.each(["1", "99999", "Jan 1 2999", "2026-03-01", "2026-03-01T12:00:00+02:00", "2026-03-01 12:00:00Z", "2026-02-30T00:00:00.000Z", "2026-03-01T12:00:00.0000Z"])(
    "refuses the scope timestamp %j",
    (value) => {
      const scope = buildScope({ expiresAt: value });
      h.state.stored.set("scan-1", scope.digest);
      expect(denial(() => mint("httpx", [HOST_WWW], scope))).toBe("invalid_request");
    },
  );

  it("treats an unparsable verification timestamp as stale, and digests independently of order", () => {
    const key = `${OWNER}|domain|example.com`;
    h.state.records.set(key, { status: "verified", lastCheckedAt: "1", expiresAt: iso(T0 + 86_400_000) });
    expect(denial(() => mint())).toBe("verification_stale");
    const a = buildScope({ hosts: [{ host: "www.example.com", tiers: ["L"], proofs: [DOMAIN_PROOF] }, { host: "zeta.example.com", tiers: ["L"], proofs: [DOMAIN_PROOF] }] });
    const { digest, ...body } = a;
    expect(computeScopeDigest({ ...body, hosts: [...body.hosts].reverse() })).toBe(digest);
  });
});

describe("RA-m1: lifetime is clamped and re-checked on every call", () => {
  it("never outlives the scope", () => {
    const scope = buildScope({ expiresAt: iso(T0 + 30_000) });
    h.state.stored.set("scan-1", scope.digest);
    const grant = mint("httpx", [HOST_WWW], scope);
    expect(grant.expiresAt).toBe(iso(T0 + 30_000));
    h.clock.ms = T0 + 29_999;
    assertGrant(grant);
    h.clock.ms = T0 + 30_000;
    expect(denial(() => assertGrant(grant))).toBe("grant_expired");
  });

  it("never outlives the freshness of the proofs it rests on", () => {
    const key = `${OWNER}|domain|example.com`;
    const good = h.state.records.get(key) as VerificationRecord;
    h.state.records.set(key, { ...good, lastCheckedAt: iso(T0 - HARD_CAPS.verificationFreshMs + 20_000) });
    const grant = mint();
    expect(grant.expiresAt).toBe(iso(T0 + 20_000));
  });

  it("never outlives the expiry of a proof", () => {
    const key = `${OWNER}|domain|example.com`;
    const good = h.state.records.get(key) as VerificationRecord;
    h.state.records.set(key, { ...good, expiresAt: iso(T0 + 5_000) });
    expect(mint().expiresAt).toBe(iso(T0 + 5_000));
  });

  it("ends when the monotonic clock says so, even if the wall clock was stepped back", () => {
    const grant = mint();
    assertGrant(grant);
    const deps = h.deps;
    let wall = T0;
    let mono = T0;
    const stepped: GrantDeps = { ...deps, now: () => new Date(wall), monotonic: () => mono };
    const g2 = mintGrant(buildScope(), "httpx", [HOST_WWW], { ...BUDGET, maxRequests: 100 }, stepped);
    assertGrant(g2);
    wall = T0 - 3_600_000; // NTP steps the clock back an hour
    mono = T0 + 61_000;
    expect(denial(() => assertGrant(g2))).toBe("grant_expired");
    mono = T0 - 1; // a monotonic clock that goes backwards is treated as expired too
    expect(denial(() => assertGrant(g2))).toBe("grant_expired");
  });

  it("stops working as soon as a proof is revoked, lapses or disappears, or the stored scope is replaced", () => {
    const key = `${OWNER}|domain|example.com`;
    const good = h.state.records.get(key) as VerificationRecord;
    const grant = mint();
    assertGrant(grant);
    h.state.records.set(key, { ...good, status: "revoked" });
    expect(denial(() => assertGrant(grant))).toBe("verification_stale");
    h.state.records.set(key, { ...good, status: "lapsed" });
    expect(denial(() => assertGrant(grant))).toBe("verification_stale");
    h.state.records.set(key, { ...good, expiresAt: iso(T0 - 1) });
    expect(denial(() => assertGrant(grant))).toBe("verification_stale");
    h.state.records.delete(key);
    expect(denial(() => assertGrant(grant))).toBe("verification_missing");
    h.state.records.set(key, good);
    assertGrant(grant);
    h.state.stored.set("scan-1", "f".repeat(64));
    expect(denial(() => assertGrant(grant))).toBe("scope_mismatch");
  });
});

describe("RA-M5: ledger and rate", () => {
  it("refuses repeated minting once the per-target ceiling is spent", () => {
    const big: Budget = { ...BUDGET, maxRequests: HARD_CAPS.maxRequestsPerTarget / 2 };
    mint("httpx", [HOST_WWW], buildScope(), big);
    mint("httpx", [HOST_WWW], buildScope(), big);
    expect(denial(() => mint("httpx", [HOST_WWW], buildScope(), { ...big, maxRequests: 1 }))).toBe("budget_exceeded");
    // another target of the same scan still has its own allowance
    mint("httpx", [HOST_API], buildScope(), big);
  });

  it("splits a grant's requests over its targets and enforces the per-scan request ceiling and grant count", () => {
    const scope = buildScope();
    h.deps.ledger = createMemoryLedger({ maxGrantsPerScan: 3, maxRequestsPerScan: 250, maxRequestsPerTarget: 100, maxScans: 10 });
    const hundred: Budget = { ...BUDGET, maxRequests: 100 };
    mint("httpx", [HOST_WWW, HOST_API], scope, hundred); // 50 per target
    mint("httpx", [HOST_WWW, HOST_API], scope, hundred); // 100 per target
    expect(denial(() => mint("httpx", [HOST_WWW], scope, { ...BUDGET, maxRequests: 1 }))).toBe("budget_exceeded");
    h.deps.ledger = createMemoryLedger({ maxGrantsPerScan: 2, maxRequestsPerScan: 10_000, maxRequestsPerTarget: 10_000, maxScans: 10 });
    mint("httpx", [HOST_WWW], scope);
    mint("httpx", [HOST_WWW], scope);
    expect(denial(() => mint("httpx", [HOST_WWW], scope))).toBe("budget_exceeded");
  });

  it("does not keep the reservation when the audit row cannot be written", () => {
    h.deps.ledger = createMemoryLedger({ maxGrantsPerScan: 1, maxRequestsPerScan: 1000, maxRequestsPerTarget: 1000, maxScans: 10 });
    h.handle.sqlite.exec("DROP TABLE active_audit");
    expect(denial(() => mint())).toBe("audit_failed");
    expect(denial(() => mint())).toBe("audit_failed"); // would be budget_exceeded if the first reservation had leaked
  });

  it("enforces ratePerSec with a two-second burst and refills over time", () => {
    const grant = mint("httpx", [HOST_WWW], buildScope(), { ...BUDGET, ratePerSec: 10, maxUses: 100, maxRequests: 1_000 });
    assertGrant(grant, { requests: 20, target: HOST_WWW }); // burst = 2 s
    expect(denial(() => assertGrant(grant, { requests: 1, target: HOST_WWW }))).toBe("rate_limited");
    h.clock.ms += 500;
    assertGrant(grant, { requests: 5, target: HOST_WWW });
    expect(denial(() => assertGrant(grant, { requests: 1, target: HOST_WWW }))).toBe("rate_limited");
    h.clock.ms += 10_000;
    expect(denial(() => assertGrant(grant, { requests: 21, target: HOST_WWW }))).toBe("batch_too_large"); // never above the burst: split the batch
    assertGrant(grant, { requests: 20, target: HOST_WWW });
    assertGrant(grant); // zero requests are never rate limited
  });

  it("lets the orchestrator release a finished scan", () => {
    const ledger = createMemoryLedger({ maxGrantsPerScan: 1, maxRequestsPerScan: 1000, maxRequestsPerTarget: 1000, maxScans: 10 });
    h.deps.ledger = ledger;
    mint();
    expect(denial(() => mint())).toBe("budget_exceeded");
    ledger.release("scan-1");
    mint();
  });
});

describe("RA-m7: the registry is private to its module instance", () => {
  it("a second copy of the module does not recognise grants minted by the first (fail closed)", async () => {
    const grant = mint();
    assertGrant(grant);
    vi.resetModules();
    const fresh = await import("./assertGrant");
    // The error class is also a fresh copy after resetModules, so compare by shape instead of instanceof.
    expect(() => fresh.assertGrant(grant)).toThrow(expect.objectContaining({ reason: "not_a_grant" }));
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// @fix RA2 | author: writer-A1  review round RA2 (n6, n7, n8, n9)
// ---------------------------------------------------------------------------------------------------------------------

describe("RA2-n6: requests are charged to the target that receives them", () => {
  const two = (): ActiveGrant => mint("httpx", [HOST_WWW, HOST_API], buildScope(), { ...BUDGET, maxRequests: 100, ratePerSec: 200, maxUses: 50 });

  it("lets one target consume only its share of maxRequests, even if the grant total is not exhausted", () => {
    const grant = two();
    assertGrant(grant, { target: HOST_WWW, requests: 50 });
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 1 }))).toBe("budget_exceeded");
    assertGrant(grant, { target: HOST_API, requests: 50 });
    expect(denial(() => assertGrant(grant, { target: HOST_API, requests: 1 }))).toBe("budget_exceeded");
  });

  it("accepts the target as an object or as its key, and charges several targets in one call", () => {
    const grant = two();
    assertGrant(grant, { target: "h:www.example.com", requests: 10 });
    assertGrant(grant, { byTarget: { "h:www.example.com": 5, "h:api.example.com": 20 } });
    assertGrant(grant, { target: HOST_API, requests: 30 });
    expect(denial(() => assertGrant(grant, { target: HOST_API, requests: 1 }))).toBe("budget_exceeded");
    assertGrant(grant, { target: HOST_WWW, requests: 35 });
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 1 }))).toBe("budget_exceeded");
  });

  it("refuses a target that is not in the grant, a missing target, and mixed forms", () => {
    const grant = two();
    expect(denial(() => assertGrant(grant, { target: { kind: "host", host: "mail.example.com" }, requests: 1 }))).toBe("target_not_in_scope");
    expect(denial(() => assertGrant(grant, { target: "h:mail.example.com", requests: 1 }))).toBe("target_not_in_scope");
    expect(denial(() => assertGrant(grant, { byTarget: { "h:www.example.com": 1, "i:93.184.216.34": 1 } }))).toBe("target_not_in_scope");
    expect(denial(() => assertGrant(grant, { requests: 5 }))).toBe("invalid_request");
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 1, byTarget: {} }))).toBe("invalid_request");
    expect(denial(() => assertGrant(grant, { byTarget: { "h:www.example.com": -1 } }))).toBe("budget_invalid");
  });

  it("does not charge anything when a multi-target call is refused part-way", () => {
    const grant = two();
    expect(denial(() => assertGrant(grant, { byTarget: { "h:www.example.com": 40, "h:api.example.com": 60 } }))).toBe("budget_exceeded");
    assertGrant(grant, { byTarget: { "h:www.example.com": 50, "h:api.example.com": 50 } });
  });

  it("needs no target for a call that spends no requests", () => {
    assertGrant(two());
    assertGrant(two(), { requests: 0 });
  });
});

describe("RA2-n8: batches larger than the burst are refused for good, with a clear reason", () => {
  it("answers batch_too_large (split it) instead of rate_limited forever, and exposes the limit", () => {
    const grant = mint("httpx", [HOST_WWW], buildScope(), { ...BUDGET, ratePerSec: 1, maxRequests: 100 });
    expect(maxBatchRequests(grant)).toBe(2);
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 3 }))).toBe("batch_too_large");
    h.clock.ms += 30_000; // waiting cannot help
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 3 }))).toBe("batch_too_large");
    assertGrant(grant, { target: HOST_WWW, requests: maxBatchRequests(grant) });
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 1 }))).toBe("rate_limited");
    h.clock.ms += 1_000;
    assertGrant(grant, { target: HOST_WWW, requests: 1 });
  });

  it("allows a batch of exactly the capacity and floors a fractional rate", () => {
    const grant = mint("httpx", [HOST_WWW], buildScope(), { ...BUDGET, ratePerSec: 2.6, maxRequests: 100 });
    expect(maxBatchRequests(grant)).toBe(5);
    expect(denial(() => assertGrant(grant, { target: HOST_WWW, requests: 6 }))).toBe("batch_too_large");
    assertGrant(grant, { target: HOST_WWW, requests: 5 });
  });
});

describe("RA2-n7: the ledger never silently forgets a scan", () => {
  const limits = { maxGrantsPerScan: 3, maxRequestsPerScan: 1_000, maxRequestsPerTarget: 1_000, maxScans: 2 };
  const req = (scanId: string) => ({ scanId, targetKeys: ["h:a.example.com"], maxRequests: 10 });

  it("refuses new scans when the table is full instead of evicting the oldest", () => {
    const ledger = createMemoryLedger(limits);
    expect(ledger.reserve(req("a"))).toBeDefined();
    expect(ledger.reserve(req("a"))).toBeDefined();
    expect(ledger.reserve(req("a"))).toBeDefined();
    expect(ledger.reserve(req("a"))).toBeUndefined(); // scan a is at its grant cap
    expect(ledger.reserve(req("b"))).toBeDefined();
    expect(ledger.reserve(req("c"))).toBeUndefined(); // full: refused, a is NOT evicted
    expect(ledger.reserve(req("a"))).toBeUndefined(); // a still remembers its spend
    expect(ledger.reserve(req("b"))).toBeDefined(); // existing scans keep working
  });

  it("frees a slot only through release, and a refused first reservation does not occupy one", () => {
    const ledger = createMemoryLedger(limits);
    expect(ledger.reserve({ ...req("a"), maxRequests: 5_000 })).toBeUndefined();
    expect(ledger.reserve({ ...req("b"), maxRequests: 5_000 })).toBeUndefined();
    expect(ledger.reserve(req("c"))).toBeDefined();
    expect(ledger.reserve(req("d"))).toBeDefined();
    expect(ledger.reserve(req("e"))).toBeUndefined();
    ledger.release("c");
    expect(ledger.reserve(req("e"))).toBeDefined();
  });

  it("surfaces a full ledger to mintGrant as budget_exceeded", () => {
    h.deps.ledger = createMemoryLedger({ ...limits, maxScans: 1 });
    h.deps.ledger.reserve(req("other-scan"));
    expect(denial(() => mint())).toBe("budget_exceeded");
  });
});

describe("RA2-n9: refusals are audited, but not without bound", () => {
  it("writes at most 20 grant_denied rows per scan per minute and persists the suppressed total when the window closes", () => {
    h.state.cancelled.add("scan-1");
    for (let i = 0; i < 50; i += 1) expect(denial(() => mint())).toBe("scan_cancelled");
    expect(h.audit.forScan("scan-1")).toHaveLength(20);
    h.clock.ms += 61_000;
    expect(denial(() => mint())).toBe("scan_cancelled");
    const rows = h.audit.forScan("scan-1");
    expect(rows).toHaveLength(22); // 20 + the summary of the closed window + the new refusal
    expect(JSON.parse(rows[20]?.detail ?? "{}")).toEqual({ summary: true, suppressedRefusals: 30, windowMs: 60_000 });
    expect(JSON.parse(rows[21]?.detail ?? "{}")).toEqual({ reason: "scan_cancelled" });
  });

  it("a burst followed by silence still records its total: on a timer, and on flushDenialSummaries at scan end", () => {
    vi.useFakeTimers();
    try {
      h.state.cancelled.add("scan-1");
      for (let i = 0; i < 30; i += 1) denial(() => mint());
      expect(h.audit.forScan("scan-1")).toHaveLength(20);
      vi.advanceTimersByTime(61_000); // nothing else happens: the timer closes the window
      const rows = h.audit.forScan("scan-1");
      expect(rows).toHaveLength(21);
      expect(JSON.parse(rows[20]?.detail ?? "{}")).toMatchObject({ summary: true, suppressedRefusals: 10 });
      // scan end: the orchestrator flushes explicitly
      for (let i = 0; i < 5; i += 1) denial(() => mint());
      flushDenialSummaries("scan-1");
      const after = h.audit.forScan("scan-1");
      expect(after).toHaveLength(22);
      expect(JSON.parse(after[21]?.detail ?? "{}")).toMatchObject({ summary: true, suppressedRefusals: 5 });
      flushDenialSummaries();
      expect(h.audit.forScan("scan-1")).toHaveLength(22); // nothing pending, nothing written
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps the budget per scan", () => {
    h.state.cancelled.add("scan-1");
    for (let i = 0; i < 30; i += 1) denial(() => mint());
    const other = buildScope({ scanId: "scan-2" });
    h.state.stored.set("scan-2", other.digest);
    h.state.cancelled.add("scan-2");
    expect(denial(() => mint("httpx", [HOST_WWW], other))).toBe("scan_cancelled");
    expect(h.audit.forScan("scan-2")).toHaveLength(1);
  });
});
