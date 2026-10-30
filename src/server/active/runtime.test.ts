// @part A1 Active-mode foundation | author: writer-A1
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parseEnv, resetEnvForTests } from "../core/env";
import { resetDbForTests } from "../db/client";
import { assertGrant } from "./assertGrant";
import { ActiveDeniedError } from "./errors";
import { computeScopeDigest, type ScopeSnapshot } from "./grantTypes";
import { resetKillSwitchForTests } from "./killswitch";
import { configureGrantBackends, getGrantDeps, getGrantLedger, requestGrant, resetGrantRuntimeForTests } from "./runtime";

const GOOD_SECRET = "aB3dE5gH7jK9mN1pQ3sT5vX7zC9fL2wY";
const SAVED = { ...process.env };
const NOW = Date.now();
const iso = (ms: number): string => new Date(ms).toISOString();

function scope(): ScopeSnapshot {
  const body: Omit<ScopeSnapshot, "digest"> = {
    scanId: "scan-rt",
    investigationId: "inv-rt",
    ownerId: "owner-rt",
    computedAt: iso(NOW - 1_000),
    expiresAt: iso(NOW + 10 * 60_000),
    hosts: [{ host: "www.example.com", tiers: ["L"], proofs: [{ kind: "domain", value: "example.com" }] }],
    ips: [],
  };
  return { ...body, digest: computeScopeDigest(body) };
}

// @fix RA-M4 | author: writer-A1
describe("runtime: the one place that builds GrantDeps", () => {
  beforeEach(() => {
    process.env["DATABASE_PATH"] = ":memory:";
    process.env["ACTIVE_MODE_ENABLED"] = "1";
    process.env["ACTIVE_VERIFY_SECRET"] = GOOD_SECRET;
    process.env["ACTIVE_KILL_FILE"] = "./data/apo-test-no-such-kill-file";
    resetEnvForTests();
    resetDbForTests();
    resetKillSwitchForTests();
    resetGrantRuntimeForTests();
  });
  afterEach(() => {
    for (const k of Object.keys(process.env)) if (!(k in SAVED)) delete process.env[k];
    Object.assign(process.env, SAVED);
    resetEnvForTests();
    resetDbForTests();
    resetKillSwitchForTests();
    resetGrantRuntimeForTests();
  });

  it("refuses with `disabled` until the service layer has registered its backends", () => {
    expect(() => getGrantDeps()).toThrow(ActiveDeniedError);
    expect(() => requestGrant(scope(), "httpx", [{ kind: "host", host: "www.example.com" }], { maxUses: 1, maxRequests: 10, ratePerSec: 5, timeoutMs: 5_000 })).toThrow(
      expect.objectContaining({ reason: "disabled" }),
    );
  });

  it("builds deps from the real singletons and mints through them", () => {
    const s = scope();
    const verified = { status: "verified" as const, lastCheckedAt: iso(NOW - 1_000), expiresAt: iso(NOW + 86_400_000) };
    configureGrantBackends({
      verifications: { find: () => verified },
      scans: { isCancelled: () => false, scopeDigest: () => s.digest },
      toolTier: (tool) => (tool === "httpx" ? "L" : undefined),
    });
    const deps = getGrantDeps();
    expect(getGrantDeps()).toBe(deps);
    expect(deps.ledger).toBe(getGrantLedger());
    expect(deps.config().enabled).toBe(true);
    const grant = requestGrant(s, "httpx", [{ kind: "host", host: "www.example.com" }], { maxUses: 2, maxRequests: 10, ratePerSec: 5, timeoutMs: 5_000 });
    assertGrant(grant);
    expect(deps.audit.forScan("scan-rt").map((r) => r.action)).toEqual(["grant_minted"]);
  });

  it("configures the backends only once", () => {
    const backends = { verifications: { find: () => undefined }, scans: { isCancelled: () => false, scopeDigest: () => undefined }, toolTier: () => undefined };
    configureGrantBackends(backends);
    expect(() => configureGrantBackends(backends)).toThrow(/already configured/);
  });

  it("honours the environment switch of the real configuration", () => {
    process.env["ACTIVE_MODE_ENABLED"] = "0";
    delete process.env["ACTIVE_VERIFY_SECRET"];
    resetEnvForTests();
    expect(parseEnv(process.env).active.enabled).toBe(false);
    configureGrantBackends({ verifications: { find: () => undefined }, scans: { isCancelled: () => false, scopeDigest: () => undefined }, toolTier: () => "L" });
    expect(() => requestGrant(scope(), "httpx", [{ kind: "host", host: "www.example.com" }], { maxUses: 1, maxRequests: 10, ratePerSec: 5, timeoutMs: 5_000 })).toThrow(
      expect.objectContaining({ reason: "disabled" }),
    );
  });
});
