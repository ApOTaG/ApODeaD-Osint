// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { getEnv, resetEnvForTests } from "@/server/core/env";
import {
  ANON_MULTIPLIER, CREATE_ATTEMPT_LIMIT_PER_MIN, canonicalClientIp, classifyRequest, createApiRateLimiter, forwardedClient, headerFingerprint,
  identifyClient, ISSUE_MULTIPLIER, isApiPath, isValidClientId, newClientId, normalizePath, parseFlag, parseHops, parseLimit,
  SlidingWindowLimiter,
} from "./clientRateLimit";

const hdrs = (o: Record<string, string>) => new Headers(o);

describe("SlidingWindowLimiter", () => {
  it("allows up to the limit then blocks with a sensible Retry-After", () => {
    let t = 1_000_000;
    const l = new SlidingWindowLimiter(() => t);
    for (let i = 0; i < 3; i += 1) expect(l.hit("k", 3)?.allowed).toBe(true);
    const blocked = l.hit("k", 3);
    expect(blocked?.allowed).toBe(false);
    expect(blocked?.retryAfterSec).toBeGreaterThanOrEqual(1);
    expect(blocked?.retryAfterSec).toBeLessThanOrEqual(120);
    t += (blocked?.retryAfterSec ?? 0) * 1000;
    expect(l.hit("k", 3)?.allowed).toBe(true);
  });

  it("decays smoothly across windows instead of resetting hard", () => {
    let t = 0;
    const l = new SlidingWindowLimiter(() => t);
    for (let i = 0; i < 10; i += 1) l.hit("k", 10);
    t = 61_000; // just into the next window: previous count still weighs ~98%, so only one more fits
    expect(l.hit("k", 10)?.allowed).toBe(true);
    expect(l.hit("k", 10)?.allowed).toBe(false);
    t = 120_001;
    expect(l.hit("k", 10)?.allowed).toBe(true);
  });

  it("isolates keys and reports remaining", () => {
    const l = new SlidingWindowLimiter(() => 0);
    expect(l.hit("a", 2)?.remaining).toBe(1);
    expect(l.hit("a", 2)?.remaining).toBe(0);
    expect(l.hit("a", 2)?.allowed).toBe(false);
    expect(l.hit("b", 2)?.allowed).toBe(true);
  });

  it("a flood of distinct keys cannot evict or reset a live counter", () => {
    const l = new SlidingWindowLimiter(() => 0, 5);
    l.hit("victim", 1);
    expect(l.hit("victim", 1)?.allowed).toBe(false);
    for (let i = 0; i < 1000; i += 1) l.hit(`flood${i}`, 1);
    expect(l.size).toBeLessThanOrEqual(5);
    expect(l.hit("victim", 1)?.allowed).toBe(false); // still blocked: counter survived
    expect(l.hit("brand-new", 1)).toBeNull(); // table full: caller must use the overflow bucket
  });

  it("purges expired entries so the table recovers, and reserved keys always fit", () => {
    let t = 0;
    const l = new SlidingWindowLimiter(() => t, 2);
    l.hit("a", 1);
    l.hit("b", 1);
    expect(l.hit("c", 1)).toBeNull();
    expect(l.hit("global", 5, { reserved: true })?.allowed).toBe(true);
    t = 130_000;
    expect(l.hit("c", 1)?.allowed).toBe(true);
    expect(l.size).toBeLessThanOrEqual(2);
  });
});

describe("canonicalClientIp", () => {
  it("accepts IPv4 and normalises ports/brackets", () => {
    expect(canonicalClientIp("198.51.100.7")).toBe("198.51.100.7");
    expect(canonicalClientIp(" 198.51.100.7:4711 ")).toBe("198.51.100.7");
    expect(canonicalClientIp("[2001:db8::1]:443")).toBe("2001:db8::/64");
  });
  it("keys IPv6 by /64 and collapses IPv4-mapped addresses", () => {
    expect(canonicalClientIp("2001:db8:1:2:aaaa:bbbb:cccc:dddd")).toBe("2001:db8:1:2::/64");
    expect(canonicalClientIp("2001:db8:1:2:1::9")).toBe("2001:db8:1:2::/64");
    expect(canonicalClientIp("::ffff:203.0.113.9")).toBe("203.0.113.9");
  });
  it.each(["a", "deadbeef", "", "unknown", "1.2.3", "01.2.3.4", "256.1.1.1", "1.2.3.4.5", "<script>", "2001:db8::g", "fe80::1%eth0", "0x7f.1"])(
    "rejects junk %j",
    (junk) => {
      expect(canonicalClientIp(junk)).toBeNull();
    },
  );
});

describe("forwardedClient", () => {
  it("takes the Nth entry from the right, ignoring attacker-controlled left entries", () => {
    const h = "1.1.1.1, 2.2.2.2, 198.51.100.7";
    expect(forwardedClient(h, 1)).toBe("198.51.100.7");
    expect(forwardedClient(h, 2)).toBe("2.2.2.2");
    expect(forwardedClient(h, 4)).toBeNull();
    expect(forwardedClient("198.51.100.7", 1)).toBe("198.51.100.7");
  });
  it("rejects oversized or missing headers", () => {
    expect(forwardedClient(null, 1)).toBeNull();
    expect(forwardedClient("1.1.1.1,".repeat(200), 1)).toBeNull();
  });
});

describe("env parsing", () => {
  it("parseFlag matches core/env.ts for TRUSTED_PROXY", () => {
    const original = process.env.TRUSTED_PROXY;
    try {
      for (const v of ["1", "true", "TRUE", " 1 ", "True", "0", "false", "yes", "", "on", "off", "no"]) {
        process.env.TRUSTED_PROXY = v;
        resetEnvForTests();
        expect(parseFlag(v), JSON.stringify(v)).toBe(getEnv().trustedProxy);
      }
      // core/env.ts rejects other values at startup; the Edge-side parser must fail closed (off) for them.
      for (const v of ["2", "maybe"]) {
        process.env.TRUSTED_PROXY = v;
        resetEnvForTests();
        expect(() => getEnv()).toThrow();
        expect(parseFlag(v)).toBe(false);
      }
    } finally {
      if (original === undefined) delete process.env.TRUSTED_PROXY;
      else process.env.TRUSTED_PROXY = original;
      resetEnvForTests();
    }
    expect(parseFlag(undefined)).toBe(false);
  });
  it("parseHops and parseLimit have safe defaults", () => {
    expect(parseHops(undefined)).toBe(1);
    expect(parseHops("2")).toBe(2);
    expect(parseHops("0")).toBe(1);
    expect(parseHops("99")).toBe(1);
    expect(parseHops("x")).toBe(1);
    expect(parseLimit(undefined)).toBe(60);
    expect(parseLimit("abc")).toBe(60);
    expect(parseLimit("0")).toBe(60);
    expect(parseLimit("-5")).toBe(60);
    expect(parseLimit("120")).toBe(120);
  });
});

describe("identifyClient", () => {
  it("verified tier only with TRUSTED_PROXY and a valid right-hand address", () => {
    const h = hdrs({ "x-forwarded-for": "9.9.9.9, 198.51.100.7" });
    expect(identifyClient(h, undefined, { TRUSTED_PROXY: "true" })).toEqual({ tier: "verified", key: "ip:198.51.100.7" });
    expect(identifyClient(h, undefined, { TRUSTED_PROXY: "1", TRUSTED_PROXY_HOPS: "2" }).key).toBe("ip:9.9.9.9");
    expect(identifyClient(h, undefined, {}).tier).toBe("anonymous");
    expect(identifyClient(hdrs({ "x-forwarded-for": "a" }), undefined, { TRUSTED_PROXY: "1" }).tier).toBe("anonymous");
  });
  it("cookie holders use their (verified) id, everyone else the one anonymous identity", () => {
    const id = newClientId();
    expect(isValidClientId(id)).toBe(true);
    expect(identifyClient(hdrs({}), id, {})).toEqual({ tier: "unverified", key: `cid:${id}` });
    expect(identifyClient(hdrs({ "user-agent": "A" }), "bad cookie!", {})).toEqual({ tier: "anonymous", key: "anon" });
    expect(identifyClient(hdrs({ "user-agent": "B" }), undefined, {})).toEqual({ tier: "anonymous", key: "anon" });
    const a = headerFingerprint(hdrs({ "user-agent": "A" }));
    expect(a).toBe(headerFingerprint(hdrs({ "user-agent": "A" })));
    expect(a).not.toBe(headerFingerprint(hdrs({ "user-agent": "B" })));
  });
  it("client ids are random base64url", () => {
    expect(newClientId()).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(newClientId()).not.toBe(newClientId());
    expect(isValidClientId(undefined)).toBe(false);
  });
});

describe("path classification", () => {
  it("exempts health and non-api paths, special-cases create and events", () => {
    expect(classifyRequest("GET", "/api/health")).toBeNull();
    expect(classifyRequest("GET", "/api/health/")).toBeNull();
    expect(classifyRequest("GET", "/investigations/x")).toBeNull();
    expect(classifyRequest("POST", "/api/investigations")).toBe("create");
    expect(classifyRequest("POST", "/api/investigations/")).toBe("create");
    expect(classifyRequest("GET", "/api/investigations")).toBe("api");
    expect(classifyRequest("GET", "/api/investigations/abc/events")).toBe("events");
    expect(classifyRequest("POST", "/api/investigations/abc/cancel")).toBe("api");
  });
  it("normalises encoded and duplicate-slash forms so they cannot dodge the limiter", () => {
    expect(normalizePath("/%61pi/investigations")).toBe("/api/investigations");
    expect(normalizePath("//api//investigations")).toBe("/api/investigations");
    expect(normalizePath("/%E0%A4%A")).toBe("/%E0%A4%A");
    expect(isApiPath("/%61pi/providers")).toBe(true);
    expect(isApiPath("//api/providers")).toBe(true);
    expect(isApiPath("/api")).toBe(true);
    expect(isApiPath("/apix")).toBe(false);
    expect(classifyRequest("POST", "/%61pi/investigations")).toBe("create");
    expect(classifyRequest("POST", "//api/investigations")).toBe("create");
  });
  it("only the exact raw /api/health path is exempt", () => {
    expect(classifyRequest("GET", "/%61pi/health")).toBe("api");
    expect(classifyRequest("GET", "//api/health")).toBe("api");
    expect(classifyRequest("POST", "/api/health")).toBe("api");
  });
});

describe("createApiRateLimiter", () => {
  const trusted = { RATE_LIMIT_PER_MIN: "4", TRUSTED_PROXY: "1" };
  const viaProxy = (method: string, pathname: string, ip: string) => ({
    method, pathname, headers: hdrs({ "x-forwarded-for": `203.0.113.250, ${ip}` }),
  });

  // @fix F1-3 | author: fixer-01
  it("limits POST /api/investigations ATTEMPTS to 30 per minute per client regardless of the general limit", () => {
    const rl = createApiRateLimiter(() => 0);
    const big = { RATE_LIMIT_PER_MIN: "1000", TRUSTED_PROXY: "1" };
    for (let i = 0; i < CREATE_ATTEMPT_LIMIT_PER_MIN; i += 1) expect(rl.check(viaProxy("POST", "/api/investigations", "1.1.1.1"), big).limited).toBe(false);
    const d = rl.check(viaProxy("POST", "/api/investigations", "1.1.1.1"), big);
    expect(d.limited).toBe(true);
    expect(d.limit).toBe(CREATE_ATTEMPT_LIMIT_PER_MIN);
    expect(d.retryAfterSec).toBeGreaterThan(0);
    expect(rl.check(viaProxy("POST", "/api/investigations", "2.2.2.2"), big).limited).toBe(false);
  });

  it("applies the env limit per verified client, never to health", () => {
    const rl = createApiRateLimiter(() => 0);
    for (let i = 0; i < 4; i += 1) expect(rl.check(viaProxy("GET", "/api/providers", "3.3.3.3"), trusted).limited).toBe(false);
    expect(rl.check(viaProxy("GET", "/api/providers", "3.3.3.3"), trusted).limited).toBe(true);
    expect(rl.check(viaProxy("GET", "/api/providers", "3.3.3.4"), trusted).limited).toBe(false);
    for (let i = 0; i < 50; i += 1) expect(rl.check(viaProxy("GET", "/api/health", "3.3.3.3"), trusted).limited).toBe(false);
  });

  it("a rotating spoofed left-hand x-forwarded-for entry earns no extra quota under TRUSTED_PROXY", () => {
    const rl = createApiRateLimiter(() => 0);
    let limited = 0;
    for (let i = 0; i < 20; i += 1) {
      const req = { method: "GET", pathname: "/api/providers", headers: hdrs({ "x-forwarded-for": `10.0.${i}.1, 198.51.100.9` }) };
      if (rl.check(req, trusted).limited) limited += 1;
    }
    expect(limited).toBe(16);
  });

  it("junk forwarded addresses cannot pick a verified bucket", () => {
    const rl = createApiRateLimiter(() => 0);
    const req = { method: "GET", pathname: "/api/providers", headers: hdrs({ "x-forwarded-for": "deadbeef" }), cookie: newClientId() };
    for (let i = 0; i < 4; i += 1) expect(rl.check(req, trusted).limited).toBe(false);
    expect(rl.check(req, trusted).limited).toBe(true);
  });

  it("IPv6 clients are keyed by /64", () => {
    const rl = createApiRateLimiter(() => 0);
    const at = (suffix: string) => ({ method: "GET", pathname: "/api/providers", headers: hdrs({ "x-forwarded-for": `2001:db8:5:5:${suffix}` }) });
    for (let i = 0; i < 4; i += 1) expect(rl.check(at(`${i}::1`), trusted).limited).toBe(false);
    expect(rl.check(at("ffff::1"), trusted).limited).toBe(true);
  });

  it("without a trusted proxy, one client cannot lock out another (cookie buckets)", () => {
    const rl = createApiRateLimiter(() => 0);
    const env = { RATE_LIMIT_PER_MIN: "4" };
    const a = { method: "GET", pathname: "/api/providers", headers: hdrs({ "user-agent": "same" }), cookie: newClientId() };
    const b = { ...a, cookie: newClientId() };
    for (let i = 0; i < 4; i += 1) rl.check(a, env);
    expect(rl.check(a, env).limited).toBe(true);
    expect(rl.check(b, env).limited).toBe(false);
  });

  // @fix Q1-3 | author: fixer-01
  it("cookie-less callers share ONE anonymous bucket, so rotating headers earns nothing", () => {
    const rl = createApiRateLimiter(() => 0);
    const env = { RATE_LIMIT_PER_MIN: "4" };
    const ua = (name: string) => ({ method: "GET", pathname: "/api/providers", headers: hdrs({ "user-agent": name }) });
    const shared = 4 * ANON_MULTIPLIER;
    let allowed = 0;
    for (let i = 0; i < shared + 20; i += 1) if (!rl.check(ua(`agent-${i}`), env).limited) allowed += 1;
    expect(allowed).toBe(shared);
  });

  // @fix Q1-3 | author: fixer-01
  it("a flood of anonymous requests cannot starve a client that holds a verified cookie", () => {
    const rl = createApiRateLimiter(() => 0);
    const env = { RATE_LIMIT_PER_MIN: "4" };
    for (let i = 0; i < 500; i += 1) rl.check({ method: "GET", pathname: "/api/providers", headers: hdrs({ "user-agent": `bot-${i}` }) }, env);
    const holder = { method: "GET", pathname: "/api/providers", headers: hdrs({}), cookie: newClientId() };
    for (let i = 0; i < 4; i += 1) expect(rl.check(holder, env).limited).toBe(false);
    expect(rl.check(holder, env).limited).toBe(true); // its own limit still applies
  });

  // @fix Q1-3 | author: fixer-01
  it("anonymous create attempts share one attempt budget (30/min in total)", () => {
    const rl = createApiRateLimiter(() => 0);
    const env = { RATE_LIMIT_PER_MIN: "1000" };
    const create = (i: number) => ({ method: "POST", pathname: "/api/investigations", headers: hdrs({ "user-agent": `bot-${i}` }) });
    for (let i = 0; i < CREATE_ATTEMPT_LIMIT_PER_MIN; i += 1) expect(rl.check(create(i), env).limited).toBe(false);
    expect(rl.check(create(99), env).limited).toBe(true);
  });

  // @fix Q1-3 | author: fixer-01
  it("cookie issuance is itself rate limited for the whole process", () => {
    const rl = createApiRateLimiter(() => 0);
    const env = { RATE_LIMIT_PER_MIN: "2" };
    const budget = 2 * ISSUE_MULTIPLIER;
    let issued = 0;
    for (let i = 0; i < budget + 15; i += 1) if (rl.allowCookieIssue(env)) issued += 1;
    expect(issued).toBe(budget);
  });

  it("distinct verified cookies each keep their own bucket (they cannot be forged, so there is no shared ceiling)", () => {
    const rl = createApiRateLimiter(() => 0);
    const env = { RATE_LIMIT_PER_MIN: "2" };
    for (let i = 0; i < 100; i += 1) {
      expect(rl.check({ method: "GET", pathname: "/api/providers", headers: hdrs({}), cookie: newClientId() }, env).limited).toBe(false);
    }
  });

  it("a flood of distinct identities cannot reset a victim's counter", () => {
    const rl = createApiRateLimiter(() => 0, 50);
    const env = { RATE_LIMIT_PER_MIN: "2", TRUSTED_PROXY: "1" };
    const victim = (n: number) => ({ method: "GET", pathname: "/api/providers", headers: hdrs({ "x-forwarded-for": "198.51.100.1" }), cookie: String(n) });
    rl.check(victim(0), env);
    rl.check(victim(0), env);
    expect(rl.check(victim(0), env).limited).toBe(true);
    for (let i = 0; i < 500; i += 1) {
      rl.check({ method: "GET", pathname: "/api/providers", headers: hdrs({ "x-forwarded-for": `192.0.${i >> 8}.${i & 255}` }) }, env);
    }
    expect(rl.check(victim(0), env).limited).toBe(true);
  });

  it("counts an SSE connection once, in its own bucket", () => {
    const rl = createApiRateLimiter(() => 0);
    expect(rl.check(viaProxy("GET", "/api/investigations/abc/events", "4.4.4.4"), trusted).limited).toBe(false);
    for (let i = 0; i < 4; i += 1) expect(rl.check(viaProxy("GET", "/api/providers", "4.4.4.4"), trusted).limited).toBe(false);
  });
});
