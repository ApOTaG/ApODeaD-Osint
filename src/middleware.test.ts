// @part W10 export/report/diff/security headers | author: writer-10 | integrated: I1
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { config, middleware } from "./middleware";
import { cookieSecret, signClientId } from "./server/security/clientCookie";
import { newClientId } from "./server/security/clientRateLimit";

const page = (path = "/", headers: Record<string, string> = {}) => new NextRequest(`http://localhost${path}`, { headers });
const api = (path: string, init: { method?: string; ip?: string; headers?: Record<string, string> } = {}) =>
  new NextRequest(`http://localhost${path}`, {
    method: init.method ?? "GET",
    headers: { "x-forwarded-for": init.ip ?? "203.0.113.200", ...init.headers },
  });

afterEach(() => vi.unstubAllEnvs());

// @fix Q1-3 | author: fixer-01
const SESSION_SECRET = "test-session-secret-0123456789";
const signed = (id: string = newClientId()): string => `apo_cid=${signClientId(id, cookieSecret(SESSION_SECRET))}`;

const read = (rel: string): string => readFileSync(resolve(import.meta.dirname, rel), "utf8");

describe("middleware: pages", () => {
  it("sets a strict nonce CSP and the static security headers", () => {
    vi.stubEnv("NODE_ENV", "production");
    const res = middleware(page("/investigations/abc"));
    const csp = res.headers.get("content-security-policy") ?? "";
    expect(csp).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'/);
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(res.headers.get("strict-transport-security")).toBe("max-age=63072000");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("cross-origin-opener-policy")).toBe("same-origin");
  });

  it("HSTS includeSubDomains only when HSTS_INCLUDE_SUBDOMAINS is on (same flag syntax as every other boolean env)", () => {
    for (const on of ["1", "true", "YES", " on "]) {
      vi.stubEnv("HSTS_INCLUDE_SUBDOMAINS", on);
      expect(middleware(page()).headers.get("strict-transport-security"), on).toBe("max-age=63072000; includeSubDomains");
    }
    for (const off of ["0", "false", "", "maybe"]) {
      vi.stubEnv("HSTS_INCLUDE_SUBDOMAINS", off);
      expect(middleware(page()).headers.get("strict-transport-security"), off).toBe("max-age=63072000");
    }
  });

  it("forwards the CSP on the REQUEST headers (the only place Next reads the nonce from)", () => {
    const res = middleware(page());
    const responseCsp = res.headers.get("content-security-policy");
    const nonce = /'nonce-([^']+)'/.exec(responseCsp ?? "")?.[1];
    expect(nonce).toBeTruthy();
    expect(res.headers.get("x-middleware-request-content-security-policy")).toBe(responseCsp);
    expect(res.headers.get("x-middleware-request-x-nonce")).toBe(nonce);
  });

  it("overwrites a client-supplied CSP / x-nonce request header", () => {
    const res = middleware(page("/", { "content-security-policy": "script-src *", "x-nonce": "attacker" }));
    expect(res.headers.get("x-middleware-request-content-security-policy")).not.toContain("script-src *");
    expect(res.headers.get("x-middleware-request-x-nonce")).not.toBe("attacker");
  });

  it("uses a fresh nonce per request", () => {
    const nonce = (r: Response) => /'nonce-([^']+)'/.exec(r.headers.get("content-security-policy") ?? "")?.[1];
    expect(nonce(middleware(page()))).not.toBe(nonce(middleware(page())));
  });

  it("allows unsafe-eval only outside production", () => {
    vi.stubEnv("NODE_ENV", "development");
    expect(middleware(page()).headers.get("content-security-policy")).toContain("'unsafe-eval'");
    vi.stubEnv("NODE_ENV", "production");
    expect(middleware(page()).headers.get("content-security-policy")).not.toContain("'unsafe-eval'");
  });

  it("issues a signed first-party client-id cookie once, and keeps a valid existing one", () => {
    vi.stubEnv("SESSION_SECRET", SESSION_SECRET);
    const first = middleware(page());
    const set = first.headers.get("set-cookie") ?? "";
    expect(set).toMatch(/^apo_cid=[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22};/);
    expect(set).toMatch(/HttpOnly/i);
    expect(set).toMatch(/SameSite=strict/i);
    expect(set).not.toMatch(/Secure/i); // http request
    expect(set).toMatch(/Max-Age=31536000/i); // @fix U-1 | author: fixer-01 about a year, so a returning visitor keeps their history
    const again = middleware(page("/", { cookie: signed() }));
    expect(again.headers.get("set-cookie")).toBeNull();
    // A bare, forged or tampered value is not an identity: a fresh signed cookie replaces it.
    expect(middleware(page("/", { cookie: "apo_cid=AAAAAAAAAAAAAAAAAAAAAA" })).headers.get("set-cookie")).toMatch(/^apo_cid=[A-Za-z0-9_-]{22}\./);
    expect(middleware(page("/", { cookie: `${signed()}x` })).headers.get("set-cookie")).toMatch(/^apo_cid=/);
  });
});

describe("guards", () => {
  it("the root layout renders per request, otherwise 'strict-dynamic' would block every script", () => {
    const layout = read("./app/layout.tsx");
    expect(layout).toMatch(/export const dynamic\s*=\s*"force-dynamic"/);
  });

  it("security modules stay Edge-safe (no node:* or Node-only imports)", () => {
    for (const file of ["./middleware.ts", "./server/security/csp.ts", "./server/security/clientRateLimit.ts"]) {
      const src = read(file);
      expect(src, file).not.toMatch(/from\s+["'](node:|fs|path|crypto|os|net|http|https)["']/);
      expect(src, file).not.toMatch(/require\(/);
    }
  });
});

describe("middleware: api", () => {
  it("applies the restrictive api CSP without a nonce", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    const res = middleware(api("/api/providers", { ip: "198.51.100.1" }));
    expect(res.headers.get("content-security-policy")).toBe("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("returns 429 JSON with Retry-After once the limit is hit (TRUSTED_PROXY=true)", async () => {
    vi.stubEnv("TRUSTED_PROXY", "true");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "3");
    const ip = "198.51.100.50";
    for (let i = 0; i < 3; i += 1) expect(middleware(api("/api/providers", { ip })).status).toBe(200);
    const res = middleware(api("/api/providers", { ip }));
    expect(res.status).toBe(429);
    expect(Number(res.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(await res.json()).toEqual({ error: { code: "rate_limited", message: "Too many requests. Please retry later." } });
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(middleware(api("/api/providers", { ip: "198.51.100.51" })).status).toBe(200);
  });

  it("takes the proxy-appended right-hand hop; rotating the left side does not help", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "2");
    const real = "198.51.100.80";
    const statuses = [0, 1, 2, 3].map((i) => middleware(api("/api/providers", { ip: `10.9.${i}.1, ${real}` })).status);
    expect(statuses).toEqual([200, 200, 429, 429]);
  });

  it("never limits GET /api/health", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1");
    for (let i = 0; i < 20; i += 1) expect(middleware(api("/api/health", { ip: "198.51.100.60" })).status).toBe(200);
  });

  it("stricter bucket: the 31st POST /api/investigations ATTEMPT in a minute is rejected (valid creations are budgeted by the route)", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1000");
    const ip = "198.51.100.70";
    for (let i = 0; i < 30; i += 1) expect(middleware(api("/api/investigations", { method: "POST", ip })).status).toBe(200);
    expect(middleware(api("/api/investigations", { method: "POST", ip })).status).toBe(429);
  });

  it("encoded /api paths are limited and get the api CSP too", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1000");
    const ip = "198.51.100.90";
    for (let i = 0; i < 30; i += 1) middleware(api("/%61pi/investigations", { method: "POST", ip }));
    const res = middleware(api("/%61pi/investigations", { method: "POST", ip }));
    expect(res.status).toBe(429);
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
  });

  it("without a trusted proxy a spoofed x-forwarded-for neither helps nor hurts other clients", () => {
    vi.stubEnv("TRUSTED_PROXY", "");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "2");
    vi.stubEnv("SESSION_SECRET", SESSION_SECRET);
    const client = (cookie: string, spoof: string) => api("/api/spoof", { ip: spoof, headers: { cookie } });
    const a = signed();
    const b = signed();
    expect(middleware(client(a, "10.0.0.1")).status).toBe(200);
    expect(middleware(client(a, "10.0.0.2")).status).toBe(200);
    expect(middleware(client(a, "10.0.0.3")).status).toBe(429); // same cookie: spoofing the header earns nothing
    expect(middleware(client(b, "10.0.0.3")).status).toBe(200); // another client is not locked out
  });
});

describe("middleware: host validation (DNS rebinding)", () => {
  const withHost = (host: string, path = "/", headers: Record<string, string> = {}) =>
    new NextRequest(`http://localhost${path}`, { headers: { host, ...headers } });

  it("answers 421 with an ApiError for a rebinding host, on pages and on the API", async () => {
    const rebound = { origin: "http://evil.example", "sec-fetch-site": "same-origin" };
    for (const path of ["/", "/api/providers", "/api/investigations/abc"]) {
      const res = middleware(withHost("evil.example", path, rebound));
      expect(res.status, path).toBe(421);
      expect((await res.json()).error.code).toBe("misdirected_request");
      expect(res.headers.get("x-frame-options")).toBe("DENY");
    }
    const post = new NextRequest("http://localhost/api/investigations", {
      method: "POST",
      headers: { host: "evil.example", origin: "http://evil.example", "sec-fetch-site": "same-origin", "content-type": "application/json", "content-length": "2" },
      body: "{}",
    });
    expect(middleware(post).status).toBe(421);
  });

  it("serves loopback hosts with no configuration", () => {
    for (const host of ["localhost:3000", "127.0.0.1:3000", "[::1]:3000"]) expect(middleware(withHost(host)).status, host).toBe(200);
  });

  it("ALLOWED_HOSTS and APP_URL admit a docker / LAN / public host", () => {
    vi.stubEnv("ALLOWED_HOSTS", "192.168.1.5:3000, osint.lan");
    expect(middleware(withHost("192.168.1.5:3000")).status).toBe(200);
    expect(middleware(withHost("osint.lan")).status).toBe(200);
    expect(middleware(withHost("evil.example")).status).toBe(421);
    vi.stubEnv("ALLOWED_HOSTS", "");
    vi.stubEnv("APP_URL", "https://osint.example.com");
    expect(middleware(withHost("osint.example.com")).status).toBe(200);
    expect(middleware(withHost("evil.example")).status).toBe(421);
  });

  it("TRUSTED_PROXY alone admits proxy-routed hosts; an explicit ALLOWED_HOSTS list still wins", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    expect(middleware(withHost("osint.example.com")).status).toBe(200);
    vi.stubEnv("ALLOWED_HOSTS", "osint.example.com");
    expect(middleware(withHost("evil.example")).status).toBe(421);
  });
});

describe("middleware: cross-site protection", () => {
  const post = (headers: Record<string, string>, body?: string, path = "/api/investigations") =>
    new NextRequest(`http://localhost${path}`, { method: "POST", headers: { host: "localhost", "x-forwarded-for": "203.0.113.77", ...headers }, body });

  it("blocks a cross-site text/plain form POST from creating an investigation (403 ApiError)", async () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    const res = middleware(post({ "sec-fetch-site": "cross-site", "content-type": "text/plain", "content-length": "7" }, "seed=x"));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: { code: "forbidden_origin", message: "Cross-site requests are not allowed." } });
    expect(res.headers.get("x-frame-options")).toBe("DENY");
  });

  it("blocks a form POST from an older browser (Origin only) and non-JSON bodies with 415", async () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    expect(middleware(post({ origin: "https://evil.example", "content-type": "text/plain", "content-length": "7" }, "seed=x")).status).toBe(403);
    const res = middleware(post({ "sec-fetch-site": "same-origin", "content-type": "text/plain", "content-length": "7" }, "seed=x"));
    expect(res.status).toBe(415);
    expect((await res.json()).error.code).toBe("unsupported_media_type");
  });

  it("allows a same-origin JSON fetch, curl without browser headers, and body-less action POSTs", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    const json = { "content-type": "application/json", "content-length": "12" };
    expect(middleware(post({ "sec-fetch-site": "same-origin", origin: "http://localhost", ...json }, '{"seed":"x"}', "/api/investigations/abc/cancel")).status).toBe(200);
    expect(middleware(post(json, '{"seed":"x"}', "/api/investigations/def/cancel")).status).toBe(200);
    expect(middleware(post({ "sec-fetch-site": "same-origin" }, undefined, "/api/investigations/ghi/cancel")).status).toBe(200);
  });

  it("does not affect GET, including the SSE stream, even when cross-site", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    const get = (path: string) => api(path, { ip: "198.51.100.120", headers: { "sec-fetch-site": "cross-site", origin: "https://evil.example" } });
    expect(middleware(get("/api/providers")).status).toBe(200);
    expect(middleware(get("/api/investigations/abc/events")).status).toBe(200);
  });

  it("refused requests do not consume rate-limit budget", () => {
    vi.stubEnv("TRUSTED_PROXY", "1");
    for (let i = 0; i < 20; i += 1) {
      expect(middleware(post({ "x-forwarded-for": "198.51.100.130", "sec-fetch-site": "cross-site" })).status).toBe(403);
    }
    expect(middleware(post({ "x-forwarded-for": "198.51.100.130" })).status).toBe(200);
  });
});

describe("matcher", () => {
  it("excludes static assets, image optimiser and favicon", () => {
    const pattern = new RegExp(`^${config.matcher[0]}$`);
    expect(pattern.test("/")).toBe(true);
    expect(pattern.test("/api/health")).toBe(true);
    expect(pattern.test("/investigations/x/diff")).toBe(true);
    expect(pattern.test("/_next/static/chunks/a.js")).toBe(false);
    expect(pattern.test("/_next/image")).toBe(false);
    expect(pattern.test("/favicon.ico")).toBe(false);
  });
});

// @fix Q1-10, Q1-14 | author: fixer-01
describe("non-indexable app and static asset headers", () => {
  it("sends X-Robots-Tag on pages, API responses, refusals and rate-limit answers", () => {
    expect(middleware(page()).headers.get("x-robots-tag")).toBe("noindex, nofollow");
    expect(middleware(api("/api/health", { ip: "198.51.100.150" })).headers.get("x-robots-tag")).toBe("noindex, nofollow");
    expect(middleware(page("/", { host: "evil.example" })).headers.get("x-robots-tag")).toBe("noindex, nofollow");
    vi.stubEnv("TRUSTED_PROXY", "1");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1");
    middleware(api("/api/providers", { ip: "198.51.100.151" }));
    const limited = middleware(api("/api/providers", { ip: "198.51.100.151" }));
    expect(limited.status).toBe(429);
    expect(limited.headers.get("x-robots-tag")).toBe("noindex, nofollow");
  });

  // @fix F1-2 | author: fixer-01
  it("forwards the VERIFIED client id (or anon) in an internal header and drops a client-supplied one", () => {
    vi.stubEnv("SESSION_SECRET", SESSION_SECRET);
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1000");
    vi.stubEnv("TRUSTED_PROXY", "1"); // identify by address so these requests stay out of the shared anonymous bucket
    const id = newClientId();
    const cookie = `apo_cid=${signClientId(id, cookieSecret(SESSION_SECRET))}`;
    const forwarded = (res: Response): string | null => res.headers.get("x-middleware-request-x-apo-client");
    for (const make of [(h: Record<string, string>) => api("/api/providers", { ip: "198.51.100.160", headers: h }), (h: Record<string, string>) => page("/", h)]) {
      expect(forwarded(middleware(make({ cookie })))).toBe(id);
      expect(forwarded(middleware(make({ "x-apo-client": id })))).toBe("anon"); // spoofed header, no cookie
      expect(forwarded(middleware(make({ cookie: "apo_cid=AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB", "x-apo-client": id })))).toBe("anon");
      expect(forwarded(middleware(make({ cookie, "x-apo-client": "BBBBBBBBBBBBBBBBBBBBBB" })))).toBe(id);
    }
  });

  // @fix F1-5 | author: fixer-01
  it("marks the cookie Secure behind TLS: https URL, trusted x-forwarded-proto, or an https APP_URL", () => {
    vi.stubEnv("SESSION_SECRET", SESSION_SECRET);
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1000");
    const setCookie = (req: NextRequest) => middleware(req).headers.get("set-cookie") ?? "";
    expect(setCookie(page("/"))).not.toMatch(/Secure/i);
    expect(setCookie(new NextRequest("https://localhost/"))).toMatch(/Secure/i);
    expect(setCookie(page("/", { "x-forwarded-proto": "https" }))).not.toMatch(/Secure/i); // not trusted
    vi.stubEnv("TRUSTED_PROXY", "1");
    expect(setCookie(page("/", { "x-forwarded-proto": "https, http" }))).toMatch(/Secure/i);
    expect(setCookie(page("/", { "x-forwarded-proto": "http" }))).not.toMatch(/Secure/i);
    vi.stubEnv("TRUSTED_PROXY", "");
    vi.stubEnv("APP_URL", "https://osint.example.org");
    expect(setCookie(page("/"))).toMatch(/Secure/i);
  });

  it("ships a robots.txt that disallows everything", () => {
    const robots = read("../public/robots.txt");
    expect(robots).toMatch(/^User-agent: \*$/m);
    expect(robots).toMatch(/^Disallow: \/$/m);
  });

  it("adds nosniff, CORP and noindex to /_next/static through next.config headers", async () => {
    const { default: nextConfig } = await import("../next.config");
    const rules = (await nextConfig.headers?.()) ?? [];
    expect(nextConfig.devIndicators).toBe(false); // @fix U-11 | author: fixer-01 no grey dev-tools badge
    const rule = rules.find((r) => r.source === "/_next/static/:path*");
    const byKey = Object.fromEntries((rule?.headers ?? []).map((h) => [h.key, h.value]));
    expect(byKey["X-Content-Type-Options"]).toBe("nosniff");
    expect(byKey["Cross-Origin-Resource-Policy"]).toBe("same-origin");
    expect(byKey["X-Robots-Tag"]).toBe("noindex, nofollow");
  });
});

// @fix Q1-3 | author: fixer-01
describe("middleware: cookie rotation cannot lock other clients out", () => {
  it("forged and rotated cookies fall into the shared anonymous bucket, a signed cookie keeps its own", () => {
    vi.stubEnv("TRUSTED_PROXY", "");
    vi.stubEnv("RATE_LIMIT_PER_MIN", "2");
    vi.stubEnv("SESSION_SECRET", SESSION_SECRET);
    const attacker = (): NextRequest => api("/api/rotate", { ip: "10.9.9.9", headers: { cookie: `apo_cid=${newClientId()}` } });
    let refused = 0;
    for (let i = 0; i < 40; i += 1) if (middleware(attacker()).status === 429) refused += 1;
    expect(refused).toBe(40 - 2 * 3); // ANON_MULTIPLIER x 2 per minute, shared by every unsigned caller
    const victim = api("/api/rotate", { ip: "10.9.9.10", headers: { cookie: signed() } });
    expect(middleware(victim).status).toBe(200);
  });

  it("stops handing out cookies once the process-wide issuance budget is spent", () => {
    vi.stubEnv("RATE_LIMIT_PER_MIN", "1");
    vi.stubEnv("SESSION_SECRET", SESSION_SECRET);
    let issued = 0;
    for (let i = 0; i < 30; i += 1) if (middleware(page("/")).headers.get("set-cookie")) issued += 1;
    expect(issued).toBeLessThanOrEqual(5); // limiter state is shared with earlier tests in this file, so only the cap is asserted
  });
});
