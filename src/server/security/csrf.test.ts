// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { checkCrossSite, isJsonContentType } from "./csrf";
import { getClientIp } from "./clientRateLimit";

const run = (method: string, headers: Record<string, string>, trustedProxy = false) =>
  checkCrossSite({ method, headers: new Headers(headers), trustedProxy });

const JSON_BODY = { "content-type": "application/json", "content-length": "42" };

describe("checkCrossSite", () => {
  it("blocks a cross-site text/plain form POST (modern browser: Sec-Fetch-Site)", () => {
    const r = run("POST", { host: "app.test", "sec-fetch-site": "cross-site", "content-type": "text/plain", "content-length": "10" });
    expect(r?.status).toBe(403);
    expect(r?.body.error.code).toBe("forbidden_origin");
  });

  it("blocks same-site (sibling subdomain) and unknown fetch-site values", () => {
    expect(run("POST", { "sec-fetch-site": "same-site", ...JSON_BODY })?.status).toBe(403);
    expect(run("POST", { "sec-fetch-site": "bogus", ...JSON_BODY })?.status).toBe(403);
  });

  it("blocks a cross-origin POST from an older browser via Origin", () => {
    expect(run("POST", { host: "app.test", origin: "https://evil.example", ...JSON_BODY })?.status).toBe(403);
    expect(run("POST", { host: "app.test", origin: "null", ...JSON_BODY })?.status).toBe(403);
    expect(run("POST", { host: "app.test", origin: "not a url", ...JSON_BODY })?.status).toBe(403);
    expect(run("POST", { origin: "https://app.test", ...JSON_BODY })?.status).toBe(403); // no host to compare with
  });

  it("allows same-origin fetch (Sec-Fetch-Site or Origin) and user-initiated requests", () => {
    expect(run("POST", { "sec-fetch-site": "same-origin", ...JSON_BODY })).toBeNull();
    expect(run("POST", { "sec-fetch-site": "none", ...JSON_BODY })).toBeNull();
    expect(run("POST", { host: "app.test", origin: "https://app.test", ...JSON_BODY })).toBeNull();
    expect(run("POST", { host: "localhost:3000", origin: "http://localhost:3000", ...JSON_BODY })).toBeNull();
  });

  it("sec-fetch-site wins over a matching Origin", () => {
    expect(run("POST", { host: "app.test", origin: "https://app.test", "sec-fetch-site": "cross-site", ...JSON_BODY })?.status).toBe(403);
  });

  it("allows curl-style clients with neither header", () => {
    expect(run("POST", JSON_BODY)).toBeNull();
    expect(run("POST", {})).toBeNull();
  });

  it("honours x-forwarded-host only behind a trusted proxy", () => {
    const h = { host: "internal:3000", origin: "https://public.example", "x-forwarded-host": "public.example", ...JSON_BODY };
    expect(run("POST", h, true)).toBeNull();
    expect(run("POST", h, false)?.status).toBe(403);
    expect(run("POST", { ...h, "x-forwarded-host": "evil.example, public.example" }, true)).toBeNull();
    expect(run("POST", { ...h, "x-forwarded-host": "public.example, evil.example" }, true)?.status).toBe(403);
  });

  it("requires application/json when a body is present (415), tolerating charset", () => {
    for (const type of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain;charset=UTF-8"]) {
      expect(run("POST", { "sec-fetch-site": "same-origin", "content-type": type, "content-length": "5" })?.status, type).toBe(415);
    }
    expect(run("POST", { "sec-fetch-site": "same-origin", "content-length": "5" })?.status).toBe(415);
    expect(run("PUT", { "transfer-encoding": "chunked", "content-type": "text/plain" })?.status).toBe(415);
    expect(run("POST", { "sec-fetch-site": "same-origin", "content-type": "application/json; charset=utf-8", "content-length": "5" })).toBeNull();
    expect(run("POST", { "sec-fetch-site": "same-origin", "content-type": "Application/JSON", "content-length": "5" })).toBeNull();
  });

  it("exempts body-less POST/DELETE (expand, retry, cancel)", () => {
    expect(run("POST", { "sec-fetch-site": "same-origin", "content-length": "0" })).toBeNull();
    expect(run("POST", { "sec-fetch-site": "same-origin" })).toBeNull();
    expect(run("DELETE", { "sec-fetch-site": "same-origin" })).toBeNull();
  });

  it("never touches safe methods, including the SSE GET", () => {
    for (const method of ["GET", "HEAD", "OPTIONS"]) {
      expect(run(method, { "sec-fetch-site": "cross-site", origin: "https://evil.example", "content-type": "text/plain", "content-length": "9" })).toBeNull();
    }
  });
});

describe("isJsonContentType", () => {
  it("matches only the JSON media type", () => {
    expect(isJsonContentType("application/json")).toBe(true);
    expect(isJsonContentType("application/jsonp")).toBe(false);
    expect(isJsonContentType("text/json")).toBe(false);
    expect(isJsonContentType(null)).toBe(false);
  });
});

describe("getClientIp", () => {
  const xff = "9.9.9.9, 2001:db8:1:2:3:4:5:6, 198.51.100.7";
  it("returns 'unknown' unless the proxy is trusted", () => {
    expect(getClientIp(new Headers({ "x-forwarded-for": xff }), { trustedProxy: false, hops: 1 })).toBe("unknown");
  });
  it("applies the rightmost-Nth-hop rule with strict canonical parsing", () => {
    const h = new Headers({ "x-forwarded-for": xff });
    expect(getClientIp(h, { trustedProxy: true, hops: 1 })).toBe("198.51.100.7");
    expect(getClientIp(h, { trustedProxy: true, hops: 2 })).toBe("2001:db8:1:2::/64");
    expect(getClientIp(h, { trustedProxy: true, hops: 3 })).toBe("9.9.9.9");
    expect(getClientIp(h, { trustedProxy: true, hops: 4 })).toBe("unknown");
    expect(getClientIp(h, { trustedProxy: true, hops: 0 })).toBe("198.51.100.7"); // invalid hops fall back to 1
  });
  it("rejects junk and missing headers", () => {
    expect(getClientIp(new Headers({ "x-forwarded-for": "deadbeef" }), { trustedProxy: true, hops: 1 })).toBe("unknown");
    expect(getClientIp(new Headers(), { trustedProxy: true, hops: 1 })).toBe("unknown");
  });
  it("accepts plain records with case-insensitive names", () => {
    expect(getClientIp({ "X-Forwarded-For": "1.1.1.1, 203.0.113.9" }, { trustedProxy: true, hops: 1 })).toBe("203.0.113.9");
    expect(getClientIp({ host: "x" }, { trustedProxy: true, hops: 1 })).toBe("unknown");
    expect(getClientIp({ "x-forwarded-for": undefined }, { trustedProxy: true, hops: 1 })).toBe("unknown");
  });
});
