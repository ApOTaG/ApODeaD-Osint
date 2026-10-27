// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { buildApiCsp, buildCsp, buildSecurityHeaders, generateNonce } from "./csp";

const directive = (csp: string, name: string): string[] =>
  (csp.split("; ").find((d) => d.startsWith(`${name} `)) ?? "").split(" ").slice(1);

describe("generateNonce", () => {
  it("is base64 of 16 random bytes and unique", () => {
    const a = generateNonce();
    expect(a).toMatch(/^[A-Za-z0-9+/]{22}==$/);
    expect(generateNonce()).not.toBe(a);
  });
});

describe("buildCsp", () => {
  const prod = buildCsp({ nonce: "N0NCE" });
  it("production script-src uses nonce + strict-dynamic and never unsafe-eval/inline", () => {
    expect(directive(prod, "script-src")).toEqual(["'self'", "'nonce-N0NCE'", "'strict-dynamic'"]);
    expect(prod).not.toContain("unsafe-eval");
  });
  it("styles: nonce for elements, documented unsafe-inline only for attributes", () => {
    expect(directive(prod, "style-src")).toEqual(["'self'", "'nonce-N0NCE'"]);
    expect(directive(prod, "style-src-elem")).toEqual(["'self'", "'nonce-N0NCE'"]);
    expect(directive(prod, "style-src-attr")).toEqual(["'unsafe-inline'"]);
  });
  it("locks down everything else", () => {
    expect(directive(prod, "default-src")).toEqual(["'self'"]);
    expect(directive(prod, "worker-src")).toEqual(["'self'", "blob:"]);
    expect(directive(prod, "connect-src")).toEqual(["'self'"]);
    expect(directive(prod, "img-src")).toEqual(["'self'", "data:", "blob:"]);
    expect(directive(prod, "font-src")).toEqual(["'self'"]);
    expect(directive(prod, "object-src")).toEqual(["'none'"]);
    expect(directive(prod, "base-uri")).toEqual(["'none'"]);
    expect(directive(prod, "frame-ancestors")).toEqual(["'none'"]);
    expect(directive(prod, "form-action")).toEqual(["'self'"]);
  });
  it("dev mode adds unsafe-eval and websockets only when requested", () => {
    const dev = buildCsp({ nonce: "x", dev: true });
    expect(directive(dev, "script-src")).toContain("'unsafe-eval'");
    expect(directive(dev, "connect-src")).toEqual(["'self'", "ws:", "wss:"]);
    expect(buildCsp({ nonce: "x", dev: false })).not.toContain("unsafe-eval");
  });
  it("api csp allows nothing", () => {
    expect(buildApiCsp()).toBe("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  });
});

describe("buildSecurityHeaders", () => {
  const h = buildSecurityHeaders();
  it("has the required static headers", () => {
    expect(h["X-Frame-Options"]).toBe("DENY");
    expect(h["Referrer-Policy"]).toBe("no-referrer");
    expect(h["X-Content-Type-Options"]).toBe("nosniff");
    expect(h["Permissions-Policy"]).toBe("camera=(), microphone=(), geolocation=(), interest-cohort=()");
    expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(h["Cross-Origin-Resource-Policy"]).toBe("same-origin");
    expect(h["X-Robots-Tag"]).toBe("noindex, nofollow"); // @fix Q1-10 | author: fixer-01
  });
  it("HSTS includeSubDomains is opt-in", () => {
    expect(h["Strict-Transport-Security"]).toBe("max-age=63072000");
    expect(buildSecurityHeaders({ hstsIncludeSubdomains: true })["Strict-Transport-Security"]).toBe("max-age=63072000; includeSubDomains");
  });
  it("does not force upgrade-insecure-requests (plain-http LAN deployments)", () => {
    expect(buildCsp({ nonce: "x" })).not.toContain("upgrade-insecure-requests");
  });
});
