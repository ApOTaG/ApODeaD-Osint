// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { isAllowedHost, parseAllowedHosts, parseHostPort } from "./hostGuard";

const ok = (host: string | null | undefined, over: Partial<Parameters<typeof isAllowedHost>[0]> = {}) =>
  isAllowedHost({ host, trustedProxy: false, ...over });

describe("parseHostPort", () => {
  it("parses names, ports and bracketed IPv6; normalises case and trailing dot", () => {
    expect(parseHostPort("LocalHost:3000")).toEqual({ name: "localhost", port: "3000" });
    expect(parseHostPort("app.example.")).toEqual({ name: "app.example", port: null });
    expect(parseHostPort("[::1]:3000")).toEqual({ name: "[::1]", port: "3000" });
    expect(parseHostPort("192.168.1.5")).toEqual({ name: "192.168.1.5", port: null });
  });
  it.each(["", "a b", "evil.example@127.0.0.1", "ex/ample", "-bad", "host:99999x", "http://x", "::1", "a,b"])("rejects %j", (bad) => {
    expect(parseHostPort(bad)).toBeNull();
  });
});

describe("isAllowedHost", () => {
  it("always allows loopback names on any port", () => {
    for (const h of ["localhost", "localhost:3000", "127.0.0.1:8080", "[::1]:3000", "LOCALHOST"]) expect(ok(h), h).toBe(true);
  });

  it("refuses a DNS-rebinding host that resolves to 127.0.0.1", () => {
    // The browser keeps the attacker's name in Host; Origin / Sec-Fetch-Site then look same-origin.
    expect(ok("evil.example")).toBe(false);
    expect(ok("evil.example:3000")).toBe(false);
    expect(ok("localhost.evil.example")).toBe(false);
    expect(ok("127.0.0.1.evil.example")).toBe(false);
    expect(ok("evil.example", { allowedHosts: "app.example" })).toBe(false);
  });

  it("refuses missing or malformed hosts", () => {
    expect(ok(undefined)).toBe(false);
    expect(ok(null)).toBe(false);
    expect(ok("")).toBe(false);
    expect(ok("localhost@evil.example")).toBe(false);
  });

  it("ALLOWED_HOSTS entries are honoured; a port-less entry matches any port, an explicit port must match", () => {
    const allowedHosts = "app.example, 192.168.1.5:3000 ,[2001:db8::1]:3000,,%%";
    expect(ok("app.example", { allowedHosts })).toBe(true);
    expect(ok("app.example:8443", { allowedHosts })).toBe(true);
    expect(ok("192.168.1.5:3000", { allowedHosts })).toBe(true);
    expect(ok("192.168.1.5:3001", { allowedHosts })).toBe(false);
    expect(ok("192.168.1.5", { allowedHosts })).toBe(false);
    expect(ok("[2001:db8::1]:3000", { allowedHosts })).toBe(true);
    expect(parseAllowedHosts(allowedHosts)).toHaveLength(3);
  });

  it("APP_URL host is allowed (docker / public deployments)", () => {
    expect(ok("osint.example.com", { appUrl: "https://osint.example.com" })).toBe(true);
    expect(ok("osint.example.com:3000", { appUrl: "http://osint.example.com:3000" })).toBe(true);
    expect(ok("osint.example.com:3001", { appUrl: "http://osint.example.com:3000" })).toBe(false);
    expect(ok("evil.example", { appUrl: "https://osint.example.com" })).toBe(false);
    expect(ok("evil.example", { appUrl: "not a url" })).toBe(false);
  });

  it("TRUSTED_PROXY accepts any host only when ALLOWED_HOSTS is unset", () => {
    expect(ok("anything.example", { trustedProxy: true })).toBe(true);
    expect(ok("anything.example", { trustedProxy: true, allowedHosts: "app.example" })).toBe(false);
    expect(ok("app.example", { trustedProxy: true, allowedHosts: "app.example" })).toBe(true);
    expect(ok("", { trustedProxy: true })).toBe(false);
    expect(ok("a b", { trustedProxy: true })).toBe(false);
  });

  it("an invalid-only ALLOWED_HOSTS counts as unset", () => {
    expect(ok("anything.example", { trustedProxy: true, allowedHosts: "%%,," })).toBe(true);
  });
});
