// @part I1 Providers shared helpers | author: integrator-01
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { HttpError } from "../core/http";
import type { HttpResponse } from "../core/http";
import { ProviderOutputSchema } from "../core/types";
import {
  Collector,
  assertHttpOk,
  canonicalIp,
  canonicalIpInfo,
  canonicalPrefix,
  classifyHost,
  isPlatformHost,
  isPublicSuffix,
  registrableDomain,
  cleanHost,
  cleanName,
  cleanPublicIp,
  cleanText,
  clip,
  compact,
  createStrictAddressPolicy,
  isCidr,
  isGlobalUnicastV6,
  isIpAddress,
  isoOrNull,
  normalizeHostname,
  organizationFromHolder,
  parseAsn,
  parseCidr,
  strictAddressPolicy,
  unwrapEnvelope,
} from "./shared";
import { z } from "zod";

const NOW = "2026-10-26T12:00:00.000Z";
const res = (status: number): HttpResponse => ({ status, headers: {}, text: () => Promise.resolve(""), json: () => Promise.resolve(null) });

describe("hostnames", () => {
  it("normalizeHostname accepts LDH hosts and rejects everything else", () => {
    expect(normalizeHostname(" WWW.Example.COM. ")).toBe("www.example.com");
    expect(normalizeHostname("a_b.example.com")).toBe("a_b.example.com");
    expect(normalizeHostname("xn--bcher-kva.example")).toBe("xn--bcher-kva.example");
    for (const bad of ["", "example", "*.example.com", "1.2.3.4", "a@b.example", "exa mple.com", "-a.example.com", `${"a".repeat(64)}.example.com`, `${"a.".repeat(130)}com`, "example.c"]) {
      expect(normalizeHostname(bad), bad).toBeNull();
    }
  });

  it("cleanHost drops a wildcard prefix and stays null-safe", () => {
    expect(cleanHost("*.Example.com")).toBe("example.com");
    expect(cleanHost("Example.com.")).toBe("example.com");
    expect(cleanHost(null)).toBeNull();
    expect(cleanHost(undefined)).toBeNull();
    expect(cleanHost("")).toBeNull();
    expect(cleanHost("localhost")).toBeNull();
    expect(cleanHost("1.2.3.4")).toBeNull();
  });

  it("classifyHost uses one suffix list for every provider", () => {
    expect(classifyHost("example.com")).toBe("domain");
    expect(classifyHost("www.example.com")).toBe("subdomain");
    for (const suffix of ["co.uk", "com.au", "com.hk", "com.ar", "ne.jp", "com.tw"]) {
      expect(classifyHost(`example.${suffix}`), suffix).toBe("domain");
      expect(classifyHost(`www.example.${suffix}`), suffix).toBe("subdomain");
    }
    expect(classifyHost("a.b.example.co.uk")).toBe("subdomain");
  });
});

describe("addresses", () => {
  it("canonicalIp / canonicalIpInfo accept strict literals only", () => {
    expect(canonicalIp("192.0.2.10")).toBe("192.0.2.10");
    expect(canonicalIp(" 2001:0DB8:0::1 ")).toBe("2001:db8::1");
    expect(canonicalIpInfo("8.8.8.8")).toEqual({ ip: "8.8.8.8", family: 4 });
    expect(canonicalIpInfo("2606:4700:0:0:0:0:0:1111")).toEqual({ ip: "2606:4700::1111", family: 6 });
    for (const bad of ["", "nope", "1.2.3", "0177.0.0.1", "192.000.2.10", "2130706433", "[::1]", "fe80::1%eth0"]) {
      expect(canonicalIp(bad), bad).toBeNull();
    }
    expect(canonicalIp(null)).toBeNull();
    expect(canonicalIp(undefined)).toBeNull();
    expect(isIpAddress("8.8.8.8")).toBe(true);
    expect(isIpAddress("example.com")).toBe(false);
  });

  it("isGlobalUnicastV6 only accepts 2000::/3", () => {
    expect(isGlobalUnicastV6("2606:4700::1111")).toBe(true);
    for (const ip of ["::ffff:8.8.8.8", "fc00::1", "fe80::1", "ff02::1", "::1", "8.8.8.8", "nope"]) expect(isGlobalUnicastV6(ip), ip).toBe(false);
  });

  it("cleanPublicIp applies the policy after canonicalization", () => {
    expect(cleanPublicIp("8.8.8.8", strictAddressPolicy)).toBe("8.8.8.8");
    expect(cleanPublicIp("10.0.0.1", strictAddressPolicy)).toBeNull();
    expect(cleanPublicIp("169.254.169.254", strictAddressPolicy)).toBeNull();
    expect(cleanPublicIp("::ffff:127.0.0.1", strictAddressPolicy)).toBeNull();
    expect(cleanPublicIp("0300.0.0.1", strictAddressPolicy)).toBeNull();
    expect(cleanPublicIp("10.0.0.1", { isBlockedIp: () => false })).toBe("10.0.0.1");
    expect(cleanPublicIp(null, strictAddressPolicy)).toBeNull();
  });

  it("parseCidr / canonicalPrefix keep one spelling per network", () => {
    expect(parseCidr("192.0.2.77/24")?.cidr).toBe("192.0.2.0/24");
    expect(parseCidr("2001:0DB8:0:0::/32")?.cidr).toBe("2001:db8::/32");
    expect(canonicalPrefix(" 192.0.2.5/24 ")).toBe("192.0.2.0/24");
    expect(canonicalPrefix(42)).toBeNull();
    expect(isCidr("192.0.2.0/33")).toBe(false);
    expect(isCidr("192.0.2.0")).toBe(false);
  });

  it("parseAsn normalizes the accepted spellings", () => {
    expect(parseAsn(64496)).toBe("AS64496");
    expect(parseAsn(" as64496 ")).toBe("AS64496");
    expect(parseAsn("64496")).toBe("AS64496");
    for (const bad of ["AS0", "AS4294967296", "AS-1", "ASN1", {}, null, undefined]) expect(parseAsn(bad), String(bad)).toBeNull();
  });
});

describe("strict address policy", () => {
  it("blocks private/special space for addresses and prefixes", () => {
    const policy = createStrictAddressPolicy();
    for (const ip of ["10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "::ffff:10.0.0.1"]) expect(policy.isBlockedIp(ip), ip).toBe(true);
    expect(policy.isBlockedIp("8.8.8.8")).toBe(false);
    expect(policy.isBlockedIp("2606:4700:4700::1111")).toBe(false);
    for (const cidr of ["10.0.0.0/8", "192.168.0.0/16", "0.0.0.0/0", "fc00::/7", "not-a-cidr"]) expect(policy.isBlockedPrefix(cidr), cidr).toBe(true);
    expect(policy.isBlockedPrefix("8.8.8.0/24")).toBe(false);
    expect(policy.isBlockedPrefix("2606:4700::/32")).toBe(false);
  });

  it("the shared default is the strict policy", () => {
    expect(strictAddressPolicy.isBlockedIp("10.1.2.3")).toBe(true);
    expect(strictAddressPolicy.isBlockedPrefix("10.0.0.0/8")).toBe(true);
  });
});

describe("text helpers", () => {
  it("cleanName / cleanText / clip / compact", () => {
    expect(cleanName("  Example   Network \n Inc ")).toBe("Example Network Inc");
    expect(cleanName("x")).toBeNull();
    expect(cleanName(null)).toBeNull();
    expect(cleanName("abcdef", 3)).toBe("abc");
    expect(cleanText("a\u0000b\tc\u007fd", 50)).toBe("a b c d");
    expect(cleanText("   ", 5)).toBeNull();
    expect(cleanText("abcdef", 3)).toBe("abc");
    expect(clip("abcdef", 4)).toBe("abc…");
    expect(clip("abc", 4)).toBe("abc");
    expect(compact({ a: 1, b: null, c: undefined, d: 0, e: "" })).toEqual({ a: 1, d: 0, e: "" });
  });

  it("organizationFromHolder keeps the organization part", () => {
    expect(organizationFromHolder("EXAMPLE-AS - Example Network Inc")).toBe("Example Network Inc");
    expect(organizationFromHolder("Example Network Inc")).toBe("Example Network Inc");
    expect(organizationFromHolder("")).toBeNull();
  });

  it("isoOrNull parses zoned and (optionally) zone-less timestamps", () => {
    expect(isoOrNull("2026-01-02T03:04:05Z")).toBe("2026-01-02T03:04:05.000Z");
    expect(isoOrNull("2026-01-02T03:04:05+02:00")).toBe("2026-01-02T01:04:05.000Z");
    expect(isoOrNull("2026-01-02T03:04:05", true)).toBe("2026-01-02T03:04:05.000Z");
    expect(isoOrNull("not a date")).toBeNull();
    expect(isoOrNull("not a date", true)).toBeNull();
    expect(isoOrNull(null)).toBeNull();
    expect(isoOrNull("")).toBeNull();
  });
});

describe("Collector", () => {
  const make = (maxEntities?: number, snippetMax?: number) =>
    new Collector({ source: "test", observedAt: NOW, apiUrl: "https://api.example/x", maxEntities, snippetMax });

  it("dedupes by key, drops null attrs, writes one evidence per item and a schema-valid output", () => {
    const c = make();
    const a = c.entity("subdomain", "WWW.Example.com", { server: null, n: 1 }, 0.8, "first");
    const again = c.entity("subdomain", "www.example.com", { n: 2 }, 0.1, "second");
    const d = c.entity("domain", "example.com", {}, 0.9, "apex");
    expect(a).toEqual({ type: "subdomain", value: "www.example.com" });
    expect(again).toEqual(a);
    expect(d).not.toBeNull();
    if (a && d) {
      c.edge("subdomain_of", a, d, { x: null }, 0.9, "edge");
      c.edge("subdomain_of", a, d, {}, 0.1, "dup");
    }
    const out = c.output();
    expect(out.entities).toHaveLength(2);
    expect(out.entities?.[0]).toMatchObject({ attrs: { n: 1 }, confidence: 0.8 });
    expect(out.edges).toHaveLength(1);
    expect(out.edges?.[0]?.attrs).toEqual({});
    expect(out.evidence).toHaveLength(3);
    for (const ev of out.evidence ?? []) expect(ev).toMatchObject({ source: "test", observedAt: NOW, apiUrl: "https://api.example/x" });
    expect(ProviderOutputSchema.safeParse(out).success).toBe(true);
  });

  it("enforces the entity cap and the snippet length", () => {
    const c = make(1, 5);
    expect(c.entity("domain", "a.example", {}, 0.5, "123456789")).not.toBeNull();
    expect(c.entity("domain", "b.example", {}, 0.5, "x")).toBeNull();
    expect(c.entity("domain", "a.example", {}, 0.5, "x")).not.toBeNull();
    const out = c.output();
    expect(out.entities).toHaveLength(1);
    expect(out.evidence?.[0]?.snippet).toBe("12345");
  });
});

describe("assertHttpOk", () => {
  it("maps statuses to typed errors", () => {
    expect(() => assertHttpOk(res(200), "X")).not.toThrow();
    expect(() => assertHttpOk(res(302), "X")).not.toThrow();
    const e429 = (() => { try { assertHttpOk(res(429), "X"); } catch (e) { return e; } return null; })();
    expect(e429).toBeInstanceOf(HttpError);
    expect(e429).toMatchObject({ kind: "rate_limited", status: 429, retryable: true, message: "X rate limit reached" });
    expect(() => assertHttpOk(res(503), "X")).toThrowError(expect.objectContaining({ retryable: true, status: 503 }));
    expect(() => assertHttpOk(res(404), "X")).toThrowError(expect.objectContaining({ retryable: false, status: 404, message: "X returned HTTP 404" }));
  });
});

describe("unwrapEnvelope", () => {
  const schema = z.object({ v: z.number() });
  it("honours requireOk and validates data", () => {
    expect(unwrapEnvelope({ status: "ok", data: { v: 1 } }, schema)).toEqual({ v: 1 });
    expect(unwrapEnvelope({ data: { v: 1 } }, schema)).toEqual({ v: 1 });
    expect(unwrapEnvelope({ data: { v: 1 } }, schema, true)).toBeNull();
    expect(unwrapEnvelope({ status: "error", data: { v: 1 } }, schema)).toBeNull();
    expect(unwrapEnvelope({ status: "ok", data: { v: "x" } }, schema)).toBeNull();
    expect(unwrapEnvelope("garbage", schema)).toBeNull();
  });
});

describe("module boundaries", () => {
  const dir = __dirname;
  const providerFiles = readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));

  it("no provider imports from a sibling provider (shared code lives in shared.ts / ctBuilder.ts)", () => {
    const allowed = new Set(["shared", "types", "ctBuilder"]);
    const offenders: string[] = [];
    for (const file of providerFiles) {
      if (file === "registry.ts") continue;
      const src = readFileSync(join(dir, file), "utf8");
      for (const m of src.matchAll(/from\s+"\.\/([A-Za-z0-9_-]+)"/g)) {
        if (!allowed.has(m[1] ?? "")) offenders.push(`${file} -> ${m[1]}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("shared.ts only depends on core/*, zod and ./types", () => {
    const src = readFileSync(join(dir, "shared.ts"), "utf8");
    const specs = [...src.matchAll(/from\s+"([^"]+)"/g)].map((m) => m[1] ?? "");
    for (const spec of specs) expect(spec === "zod" || spec.startsWith("../core/") || spec === "./types", spec).toBe(true);
  });
});

// @fix F1-1 | author: fixer-01
describe("public suffix handling (registrableDomain / isPublicSuffix / isPlatformHost)", () => {
  it.each([
    ["www.example.com", "example.com"],
    ["a.b.example.co.uk", "example.co.uk"],
    ["shop.company.com.pl", "company.com.pl"],
    ["a.company.com.ua", "company.com.ua"],
    ["x.org.il", "x.org.il"],
    ["www.x.gov.br", "x.gov.br"],
    ["www.shop.co.id", "shop.co.id"],
    ["www.shop.com.es", "shop.com.es"],
    ["www.x.edu.au", "x.edu.au"],
    ["clinic.nhs.uk", "clinic.nhs.uk"],
    ["acme.github.io", "acme.github.io"],
    ["docs.acme.github.io", "acme.github.io"],
    ["x.herokuapp.com", "x.herokuapp.com"],
    ["foo.pages.dev", "foo.pages.dev"],
    ["app.vercel.app", "app.vercel.app"],
    ["bucket.s3.amazonaws.com", "s3.amazonaws.com"],
    ["e.cloudfront.net", "e.cloudfront.net"],
    ["a.blogspot.com", "a.blogspot.com"],
    ["x.netlify.app", "x.netlify.app"],
  ])("registrableDomain(%s) = %s", (host, expected) => {
    expect(registrableDomain(host)).toBe(expected);
  });

  it.each(["com", "com.pl", "co.uk", "com.ua", "org.il", "gov.br", "co.id", "com.es", "github.io", "herokuapp.com", "pages.dev", "amazonaws.com", "cloudfront.net", "vercel.app"])(
    "%s is a public suffix and is returned unchanged",
    (suffix) => {
      expect(isPublicSuffix(suffix)).toBe(true);
      expect(registrableDomain(suffix)).toBe(suffix);
    },
  );

  it.each(["example.com", "company.com.pl", "acme.github.io", "a.example.co.uk"])("%s is not a public suffix", (host) => {
    expect(isPublicSuffix(host)).toBe(false);
  });

  it.each(["acme.github.io", "x.herokuapp.com", "foo.pages.dev", "bucket.s3.amazonaws.com", "e.cloudfront.net", "app.vercel.app", "a.blogspot.com"])(
    "%s sits on a multi-tenant platform",
    (host) => {
      expect(isPlatformHost(host)).toBe(true);
    },
  );

  it.each(["example.com", "shop.company.com.pl", "www.example.co.uk"])("%s is not a platform host", (host) => {
    expect(isPlatformHost(host)).toBe(false);
  });

  it("classifyHost knows country-code second-level registries", () => {
    expect(classifyHost("company.com.pl")).toBe("domain");
    expect(classifyHost("shop.company.com.pl")).toBe("subdomain");
    expect(classifyHost("shop.co.id")).toBe("domain");
  });
});
