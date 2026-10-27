// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02 | integrated: I1
import { describe, expect, it } from "vitest";
import { HttpError } from "../core/http";
import type { EntityRef } from "../core/types";
import aApex from "./__fixtures__/doh/a.apex.json";
import aaaaApex from "./__fixtures__/doh/aaaa.apex.json";
import aaaaWwwEmpty from "./__fixtures__/doh/aaaa.www.empty.json";
import aLegacy from "./__fixtures__/doh/a.legacy.nxdomain.json";
import aNs1 from "./__fixtures__/doh/a.ns1.json";
import aWww from "./__fixtures__/doh/a.www.json";
import caaApex from "./__fixtures__/doh/caa.apex.json";
import cnameApexEmpty from "./__fixtures__/doh/cname.apex.empty.json";
import cnameLegacy from "./__fixtures__/doh/cname.legacy.json";
import cnameWww from "./__fixtures__/doh/cname.www.json";
import emptyNoerror from "./__fixtures__/doh/empty.noerror.json";
import mxApex from "./__fixtures__/doh/mx.apex.json";
import nsApex from "./__fixtures__/doh/ns.apex.json";
import servfail from "./__fixtures__/doh/servfail.json";
import soaApex from "./__fixtures__/doh/soa.apex.json";
import txtApex from "./__fixtures__/doh/txt.apex.json";
import {
  assertOutputInvariants,
  collect,
  docRangePolicy,
  findEdges,
  findEntities,
  makeCtx,
  stubHttp,
  type StubReply,
} from "./__fixtures__/w02-testkit";
import {
  createDohProvider,
  decodeCaa,
  decodeTxt,
  dohProvider,
  parseDohResponse,
  parseMx,
  parseSoa,
  parseSpf,
} from "./doh";
import { canonicalIpInfo, classifyHost, normalizeHostname } from "./shared";

const cf = (name: string, type: string): string => `https://cloudflare-dns.com/dns-query?name=${name}&type=${type}`;
const goog = (name: string, type: string): string => `https://dns.google/resolve?name=${name}&type=${type}`;
const ok = (body: unknown): StubReply => ({ body });

const provider = createDohProvider({ policy: docRangePolicy });

const APEX = "acme-demo.example";
const domain: EntityRef = { type: "domain", value: APEX };

function apexRoutes(): Record<string, StubReply> {
  return {
    [cf(APEX, "A")]: ok(aApex),
    [cf(APEX, "AAAA")]: ok(aaaaApex),
    [cf(APEX, "CNAME")]: ok(cnameApexEmpty),
    [cf(APEX, "NS")]: ok(nsApex),
    [cf(APEX, "MX")]: ok(mxApex),
    [cf(APEX, "TXT")]: ok(txtApex),
    [cf(APEX, "SOA")]: ok(soaApex),
    [cf(APEX, "CAA")]: ok(caaApex),
  };
}

describe("dohProvider metadata", () => {
  it("has an exact static allow-list and precise supports()", () => {
    expect(dohProvider.id).toBe("doh");
    expect(dohProvider.allowedHosts).toEqual(["cloudflare-dns.com", "dns.google"]);
    const supported = (["domain", "subdomain", "ip", "netblock", "asn", "certificate", "nameserver", "mailserver", "organization", "technology", "repository", "url"] as const).filter((t) =>
      dohProvider.supports(t),
    );
    expect(supported).toEqual(["domain", "subdomain", "nameserver", "mailserver"]);
    expect(dohProvider.keyRequired).toBeFalsy();
  });
});

describe("dohProvider.run on an apex domain", () => {
  it("emits resolves_to, uses_nameserver, mail_for and DNS hint attrs", async () => {
    const stub = stubHttp(apexRoutes());
    const out = await collect(provider, domain, makeCtx(stub.http));
    assertOutputInvariants(out, "doh");

    expect(findEntities(out, "ip").map((e) => e.value).sort()).toEqual(["192.0.2.10", "198.51.100.7", "2001:db8::10"].sort());
    expect(findEdges(out, "resolves_to", APEX).map((e) => e.to.value).sort()).toEqual(["192.0.2.10", "198.51.100.7", "2001:db8::10"].sort());

    expect(findEdges(out, "uses_nameserver", APEX).map((e) => e.to.value).sort()).toEqual(["ns1.acme-demo.example", "ns2.acme-demo.example"]);
    expect(findEntities(out, "nameserver")).toHaveLength(2);

    const mail = findEdges(out, "mail_for");
    expect(mail.map((e) => `${e.from.type}:${e.from.value}->${e.to.value}`).sort()).toEqual([
      "mailserver:mail.acme-demo.example->acme-demo.example",
      "mailserver:mx2.acme-demo.example->acme-demo.example",
    ]);
    expect(mail.find((e) => e.from.value === "mail.acme-demo.example")?.attrs).toEqual({ priority: 10 });
  });

  it("drops private, malformed and null-MX rows", async () => {
    const out = await collect(provider, domain, makeCtx(stubHttp(apexRoutes()).http));
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("10.0.0.5");
    expect(blob).not.toContain("not-an-ip");
    expect(findEntities(out, "mailserver")).toHaveLength(2);
  });

  it("keeps TXT/SOA/CAA as attrs on the domain only, without personal or secret-like data", async () => {
    const out = await collect(provider, domain, makeCtx(stubHttp(apexRoutes()).http));
    const hints = findEntities(out, "domain", APEX);
    expect(hints).toHaveLength(1);
    expect(hints[0]?.attrs).toMatchObject({
      txtRecordCount: 3,
      spfIncludes: ["_spf.mail-provider.example", "spf.other-sender.example"],
      spfPolicy: "-all",
      soaPrimaryNs: "ns1.acme-demo.example",
      soaSerial: 2026010101,
      caa: ["issue ca.example", "issue ca-two.example"],
    });
    // SPF include targets are hints only: no nodes, no edges.
    expect(findEntities(out, "domain")).toHaveLength(1);
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("hostmaster");
    expect(blob).not.toContain("mailto");
    expect(blob).not.toContain("security@");
    expect(blob).not.toContain("site-verification");
  });

  it("only contacts allow-listed hosts over https with the dns-json accept header", async () => {
    const stub = stubHttp(apexRoutes());
    await collect(provider, domain, makeCtx(stub.http));
    expect(stub.calls).toHaveLength(8);
    for (const call of stub.calls) {
      const url = new URL(call.url);
      expect(url.protocol).toBe("https:");
      expect(dohProvider.allowedHosts).toContain(url.hostname);
      expect(call.opts?.headers?.accept).toBe("application/dns-json");
    }
  });
});

describe("dohProvider.run on hosts", () => {
  it("records a CNAME chain and resolves the final host", async () => {
    const www = "www.acme-demo.example";
    const edge = "acme-demo.example.edge.cdn-vendor.example";
    const stub = stubHttp({ [cf(www, "A")]: ok(aWww), [cf(www, "AAAA")]: ok(aaaaWwwEmpty), [cf(www, "CNAME")]: ok(cnameWww) });
    const out = await collect(provider, { type: "subdomain", value: www }, makeCtx(stub.http));
    assertOutputInvariants(out, "doh");
    const cname = findEdges(out, "cname_to", www, edge);
    expect(cname.length).toBeGreaterThan(0);
    expect(cname.every((e) => e.attrs.dangling === undefined)).toBe(true);
    expect(findEdges(out, "resolves_to", edge, "203.0.113.50")).toHaveLength(1);
    expect(findEntities(out, "subdomain", edge)[0]?.attrs.dangling).toBeUndefined();
  });

  it("flags a dangling CNAME (NXDOMAIN with a CNAME chain) on the target node and edge", async () => {
    const legacy = "legacy.acme-demo.example";
    const target = "old-app.unclaimed-host.example";
    const stub = stubHttp({ [cf(legacy, "A")]: ok(aLegacy), [cf(legacy, "AAAA")]: ok(emptyNoerror), [cf(legacy, "CNAME")]: ok(cnameLegacy) });
    const out = await collect(provider, { type: "subdomain", value: legacy }, makeCtx(stub.http));
    assertOutputInvariants(out, "doh");
    const targets = findEntities(out, "subdomain", target);
    expect(targets.length).toBeGreaterThan(0);
    expect(targets.every((e) => e.attrs.dangling === true)).toBe(true);
    const edges = findEdges(out, "cname_to", legacy, target);
    expect(edges.length).toBeGreaterThan(0);
    expect(edges.every((e) => e.attrs.dangling === true)).toBe(true);
    expect(findEdges(out, "resolves_to")).toHaveLength(0);
  });

  it("resolves nameservers and mailservers to IPs", async () => {
    const ns = "ns1.acme-demo.example";
    const stub = stubHttp({ [cf(ns, "A")]: ok(aNs1), [cf(ns, "AAAA")]: ok(emptyNoerror) });
    const out = await collect(provider, { type: "nameserver", value: ns }, makeCtx(stub.http));
    assertOutputInvariants(out, "doh");
    const edges = findEdges(out, "resolves_to", ns, "192.0.2.53");
    expect(edges).toHaveLength(1);
    expect(edges[0]?.from.type).toBe("nameserver");
  });
});

describe("dohProvider resilience", () => {
  const ns = "ns1.acme-demo.example";
  const nsEntity: EntityRef = { type: "nameserver", value: ns };

  it("falls back to Google on HTTP errors, SERVFAIL and unreadable bodies", async () => {
    const stub = stubHttp({
      [cf(ns, "A")]: { status: 502, text: "Bad Gateway" },
      [goog(ns, "A")]: ok(aNs1),
      [cf(ns, "AAAA")]: { text: "<html>captive portal</html>" },
      [goog(ns, "AAAA")]: ok(emptyNoerror),
    });
    const out = await collect(provider, nsEntity, makeCtx(stub.http));
    expect(findEdges(out, "resolves_to", ns, "192.0.2.53")).toHaveLength(1);
    expect(stub.calls.map((c) => new URL(c.url).hostname)).toEqual(["cloudflare-dns.com", "dns.google", "cloudflare-dns.com", "dns.google"]);

    const sf = stubHttp({
      [cf(ns, "A")]: ok(servfail),
      [goog(ns, "A")]: ok(aNs1),
      [cf(ns, "AAAA")]: ok(emptyNoerror),
    });
    const out2 = await collect(provider, nsEntity, makeCtx(sf.http));
    expect(findEdges(out2, "resolves_to", ns, "192.0.2.53")).toHaveLength(1);
  });

  it("returns partial results when only some query types fail", async () => {
    const stub = stubHttp({
      [cf(ns, "A")]: ok(aNs1),
      [cf(ns, "AAAA")]: { throws: new HttpError("boom", "network", undefined, true) },
      [goog(ns, "AAAA")]: { throws: new HttpError("boom", "timeout", undefined, true) },
    });
    const ctx = makeCtx(stub.http);
    const out = await collect(provider, nsEntity, ctx);
    expect(findEdges(out, "resolves_to")).toHaveLength(1);
    expect(ctx.log).toHaveBeenCalled();
  });

  it("yields what it found, then throws a retryable error when a critical lookup (A) failed", async () => {
    const stub = stubHttp({
      [cf(ns, "A")]: { status: 503, text: "x" },
      [goog(ns, "A")]: { status: 503, text: "x" },
      [cf(ns, "AAAA")]: ok({ Status: 0, Answer: [{ name: ns, type: 28, TTL: 60, data: "2001:db8::53" }] }),
    });
    const seen: unknown[] = [];
    await expect(
      (async () => {
        for await (const chunk of provider.run(nsEntity, makeCtx(stub.http))) seen.push(chunk);
      })(),
    ).rejects.toMatchObject({ name: "HttpError", retryable: true, message: expect.stringContaining("A failed") });
    expect(JSON.stringify(seen)).toContain("2001:db8::53");
  });

  it("caps response size and ignores AAAA answers that arrive in a non-address query", async () => {
    const stub = stubHttp({
      ...apexRoutes(),
      [cf(APEX, "NS")]: ok({
        Status: 0,
        Answer: [
          { name: APEX, type: 2, TTL: 60, data: "ns1.acme-demo.example." },
          { name: APEX, type: 28, TTL: 60, data: "2001:db8::bad" },
        ],
      }),
    });
    const out = await collect(provider, domain, makeCtx(stub.http));
    expect(JSON.stringify(out)).not.toContain("2001:db8::bad");
    expect(findEdges(out, "uses_nameserver")).toHaveLength(1);
    for (const call of stub.calls) expect(call.opts?.maxBytes).toBe(256 * 1024);
  });

  it("throws a retryable HttpError when every query fails on both hosts", async () => {
    const failing: StubReply = { status: 503, text: "unavailable" };
    const stub = stubHttp({ [cf(ns, "A")]: failing, [goog(ns, "A")]: failing, [cf(ns, "AAAA")]: failing, [goog(ns, "AAAA")]: failing });
    await expect(collect(provider, nsEntity, makeCtx(stub.http))).rejects.toMatchObject({ name: "HttpError", retryable: true });
  });

  it("does nothing for unsupported entities, invalid names and aborted signals", async () => {
    const stub = stubHttp();
    await collect(provider, { type: "ip", value: "192.0.2.1" }, makeCtx(stub.http));
    await collect(provider, { type: "domain", value: "not a host!" }, makeCtx(stub.http));
    await collect(provider, { type: "domain", value: "localhost" }, makeCtx(stub.http));
    const ac = new AbortController();
    ac.abort();
    await collect(provider, domain, makeCtx(stub.http, { signal: ac.signal }));
    expect(stub.calls).toHaveLength(0);
  });
});

describe("dohProvider address policy (default = core/ssrf public-space policy)", () => {
  const BYPASS_V6 = ["::FFFF:8.8.8.8", "::ffff:808:808", "::808:808", "::a00:1", "0:0:0:0:0:ffff:a00:1", "::ffff:a00:1", "64:ff9b::a00:1", "2002:a00:1::", "100::1", "2001:db8::1", "fe80::1", "fd00::1", "::1", "::"];
  const BYPASS_V4 = ["10.0.0.1", "198.18.0.1", "192.0.0.8", "192.0.2.1", "100.64.0.1", "169.254.169.254", "127.0.0.1", "224.0.0.1", "0.0.0.0"];
  const PUBLIC_V4 = "8.8.8.8";
  const PUBLIC_V6 = "2606:4700:0:0:0:0:0:1111";

  it("drops every non-public spelling, keeps public addresses and canonicalizes them", async () => {
    const name = "host.acme-demo.example";
    const rows = (type: number, ips: string[]) => ips.map((data) => ({ name, type, TTL: 60, data }));
    const stub = stubHttp({
      [cf(name, "A")]: ok({ Status: 0, Answer: rows(1, [...BYPASS_V4, PUBLIC_V4]) }),
      [cf(name, "AAAA")]: ok({ Status: 0, Answer: rows(28, [...BYPASS_V6, PUBLIC_V6]) }),
      [cf(name, "CNAME")]: ok(emptyNoerror),
    });
    const out = await collect(dohProvider, { type: "subdomain", value: name }, makeCtx(stub.http));
    assertOutputInvariants(out, "doh");
    expect(findEntities(out, "ip").map((e) => e.value).sort()).toEqual(["2606:4700::1111", "8.8.8.8"]);
  });

  it("also refuses a family mismatch (IPv6 text in an A answer)", async () => {
    const name = "host.acme-demo.example";
    const stub = stubHttp({
      [cf(name, "A")]: ok({ Status: 0, Answer: [{ name, type: 1, TTL: 60, data: PUBLIC_V6 }] }),
      [cf(name, "AAAA")]: ok({ Status: 0, Answer: [{ name, type: 28, TTL: 60, data: PUBLIC_V4 }] }),
      [cf(name, "CNAME")]: ok(emptyNoerror),
    });
    expect((await collect(dohProvider, { type: "subdomain", value: name }, makeCtx(stub.http))).entities).toHaveLength(0);
  });

  it("the default policy drops documentation addresses used by the fixtures; the injected policy lifts only those", async () => {
    const strict = await collect(dohProvider, domain, makeCtx(stubHttp(apexRoutes()).http));
    expect(findEntities(strict, "ip")).toHaveLength(0);
    const lifted = await collect(provider, domain, makeCtx(stubHttp(apexRoutes()).http));
    expect(findEntities(lifted, "ip")).toHaveLength(3);
  });

  it("the test policy keeps blocking private and tunnelled forms", () => {
    for (const ip of [...BYPASS_V6.filter((i) => i !== "2001:db8::1" && !/ffff/i.test(i)), ...BYPASS_V4.filter((i) => i !== "192.0.2.1")]) {
      expect(docRangePolicy.isBlockedIp(ip), ip).toBe(true);
    }
    expect(docRangePolicy.isBlockedIp("192.0.2.1")).toBe(false);
    expect(docRangePolicy.isBlockedIp("2001:db8::1")).toBe(false);
  });
});

describe("DoH parsing helpers", () => {
  it("parseDohResponse drops malformed answer rows and rejects malformed envelopes", () => {
    expect(parseDohResponse({ Status: 0, Answer: [{ name: "a.example", type: 1, data: "192.0.2.1" }, { name: 5 }, null] })?.answers).toHaveLength(1);
    expect(parseDohResponse({ Status: "0" })).toBeNull();
    expect(parseDohResponse("nope")).toBeNull();
    expect(parseDohResponse({ Status: 3 })).toEqual({ status: 3, answers: [] });
  });

  it("decodeTxt joins character-strings", () => {
    expect(decodeTxt('"v=spf1 include:a.example" " ~all"')).toBe("v=spf1 include:a.example ~all");
    expect(decodeTxt("plain")).toBe("plain");
    expect(decodeTxt('"say \\"hi\\""')).toBe('say "hi"');
    expect(decodeTxt(String.raw`"a\032b\065"`)).toBe("a bA");
  });

  it("parseSpf extracts includes and policy, ignores non-SPF text and bad hosts", () => {
    expect(parseSpf("v=spf1 include:_spf.a.example +include:b.example include:not_a_host ?all")).toEqual({
      record: "v=spf1 include:_spf.a.example +include:b.example include:not_a_host ?all",
      includes: ["_spf.a.example", "b.example"],
      policy: "?all",
    });
    expect(parseSpf("google-site-verification=xyz")).toBeNull();
    const many = `v=spf1 ${Array.from({ length: 20 }, (_, i) => `include:s${i}.example`).join(" ")} -all`;
    expect(parseSpf(many)?.includes).toHaveLength(10);
  });

  it("decodeCaa handles generic and presentation forms and drops iodef", () => {
    expect(decodeCaa("\\# 17 0005697373756563612e6578616d706c65")).toBe("issue ca.example");
    expect(decodeCaa('0 issuewild "Example-CA.net; account=1"')).toBe("issuewild example-ca.net");
    expect(decodeCaa('0 iodef "mailto:sec@a.example"')).toBeNull();
    expect(decodeCaa("\\# 5 0005697373")).toBeNull();
    expect(decodeCaa("garbage")).toBeNull();
  });

  it("parseSoa keeps only primary NS and serial", () => {
    expect(parseSoa("ns1.a.example. hostmaster.a.example. 42 7200 3600 1209600 300")).toEqual({ primaryNs: "ns1.a.example", serial: 42 });
    expect(parseSoa("garbage")).toBeNull();
  });

  it("parseMx validates priority and host", () => {
    expect(parseMx("10 Mail.A.example.")).toEqual({ priority: 10, host: "mail.a.example" });
    expect(parseMx("0 .")).toBeNull();
    expect(parseMx("x mail.a.example")).toBeNull();
  });

  it("normalizeHostname / classifyHost / canonicalIpInfo", () => {
    expect(normalizeHostname("WWW.Example.COM.")).toBe("www.example.com");
    for (const bad of ["", "localhost", "*.a.example", "a b.example", "a@b.example", "192.0.2.1", "-a.example", `${"a".repeat(64)}.example`]) {
      expect(normalizeHostname(bad), bad).toBeNull();
    }
    expect(classifyHost("example.com")).toBe("domain");
    expect(classifyHost("www.example.com")).toBe("subdomain");
    expect(classifyHost("example.co.uk")).toBe("domain");
    expect(classifyHost("www.example.co.uk")).toBe("subdomain");
    expect(canonicalIpInfo("2606:4700:0:0:0:0:0:1111")).toEqual({ ip: "2606:4700::1111", family: 6 });
    expect(canonicalIpInfo(" 8.8.8.8 ")).toEqual({ ip: "8.8.8.8", family: 4 });
    for (const bad of ["nope", "1.2.3", "0177.0.0.1", "2130706433", "[::1]", "fe80::1%eth0", ""]) expect(canonicalIpInfo(bad), bad).toBeNull();
  });
});
