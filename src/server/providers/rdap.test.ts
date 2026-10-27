// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02
import { describe, expect, it } from "vitest";
import { HttpError } from "../core/http";
import type { EntityRef } from "../core/types";
import autnum from "./__fixtures__/rdap/autnum.json";
import bootstrapAsn from "./__fixtures__/rdap/bootstrap-asn.json";
import bootstrapDns from "./__fixtures__/rdap/bootstrap-dns.json";
import bootstrapV4 from "./__fixtures__/rdap/bootstrap-ipv4.json";
import bootstrapV6 from "./__fixtures__/rdap/bootstrap-ipv6.json";
import domainFixture from "./__fixtures__/rdap/domain.json";
import domainPrivate from "./__fixtures__/rdap/domain-private.json";
import ipFixture from "./__fixtures__/rdap/ip.json";
import ipNoRange from "./__fixtures__/rdap/ip-norange.json";
import ipV6 from "./__fixtures__/rdap/ip-v6.json";
import { assertOutputInvariants, collect, docRangePolicy, findEdges, findEntities, makeCtx, stubHttp, type StubReply } from "./__fixtures__/w02-testkit";
import {
  RDAP_ALLOWED_HOSTS,
  RdapEntitySchema,
  createRdapProvider,
  hasOrgMarker,
  looksLikePersonName,
  organizationName,
  parseBootstrap,
  pickRegistryBase,
  rdapProvider,
  selectRegistry,
  toTarget,
} from "./rdap";

const provider = createRdapProvider({ policy: docRangePolicy });
const IANA = "https://data.iana.org/rdap";
const ok = (body: unknown): StubReply => ({ body });

const DOMAIN_URL = "https://rdap.publicinterestregistry.org/rdap/domain/acme-demo.example";
const IP_URL = "https://rdap.arin.net/registry/ip/192.0.2.10";

/** Strings that must never appear in any output derived from the fixtures. */
const PII = [
  "@", "tel:", "5555550", "Jane", "Roe", "John", "Smith", "Public", "Pat Operator", "Sam Engineer", "Lee Admin", "Maria",
  "Private Lane", "Demo Street", "Abuse Desk", "Springfield", "support@", "abuse@", "REDACTED",
];

function expectNoPii(value: unknown): void {
  const blob = JSON.stringify(value);
  for (const needle of PII) expect(blob, needle).not.toContain(needle);
}

describe("rdapProvider metadata", () => {
  it("has an exact static allow-list with no wildcards", () => {
    expect(rdapProvider.allowedHosts).toBe(RDAP_ALLOWED_HOSTS);
    for (const required of ["data.iana.org", "rdap.verisign.com", "rdap.org", "rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net", "rdap.publicinterestregistry.org"]) {
      expect(rdapProvider.allowedHosts).toContain(required);
    }
    expect(new Set(rdapProvider.allowedHosts).size).toBe(rdapProvider.allowedHosts.length);
    for (const host of rdapProvider.allowedHosts) {
      expect(host).toMatch(/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/);
      expect(host).not.toMatch(/[*]/);
    }
    expect(rdapProvider.allowedHosts).not.toContain("rdap.nic.*");
  });

  it("supports exactly domain, ip and asn", () => {
    const supported = (["domain", "subdomain", "ip", "netblock", "asn", "certificate", "nameserver", "mailserver", "organization", "technology", "repository", "url"] as const).filter((t) =>
      rdapProvider.supports(t),
    );
    expect(supported).toEqual(["domain", "ip", "asn"]);
    expect(rdapProvider.keyRequired).toBeFalsy();
  });
});

describe("rdapProvider.run: domains", () => {
  const entity: EntityRef = { type: "domain", value: "acme-demo.example" };

  it("emits registrar, registrant organization and lifecycle dates", async () => {
    const stub = stubHttp({ [`${IANA}/dns.json`]: ok(bootstrapDns), [DOMAIN_URL]: ok(domainFixture) });
    const out = await collect(provider, entity, makeCtx(stub.http));
    assertOutputInvariants(out, "rdap");

    expect(stub.calls.map((c) => c.url)).toEqual([`${IANA}/dns.json`, DOMAIN_URL]);
    const dom = findEntities(out, "domain", "acme-demo.example")[0];
    expect(dom?.attrs).toMatchObject({
      created: "2015-03-02T10:15:00.000Z",
      expires: "2027-03-02T10:15:00.000Z",
      rdapUpdated: "2026-03-01T08:00:00.000Z",
      dnssecSigned: true,
      registrar: "Example Registrar, Inc.",
      rdapStatus: ["client transfer prohibited", "server delete prohibited"],
    });
    expect(findEntities(out, "organization").map((e) => e.value).sort()).toEqual(["Acme Demo Corp", "Example Registrar, Inc."]);
    expect(findEntities(out, "organization", "Example Registrar, Inc.")[0]?.attrs).toEqual({ ianaRegistrarId: "1234" });
    expect(findEdges(out, "registered_by", "acme-demo.example", "Example Registrar, Inc.")[0]?.attrs).toEqual({ role: "registrar" });
    expect(findEdges(out, "registered_by", "acme-demo.example", "Acme Demo Corp")[0]?.attrs).toEqual({ role: "registrant" });
    expect(out.evidence.every((e) => e.apiUrl === DOMAIN_URL)).toBe(true);
  });

  it("drops all personal contact data (vCards of individuals, abuse/technical/administrative contacts)", async () => {
    const stub = stubHttp({ [`${IANA}/dns.json`]: ok(bootstrapDns), [DOMAIN_URL]: ok(domainFixture) });
    const out = await collect(provider, entity, makeCtx(stub.http));
    expectNoPii(out);
  });

  it("drops an individual registrant even when the vCard also has an org property, and ignores privacy placeholders", async () => {
    const stub = stubHttp({
      [`${IANA}/dns.json`]: ok(bootstrapDns),
      "https://rdap.publicinterestregistry.org/rdap/domain/private-owner.example": ok(domainPrivate),
    });
    const out = await collect(provider, { type: "domain", value: "private-owner.example" }, makeCtx(stub.http));
    assertOutputInvariants(out, "rdap");
    expect(findEntities(out, "organization").map((e) => e.value)).toEqual(["Example Registrar, Inc."]);
    expect(findEdges(out, "registered_by")).toHaveLength(1);
    expectNoPii(out);
  });

  it("rejects a response whose ldhName does not match the queried domain", async () => {
    const stub = stubHttp({
      [`${IANA}/dns.json`]: ok(bootstrapDns),
      "https://rdap.publicinterestregistry.org/rdap/domain/other-name.example": ok(domainFixture),
    });
    expect(await collect(provider, { type: "domain", value: "other-name.example" }, makeCtx(stub.http))).toEqual({ entities: [], edges: [], evidence: [] });
  });

  it("skips bootstrap targets that are not on the allow-list", async () => {
    const stub = stubHttp({ [`${IANA}/dns.json`]: ok(bootstrapDns) });
    const ctx = makeCtx(stub.http);
    const out = await collect(provider, { type: "domain", value: "evil.zzz" }, ctx);
    expect(out.entities).toHaveLength(0);
    expect(stub.calls).toHaveLength(1);
    expect(ctx.log).toHaveBeenCalled();
  });

  it("falls back to rdap.org when the IANA bootstrap is unavailable", async () => {
    const stub = stubHttp({
      [`${IANA}/dns.json`]: { throws: new HttpError("down", "network", undefined, true) },
      "https://rdap.org/domain/acme-demo.example": ok(domainFixture),
    });
    const out = await collect(provider, entity, makeCtx(stub.http));
    expect(findEntities(out, "domain", "acme-demo.example")).toHaveLength(1);
    for (const c of stub.calls) expect(rdapProvider.allowedHosts).toContain(new URL(c.url).hostname);
  });

  it("treats 404 as not found and maps 429/5xx to retryable errors", async () => {
    const run = (reply: StubReply) =>
      collect(provider, entity, makeCtx(stubHttp({ [`${IANA}/dns.json`]: ok(bootstrapDns), [DOMAIN_URL]: reply }).http));
    expect(await run({ status: 404, text: "" })).toEqual({ entities: [], edges: [], evidence: [] });
    await expect(run({ status: 429, text: "" })).rejects.toMatchObject({ kind: "rate_limited", retryable: true });
    await expect(run({ status: 502, text: "" })).rejects.toMatchObject({ retryable: true });
    await expect(run({ status: 400, text: "" })).rejects.toMatchObject({ retryable: false });
    await expect(run({ text: "<html>" })).rejects.toMatchObject({ retryable: true });
  });
});

describe("rdapProvider.run: IP addresses", () => {
  it("emits netblock, within_netblock and holder organization (longest-prefix registry wins)", async () => {
    const stub = stubHttp({ [`${IANA}/ipv4.json`]: ok(bootstrapV4), [IP_URL]: ok(ipFixture) });
    const out = await collect(provider, { type: "ip", value: "192.0.2.10" }, makeCtx(stub.http));
    assertOutputInvariants(out, "rdap");
    expect(stub.calls.map((c) => c.url)).toEqual([`${IANA}/ipv4.json`, IP_URL]);

    const nb = findEntities(out, "netblock", "192.0.2.0/24")[0];
    expect(nb?.attrs).toMatchObject({ netName: "ACME-DEMO-NET", country: "US", netType: "DIRECT ALLOCATION", holder: "Acme Demo Corp", created: "2012-06-01T00:00:00.000Z" });
    expect(findEdges(out, "within_netblock", "192.0.2.10", "192.0.2.0/24")).toHaveLength(1);
    expect(findEdges(out, "registered_by", "192.0.2.0/24", "Acme Demo Corp")).toHaveLength(1);
    expectNoPii(out);
  });

  it("handles IPv6 via the ipv6 bootstrap", async () => {
    const stub = stubHttp({ [`${IANA}/ipv6.json`]: ok(bootstrapV6), "https://rdap.db.ripe.net/ip/2001:db8::10": ok(ipV6) });
    const out = await collect(provider, { type: "ip", value: "2001:DB8::10" }, makeCtx(stub.http));
    assertOutputInvariants(out, "rdap");
    expect(findEntities(out, "netblock", "2001:db8::/32")).toHaveLength(1);
    expect(findEdges(out, "registered_by", "2001:db8::/32", "Acme Demo Corp Europe B.V.")).toHaveLength(1);
    expectNoPii(out);
  });

  it("skips non-https bootstrap URLs and derives a CIDR from an aligned start/end range", async () => {
    const stub = stubHttp({ [`${IANA}/ipv4.json`]: ok(bootstrapV4), "https://rdap.db.ripe.net/ip/203.0.113.9": ok(ipNoRange) });
    const out = await collect(provider, { type: "ip", value: "203.0.113.9" }, makeCtx(stub.http));
    expect(findEntities(out, "netblock").map((e) => e.value)).toEqual(["203.0.113.0/24"]);
    expect(findEntities(out, "organization")).toHaveLength(0);
  });

  it("skips registries that are not on the allow-list and non-routable addresses", async () => {
    const stub = stubHttp({ [`${IANA}/ipv4.json`]: ok(bootstrapV4) });
    expect((await collect(provider, { type: "ip", value: "198.51.100.4" }, makeCtx(stub.http))).entities).toHaveLength(0);
    expect(stub.calls).toHaveLength(1);
    const none = stubHttp();
    await collect(provider, { type: "ip", value: "10.0.0.1" }, makeCtx(none.http));
    await collect(provider, { type: "ip", value: "not-an-ip" }, makeCtx(none.http));
    expect(none.calls).toHaveLength(0);
  });
});

describe("rdapProvider.run: ASNs", () => {
  const url = "https://rdap.arin.net/registry/autnum/64496";

  it.each(["AS64496", "64496", "as64496"])("emits the ASN holder organization for %s", async (value) => {
    const stub = stubHttp({ [`${IANA}/asn.json`]: ok(bootstrapAsn), [url]: ok(autnum) });
    const out = await collect(provider, { type: "asn", value }, makeCtx(stub.http));
    assertOutputInvariants(out, "rdap");
    const asn = findEntities(out, "asn", "AS64496")[0];
    expect(asn?.attrs).toMatchObject({ asName: "ACME-DEMO-AS", country: "US", holder: "Acme Demo Corp", created: "2010-09-09T00:00:00.000Z" });
    expect(findEdges(out, "registered_by", "AS64496", "Acme Demo Corp")).toHaveLength(1);
    expectNoPii(out);
  });

  it("skips unlisted registries and ASNs outside every range", async () => {
    const stub = stubHttp({ [`${IANA}/asn.json`]: ok(bootstrapAsn) });
    expect((await collect(provider, { type: "asn", value: "AS65000" }, makeCtx(stub.http))).entities).toHaveLength(0);
    expect((await collect(provider, { type: "asn", value: "AS70000" }, makeCtx(stub.http))).entities).toHaveLength(0);
    expect(stub.calls.every((c) => c.url === `${IANA}/asn.json`)).toBe(true);
  });

  it("ignores unsupported types and malformed ASNs", async () => {
    const stub = stubHttp();
    await collect(provider, { type: "asn", value: "ASX" }, makeCtx(stub.http));
    await collect(provider, { type: "subdomain", value: "www.acme-demo.example" }, makeCtx(stub.http));
    expect(stub.calls).toHaveLength(0);
  });
});

describe("rdapProvider address policy and registry authority", () => {
  it("refuses documentation, private and tunnelled address forms by default (no request at all)", async () => {
    const stub = stubHttp();
    for (const ip of ["192.0.2.10", "10.0.0.1", "::a00:1", "0:0:0:0:0:ffff:a00:1", "64:ff9b::a00:1", "2002:a00:1::", "100::1", "198.18.0.1", "2001:db8::10"]) {
      await collect(rdapProvider, { type: "ip", value: ip }, makeCtx(stub.http));
    }
    expect(stub.calls).toHaveLength(0);
  });

  it("does not fall back to a less specific registry when the authoritative service is off-list", () => {
    const services = [
      { keys: ["198.0.0.0/8"], urls: ["https://rdap.arin.net/"] },
      { keys: ["198.51.100.0/24"], urls: ["https://rdap.not-on-allowlist.example/"] },
    ];
    expect(selectRegistry({ kind: "ip", ip: "198.51.100.4", version: 4 }, services)).toBeNull();
    expect(selectRegistry({ kind: "ip", ip: "198.20.0.1", version: 4 }, services)).toBe("https://rdap.arin.net/");
  });

  it("uses the rdap.org fallback only for network/timeout/status bootstrap failures", async () => {
    const entity: EntityRef = { type: "domain", value: "acme-demo.example" };
    for (const kind of ["blocked", "circuit_open", "rate_limited"] as const) {
      const stub = stubHttp({ [`${IANA}/dns.json`]: { throws: new HttpError("no", kind, undefined, false) } });
      await expect(collect(provider, entity, makeCtx(stub.http)), kind).rejects.toMatchObject({ kind });
      expect(stub.calls).toHaveLength(1);
    }
    for (const kind of ["network", "timeout"] as const) {
      const stub = stubHttp({
        [`${IANA}/dns.json`]: { throws: new HttpError("down", kind, undefined, true) },
        "https://rdap.org/domain/acme-demo.example": ok(domainFixture),
      });
      expect(findEntities(await collect(provider, entity, makeCtx(stub.http)), "domain")).toHaveLength(1);
    }
  });

  it("bounds response sizes", async () => {
    const stub = stubHttp({ [`${IANA}/dns.json`]: ok(bootstrapDns), [DOMAIN_URL]: ok(domainFixture) });
    await collect(provider, { type: "domain", value: "acme-demo.example" }, makeCtx(stub.http));
    for (const call of stub.calls) expect(call.opts?.maxBytes).toBe(2 * 1024 * 1024);
  });
});

describe("RDAP helpers", () => {
  it("hasOrgMarker / looksLikePersonName", () => {
    for (const org of ["Acme Demo Corp", "Acme Demo Corp Europe B.V.", "Example Foundation", "Bank of Example", "Example Registrar, Inc."]) expect(hasOrgMarker(org), org).toBe(true);
    for (const other of ["Jane Doe", "Cloudflare", "Co", "Jane Doe Consulting", "Charles Bank", "Wei Ou", "Maria Garcia Co"]) expect(hasOrgMarker(other), other).toBe(false);
    for (const person of ["Jane Doe", "Jane Doe Consulting", "Private Person", "Mary-Ann O'Neil", "J. R. Smith", "Charles Bank", "Wei Ou"]) expect(looksLikePersonName(person), person).toBe(true);
    for (const notPerson of ["Cloudflare", "Acme Demo Corp", "Example University", "Acme 24 Hosting", "Example Registrar, Inc."]) expect(looksLikePersonName(notPerson), notPerson).toBe(false);
  });

  it("parseBootstrap drops malformed services and rejects bad envelopes", () => {
    const services = parseBootstrap(bootstrapDns);
    expect(services?.map((s) => s.keys[0])).toEqual(["com", "example", "zzz"]);
    expect(parseBootstrap({ nope: true })).toBeNull();
    expect(parseBootstrap(null)).toBeNull();
  });

  it("pickRegistryBase accepts only allow-listed https URLs and normalizes the trailing slash", () => {
    expect(pickRegistryBase(["http://rdap.arin.net/registry/", "https://rdap.arin.net/registry"])).toBe("https://rdap.arin.net/registry/");
    expect(pickRegistryBase(["https://rdap.evil.example/"])).toBeNull();
    expect(pickRegistryBase(["https://user:pw@rdap.arin.net/"])).toBeNull();
    expect(pickRegistryBase(["https://rdap.arin.net:8443/"])).toBeNull();
    expect(pickRegistryBase(["https://rdap.arin.net.evil.example/"])).toBeNull();
    expect(pickRegistryBase(["https://evil.example/rdap.arin.net/"])).toBeNull();
    expect(pickRegistryBase(["not a url"])).toBeNull();
  });

  it("selectRegistry matches TLDs, longest prefixes, v6 prefixes and ASN ranges", () => {
    const dns = parseBootstrap(bootstrapDns) ?? [];
    expect(selectRegistry({ kind: "domain", domain: "shop.example.com" }, dns)).toBe("https://rdap.verisign.com/com/v1/");
    expect(selectRegistry({ kind: "domain", domain: "a.zzz" }, dns)).toBeNull();
    expect(selectRegistry({ kind: "domain", domain: "a.unknown" }, dns)).toBeNull();
    const v4 = parseBootstrap(bootstrapV4) ?? [];
    expect(selectRegistry({ kind: "ip", ip: "192.0.2.255", version: 4 }, v4)).toBe("https://rdap.arin.net/registry/");
    expect(selectRegistry({ kind: "ip", ip: "192.0.3.1", version: 4 }, v4)).toBe("https://rdap.apnic.net/");
    const v6 = parseBootstrap(bootstrapV6) ?? [];
    expect(selectRegistry({ kind: "ip", ip: "2001:db8:1::5", version: 6 }, v6)).toBe("https://rdap.db.ripe.net/");
    expect(selectRegistry({ kind: "ip", ip: "2001:4860::1", version: 6 }, v6)).toBe("https://rdap.apnic.net/");
    expect(selectRegistry({ kind: "ip", ip: "2a00::1", version: 6 }, v6)).toBeNull();
    const asn = parseBootstrap(bootstrapAsn) ?? [];
    expect(selectRegistry({ kind: "asn", asn: 64511 }, asn)).toBe("https://rdap.arin.net/registry/");
    expect(selectRegistry({ kind: "asn", asn: 64512 }, asn)).toBeNull();
  });

  it("toTarget validates entities", () => {
    expect(toTarget({ type: "domain", value: "Acme-Demo.example." })).toEqual({ kind: "domain", domain: "acme-demo.example" });
    expect(toTarget({ type: "ip", value: "2001:DB8::1" }, docRangePolicy)).toEqual({ kind: "ip", ip: "2001:db8::1", version: 6 });
    expect(toTarget({ type: "ip", value: "2001:DB8::1" })).toBeNull();
    expect(toTarget({ type: "ip", value: "::ffff:808:808" })).toBeNull(); // public IPv4 in mapped form: query the IPv4 instead
    expect(toTarget({ type: "ip", value: "2606:4700:0:0:0:0:0:1111" })).toEqual({ kind: "ip", ip: "2606:4700::1111", version: 6 });
    expect(toTarget({ type: "ip", value: "127.0.0.1" })).toBeNull();
    expect(toTarget({ type: "asn", value: "4294967296" })).toBeNull();
    expect(toTarget({ type: "organization", value: "Acme" })).toBeNull();
  });

  it("organizationName only trusts organizations", () => {
    const entity = (props: unknown[][], roles = ["registrant"]) => RdapEntitySchema.parse({ roles, vcardArray: ["vcard", [["version", {}, "text", "4.0"], ...props]] });
    const p = (name: string, value: unknown): unknown[] => [name, {}, "text", value];
    expect(organizationName(entity([p("kind", "org"), p("fn", "Acme Demo Corp")]), "registrant")).toBe("Acme Demo Corp");
    expect(organizationName(entity([p("kind", "ORG"), p("fn", "Person-ish"), p("org", ["Acme Org Ltd", "Dept"])]), "registrant")).toBe("Acme Org Ltd");
    expect(organizationName(entity([p("org", "Acme Demo Corp")]), "registrant")).toBe("Acme Demo Corp");
    expect(organizationName(entity([p("fn", "Some Person")]), "registrant")).toBeNull();
    expect(organizationName(entity([p("fn", "Example Registrar, Inc.")], ["registrar"]), "registrar")).toBe("Example Registrar, Inc.");
    expect(organizationName(entity([p("kind", "individual"), p("fn", "A B"), p("org", "Acme")]), "registrant")).toBeNull();
    expect(organizationName(entity([p("kind", "group"), p("fn", "Abuse Team")]), "registrant")).toBeNull();
    expect(organizationName(entity([p("kind", "individual"), p("fn", "A B")], ["registrar"]), "registrar")).toBeNull();
    expect(organizationName(entity([p("kind", "org"), p("fn", "REDACTED FOR PRIVACY")]), "registrant")).toBeNull();
    expect(organizationName(entity([p("kind", "org"), p("fn", "Data Protected")]), "registrant")).toBeNull();
    expect(organizationName(entity([p("kind", "org"), p("fn", "ops@acme.example")]), "registrant")).toBeNull();
    // kind-less `org` values need an explicit organization marker; person-like names never pass
    for (const personish of ["Jane Doe", "Jane Doe Consulting", "Private Person", "Domain Admin", "Registrant", "Maria Example", "J. R. Smith"]) {
      expect(organizationName(entity([p("org", personish)]), "registrant"), personish).toBeNull();
      expect(organizationName(entity([p("kind", "org"), p("fn", personish)]), "registrant"), `kind=org ${personish}`).toBeNull();
    }
    // ambiguous short suffixes only count as abbreviations (capitals / dots); "Bank" must lead the name
    for (const ambiguous of ["Wei Ou", "Anna Se", "Maria Garcia Co", "Maria Garcia Sa", "Hans Becker Ag", "Charles Bank", "Jean Dupont Oy"]) {
      expect(organizationName(entity([p("org", ambiguous)]), "registrant"), ambiguous).toBeNull();
    }
    for (const real of ["Acme Co.", "Acme SA", "Acme S.A.", "Siemens AG", "Volvo Group AB", "Acme B.V.", "Bank of Example", "Acme Pty Ltd"]) {
      expect(organizationName(entity([p("org", real)]), "registrant"), real).toBe(real);
    }
    // an explicit kind: org keeps ordinary business names, but a bare person-like name is still dropped
    for (const biz of ["Comcast Cable Communications", "Google Cloud", "Acme Industries", "Example Hosting"]) {
      expect(organizationName(entity([p("kind", "org"), p("fn", biz)]), "registrant"), biz).toBe(biz);
      expect(organizationName(entity([p("org", biz)]), "registrant"), `kind-less ${biz}`).toBeNull();
    }
    expect(organizationName(entity([p("org", "Example University")]), "registrant")).toBe("Example University");
    expect(organizationName(entity([p("org", "Acme Demo Corp Europe B.V.")]), "registrant")).toBe("Acme Demo Corp Europe B.V.");
    expect(organizationName(entity([p("kind", "org"), p("fn", "Cloudflare")]), "registrant")).toBe("Cloudflare");
    expect(organizationName(entity([p("org", "Cloudflare")]), "registrant")).toBeNull();
    expect(organizationName(RdapEntitySchema.parse({ roles: [] }), "registrant")).toBeNull();
    expect(organizationName(RdapEntitySchema.parse({ roles: [], vcardArray: "garbage" }), "registrant")).toBeNull();
  });
});
