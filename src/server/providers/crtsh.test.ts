// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02 | integrated: I1
import { describe, expect, it } from "vitest";
import type { EntityRef } from "../core/types";
import acmeRows from "./__fixtures__/crtsh/acme-demo.json";
import { assertOutputInvariants, collect, findEdges, findEntities, makeCtx, stubHttp } from "./__fixtures__/w02-testkit";
import { sanitizeIssuer, scopeCertName, toIsoUtc } from "./ctBuilder";
import { crtshProvider, crtshRowsToCerts, parseCrtshBody } from "./crtsh";

const DOMAIN = "acme-demo.example";
const URL_ = "https://crt.sh/?q=%25.acme-demo.example&output=json";
const domain: EntityRef = { type: "domain", value: DOMAIN };

describe("crtshProvider metadata", () => {
  it("has an exact allow-list and supports only domains", () => {
    expect(crtshProvider.id).toBe("crtsh");
    expect(crtshProvider.allowedHosts).toEqual(["crt.sh"]);
    const supported = (["domain", "subdomain", "ip", "netblock", "asn", "certificate", "nameserver", "mailserver", "organization", "technology", "repository", "url"] as const).filter((t) =>
      crtshProvider.supports(t),
    );
    expect(supported).toEqual(["domain"]);
    expect(crtshProvider.keyRequired).toBeFalsy();
  });
});

describe("crtshProvider.run", () => {
  async function runFixture() {
    const stub = stubHttp({ [URL_]: { body: acmeRows } });
    const out = await collect(crtshProvider, domain, makeCtx(stub.http));
    return { stub, out };
  }

  it("queries crt.sh once with a generous timeout", async () => {
    const { stub } = await runFixture();
    expect(stub.calls.map((c) => c.url)).toEqual([URL_]);
    expect(stub.calls[0]?.opts?.timeoutMs).toBeGreaterThanOrEqual(20_000);
    expect(stub.calls[0]?.opts?.headers?.accept).toBe("application/json");
  });

  it("emits deduped, in-scope subdomains with subdomain_of edges to the queried domain", async () => {
    const { out } = await runFixture();
    assertOutputInvariants(out, "crtsh");
    const subs = findEntities(out, "subdomain").map((e) => e.value).sort();
    expect(subs).toEqual(["api.acme-demo.example", "deep.stage.acme-demo.example", "dev.acme-demo.example", "hr.acme-demo.example", "vpn.acme-demo.example", "www.acme-demo.example"]);
    for (const sub of subs) {
      const edges = findEdges(out, "subdomain_of", sub, DOMAIN);
      expect(edges, sub).toHaveLength(1);
      expect(edges[0]?.to.type).toBe("domain");
    }
  });

  it("keeps wildcard bases (flagged, lower confidence) and drops wildcard names themselves", async () => {
    const { out } = await runFixture();
    const dev = findEntities(out, "subdomain", "dev.acme-demo.example")[0];
    expect(dev?.attrs).toMatchObject({ wildcardOnly: true });
    expect(dev?.confidence).toBeLessThan(findEntities(out, "subdomain", "www.acme-demo.example")[0]?.confidence ?? 0);
    expect(out.entities.some((e) => e.value.includes("*"))).toBe(false);
    const devEdge = findEdges(out, "issued_for", undefined, "dev.acme-demo.example");
    expect(devEdge).toHaveLength(1);
    expect(devEdge[0]?.attrs).toEqual({ wildcard: true });
  });

  it("drops out-of-scope SANs, lookalikes and mailboxes", async () => {
    const { out } = await runFixture();
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("other-org.example");
    expect(blob).not.toContain("admin@");
    expect(blob).not.toContain("attacker-lookalike");
    expect(blob).not.toContain("broken.acme-demo.example");
    expect(blob).not.toContain("missing-id");
  });

  it("never lets a mailbox or person name from a certificate CN into the graph", async () => {
    const { out } = await runFixture();
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("jane.doe");
    expect(blob).not.toContain("John Smith");
    expect(blob).not.toContain("@");
    expect(findEntities(out, "certificate", "crtsh:9110000007")).toHaveLength(0);
    const person = findEntities(out, "certificate", "crtsh:9120000008")[0];
    expect(person?.label).toBe("crt.sh #9120000008");
    expect(person?.attrs).not.toHaveProperty("commonName");
    expect(findEdges(out, "issued_for", "crtsh:9120000008", "hr.acme-demo.example")).toHaveLength(1);
    // an in-scope hostname CN is kept, in label and attrs
    const current = findEntities(out, "certificate", "crtsh:9100000001")[0];
    expect(current?.label).toBe("crt.sh #9100000001 (acme-demo.example)");
    expect(findEntities(out, "certificate", "crtsh:9095000006")[0]?.attrs.commonName).toBe("vpn.acme-demo.example");
  });

  it("emits certificate nodes with dates and issuer, one per crt.sh id, and issued_for edges", async () => {
    const { out } = await runFixture();
    const certs = findEntities(out, "certificate");
    expect(certs).toHaveLength(7); // the S/MIME-only certificate has no in-scope host and is skipped
    const current = certs.find((c) => c.value === "crtsh:9100000001");
    expect(current?.attrs).toMatchObject({
      notBefore: "2026-09-01T01:11:39.000Z",
      notAfter: "2026-11-30T01:11:38.000Z",
      issuer: "C=US, O=Example CA, CN=Example CA R11",
      commonName: "acme-demo.example",
    });
    expect(findEdges(out, "issued_for", "crtsh:9100000001").map((e) => e.to.value).sort()).toEqual([DOMAIN, "www.acme-demo.example"]);
    expect(findEdges(out, "issued_for", "crtsh:9100000001").every((e) => e.from.type === "certificate")).toBe(true);
    // case-folded SAN from the VPN certificate
    expect(findEdges(out, "issued_for", "crtsh:9095000006", "vpn.acme-demo.example")).toHaveLength(1);
    expect(findEntities(out, "subdomain", "www.acme-demo.example")[0]?.attrs).toMatchObject({ ctCertificates: 3 });
  });

  it("caps output at 500 entities, preferring the newest certificates", async () => {
    const rows = Array.from({ length: 600 }, (_, i) => ({
      id: 1_000 + i,
      issuer_name: "C=US, O=Test CA, CN=Test",
      common_name: `h${i}.${DOMAIN}`,
      name_value: `h${i}.${DOMAIN}`,
      not_before: new Date(Date.UTC(2025, 0, 1) + i * 86_400_000).toISOString().slice(0, 19),
      not_after: "2027-01-01T00:00:00",
    }));
    const stub = stubHttp({ [URL_]: { body: rows } });
    const out = await collect(crtshProvider, domain, makeCtx(stub.http));
    assertOutputInvariants(out, "crtsh");
    expect(out.entities.length).toBeLessThanOrEqual(500);
    expect(findEntities(out, "certificate")).toHaveLength(150);
    expect(findEntities(out, "subdomain")).toHaveLength(350);
    expect(findEntities(out, "certificate").some((c) => c.value === "crtsh:1599")).toBe(true);
    expect(findEntities(out, "certificate").some((c) => c.value === "crtsh:1000")).toBe(false);
    // no edge may point at a host that was cut by the cap
    const kept = new Set(findEntities(out, "subdomain").map((e) => e.value));
    for (const e of findEdges(out, "issued_for")) expect(kept.has(e.to.value)).toBe(true);
  });

  it("caps edges and evidence, keeps the apex edge, and flags certificates that lost edges", async () => {
    const hosts = Array.from({ length: 30 }, (_, i) => `s${i}.${DOMAIN}`);
    const rows = Array.from({ length: 160 }, (_, i) => ({
      id: 5_000 + i,
      issuer_name: "C=US, O=Test CA, CN=Test",
      common_name: DOMAIN,
      name_value: [DOMAIN, ...hosts].join("\n"),
      not_before: new Date(Date.UTC(2025, 0, 1) + i * 86_400_000).toISOString().slice(0, 19),
      not_after: "2027-01-01T00:00:00",
    }));
    const stub = stubHttp({ [URL_]: { body: rows } });
    const out = await collect(crtshProvider, domain, makeCtx(stub.http));
    assertOutputInvariants(out, "crtsh");
    expect(out.edges.length).toBeLessThanOrEqual(2000);
    expect(out.evidence.length).toBeLessThanOrEqual(out.entities.length + out.edges.length);
    const certs = findEntities(out, "certificate");
    expect(certs.length).toBeLessThan(150); // edge budget exhausted before the certificate cap
    const flagged = certs.filter((c) => c.attrs.truncated === true);
    expect(flagged.length).toBeGreaterThan(0);
    for (const cert of certs) expect(findEdges(out, "issued_for", cert.value, DOMAIN), cert.value).toHaveLength(1);
  });

  it("yields nothing for an empty result", async () => {
    const stub = stubHttp({ [URL_]: { body: [] } });
    expect(await collect(crtshProvider, domain, makeCtx(stub.http))).toEqual({ entities: [], edges: [], evidence: [] });
  });

  it("evidence carries the public API URL", async () => {
    const { out } = await runFixture();
    expect(out.evidence.every((e) => e.apiUrl === URL_)).toBe(true);
  });

  it.each([
    ["HTML error page", { text: "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>" }],
    ["empty body", { text: "" }],
    ["truncated JSON", { text: '[{"id":1,"name_value":"a.acme-demo.example"' }],
    ["JSON object instead of array", { text: '{"error":"busy"}' }],
    ["HTTP 502", { status: 502, text: "Bad Gateway" }],
    ["HTTP 429", { status: 429, text: "slow down" }],
  ])("throws a typed retryable error for %s", async (_name, reply) => {
    const stub = stubHttp({ [URL_]: reply });
    await expect(collect(crtshProvider, domain, makeCtx(stub.http))).rejects.toMatchObject({ name: "HttpError", kind: "status", retryable: true });
  });

  it("treats other 4xx statuses as non-retryable", async () => {
    const stub = stubHttp({ [URL_]: { status: 400, text: "bad request" } });
    await expect(collect(crtshProvider, domain, makeCtx(stub.http))).rejects.toMatchObject({ name: "HttpError", retryable: false });
  });

  it("ignores unsupported entities and invalid names without any request", async () => {
    const stub = stubHttp();
    await collect(crtshProvider, { type: "subdomain", value: "www.acme-demo.example" }, makeCtx(stub.http));
    await collect(crtshProvider, { type: "domain", value: "bad name" }, makeCtx(stub.http));
    expect(stub.calls).toHaveLength(0);
  });
});

describe("crt.sh helpers", () => {
  it("parseCrtshBody drops malformed rows but keeps good ones", () => {
    const rows = parseCrtshBody(JSON.stringify(acmeRows));
    expect(rows.map((r) => r.id)).toEqual([9100000001, 9100000001, 9000000002, 9050000003, 9080000004, 9090000005, 9095000006, 9110000007, 9120000008]);
  });

  it("crtshRowsToCerts dedupes by id", () => {
    expect(crtshRowsToCerts(parseCrtshBody(JSON.stringify(acmeRows)), DOMAIN)).toHaveLength(8);
  });

  it("scopeCertName normalizes and scopes names", () => {
    expect(scopeCertName("WWW.Acme-Demo.example", DOMAIN)).toEqual({ host: "www.acme-demo.example", wildcard: false });
    expect(scopeCertName("*.acme-demo.example", DOMAIN)).toEqual({ host: DOMAIN, wildcard: true });
    expect(scopeCertName("*.dev.acme-demo.example", DOMAIN)).toEqual({ host: "dev.acme-demo.example", wildcard: true });
    for (const bad of ["a.*.acme-demo.example", "*.*.acme-demo.example", "x@acme-demo.example", "other.example", "notacme-demo.example", "a b.acme-demo.example", ""]) {
      expect(scopeCertName(bad, DOMAIN), bad).toBeNull();
    }
  });

  it("sanitizeIssuer drops mailboxes and oversized values", () => {
    expect(sanitizeIssuer("C=US, O=Example CA, CN=R1")).toBe("C=US, O=Example CA, CN=R1");
    expect(sanitizeIssuer("CN=ops@example.test")).toBeUndefined();
    expect(sanitizeIssuer("x".repeat(201))).toBeUndefined();
    expect(sanitizeIssuer(undefined)).toBeUndefined();
  });

  it("toIsoUtc accepts zone-less and offset timestamps", () => {
    expect(toIsoUtc("2026-09-01T01:11:39")).toBe("2026-09-01T01:11:39.000Z");
    expect(toIsoUtc("2026-09-01 01:11:39")).toBe("2026-09-01T01:11:39.000Z");
    expect(toIsoUtc("2026-09-01T01:11:39-00:00")).toBe("2026-09-01T01:11:39.000Z");
    expect(toIsoUtc("2026-09-01T03:11:39+02:00")).toBe("2026-09-01T01:11:39.000Z");
    expect(toIsoUtc("garbage")).toBeUndefined();
    expect(toIsoUtc(undefined)).toBeUndefined();
  });
});
