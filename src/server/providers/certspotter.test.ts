// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02
import { describe, expect, it } from "vitest";
import type { EntityRef } from "../core/types";
import issuances from "./__fixtures__/certspotter/issuances.json";
import { assertOutputInvariants, collect, findEdges, findEntities, makeCtx, stubHttp, type StubReply } from "./__fixtures__/w02-testkit";
import { certspotterProvider, issuancesToCerts, parseIssuances } from "./certspotter";

const DOMAIN = "acme-demo.example";
const BASE = `https://api.certspotter.com/v1/issuances?domain=${DOMAIN}&include_subdomains=true&expand=dns_names&expand=cert&expand=issuer`;
const domain: EntityRef = { type: "domain", value: DOMAIN };
const KEY = "csp_live_SECRET_KEY_value_12345";

const FP_CURRENT = "ca6bfda32842dd99fc8c010509634c3aa1f7aa7e0d12f11275edb74f54c5bcf9";
const FP_WILDCARD_DEV = "cb546bac70603ad0f0ef576ded2e55124b4e25d95f636e5a1e7ecd2338613ec8";

describe("certspotterProvider metadata", () => {
  it("has an exact allow-list, optional key and precise supports()", () => {
    expect(certspotterProvider.id).toBe("certspotter");
    expect(certspotterProvider.allowedHosts).toEqual(["api.certspotter.com"]);
    expect(certspotterProvider.keyEnv).toBe("CERTSPOTTER_API_KEY");
    expect(certspotterProvider.keyRequired).toBe(false);
    const supported = (["domain", "subdomain", "ip", "netblock", "asn", "certificate", "nameserver", "mailserver", "organization", "technology", "repository", "url"] as const).filter((t) =>
      certspotterProvider.supports(t),
    );
    expect(supported).toEqual(["domain"]);
  });
});

describe("certspotterProvider.run", () => {
  it("builds the same graph shape as crt.sh, keyed by sha256 fingerprint", async () => {
    const stub = stubHttp({ [BASE]: { body: issuances } });
    const out = await collect(certspotterProvider, domain, makeCtx(stub.http));
    assertOutputInvariants(out, "certspotter");

    expect(findEntities(out, "subdomain").map((e) => e.value).sort()).toEqual(["api.acme-demo.example", "dev.acme-demo.example", "vpn.acme-demo.example", "www.acme-demo.example"]);
    for (const sub of findEntities(out, "subdomain")) expect(findEdges(out, "subdomain_of", sub.value, DOMAIN)).toHaveLength(1);

    const certs = findEntities(out, "certificate");
    expect(certs).toHaveLength(4);
    const current = certs.find((c) => c.value === FP_CURRENT);
    expect(current?.attrs).toMatchObject({
      notBefore: "2026-09-01T01:11:39.000Z",
      notAfter: "2026-11-30T01:11:38.000Z",
      issuer: "Example CA R11",
      certspotterId: "1100000001",
    });
    expect(findEdges(out, "issued_for", FP_CURRENT).map((e) => e.to.value).sort()).toEqual([DOMAIN, "www.acme-demo.example"]);
  });

  it("flags revoked certificates, keeps wildcard bases and drops out-of-scope names, mailboxes and fingerprint-less rows", async () => {
    const stub = stubHttp({ [BASE]: { body: issuances } });
    const out = await collect(certspotterProvider, domain, makeCtx(stub.http));
    expect(findEntities(out, "certificate", FP_WILDCARD_DEV)[0]?.attrs.revoked).toBe(true);
    const dev = findEntities(out, "subdomain", "dev.acme-demo.example")[0];
    expect(dev?.attrs.wildcardOnly).toBe(true);
    const blob = JSON.stringify(out);
    expect(blob).not.toContain("other-org.example");
    expect(blob).not.toContain("admin@");
    expect(blob).not.toContain("no-fingerprint");
    expect(out.entities.some((e) => e.value.includes("*"))).toBe(false);
  });

  it("works without a key: no Authorization header", async () => {
    const stub = stubHttp({ [BASE]: { body: [] } });
    await collect(certspotterProvider, domain, makeCtx(stub.http));
    expect(stub.calls).toHaveLength(1);
    expect(stub.calls[0]?.opts?.headers?.authorization).toBeUndefined();
  });

  it("sends the key only as a Bearer header and never in URLs, evidence or logs", async () => {
    const stub = stubHttp({ [BASE]: { body: issuances } });
    const ctx = makeCtx(stub.http, { apiKey: KEY });
    const out = await collect(certspotterProvider, domain, ctx);
    expect(stub.calls[0]?.opts?.headers?.authorization).toBe(`Bearer ${KEY}`);
    for (const call of stub.calls) expect(call.url).not.toContain(KEY);
    assertOutputInvariants(out, "certspotter", [KEY]);
    expect(JSON.stringify(ctx.log.mock.calls)).not.toContain(KEY);
    expect(out.evidence.every((e) => e.apiUrl === BASE)).toBe(true);
  });

  it("follows pagination with `after` until a short page, at most three pages", async () => {
    const page = (start: number, n: number): unknown[] =>
      Array.from({ length: n }, (_, i) => ({
        id: String(start + i),
        cert_sha256: (start + i).toString(16).padStart(64, "0"),
        dns_names: [`h${start + i}.${DOMAIN}`],
        not_before: "2026-01-01T00:00:00-00:00",
        not_after: "2027-01-01T00:00:00-00:00",
      }));
    const routes: Record<string, StubReply> = {
      [BASE]: { body: page(1, 100) },
      [`${BASE}&after=100`]: { body: page(101, 100) },
      [`${BASE}&after=200`]: { body: page(201, 100) },
    };
    const stub = stubHttp(routes);
    const out = await collect(certspotterProvider, domain, makeCtx(stub.http));
    expect(stub.calls.map((c) => c.url)).toEqual(Object.keys(routes));
    assertOutputInvariants(out, "certspotter");
    expect(findEntities(out, "subdomain")).toHaveLength(300);
    expect(findEntities(out, "certificate")).toHaveLength(150);

    const short = stubHttp({ [BASE]: { body: page(1, 100) }, [`${BASE}&after=100`]: { body: page(101, 3) } });
    await collect(certspotterProvider, domain, makeCtx(short.http));
    expect(short.calls).toHaveLength(2);
  });

  it("maps HTTP failures to typed errors", async () => {
    const run = (reply: StubReply) => collect(certspotterProvider, domain, makeCtx(stubHttp({ [BASE]: reply }).http));
    await expect(run({ status: 429, text: "" })).rejects.toMatchObject({ name: "HttpError", kind: "rate_limited", retryable: true });
    await expect(run({ status: 503, text: "" })).rejects.toMatchObject({ name: "HttpError", retryable: true });
    await expect(run({ status: 401, text: "" })).rejects.toMatchObject({ name: "HttpError", retryable: false, status: 401 });
    await expect(run({ status: 200, text: "<html>" })).rejects.toMatchObject({ name: "HttpError", retryable: true });
    await expect(run({ status: 200, body: { error: "x" } })).rejects.toMatchObject({ name: "HttpError", retryable: true });
  });

  it("never echoes the key in thrown errors", async () => {
    const stub = stubHttp({ [BASE]: { status: 403, text: `denied for ${KEY}` } });
    const err = await collect(certspotterProvider, domain, makeCtx(stub.http, { apiKey: KEY })).catch((e: unknown) => e);
    expect(String((err as Error).message)).not.toContain(KEY);
  });

  it("ignores unsupported entities and invalid names", async () => {
    const stub = stubHttp();
    await collect(certspotterProvider, { type: "subdomain", value: "www.acme-demo.example" }, makeCtx(stub.http));
    await collect(certspotterProvider, { type: "domain", value: "nope" }, makeCtx(stub.http));
    expect(stub.calls).toHaveLength(0);
  });
});

describe("certspotter parsing", () => {
  it("parseIssuances drops malformed rows and rejects non-arrays", () => {
    expect(parseIssuances(issuances)).toHaveLength(5);
    expect(parseIssuances({})).toBeNull();
    expect(parseIssuances([{ id: {} }, null, "x"])).toEqual([]);
  });

  it("labels certificates by fingerprint only and drops issuer strings that contain a mailbox", () => {
    const rows = parseIssuances([
      { id: "9", cert_sha256: FP_CURRENT, dns_names: ["jane.doe@mail.acme-demo.example", "John Smith", "www.acme-demo.example"], issuer: { friendly_name: "CA ops@ca.example" } },
    ]);
    const [cert] = issuancesToCerts(rows ?? []);
    expect(cert?.label).toBe(`Certificate ${FP_CURRENT.slice(0, 16)}`);
    expect(cert?.attrs).not.toHaveProperty("issuer");
  });

  it("issuancesToCerts prefers the expanded cert fingerprint, lower-cases it and dedupes", () => {
    const upper = FP_CURRENT.toUpperCase();
    const rows = parseIssuances([
      { id: "1", cert_sha256: "f".repeat(64), cert: { sha256: upper }, dns_names: ["a.acme-demo.example"] },
      { id: "2", cert_sha256: FP_CURRENT, dns_names: ["b.acme-demo.example"] },
      { id: 3, dns_names: [] },
    ]);
    const certs = issuancesToCerts(rows ?? []);
    expect(certs.map((c) => c.value)).toEqual([FP_CURRENT]);
  });
});
