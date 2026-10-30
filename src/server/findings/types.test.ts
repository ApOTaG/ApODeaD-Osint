// @part A2 Net primitives and findings types | author: writer-A2
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  canonicalAssetKey,
  CATEGORIES,
  compareSeverity,
  FindingSchema,
  FindingStateSchema,
  fingerprintFinding,
  makeFinding,
  RiskScoreSchema,
  SEVERITIES,
  type FindingDraft,
} from "./types";

const draft = (over: Partial<FindingDraft> = {}): FindingDraft => ({
  scanId: "scan-1",
  ruleId: "tls.cert.expiring",
  severity: "medium",
  category: "tls",
  title: "Certificate expires soon",
  description: "The certificate for www.example.com expires in 9 days.",
  evidence: [{ label: "notAfter", value: "2026-11-07T00:00:00Z" }],
  remediation: { summary: "Renew the certificate.", steps: ["Renew it.", "Deploy it."], refs: ["https://letsencrypt.org/docs/"] },
  confidence: "high",
  assets: [{ key: "subdomain:www.example.com", type: "subdomain", label: "www.example.com" }],
  source: { tool: "tlsx", mode: "active", version: "1.2.0" },
  firstSeenScan: null,
  observedAt: "2026-10-29T12:00:00.000Z",
  discriminator: "sha256:ab12",
  ...over,
});

describe("fingerprintFinding", () => {
  it("is a 16-hex-character sha256 prefix of the canonical rule | asset | discriminator encoding", () => {
    const fp = fingerprintFinding({ ruleId: "tls.cert.expiring", assetKey: "subdomain:www.example.com", discriminator: "sha256:ab12" });
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
    expect(fp).toBe("72614068b430ee68");
    const manual = createHash("sha256").update(JSON.stringify(["tls.cert.expiring", "subdomain:www.example.com", ["sha256:ab12"]])).digest("hex").slice(0, 16);
    expect(fp).toBe(manual);
    expect(fingerprintFinding({ ruleId: "headers.hsts.missing", assetKey: "subdomain:www.example.com" })).toBe("c99435ca859ad34e");
  });

  it("is deterministic and insensitive to rule-id case and surrounding whitespace", () => {
    const a = fingerprintFinding({ ruleId: "Tls.Cert.Expiring ", assetKey: " subdomain:www.example.com ", discriminator: [" b ", "a"] });
    const b = fingerprintFinding({ ruleId: "tls.cert.expiring", assetKey: "subdomain:www.example.com", discriminator: ["a", "b"] });
    expect(a).toBe(b);
  });

  it("changes with the rule, the asset and the discriminator", () => {
    const base = { ruleId: "net.port.exposed", assetKey: "ip:93.184.216.34", discriminator: "tcp/3389" };
    const seen = new Set([
      fingerprintFinding(base),
      fingerprintFinding({ ...base, ruleId: "net.port.rdp-exposed" }),
      fingerprintFinding({ ...base, assetKey: "ip:93.184.216.35" }),
      fingerprintFinding({ ...base, discriminator: "tcp/445" }),
      fingerprintFinding({ ruleId: base.ruleId, assetKey: base.assetKey }),
    ]);
    expect(seen.size).toBe(5);
  });

  it("cannot be confused by field boundaries", () => {
    const a = fingerprintFinding({ ruleId: "a.b", assetKey: "x|y", discriminator: "z" });
    const b = fingerprintFinding({ ruleId: "a.b", assetKey: "x", discriminator: "y|z" });
    const c = fingerprintFinding({ ruleId: "a.b", assetKey: "x", discriminator: ["y", "z"] });
    expect(new Set([a, b, c]).size).toBe(3);
  });

  it("rejects invalid input", () => {
    expect(() => fingerprintFinding({ ruleId: "NoDots", assetKey: "ip:1.1.1.1" })).toThrow(TypeError);
    expect(() => fingerprintFinding({ ruleId: "a.b", assetKey: "  " })).toThrow(TypeError);
    expect(() => fingerprintFinding({ ruleId: "a b.c", assetKey: "ip:1.1.1.1" })).toThrow(TypeError);
  });
});

describe("makeFinding", () => {
  it("derives the id from rule, primary asset and discriminator and validates the whole record", () => {
    const f = makeFinding(draft());
    expect(f.id).toBe("72614068b430ee68");
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(f.cwe).toEqual([]);
    expect(f.cve).toEqual([]);
    expect("discriminator" in f).toBe(false);
  });

  it("keeps the id stable when everything but the identity changes (the diff basis)", () => {
    const first = makeFinding(draft());
    const later = makeFinding(
      draft({
        scanId: "scan-9",
        severity: "high",
        title: "Another wording",
        description: "changed",
        confidence: "low",
        observedAt: "2026-12-01T00:00:00.000Z",
        firstSeenScan: "scan-1",
        source: { tool: "passive-ct", mode: "passive" },
        assets: [
          { key: "subdomain:www.example.com", type: "subdomain", label: "renamed" },
          { key: "ip:93.184.216.34", type: "ip", label: "93.184.216.34" },
        ],
      }),
    );
    expect(later.id).toBe(first.id);
  });

  it("uses the first asset as the primary one", () => {
    const a = makeFinding(draft({ assets: [{ key: "ip:1.1.1.1", type: "ip", label: "a" }, { key: "ip:2.2.2.2", type: "ip", label: "b" }] }));
    const b = makeFinding(draft({ assets: [{ key: "ip:2.2.2.2", type: "ip", label: "b" }, { key: "ip:1.1.1.1", type: "ip", label: "a" }] }));
    expect(a.id).not.toBe(b.id);
  });

  it("rejects drafts that break the schema bounds", () => {
    expect(() => makeFinding(draft({ assets: [] }))).toThrow(TypeError);
    expect(() => makeFinding(draft({ title: "x".repeat(161) }))).toThrow();
    expect(() => makeFinding(draft({ description: "x".repeat(1001) }))).toThrow();
    expect(() => makeFinding(draft({ evidence: Array.from({ length: 11 }, (_, i) => ({ label: `l${i}`, value: "v" })) }))).toThrow();
    expect(() => makeFinding(draft({ evidence: [{ label: "x", value: "v".repeat(501) }] }))).toThrow();
    expect(() => makeFinding(draft({ remediation: { summary: "s", steps: Array.from({ length: 9 }, () => "x"), refs: [] } }))).toThrow();
    expect(() => makeFinding(draft({ remediation: { summary: "s", steps: [], refs: ["not a url"] } }))).toThrow();
    expect(() => makeFinding(draft({ cwe: ["CWE-79", "79"] }))).toThrow();
    expect(() => makeFinding(draft({ cve: ["CVE-2026-1"] }))).toThrow();
    expect(() => makeFinding(draft({ severity: "urgent" as never }))).toThrow();
    expect(() => makeFinding(draft({ observedAt: "yesterday" }))).toThrow();
    expect(() => makeFinding(draft({ ruleId: "NoDots" }))).toThrow();
  });

  it("accepts CWE / CVE identifiers and a null scan id (passive-derived)", () => {
    const f = makeFinding(draft({ scanId: null, cwe: ["CWE-319"], cve: ["CVE-2026-12345"] }));
    expect(f.scanId).toBeNull();
    expect(f.cwe).toEqual(["CWE-319"]);
    expect(f.cve).toEqual(["CVE-2026-12345"]);
  });

  it("rejects an id that is not a fingerprint when parsing stored data", () => {
    const f = makeFinding(draft());
    expect(FindingSchema.safeParse({ ...f, id: "XYZ" }).success).toBe(false);
    expect(FindingSchema.safeParse({ ...f, id: "DD2222AA88DFFDDA" }).success).toBe(false);
  });
});

describe("enums, state and score schemas", () => {
  it("exposes the design's severities and categories", () => {
    expect([...SEVERITIES]).toEqual(["critical", "high", "medium", "low", "info"]);
    expect([...CATEGORIES]).toEqual(["exposure", "tls", "headers", "email", "dns", "takeover", "vulnerability", "hygiene", "inventory"]);
  });

  it("orders severities from most to least severe", () => {
    expect([...SEVERITIES].reverse().sort(compareSeverity)).toEqual([...SEVERITIES]);
  });

  it("validates triage states", () => {
    const ok = { fingerprint: "72614068b430ee68", status: "accepted_risk", note: "vendor will fix", updatedAt: "2026-10-29T12:00:00.000Z", snoozeUntil: null };
    expect(FindingStateSchema.safeParse(ok).success).toBe(true);
    expect(FindingStateSchema.safeParse({ ...ok, status: "ignored" }).success).toBe(false);
    expect(FindingStateSchema.safeParse({ ...ok, fingerprint: "short" }).success).toBe(false);
    expect(FindingStateSchema.safeParse({ ...ok, snoozeUntil: "next week" }).success).toBe(false);
  });

  it("validates a risk score record", () => {
    const ok = { score: 42, grade: "C", assets: [{ key: "ip:1.1.1.1", score: 42, findings: 2 }], counted: 2, excluded: 0, formulaVersion: 1 };
    expect(RiskScoreSchema.safeParse(ok).success).toBe(true);
    expect(RiskScoreSchema.safeParse({ ...ok, score: 101 }).success).toBe(false);
    expect(RiskScoreSchema.safeParse({ ...ok, grade: "E" }).success).toBe(false);
    expect(RiskScoreSchema.safeParse({ ...ok, formulaVersion: 2 }).success).toBe(false);
  });
});

// @fix RA-m17, RA-m18 | author: writer-A2
describe("fingerprint encoding and asset keys", () => {
  it("a discriminator element containing the old separator cannot collide with a list", () => {
    const a = fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1", discriminator: ["a\u001fb"] });
    const b = fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1", discriminator: ["a", "b"] });
    const c = fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1", discriminator: "a\u001fb" });
    expect(a).not.toBe(b);
    expect(a).toBe(c);
    expect(fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1", discriminator: [] })).toBe(fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1" }));
    expect(fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1", discriminator: ["", ""] })).not.toBe(fingerprintFinding({ ruleId: "a.b", assetKey: "ip:1.1.1.1", discriminator: [""] }));
  });

  it("canonicalizes host-like asset keys but keeps case-sensitive values", () => {
    expect(canonicalAssetKey(" Subdomain:WWW.Example.COM. ")).toBe("subdomain:www.example.com");
    expect(canonicalAssetKey("ip:2001:DB8::1")).toBe("ip:2001:db8::1");
    expect(canonicalAssetKey("url:https://x.example/Path?A=B")).toBe("url:https://x.example/Path?A=B");
    expect(canonicalAssetKey("nocolon")).toBe("nocolon");
    expect(fingerprintFinding({ ruleId: "a.b", assetKey: "subdomain:WWW.x.example." })).toBe(fingerprintFinding({ ruleId: "a.b", assetKey: "subdomain:www.x.example" }));
    expect(fingerprintFinding({ ruleId: "a.b", assetKey: "url:https://x.example/A" })).not.toBe(fingerprintFinding({ ruleId: "a.b", assetKey: "url:https://x.example/a" }));
  });
});

describe("finding text hygiene", () => {
  it("accepts only https references", () => {
    const ok = makeFinding(draft({ remediation: { summary: "s", steps: [], refs: ["https://example.com/a"] } }));
    expect(ok.remediation.refs).toEqual(["https://example.com/a"]);
    for (const ref of ["javascript:alert(1)", "data:text/html,<script>1</script>", "http://example.com/", "ftp://example.com/x", "//example.com/x", "mailto:a@example.com"]) {
      expect(() => makeFinding(draft({ remediation: { summary: "s", steps: [], refs: [ref] } })), ref).toThrow();
    }
  });

  it("strips escapes, control, bidi and zero-width characters from every free-text field", () => {
    const dirty = "ok\u001b[31mred\u001b[0m\u0007\u202Egnp.exe\u200b\u0000 end";
    const f = makeFinding(
      draft({
        title: dirty,
        description: dirty + "\nsecond\r\nline",
        evidence: [{ label: dirty, value: dirty }],
        remediation: { summary: dirty, steps: [dirty], refs: [] },
        assets: [{ key: "ip:1.1.1.1", type: "ip", label: dirty }],
        source: { tool: dirty, mode: "active", version: dirty },
      }),
    );
    const clean = "okred gnp.exe end"; // BEL becomes a space, the bidi override and zero-width space vanish
    expect(f.title).toBe(clean);
    expect(f.description).toBe(clean + "\nsecond\nline");
    expect(f.evidence[0]).toEqual({ label: clean, value: clean });
    expect(f.remediation.summary).toBe(clean);
    expect(f.remediation.steps[0]).toBe(clean);
    expect(f.assets[0]?.label).toBe(clean);
    expect(f.source.tool).toBe(clean);
    expect(f.source.version).toBe(clean);
  });

  it("bounds the stored (cleaned) length, rejects a title that is empty after cleaning, and survives a re-parse", () => {
    expect(() => makeFinding(draft({ title: "\u202e\u200b\u0007" }))).toThrow();
    expect(() => makeFinding(draft({ title: "x".repeat(161) }))).toThrow();
    expect(makeFinding(draft({ title: "x".repeat(160) })).title).toHaveLength(160);
    const f = makeFinding(draft({ title: "a\u001b[1mb" }));
    expect(FindingSchema.parse(f)).toEqual(f);
  });

  it("rejects node keys with control characters", () => {
    expect(() => makeFinding(draft({ assets: [{ key: "ip:1.1.1.1\u0000", type: "ip", label: "x" }] }))).toThrow();
    expect(() => makeFinding(draft({ assets: [{ key: "ip:1.1.1.1\n", type: "ip", label: "x" }] }))).toThrow();
  });
});
