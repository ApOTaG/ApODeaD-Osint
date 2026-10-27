// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import type { Observation } from "@/server/graph/observations";
import { buildReport, PROVIDER_ATTRIBUTION, type ReportDeps } from "./report";
import { clean, escapeHtml, escapeMarkdown } from "./text";
import { makeNode, makeRecord, makeSnapshot } from "./__fixtures__/snapshot";

const NOW = new Date("2026-03-04T05:06:07.000Z");

const obs = (over: Partial<Observation>): Observation => ({
  id: "o", kind: "shared_infra", severity: "info", title: "t", detail: "d", nodeIds: [], confidence: 0.5, evidenceIds: [], ...over,
});

const deps = (observations: Observation[]): Partial<ReportDeps> => ({
  buildObservations: () => observations,
  groupByAsn: () => ({ a1: ["i1", "i2", "missing"] }),
});

describe("escape helpers", () => {
  it("escapeHtml neutralises markup and quotes", () => {
    expect(escapeHtml(`<img src=x onerror="a('b')">&`)).toBe("&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;");
  });
  it("escapeMarkdown neutralises html, links, tables and newlines", () => {
    const out = escapeMarkdown("<script>x</script> [a](b) | `c`\n# h");
    expect(out).not.toContain("<");
    expect(out).not.toContain("\n");
    expect(out).toContain("\\[a\\]\\(b\\)");
    expect(out).toContain("\\|");
  });
  it("strips bidi overrides, zero-width and control characters", () => {
    expect(clean("a‮b​c⁦d﻿e\u0085f\u0000g")).toBe("a b c d e f g");
    expect(escapeMarkdown("evil‮txt.exe")).not.toMatch(/[‪-‮]/);
  });
  it("breaks GFM autolink literals (scheme://, www., e-mail)", () => {
    const out = escapeMarkdown("http://evil.example/x https://a.b www.evil.example mail me@evil.example");
    expect(out).not.toMatch(/https?:\/\//);
    expect(out).not.toMatch(/\bwww\./i);
    expect(out).not.toContain("me@");
    expect(out).toContain("http\\://evil.example");
    expect(out).toContain("ww\\.");
    expect(out).toContain("me\\@evil");
  });
  it("leaves ordinary IPv6 and timestamps readable", () => {
    expect(escapeMarkdown("2001:db8::1 at 10:20")).toBe("2001:db8::1 at 10:20");
  });
});

describe("buildReport", () => {
  const hostile = "<script>alert('x')</script>";
  const snapshot = makeSnapshot({
    nodes: [
      ...makeSnapshot().nodes,
      makeNode({ id: "h1", type: "url", value: `https://evil.example/${hostile}`, label: hostile, sources: ["bad<id>"] }),
    ],
    evidence: [
      { id: "evh", about: ["h1"], source: "doh", observedAt: "2026-01-02T00:00:00.000Z", snippet: `${hostile}\n<img src=x onerror=alert(1)>` },
      { id: "ev1", about: ["d"], source: "crtsh", observedAt: "2026-01-02T00:00:00.000Z", snippet: "CNAME gone.acme-demo.example NXDOMAIN" },
    ],
  });
  const observations = [
    obs({ id: "lo", severity: "low", title: "Low one", confidence: 0.9 }),
    obs({ id: "hi", severity: "high", title: `High ${hostile}`, detail: `detail ${hostile}`, nodeIds: ["h1", "s1"], evidenceIds: ["evh", "ev1", "nope"], confidence: 0.77 }),
    obs({ id: "med", severity: "medium", title: "Medium one" }),
    obs({ id: "inf", severity: "info", title: "Info one" }),
  ];
  const { markdown, html } = buildReport(makeRecord({ seed: hostile }), snapshot, NOW, deps(observations));

  it("html has no scripts, event handlers, subresources or external requests, and a locked-down CSP meta", () => {
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<(link|iframe|object|embed|img|form|base)\b/i);
    expect(html).not.toMatch(/<[^>]+\son\w+\s*=/i);
    expect(html).not.toMatch(/@import|url\(/i);
    const hrefs = [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]);
    const known = new Set(Object.values(PROVIDER_ATTRIBUTION).map((p) => p.url));
    expect(hrefs.length).toBeGreaterThan(0);
    for (const href of hrefs) expect(known.has(href)).toBe(true);
    expect(html).toContain("default-src 'none'");
  });

  it("escapes hostile strings everywhere in html and markdown", () => {
    expect(html).not.toContain(hostile);
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;");
    expect(markdown).not.toContain("<script>");
    expect(markdown).not.toContain("<img");
  });

  it("sorts observations by severity", () => {
    const idx = ["High", "Medium one", "Low one", "Info one"].map((t) => markdown.indexOf(t));
    expect(idx.every((i) => i > 0)).toBe(true);
    expect(idx).toEqual([...idx].sort((a, b) => a - b));
  });

  it("includes confidence, affected nodes and only existing evidence snippets", () => {
    expect(markdown).toContain("77%");
    expect(markdown).toContain("NXDOMAIN");
    expect(html).toContain("NXDOMAIN");
    expect(markdown.match(/\*\*Evidence\*\*/g)).toHaveLength(2);
  });

  it("has all sections", () => {
    for (const h of ["Summary", "Asset inventory", "Hosting and ASN breakdown", "Notable observations", "Data sources", "Methodology"]) {
      expect(markdown).toContain(`## ${h}`);
      expect(html).toContain(`<h2>${h}</h2>`);
    }
    expect(markdown).toContain("passive only");
  });

  it("groups hosting by ASN with holder, ignores unknown members and counts unattributed IPs", () => {
    expect(markdown).toMatch(/AS64500 \| Example Net \| 2 \|/);
    expect(markdown).not.toContain("missing");
    const none = buildReport(makeRecord(), makeSnapshot(), NOW, { buildObservations: () => [], groupByAsn: () => ({}) });
    expect(none.markdown).toContain("No ASN attribution");
    expect(none.markdown).toContain("2 IP address(es) have no ASN attribution.");
  });

  it("attributes data sources with names and static urls; unknown ids have no link", () => {
    expect(markdown).toContain(`[${PROVIDER_ATTRIBUTION.crtsh?.name}](https://crt.sh)`);
    expect(html).toContain('<a href="https://crt.sh" rel="noopener noreferrer">');
    expect(html).toContain("bad&lt;id&gt;");
  });

  it("is deterministic for a fixed clock and handles an empty graph", () => {
    expect(buildReport(makeRecord(), snapshot, NOW, deps(observations))).toEqual(buildReport(makeRecord(), snapshot, NOW, deps(observations)));
    const empty = buildReport(makeRecord({ status: "pending", finishedAt: null }), { nodes: [], edges: [], evidence: [] }, NOW, {
      buildObservations: () => [],
      groupByAsn: () => ({}),
    });
    expect(empty.markdown).toContain("No assets were discovered.");
    expect(empty.markdown).toContain("No notable observations.");
    expect(empty.html).toContain("No data sources contributed");
  });

  it("lists inventory counts by node type", () => {
    expect(markdown).toMatch(/\| subdomain \| 2 \|/);
    expect(markdown).toMatch(/\| ip \| 2 \|/);
  });

  it("works with the real observation and ASN builders", () => {
    const real = buildReport(makeRecord(), makeSnapshot(), NOW);
    expect(real.markdown).toContain("## Notable observations");
    expect(real.html).toContain("<!doctype html>");
  });

  describe("html colour contrast (self-contained theme)", () => {
    const css = /<style>([\s\S]*?)<\/style>/.exec(html)?.[1] ?? "";
    const [screen = "", print = ""] = css.split("@media print");
    const hexes = (source: string, property: RegExp): string[] => [...source.matchAll(property)].map((m) => m[1] ?? "");
    const TEXT = /(?<![-\w])color:\s*(#[0-9a-f]{3,6})/gi;
    const BG = /(?<![-\w])background:\s*(#[0-9a-f]{3,6})/gi;

    function luminance(hex: string): number {
      const h = hex.length === 4 ? [...hex.slice(1)].map((c) => c + c).join("") : hex.slice(1);
      const [r = 0, g = 0, b = 0] = [0, 2, 4].map((i) => {
        const c = Number.parseInt(h.slice(i, i + 2), 16) / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }
    const ratio = (a: string, b: string): number => {
      const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
      return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
    };

    it("every screen text colour reaches 4.5:1 on every surface of the report", () => {
      const fg = [...new Set(hexes(screen, TEXT))];
      const bg = [...new Set(hexes(screen, BG))];
      expect(fg.length).toBeGreaterThan(5);
      expect(bg.length).toBeGreaterThanOrEqual(4);
      for (const f of fg) for (const b of bg) expect(ratio(f, b), `${f} on ${b}`).toBeGreaterThanOrEqual(4.5);
    });

    it("print palette reaches 4.5:1 on its light surfaces", () => {
      const fg = [...new Set(hexes(print, TEXT))];
      const bg = [...new Set([...hexes(print, BG), "#fff"])];
      expect(fg.length).toBeGreaterThan(3);
      for (const f of fg) for (const b of bg) expect(ratio(f, b), `${f} on ${b}`).toBeGreaterThanOrEqual(4.5);
    });

    it("no longer uses the retired faint colour", () => {
      expect(css).not.toContain("#8f777b");
    });
  });
});

// @fix Q1-1 | author: fixer-01
describe("buildReport and co-tenants of shared infrastructure", () => {
  const base = makeSnapshot();
  const withCoTenants = makeSnapshot({
    nodes: [
      ...base.nodes,
      makeNode({ id: "ct1", type: "domain", value: "stranger-one.example", tags: ["via-shared"] }),
      makeNode({ id: "ct2", type: "domain", value: "stranger-two.example", tags: ["via-shared"] }),
      makeNode({ id: "ct3", type: "domain", value: "confirmed.example", tags: ["via-shared", "via-shared-confirmed"] }),
    ],
  });
  const quiet: Partial<ReportDeps> = { buildObservations: () => [], groupByAsn: () => ({}) };
  const { markdown, html } = buildReport(makeRecord(), withCoTenants, NOW, quiet);

  it("keeps unconfirmed co-tenant hosts out of the asset inventory and says so", () => {
    expect(markdown).not.toContain("stranger-one.example");
    expect(markdown).not.toContain("stranger-two.example");
    expect(markdown).toContain("2 hosts found only through shared infrastructure are not counted as assets of the target.");
    expect(html).not.toContain("stranger-one.example");
    expect(html).toContain("2 hosts found only through shared infrastructure are not counted");
  });

  it("still inventories a via-shared host that a non-shared lookup confirmed", () => {
    const domainRow = /\| domain \| (\d+) \|/.exec(markdown);
    const baseDomainRow = /\| domain \| (\d+) \|/.exec(buildReport(makeRecord(), base, NOW, quiet).markdown);
    expect(Number(domainRow?.[1])).toBe(Number(baseDomainRow?.[1] ?? 0) + 1);
  });

  it("prints no co-tenant note when there are none", () => {
    expect(buildReport(makeRecord(), base, NOW, quiet).markdown).not.toContain("shared infrastructure are not counted");
  });
});
