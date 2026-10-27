// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { csvField, edgesToCsv, neutralizeFormula, nodesToCsv, NODE_CSV_COLUMNS } from "./csv";
import { makeEdge, makeNode, makeSnapshot } from "./__fixtures__/snapshot";

describe("neutralizeFormula", () => {
  it.each(["=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"])("prefixes %j with a single quote", (cell) => {
    expect(neutralizeFormula(cell)).toBe(`'${cell}`);
  });
  it.each([
    " =1+1", "\n=1+1", " =1+1", "​=1+1", "﻿@x", "  \t -2", "‮+1", "|' /C calc'!A0", "%x",
    "＝1+1", "＋1", "－1", "＠SUM(A1)",
    "᠎=1", "\u0085=1", " =1", " @x", " ‍ =1", "­=1",
  ])("also catches obfuscated trigger %j", (cell) => {
    expect(neutralizeFormula(cell)).toBe(`'${cell}`);
  });
  it("leaves safe text alone", () => {
    expect(neutralizeFormula("  plain text")).toBe("  plain text");
    expect(neutralizeFormula("50 = 50")).toBe("50 = 50");
    expect(neutralizeFormula("example.com")).toBe("example.com");
    expect(neutralizeFormula("a=b")).toBe("a=b");
    expect(neutralizeFormula("")).toBe("");
  });
});

describe("csvField (RFC 4180)", () => {
  it("quotes commas, quotes and newlines and doubles embedded quotes", () => {
    expect(csvField("a,b")).toBe('"a,b"');
    expect(csvField('say "hi"')).toBe('"say ""hi"""');
    expect(csvField("line1\nline2")).toBe('"line1\nline2"');
    expect(csvField("plain")).toBe("plain");
  });
  it("neutralises before quoting", () => {
    expect(csvField('=HYPERLINK("http://x","y")')).toBe(`"'=HYPERLINK(""http://x"",""y"")"`);
  });
});

describe("nodesToCsv", () => {
  it("emits a stable header, CRLF line endings and one row per node", () => {
    const csv = nodesToCsv(makeSnapshot());
    const lines = csv.split("\r\n");
    expect(lines[0]).toBe(NODE_CSV_COLUMNS.join(","));
    expect(lines.at(-1)).toBe("");
    expect(lines).toHaveLength(7 + 2);
    expect(csv).not.toMatch(/(?<!\r)\n/);
  });
  it("joins sources with ';' and writes ISO dates", () => {
    const row = nodesToCsv(makeSnapshot()).split("\r\n")[1] ?? "";
    expect(row.split(",")).toContain("doh;rdap");
    expect(row).toContain("2026-01-01T00:00:00.000Z");
  });
  it("protects against formula injection in labels and values", () => {
    const snap = makeSnapshot({ nodes: [makeNode({ id: "x", type: "url", value: "=cmd|' /C calc'!A0", label: "@evil", tags: ["-neg"] })], edges: [], evidence: [] });
    const row = nodesToCsv(snap).split("\r\n")[1] ?? "";
    expect(row).toContain("'@evil");
    expect(row).toContain("'=cmd|' /C calc'!A0");
    expect(row).toContain("'-neg");
    expect(row.split(",").some((c) => /^[=+\-@]/.test(c))).toBe(false);
  });
  it("normalises dates to full ISO 8601 with milliseconds", () => {
    const snap = makeSnapshot({ nodes: [makeNode({ id: "x", type: "ip", value: "1.1.1.1", firstSeen: "2026-03-01T02:00:00Z" })], edges: [], evidence: [] });
    expect(nodesToCsv(snap)).toContain("2026-03-01T02:00:00.000Z");
  });
});

describe("edgesToCsv", () => {
  it("resolves endpoint values and keeps column order", () => {
    const csv = edgesToCsv(makeSnapshot());
    const [header, first] = csv.split("\r\n");
    expect(header).toBe("id,type,source,target,sourceValue,targetValue,confidence,firstSeen,lastSeen,sources");
    expect(first).toContain("www.acme-demo.example,acme-demo.example");
  });
  it("tolerates dangling endpoints", () => {
    const snap = makeSnapshot({ edges: [makeEdge({ id: "z", type: "references", source: "nope", target: "d1" })] });
    expect(edgesToCsv(snap).split("\r\n")[1]).toContain("z,references,nope,d1,,acme-demo.example");
  });
});
