// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { diffHref, downloadHref, EXPORT_ITEMS, nextMenuIndex, typeaheadIndex } from "./menuModel";

describe("nextMenuIndex", () => {
  it("wraps in both directions and supports Home/End", () => {
    expect(nextMenuIndex(0, "ArrowUp", 5)).toBe(4);
    expect(nextMenuIndex(4, "ArrowDown", 5)).toBe(0);
    expect(nextMenuIndex(-1, "ArrowDown", 5)).toBe(0);
    expect(nextMenuIndex(-1, "ArrowUp", 5)).toBe(4);
    expect(nextMenuIndex(2, "Home", 5)).toBe(0);
    expect(nextMenuIndex(2, "End", 5)).toBe(4);
    expect(nextMenuIndex(0, "End", 0)).toBe(-1);
  });
});

describe("export items", () => {
  it("covers every required format and builds encoded API urls", () => {
    expect(EXPORT_ITEMS.map((i) => i.id)).toEqual([
      "json", "nodes-csv", "edges-csv", "graphml", "png", "svg", "report-md", "report-html", "compare",
    ]);
    const json = EXPORT_ITEMS[0];
    if (json?.kind !== "download") throw new Error("unexpected item");
    expect(downloadHref("a/b", json)).toBe("/api/investigations/a%2Fb/export?format=json");
    const html = EXPORT_ITEMS.find((i) => i.id === "report-html");
    if (html?.kind !== "download") throw new Error("unexpected item");
    expect(downloadHref("x1", html)).toBe("/api/investigations/x1/report?format=html");
    expect(diffHref("x1")).toBe("/investigations/x1/diff");
  });
});

describe("typeaheadIndex", () => {
  const labels = EXPORT_ITEMS.map((i) => i.label);
  it("jumps to the next matching label and wraps", () => {
    const csvNodes = labels.indexOf("CSV - nodes");
    expect(typeaheadIndex(labels, -1, "j")).toBe(0);
    expect(typeaheadIndex(labels, 0, "c")).toBe(csvNodes);
    expect(typeaheadIndex(labels, csvNodes, "c")).toBe(labels.indexOf("CSV - edges"));
    expect(typeaheadIndex(labels, labels.indexOf("Compare with earlier run"), "j")).toBe(0);
    expect(typeaheadIndex(labels, 0, "z")).toBe(-1);
  });
});
