// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { apiError, downloadResponse, InvestigationIdSchema, safeFilename } from "./download";

describe("safeFilename", () => {
  const d = new Date("2026-05-06T10:00:00.000Z");
  it("slugifies the seed and appends the date", () => {
    expect(safeFilename("Acme-Demo.example", "json", d)).toBe("acme-demo-example-2026-05-06.json");
  });
  it("strips path tricks, quotes, CRLF and unicode", () => {
    const name = safeFilename('../../etc/passwd"\r\nX-Evil: 1‮', "csv", d);
    expect(name).toMatch(/^[a-z0-9-]+-2026-05-06\.csv$/);
  });
  it("falls back when the slug is empty and bounds the length", () => {
    expect(safeFilename("☃☃", "md", d)).toBe("investigation-2026-05-06.md");
    expect(safeFilename("a".repeat(500), "md", d).length).toBeLessThan(70);
  });
  it("sanitises the extension", () => {
    expect(safeFilename("x", 'a/b"', d)).toBe("x-2026-05-06.ab");
  });
});

describe("responses", () => {
  it("download headers", () => {
    const r = downloadResponse("x", "text/csv; charset=utf-8", "a.csv");
    expect(r.headers.get("Content-Disposition")).toBe('attachment; filename="a.csv"');
    expect(r.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(r.headers.get("Cache-Control")).toBe("no-store");
  });
  it("api errors use the ApiError body", async () => {
    const r = apiError(404, "not_found", "nope");
    expect(r.status).toBe(404);
    expect(await r.json()).toEqual({ error: { code: "not_found", message: "nope" } });
  });
  it("validates ids", () => {
    expect(InvestigationIdSchema.safeParse("abc_123-X").success).toBe(true);
    for (const bad of ["", "a/b", "../x", "a b", "x".repeat(129)]) expect(InvestigationIdSchema.safeParse(bad).success).toBe(false);
  });
});
