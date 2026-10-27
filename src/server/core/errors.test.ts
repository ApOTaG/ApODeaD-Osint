// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { ApiErrorSchema } from "./types";
import { HttpError } from "./http";
import { AppError, toApiError } from "./errors";

describe("AppError", () => {
  it("carries code, message and status", () => {
    const e = new AppError("not_found", "Investigation not found", 404);
    expect(e).toBeInstanceOf(Error);
    expect([e.name, e.code, e.message, e.status]).toEqual(["AppError", "not_found", "Investigation not found", 404]);
  });
  it("defaults to 500 and coerces invalid statuses", () => {
    expect(new AppError("x", "m").status).toBe(500);
    expect(new AppError("x", "m", 200).status).toBe(500);
    expect(new AppError("x", "m", 99999).status).toBe(500);
    expect(new AppError("x", "m", 404.5).status).toBe(500);
    expect(new AppError("x", "m", 599).status).toBe(599);
  });
  it("keeps the cause for logging without exposing it", () => {
    const cause = new Error("db exploded: /srv/secret/path");
    const e = new AppError("internal", "Something failed", 500, { cause });
    expect(e.cause).toBe(cause);
    expect(JSON.stringify(toApiError(e))).not.toContain("/srv/secret/path");
  });
});

describe("toApiError", () => {
  it("maps AppError directly and always produces a valid ApiError body", () => {
    const r = toApiError(new AppError("scope_required", "Scope confirmation is required", 422));
    expect(r.status).toBe(422);
    expect(r.body).toEqual({ error: { code: "scope_required", message: "Scope confirmation is required" } });
    expect(ApiErrorSchema.safeParse(r.body).success).toBe(true);
  });

  it("redacts secrets that slipped into an AppError message", () => {
    const r = toApiError(new AppError("upstream_error", "failed: https://a.test/?apikey=SEKRET123", 502));
    expect(r.body.error.message).not.toContain("SEKRET123");
  });

  it("treats raw ZodErrors (internal parsing) as generic 500s without schema paths", () => {
    const parsed = z.object({ secretColumn: z.string().min(1) }).safeParse({ secretColumn: "" });
    expect(parsed.success).toBe(false);
    const r = toApiError(parsed.error);
    expect(r.status).toBe(500);
    expect(r.body).toEqual({ error: { code: "internal_error", message: "Internal server error." } });
    expect(JSON.stringify(r.body)).not.toContain("secretColumn");
  });

  it.each([
    ["timeout", 504, "upstream_timeout"],
    ["rate_limited", 503, "upstream_rate_limited"],
    ["circuit_open", 503, "upstream_unavailable"],
    ["blocked", 502, "upstream_blocked"],
    ["status", 502, "upstream_error"],
    ["network", 502, "upstream_error"],
    ["too_large", 502, "upstream_error"],
  ] as const)("maps HttpError kind %s to %i %s without internal detail", (kind, status, code) => {
    const r = toApiError(new HttpError("DNS resolution failed for internal-host.corp (10.1.2.3)", kind, 500));
    expect([r.status, r.body.error.code]).toEqual([status, code]);
    expect(JSON.stringify(r.body)).not.toMatch(/10\.1\.2\.3|internal-host/);
  });

  it("never leaks internals for unknown errors or non-errors", () => {
    const inputs: unknown[] = [
      new Error("ENOENT: open '/etc/shadow'"),
      new TypeError("Cannot read properties of undefined (reading 'secret')"),
      "plain string failure with token=abc",
      { message: "object", stack: "at foo (/srv/app.js:1:1)" },
      undefined,
      null,
      42,
    ];
    for (const input of inputs) {
      const r = toApiError(input);
      expect(r.status).toBe(500);
      expect(r.body).toEqual({ error: { code: "internal_error", message: "Internal server error." } });
    }
  });
});
