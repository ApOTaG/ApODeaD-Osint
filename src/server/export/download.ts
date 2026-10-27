// @part W10 export/report/diff/security headers | author: writer-10 | integrated: I1
import { z } from "zod";
import { toApiError } from "@/server/core/errors";
import { IdSchema } from "@/server/core/ids";
import type { ApiError } from "@/server/core/types";

/** Investigation ids are opaque slugs (same pattern as every other route); reject anything else before the service. */
export const InvestigationIdSchema = IdSchema;

const NO_SNIFF_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
} as const;

export function apiError(status: number, code: string, message: string, extra?: Record<string, string>): Response {
  const body: ApiError = { error: { code, message } };
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...NO_SNIFF_HEADERS, ...extra },
  });
}

/** Every thrown value leaves through the shared mapping (AppError/HttpError keep their status, the rest is a generic 500). */
export function errorToResponse(error: unknown): Response {
  const { status, body } = toApiError(error);
  return apiError(status, body.error.code, body.error.message);
}

export function jsonResponse(payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...NO_SNIFF_HEADERS },
  });
}

/** `<seed slug>-<YYYY-MM-DD>.<ext>`; slug limited to [a-z0-9-] so the header value needs no quoting rules. */
export function safeFilename(seed: string, ext: string, date: Date): string {
  const slug =
    seed
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48)
      .replace(/-+$/g, "") || "investigation";
  return `${slug}-${date.toISOString().slice(0, 10)}.${ext.replace(/[^a-z0-9.]/gi, "")}`;
}

export function downloadResponse(body: string, contentType: string, filename: string): Response {
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": contentType,
      "Content-Disposition": `attachment; filename="${filename}"`,
      ...NO_SNIFF_HEADERS,
    },
  });
}

/** Maps Zod issues to a single human-readable message without echoing input values. */
export function describeIssues(error: z.ZodError): string {
  return error.issues.map((i) => `${i.path.join(".") || "request"}: ${i.message}`).join("; ");
}
