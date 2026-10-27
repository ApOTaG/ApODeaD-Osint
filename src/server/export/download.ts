// @part W10 export/report/diff/security headers | author: writer-10
import { z } from "zod";
import type { ApiError } from "@/server/core/types";

/** Investigation ids are opaque slugs; reject anything else before it reaches the service. */
export const InvestigationIdSchema = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/, "Invalid investigation id");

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
