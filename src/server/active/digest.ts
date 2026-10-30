// @part A1 Active-mode foundation | author: writer-A1
import { createHash, timingSafeEqual } from "node:crypto";

/** JSON with object keys sorted at every level, so equal values always serialize to the same bytes. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => {
    if (v === null || typeof v !== "object" || Array.isArray(v)) return v;
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) sorted[k] = (v as Record<string, unknown>)[k];
    return sorted;
  });
}

export const sha256Hex = (text: string): string => createHash("sha256").update(text).digest("hex");

/** sha256 over the canonical JSON of `value` (hex). Used for scope digests and for audit rows, which never store raw targets or argv. */
export function digestOf(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

/** @fix RA3-n1 | author: writer-A1 Constant-time comparison of two hex digests (false for different lengths). */
export function safeEqualHex(a: string, b: string): boolean {
  const x = Buffer.from(a, "utf8");
  const y = Buffer.from(b, "utf8");
  return x.length === y.length && timingSafeEqual(x, y);
}
