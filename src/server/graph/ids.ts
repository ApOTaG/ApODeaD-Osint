// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { createHash } from "node:crypto";

/** Stable 16-hex-char id (sha256 prefix) for a node/edge key. */
export function stableId(key: string): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 16);
}

/**
 * Stable evidence id: hash of the (order-insensitive) `about` keys, the source provider and the snippet.
 * Fields are joined with control characters that cannot occur inside keys or provider ids, so distinct inputs
 * cannot collide through concatenation.
 */
export function evidenceId(about: readonly string[], source: string, snippet: string): string {
  const aboutPart = [...new Set(about)].sort().join("\u0001");
  return stableId(`${aboutPart}\u0000${source}\u0000${snippet}`);
}
