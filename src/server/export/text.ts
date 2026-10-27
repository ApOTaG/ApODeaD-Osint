// @part W10 export/report/diff/security headers | author: writer-10
// Pure text helpers shared by the report and diff renderers (no server-only imports; safe for the client bundle).

/** C0/C1 controls, bidi embeddings/overrides/isolates and zero-width characters (visual spoofing vectors). */
const SPOOFING_CHARS = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁤⁦-⁩﻿]+/g;

/** Drop spoofing characters, collapse whitespace (keeps output single-line-safe). */
export function clean(input: string): string {
  return input.replace(SPOOFING_CHARS, " ").replace(/\s+/g, " ").trim();
}

export function truncate(input: string, max: number): string {
  const chars = Array.from(input);
  return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : input;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Escapes text for inline Markdown. Also neutralises raw HTML and breaks the GFM autolink literals
 * (`scheme://...`, `www.` and e-mail addresses) so hostile values never become clickable links.
 */
export function escapeMarkdown(input: string): string {
  return clean(input)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([\\`*_[\]()#|~!])/g, "\\$1")
    .replace(/\b([a-z][a-z0-9+.-]*):(?=\/\/)/gi, "$1\\:")
    .replace(/\bwww\./gi, (m) => `${m.slice(0, 3)}\\.`)
    .replace(/@/g, "\\@");
}
