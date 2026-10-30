// @part A2 Net primitives and findings types | author: writer-A2
/**
 * @fix RA-m17, RA2-n12 | author: writer-A2
 * Shared text sanitizer for everything that ends up in a finding (title, description, evidence, remediation). Producers of
 * findings (built-in checks, tool parsers, the passive adapter) get it applied by the schema, so target-controlled strings
 * (banners, page titles, certificate names, header values) cannot carry terminal escapes, control characters, bidi
 * overrides or invisible characters into the UI, reports or CSV exports. Escaping for the output format (HTML, Markdown,
 * CSV formula guard) remains the renderers' job.
 *
 * What is removed (a deliberately narrow set):
 *  - ANSI / VT escape sequences (CSI, OSC) and C0 / C1 control characters (replaced by a space; `\n` survives only in
 *    multiline mode);
 *  - bidi embeddings, overrides and isolates (U+202A-202E, U+2066-2069), which can reorder what the reader sees;
 *  - characters that are invisible AND carry no meaning in any script: zero-width space (U+200B), word joiner (U+2060),
 *    invisible math operators (U+2061-2064), deprecated format characters (U+206A-206F), BOM / ZWNBSP (U+FEFF), line and
 *    paragraph separators (U+2028/2029), interlinear annotation anchors (U+FFF9-FFFB).
 * What is kept because real text needs it: the left-to-right / right-to-left marks (U+200E / U+200F), the Arabic letter mark
 * (U+061C), the soft hyphen, and the zero-width non-joiner / joiner (U+200C / U+200D) when they sit between letters, marks
 * or emoji (Persian "mi-khwaham", Indic conjuncts, emoji family and profession sequences). A joiner anywhere else (at the
 * edges, next to a space, digit or punctuation, or repeated) is removed.
 * Residual: a kept joiner or mark can still be used for look-alike spoofing between letters; that is accepted, the text stays
 * correct for the languages that need it.
 *
 * The text is NFC-normalized first, so combining sequences are stored in their composed form (evidence strings are
 * therefore not byte-identical to the target's). Idempotent.
 */

const cp = (hex: string): string => String.fromCodePoint(Number.parseInt(hex, 16));
const cls = (ranges: readonly string[]): string => ranges.map((r) => r.split("-").map(cp).join("-")).join("");

/** ANSI/VT escape sequences: CSI (`ESC [ ... final`), OSC (`ESC ] ... BEL|ST`) and lone two-byte escapes. */
const ANSI = new RegExp([`${cp("1b")}\\[[0-?]*[ -/]*[@-~]`, `${cp("1b")}\\][^${cp("07")}${cp("1b")}]*(?:${cp("07")}|${cp("1b")}\\\\)?`, `${cp("1b")}[@-Z\\\\-_]`].join("|"), "g");
/** Removed outright: bidi overrides/embeddings/isolates and invisible characters with no linguistic role. */
const DANGEROUS = new RegExp(`[${cls(["202A-202E", "2066-2069", "200B", "2060-2064", "206A-206F", "FEFF", "2028-2029", "FFF9-FFFB"])}]`, "g");
const CONTROL_KEEP_NEWLINE = new RegExp(`[${cls(["00-09", "0B-1F", "7F-9F"])}]`, "g");
const CONTROL = new RegExp(`[${cls(["00-1F", "7F-9F"])}]`, "g");

const ZWNJ = cp("200C");
const ZWJ = cp("200D");
/** Before a joiner: a letter, a combining mark (virama!), an emoji or its modifier / variation selector. */
const BEFORE_JOINER = /[\p{L}\p{M}\p{Extended_Pictographic}\p{Emoji_Modifier}]/u;
/** After a joiner: a letter or an emoji. */
const AFTER_JOINER = /[\p{L}\p{Extended_Pictographic}]/u;

function dropStrayJoiners(s: string): string {
  if (!s.includes(ZWNJ) && !s.includes(ZWJ)) return s;
  const chars = Array.from(s);
  let out = "";
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i] as string;
    if (c !== ZWNJ && c !== ZWJ) {
      out += c;
      continue;
    }
    const prev = chars[i - 1];
    const next = chars[i + 1];
    if (prev !== undefined && next !== undefined && BEFORE_JOINER.test(prev) && AFTER_JOINER.test(next)) out += c;
  }
  return out;
}

export interface CleanTextOptions {
  /** Keep `\n` (normalized from CRLF / CR) for multi-line fields such as descriptions. */
  multiline?: boolean;
}

/** Removes escapes, control characters and dangerous invisible characters; collapses runs of spaces; trims. Idempotent. */
export function cleanText(input: string, opts: CleanTextOptions = {}): string {
  let s = String(input).normalize("NFC").replace(ANSI, "");
  if (opts.multiline) s = s.replace(/\r\n?/g, "\n").replace(CONTROL_KEEP_NEWLINE, " ");
  else s = s.replace(CONTROL, " ");
  s = dropStrayJoiners(s.replace(DANGEROUS, ""));
  if (opts.multiline) {
    return s
      .split("\n")
      .map((line) => line.replace(/[ \t]+/g, " ").trim())
      .join("\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }
  return s.replace(/ {2,}/g, " ").trim();
}
