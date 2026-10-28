// @part W07 Design system, landing, scope gate, shell | author: writer-07
import {
  formatIPv4,
  formatIPv6,
  ipv4RangeInsideDocumentation,
  ipv4RangeTouchesBlocked,
  ipv6PrefixTouchesBlocked,
  isDocumentationIPv6,
  isBlockedIp,
  maskIPv6,
  parseIPv4,
  parseIPv6,
} from "@/server/core/ssrf";
import { EXTRA_AMBIGUOUS_ORG_SUFFIXES, EXTRA_ORG_SUFFIXES, hasStrongOrgWord, isKnownOrgName, ORG_WORDS } from "@/server/core/orgWords";
import { isPublicSuffix } from "@/server/core/publicSuffix";
import { normalizeValue, SEED_TYPES, type SeedType } from "@/server/core/types";

/**
 * Client-side seed classification used ONLY for instant feedback while typing.
 * The server (`classifySeed`, src/server/core/seed.ts) is authoritative. This is a deliberate port of its rules
 * (IP primitives are shared from ssrf.ts); `seed-detect.agreement.test.ts` runs both over one table so drift fails CI.
 */
export type SeedKind = SeedType | "email" | "person" | "invalid" | "empty";

export type SeedInvalidReason =
  | "unrecognized"
  | "private_target"
  /** Documentation/example ranges and ASNs: refused in live mode, usable in demo mode only. */
  | "documentation"
  | "single_word"
  /** @fix N3 | author: fixer-01 co.uk, com.pl, github.io ...: a suffix many owners share, not a domain of one. */
  | "public_suffix"
  | "too_long"
  | "multiline";

export interface SeedDetection {
  kind: SeedKind;
  /** Canonical form of the seed when it is accepted (lowercased domain, `AS123`, collapsed org name, ...). */
  normalized?: string;
  /** Present only when `kind === "invalid"`. */
  reason?: SeedInvalidReason;
}

export interface DetectOptions {
  /** Demo mode: accept documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32) and ASNs. */
  allowDocumentation?: boolean;
}

export const MAX_SEED_LENGTH = 253;
const MAX_ORG_LENGTH = 80;
const MIN_CIDR_V4 = 8;
const MIN_CIDR_V6 = 16;

/** Names that never identify a public organization's infrastructure (`.example` stays allowed for demo data). */
const INTERNAL_TLDS: ReadonlySet<string> = new Set([
  "localhost", "local", "localdomain", "internal", "intranet", "private", "corp", "home", "lan", "invalid", "test",
]);

/** Corporate-form suffixes that are rarely anything else. */
const ORG_SUFFIXES: ReadonlySet<string> = new Set([
  "inc", "incorporated", "llc", "ltd", "limited", "gmbh", "corp", "corporation", "company", "plc", "llp",
  "srl", "spa", "pty", "oyj", "sarl", "aps", "asa", "ltda", "pvt", "ohg", "bhd", "jsc", "pjsc", "ooo", "kft",
]);

/** Short suffixes that double as surnames; they only count in capitals ("AG", "SA") or with dots ("S.A.", "Co."). */
const AMBIGUOUS_ORG_SUFFIXES: ReadonlySet<string> = new Set([
  "ag", "co", "sa", "sas", "bv", "nv", "lp", "oy", "ab", "kk", "ug", "kg", "sl", "ou", "se",
]);

/** TLDs no passive source can resolve. */
const UNRESOLVABLE_TLDS: ReadonlySet<string> = new Set(["onion"]);

export function isSeedType(kind: SeedKind): kind is SeedType {
  return (SEED_TYPES as readonly string[]).includes(kind);
}

const invalid = (reason: SeedInvalidReason): SeedDetection => ({ kind: "invalid", reason });
const accept = (kind: SeedType, normalized: string): SeedDetection => ({ kind, normalized });

// ---------- documentation space ----------

function isDocumentationAsn(n: number): boolean {
  return (n >= 64496 && n <= 64511) || (n >= 65536 && n <= 65551);
}

/** Documentation space: accepted in demo mode, otherwise refused with its own reason. */
function documentation(opts: DetectOptions, accepted: SeedDetection): SeedDetection {
  return opts.allowDocumentation ? accepted : invalid("documentation");
}

// ---------- ASN / IP / CIDR ----------

function classifyAsn(digits: string, opts: DetectOptions): SeedDetection {
  const n = Number(digits);
  if (n < 1 || n > 4_294_967_294) return invalid("unrecognized");
  const accepted = accept("asn", `AS${n}`);
  if (isDocumentationAsn(n)) return documentation(opts, accepted);
  const privateOrReserved = n === 23456 || (n >= 64512 && n <= 65535) || (n >= 4_200_000_000 && n <= 4_294_967_294);
  return privateOrReserved ? invalid("private_target") : accepted;
}

function classifyIPv6(text: string, opts: DetectOptions): SeedDetection {
  const groups = parseIPv6(text);
  if (!groups) return invalid("unrecognized");
  const accepted = accept("ip", formatIPv6(groups));
  if (isDocumentationIPv6(groups, 128)) return documentation(opts, accepted);
  if (isBlockedIp(text)) return invalid("private_target");
  if (((groups[0] ?? 0) & 0xe000) !== 0x2000) return invalid("unrecognized");
  return accepted;
}

const V4ISH_NON_CANONICAL = /^(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+))*$/i;

function classifyIp(text: string, opts: DetectOptions): SeedDetection {
  if (text.includes(":")) return classifyIPv6(text, opts);
  const n = parseIPv4(text);
  if (n === null) return invalid("unrecognized");
  const accepted = accept("ip", text);
  if (ipv4RangeInsideDocumentation(n, n)) return documentation(opts, accepted);
  return isBlockedIp(text) ? invalid("private_target") : accepted;
}

function classifyCidr(address: string, prefixText: string, opts: DetectOptions): SeedDetection {
  if (!/^(?:0|[1-9]\d{0,2})$/.test(prefixText)) return invalid("unrecognized");
  const prefix = Number(prefixText);
  if (address.includes(":")) {
    const groups = parseIPv6(address);
    if (!groups || prefix > 128 || prefix < MIN_CIDR_V6) return invalid("unrecognized");
    const masked = maskIPv6(groups, prefix);
    const accepted = accept("cidr", `${formatIPv6(masked)}/${prefix}`);
    if (isDocumentationIPv6(masked, prefix)) return documentation(opts, accepted);
    return ipv6PrefixTouchesBlocked(masked, prefix) ? invalid("private_target") : accepted;
  }
  const n = parseIPv4(address);
  if (n === null || prefix > 32 || prefix < MIN_CIDR_V4) return invalid("unrecognized");
  const size = 2 ** (32 - prefix);
  const base = n - (n % size);
  const accepted = accept("cidr", `${formatIPv4(base)}/${prefix}`);
  if (ipv4RangeInsideDocumentation(base, base + size - 1)) return documentation(opts, accepted);
  return ipv4RangeTouchesBlocked(base, base + size - 1) ? invalid("private_target") : accepted;
}

// ---------- domain ----------

/** Punycode conversion via the platform URL parser; "" when the host cannot be a hostname. */
function toAscii(host: string): string {
  // Percent-escapes are left to the URL parser on purpose: the server's domainToASCII decodes them the same way.
  if (/[\s/?#@\\:[\]]/.test(host)) return "";
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return "";
  }
}

function classifyDomain(host: string): SeedDetection {
  let h = host.startsWith("*.") ? host.slice(2) : host;
  h = h.replace(/[.。．｡]$/u, "");
  if (h === "" || h.includes("*") || /[.。．｡]{2}/u.test(h) || /^[.。．｡]/u.test(h)) return invalid("unrecognized");
  const ascii = toAscii(h);
  if (ascii === "" || ascii.length > MAX_SEED_LENGTH) return invalid("unrecognized");
  const labels = ascii.split(".");
  if (!labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return invalid("unrecognized");
  const tld = labels[labels.length - 1] ?? "";
  if (labels.length === 1) return INTERNAL_TLDS.has(tld) ? invalid("private_target") : invalid("single_word");
  if (tld === "arpa") return invalid("unrecognized");
  if (INTERNAL_TLDS.has(tld)) return invalid("private_target");
  if (UNRESOLVABLE_TLDS.has(tld)) return invalid("unrecognized");
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) return invalid("unrecognized");
  if (isPublicSuffix(ascii)) return invalid("public_suffix"); // @fix N3 | author: fixer-01
  return accept("domain", normalizeValue("domain", ascii));
}

function classifyHostLike(host: string, opts: DetectOptions): SeedDetection {
  if (host === "") return invalid("unrecognized");
  if (host.includes(":")) return classifyIPv6(host, opts);
  if (parseIPv4(host) !== null || V4ISH_NON_CANONICAL.test(host)) return classifyIp(host, opts);
  return classifyDomain(host);
}

/** Host of `scheme://authority/...` or `authority/path`, or an immediate verdict for unusable URLs. */
function extractAuthorityHost(input: string): { host: string } | { verdict: SeedDetection } {
  let rest = input;
  const scheme = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/i.exec(input);
  if (scheme) {
    const name = (scheme[1] ?? "").toLowerCase();
    if (name !== "http" && name !== "https") return { verdict: invalid("unrecognized") };
    rest = scheme[2] ?? "";
  }
  const authority = rest.split(/[/?#]/, 1)[0] ?? "";
  const bracketed = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(authority);
  if (bracketed) return { host: bracketed[1] ?? "" };
  if ((authority.match(/:/g) ?? []).length === 1) {
    const port = /^([^:]+):\d{1,5}$/.exec(authority);
    if (!port) return { verdict: invalid("unrecognized") };
    return { host: port[1] ?? "" };
  }
  return { host: authority };
}

// ---------- organization / person ----------

function hasOrgSuffix(rawToken: string): boolean {
  const token = rawToken.replace(/,+$/, "");
  const letters = token.toLowerCase().replace(/[^\p{L}]/gu, "");
  if (ORG_SUFFIXES.has(letters) || EXTRA_ORG_SUFFIXES.has(letters)) return true; // @fix U-5 | author: fixer-01
  return (AMBIGUOUS_ORG_SUFFIXES.has(letters) || EXTRA_AMBIGUOUS_ORG_SUFFIXES.has(letters)) && (token.includes(".") || token === token.toUpperCase());
}

function classifyOrganization(name: string, explicit: boolean): SeedDetection {
  const value = name.replace(/\s+/g, " ").trim();
  if (value.length > MAX_ORG_LENGTH) return invalid("too_long");
  if (value.length < 2 || !/\p{L}/u.test(value)) return invalid("unrecognized");
  if (!/^[\p{L}\p{N}\p{M} .,&'’()\-/+]+$/u.test(value)) return invalid("unrecognized");
  // @fix Q1-8 | author: fixer-01 Mirrors the server: path-like names are never organizations.
  if (value.includes("..") || /\/{2,}|^\/|\/$|[./]\/|\/[.]/.test(value)) return invalid("unrecognized");
  const tokens = value.split(" ");
  // @fix F1-6 | author: fixer-01 Mirrors the server: a title-case "Co" closes a two-party "X & Y" company name.
  const ampersandCo = tokens.length >= 4 && tokens.includes("&") && (tokens[tokens.length - 1] ?? "").toLowerCase() === "co";
  const strongWord = tokens.length >= 2 && hasStrongOrgWord(value); // @fix U-5 | author: fixer-01
  const orgLike = (tokens.length >= 2 && hasOrgSuffix(tokens[tokens.length - 1] ?? "")) || ampersandCo || strongWord;
  if (!orgLike) {
    // The person-name guard also applies after `org:`, except for names with a business word ("Acme Systems").
    const businessWord = explicit && (tokens.some((t) => ORG_WORDS.has(t.toLowerCase())) || isKnownOrgName(value));
    const personLike = tokens.length >= 2 && tokens.length <= 4 && tokens.every((t) => /^\p{L}[\p{L}'’-]*$/u.test(t)) && !businessWord;
    if (personLike) return { kind: "person" };
    if (!explicit) return invalid(tokens.length === 1 ? "single_word" : "unrecognized");
  }
  return accept("organization", value);
}

/** Classify what the user typed. Pure; safe to call on every keystroke. */
export function detectSeed(input: string, opts: DetectOptions = {}): SeedDetection {
  const text = input.normalize("NFKC").trim();
  if (text === "") return { kind: "empty" };
  if (text.length > MAX_SEED_LENGTH) return invalid("too_long");
  if (/[\u0000-\u001f\u007f-\u009f]/.test(text)) return invalid("multiline");

  const orgPrefix = /^org(?:ani[sz]ation)?\s*:\s*(.*)$/i.exec(text);
  if (orgPrefix) return classifyOrganization(orgPrefix[1] ?? "", true);

  if (text.includes("@")) {
    const bare = text.replace(/^mailto:/i, "");
    return /^[^\s@/]+@[^\s@/]+$/.test(bare) ? { kind: "email" } : invalid("unrecognized");
  }

  const asn = /^(?:as\s?)?(\d{1,10})$/i.exec(text);
  if (asn) return classifyAsn(asn[1] ?? "", opts);

  const cidr = /^(\S+)\/(\d{1,3})$/.exec(text);
  if (cidr) {
    const left = cidr[1] ?? "";
    if (/^\d+(?:\.\d+)*$/.test(left) || (left.includes(":") && /^[0-9a-f:.]+$/i.test(left))) {
      return classifyCidr(left, cidr[2] ?? "", opts);
    }
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) || !/\s/.test(text)) {
    const extracted = extractAuthorityHost(text);
    return "verdict" in extracted ? extracted.verdict : classifyHostLike(extracted.host, opts);
  }
  return classifyOrganization(text, false);
}
