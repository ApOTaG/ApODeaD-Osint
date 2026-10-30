// @part W01 Security core + HTTP resilience | author: writer-01 | integrated: I1
/**
 * Seed classification and refusal policy. The product assesses organizations and network infrastructure only:
 * personal email addresses and person-like names are refused, and so is anything that points at private,
 * loopback, link-local, reserved or otherwise non-public space. Server-authoritative (the client has a hint only).
 */
import { EXTRA_AMBIGUOUS_ORG_SUFFIXES, EXTRA_ORG_SUFFIXES, hasStrongOrgWord, isKnownOrgName, ORG_WORDS } from "./orgWords";
import { isPublicSuffix } from "./publicSuffix";
import { domainToASCII } from "node:url";
import { normalizeValue, type EntityRef, type SeedType } from "./types";
import {
  formatIPv4,
  formatIPv6,
  ipv4RangeInsideDocumentation,
  ipv4RangeTouchesBlocked,
  isDocumentationIPv6,
  ipv6PrefixTouchesBlocked,
  isBlockedIp,
  maskIPv6,
  parseIPv4,
  parseIPv6,
} from "./ssrf";

export type SeedRefusalCode = "personal_email" | "person_name" | "invalid" | "private_target";

export type SeedClassification =
  | { ok: true; seedType: SeedType; entity: EntityRef; normalized: string }
  | { ok: false; code: SeedRefusalCode; message: string };

const MAX_SEED_LENGTH = 253;
const MIN_CIDR_V4 = 8;
const MIN_CIDR_V6 = 16;

/** Names that never identify a public organization's infrastructure. `.example` is allowed (demo data). */
export const INTERNAL_TLDS: ReadonlySet<string> = new Set([
  "localhost",
  "local",
  "localdomain",
  "internal",
  "intranet",
  "private",
  "corp",
  "home",
  "lan",
  "invalid",
  "test",
]);

/**
 * Corporate-form suffixes that are rarely anything else. Compared after stripping dots/commas, case-insensitive.
 * Deliberately excludes short forms that double as common surnames or words (see AMBIGUOUS_ORG_SUFFIXES).
 */
const ORG_SUFFIXES: ReadonlySet<string> = new Set([
  "inc", "incorporated", "llc", "ltd", "limited", "gmbh", "corp", "corporation", "company", "plc", "llp",
  "srl", "spa", "pty", "oyj", "sarl", "aps", "asa", "ltda", "pvt", "ohg", "bhd", "jsc", "pjsc", "ooo", "kft",
  "mbh", "zrt", "sro", "ehf", "vof", "gbr",
]);

/**
 * Short suffixes that are also common given names/surnames ("Wei Ou", "Anna Se", "Maria Garcia Co"). They only
 * count when written in capitals ("AG", "SA", "AB") or with dots ("S.A.", "Co.").
 */
const AMBIGUOUS_ORG_SUFFIXES: ReadonlySet<string> = new Set([
  "ag", "co", "sa", "sas", "bv", "nv", "lp", "oy", "ab", "kk", "ug", "kg", "sl", "ou", "se",
  "cv", "eg", "ev", "doo",
]);

/** TLDs no passive source can resolve. */
const UNRESOLVABLE_TLDS: ReadonlySet<string> = new Set(["onion"]);

const refuse = (code: SeedRefusalCode, message: string): SeedClassification => ({ ok: false, code, message });

function accept(seedType: SeedType, type: EntityRef["type"], value: string): SeedClassification {
  const canonical = normalizeValue(type, value);
  return { ok: true, seedType, entity: { type, value: canonical }, normalized: canonical };
}

const EMAIL_MESSAGE =
  "Email addresses identify individuals and are not accepted. Enter the organization's domain (for example example.com) instead.";
const PERSON_MESSAGE =
  "This looks like a personal name (or an organization written without a legal suffix). ApODeaD Osint maps " +
  "organization and network infrastructure only. For an organization, add its legal suffix (for example Inc, LLC, Ltd) " +
  "or prefix it with org:";
// @fix Q1-8 | author: fixer-01
const PERSON_MESSAGE_EXPLICIT =
  "This looks like a personal name; the org: prefix does not change that. ApODeaD Osint maps organization and " +
  "network infrastructure only. If it is a company, write its legal suffix (for example org:Name Ltd).";
// @fix N3 | author: fixer-01
const PUBLIC_SUFFIX_MESSAGE =
  "This is a public suffix shared by many unrelated owners (such as co.uk or github.io), not one organization's domain. " +
  "Enter a name under it, for example example.co.uk.";
const DOCUMENTATION_MESSAGE =
  "Documentation ranges (TEST-NET, 2001:db8::/32, documentation ASNs) have no public data. Enable demo mode to explore them.";
const NOT_PUBLIC_ADDRESS_MESSAGE =
  "Private, loopback, link-local, multicast and reserved addresses are not public targets.";

/** Internal switches. `docs` = documentation ranges are acceptable (demo mode only). */
interface Mode {
  docs: boolean;
}

function classifyAsn(digits: string, mode: Mode): SeedClassification {
  const n = Number(digits);
  if (n < 1 || n > 4_294_967_294) return refuse("invalid", "ASN must be between 1 and 4294967294.");
  const documentation = (n >= 64496 && n <= 64511) || (n >= 65536 && n <= 65551);
  if (documentation) {
    return mode.docs ? accept("asn", "asn", `AS${n}`) : refuse("private_target", DOCUMENTATION_MESSAGE);
  }
  const privateOrReserved = n === 23456 || (n >= 64512 && n <= 65535) || (n >= 4_200_000_000 && n <= 4_294_967_294);
  if (privateOrReserved) return refuse("private_target", "Private and reserved ASNs are not public targets.");
  return accept("asn", "asn", `AS${n}`);
}

function classifyIPv6(text: string, mode: Mode): SeedClassification {
  const groups = parseIPv6(text);
  if (!groups) return refuse("invalid", "Invalid IPv6 address.");
  if (isDocumentationIPv6(groups, 128)) {
    return mode.docs ? accept("ip", "ip", formatIPv6(groups)) : refuse("private_target", DOCUMENTATION_MESSAGE);
  }
  if (isBlockedIp(text)) return refuse("private_target", NOT_PUBLIC_ADDRESS_MESSAGE);
  if (((groups[0] ?? 0) & 0xe000) !== 0x2000) {
    return refuse("invalid", "IPv4-mapped and translated IPv6 forms are not accepted. Enter the IPv4 address directly.");
  }
  return accept("ip", "ip", formatIPv6(groups));
}

const V4ISH_NON_CANONICAL = /^(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+))*$/i;

function classifyIp(text: string, mode: Mode): SeedClassification {
  if (text.includes(":")) return classifyIPv6(text, mode);
  const n = parseIPv4(text);
  if (n === null) {
    return refuse("invalid", "Non-canonical IP literals are not accepted. Use dotted-decimal form such as 8.8.8.8.");
  }
  if (ipv4RangeInsideDocumentation(n, n)) {
    return mode.docs ? accept("ip", "ip", text) : refuse("private_target", DOCUMENTATION_MESSAGE);
  }
  if (isBlockedIp(text)) return refuse("private_target", NOT_PUBLIC_ADDRESS_MESSAGE);
  return accept("ip", "ip", text);
}

function classifyCidr(address: string, prefixText: string, mode: Mode): SeedClassification {
  if (!/^(?:0|[1-9]\d{0,2})$/.test(prefixText)) return refuse("invalid", "Invalid CIDR prefix length.");
  const prefix = Number(prefixText);
  if (address.includes(":")) {
    const groups = parseIPv6(address);
    if (!groups) return refuse("invalid", "Invalid IPv6 CIDR.");
    if (prefix > 128) return refuse("invalid", "IPv6 prefix length must be at most 128.");
    if (prefix < MIN_CIDR_V6) return refuse("invalid", `IPv6 ranges broader than /${MIN_CIDR_V6} are too broad.`);
    const masked = maskIPv6(groups, prefix);
    if (isDocumentationIPv6(masked, prefix)) {
      return mode.docs ? accept("cidr", "netblock", `${formatIPv6(masked)}/${prefix}`) : refuse("private_target", DOCUMENTATION_MESSAGE);
    }
    if (ipv6PrefixTouchesBlocked(masked, prefix)) {
      return refuse("private_target", "This range includes private, reserved or non-public address space.");
    }
    return accept("cidr", "netblock", `${formatIPv6(masked)}/${prefix}`);
  }
  const n = parseIPv4(address);
  if (n === null) return refuse("invalid", "Invalid IPv4 CIDR. Use canonical dotted-decimal form such as 8.8.8.0/24.");
  if (prefix > 32) return refuse("invalid", "IPv4 prefix length must be at most 32.");
  if (prefix < MIN_CIDR_V4) return refuse("invalid", `IPv4 ranges broader than /${MIN_CIDR_V4} are too broad.`);
  const size = 2 ** (32 - prefix);
  const base = n - (n % size);
  if (ipv4RangeInsideDocumentation(base, base + size - 1)) {
    return mode.docs ? accept("cidr", "netblock", `${formatIPv4(base)}/${prefix}`) : refuse("private_target", DOCUMENTATION_MESSAGE);
  }
  if (ipv4RangeTouchesBlocked(base, base + size - 1)) {
    return refuse("private_target", "This range includes private, reserved or non-public address space.");
  }
  return accept("cidr", "netblock", `${formatIPv4(base)}/${prefix}`);
}

function classifyDomain(host: string): SeedClassification {
  let h = host.startsWith("*.") ? host.slice(2) : host;
  h = h.replace(/[.。．｡]$/u, "");
  if (h === "" || h.includes("*") || /[.。．｡]{2}/u.test(h) || /^[.。．｡]/u.test(h)) {
    return refuse("invalid", "Invalid domain name.");
  }
  const ascii = domainToASCII(h);
  if (ascii === "" || ascii.length > 253) return refuse("invalid", "Invalid domain name.");
  const labels = ascii.split(".");
  if (!labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) {
    return refuse("invalid", "Domain labels may only contain letters, digits and hyphens.");
  }
  const tld = labels[labels.length - 1] ?? "";
  if (labels.length === 1) {
    if (INTERNAL_TLDS.has(tld)) return refuse("private_target", "Local and internal names are not public targets.");
    return refuse(
      "invalid",
      "Enter a fully qualified domain (example.com). To search an organization by name, prefix it with org: or add a legal suffix such as Inc.",
    );
  }
  if (tld === "arpa") {
    return refuse("invalid", "Reverse-DNS zones are not accepted. Enter the IP address or CIDR range instead.");
  }
  if (INTERNAL_TLDS.has(tld)) return refuse("private_target", "Local, internal and reserved names are not public targets.");
  if (UNRESOLVABLE_TLDS.has(tld)) return refuse("invalid", "This top-level domain cannot be resolved by passive public sources.");
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return refuse("invalid", "The domain must end in a valid top-level domain.");
  }
  // @fix N3 | author: fixer-01 A bare public suffix (co.uk, com.pl, github.io, amazonaws.com) belongs to nobody in particular.
  if (isPublicSuffix(ascii)) return refuse("invalid", PUBLIC_SUFFIX_MESSAGE);
  return accept("domain", "domain", ascii);
}

function classifyHostLike(host: string, mode: Mode): SeedClassification {
  if (host === "") return refuse("invalid", "Enter a domain, IP address, CIDR range, ASN or organization.");
  if (host.includes(":")) return classifyIPv6(host, mode);
  if (parseIPv4(host) !== null) return classifyIp(host, mode);
  if (V4ISH_NON_CANONICAL.test(host)) return classifyIp(host, mode);
  return classifyDomain(host);
}

/**
 * True when `rawToken` (as typed) is a corporate-form suffix. Ambiguous short forms (Ou, Se, Co, Sa, Ab...) count only
 * in capitals or with a dot. Exported so other parts apply the same rule (e.g. RDAP holder names).
 */
export function hasOrgSuffix(rawToken: string): boolean {
  const token = rawToken.replace(/,+$/, "");
  const letters = token.toLowerCase().replace(/[^\p{L}]/gu, "");
  if (ORG_SUFFIXES.has(letters) || EXTRA_ORG_SUFFIXES.has(letters)) return true; // @fix U-5 | author: fixer-01
  // Ambiguous short forms (surnames/given names) only count when written as an abbreviation.
  return (AMBIGUOUS_ORG_SUFFIXES.has(letters) || EXTRA_AMBIGUOUS_ORG_SUFFIXES.has(letters)) && (token.includes(".") || token === token.toUpperCase());
}

function classifyOrganization(name: string, explicit: boolean): SeedClassification {
  const value = name.replace(/\s+/g, " ").trim();
  if (value.length < 2 || value.length > 80) return refuse("invalid", "Organization names must be 2-80 characters.");
  if (!/\p{L}/u.test(value)) return refuse("invalid", "Organization names must contain letters.");
  if (!/^[\p{L}\p{N}\p{M} .,&'’()\-/+]+$/u.test(value)) {
    return refuse("invalid", "Organization names contain unsupported characters.");
  }
  // @fix Q1-8 | author: fixer-01 Path-like names ("../../etc/passwd") are never organizations.
  if (value.includes("..") || /\/{2,}|^\/|\/$|[./]\/|\/[.]/.test(value)) {
    return refuse("invalid", "Organization names contain unsupported characters.");
  }
  const tokens = value.split(" ");
  // @fix F1-6 | author: fixer-01 "Procter & Gamble Co": a title-case "Co" closes a two-party "X & Y" company name.
  const ampersandCo = tokens.length >= 4 && tokens.includes("&") && (tokens[tokens.length - 1] ?? "").toLowerCase() === "co";
  // @fix U-5 | author: fixer-01 A clear organization word ("Nordhavn Bank", "Lietuvos draudimas") needs no org: prefix.
  const strongWord = tokens.length >= 2 && hasStrongOrgWord(value);
  const orgLike = (tokens.length >= 2 && hasOrgSuffix(tokens[tokens.length - 1] ?? "")) || ampersandCo || strongWord;
  // @fix Q1-8 | author: fixer-01 The person-name guard also applies after the `org:` prefix; a legal suffix is the confirmation.
  const allWords = tokens.every((t) => /^\p{L}[\p{L}'’-]*$/u.test(t));
  // After `org:` a name that contains a business word ("Acme Systems", "The Linux Foundation") is taken as written;
  // any other 2-4 word all-letter name reads as a person and needs a legal suffix.
  const businessWord = explicit && (tokens.some((t) => ORG_WORDS.has(t.toLowerCase())) || isKnownOrgName(value));
  const personLike = allWords && tokens.length >= 2 && tokens.length <= 4 && !businessWord;
  if (!orgLike) {
    if (personLike) return refuse("person_name", explicit ? PERSON_MESSAGE_EXPLICIT : PERSON_MESSAGE);
    if (!explicit) {
      return refuse(
        "invalid",
        "Could not recognize this as a domain, IP, CIDR, ASN or organization. Organizations need a legal suffix (Inc, LLC, Ltd, GmbH...) or the org: prefix.",
      );
    }
  }
  return accept("organization", "organization", value);
}

/** Extracts the host from `scheme://authority/...` or `authority/path`; null if the input is not URL-shaped. */
function extractAuthorityHost(input: string): { host: string } | { error: SeedClassification } {
  let rest = input;
  const scheme = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/i.exec(input);
  if (scheme) {
    const name = (scheme[1] ?? "").toLowerCase();
    if (name !== "http" && name !== "https") {
      return { error: refuse("invalid", "Only http and https URLs are accepted; enter a bare domain instead.") };
    }
    rest = scheme[2] ?? "";
  }
  const authority = rest.split(/[/?#]/, 1)[0] ?? "";
  const bracketed = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(authority);
  if (bracketed) return { host: bracketed[1] ?? "" };
  if ((authority.match(/:/g) ?? []).length === 1) {
    const port = /^([^:]+):\d{1,5}$/.exec(authority);
    if (!port) return { error: refuse("invalid", "Invalid host or port.") };
    return { host: port[1] ?? "" };
  }
  return { host: authority };
}

export interface ClassifySeedOptions {
  /**
   * Accept documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and ASNs
   * 64496-64511 / 65536-65551) as seeds. Only for demo mode, which uses fixtures and never touches the network.
   * Live mode (default) refuses them because no public data exists for them. Private, loopback, CGNAT, ULA and
   * link-local space is refused either way, and `isBlockedIp` keeps blocking documentation space for egress.
   */
  allowDocumentation?: boolean;
}

/**
 * Server-authoritative seed classification. The person/organization guard is advisory (a heuristic on names), not an
 * identity check: corporate suffixes are taken at face value, and `org:` only waives the suffix for single words and
 * names with a business word (a 2-4 word personal-looking name stays refused).
 */
export function classifySeed(input: string, opts: ClassifySeedOptions = {}): SeedClassification {
  const mode: Mode = { docs: opts.allowDocumentation === true };
  if (typeof input !== "string") return refuse("invalid", "Seed must be text.");
  const text = input.normalize("NFKC").trim();
  if (text === "") return refuse("invalid", "Enter a domain, IP address, CIDR range, ASN or organization.");
  if (text.length > MAX_SEED_LENGTH) return refuse("invalid", `Seed must be at most ${MAX_SEED_LENGTH} characters.`);
  if (/[\u0000-\u001f\u007f-\u009f]/.test(text)) return refuse("invalid", "Seed must be a single line of plain text.");

  const orgPrefix = /^org(?:ani[sz]ation)?\s*:\s*(.*)$/i.exec(text);
  if (orgPrefix) return classifyOrganization(orgPrefix[1] ?? "", true);

  if (text.includes("@")) {
    const bare = text.replace(/^mailto:/i, "");
    return /^[^\s@/]+@[^\s@/]+$/.test(bare) ? refuse("personal_email", EMAIL_MESSAGE) : refuse("invalid", "The @ character is not allowed in a seed.");
  }

  const asn = /^(?:as\s?)?(\d{1,10})$/i.exec(text);
  if (asn) return classifyAsn(asn[1] ?? "", mode);

  const cidr = /^(\S+)\/(\d{1,3})$/.exec(text);
  if (cidr) {
    const left = cidr[1] ?? "";
    if (/^\d+(?:\.\d+)*$/.test(left) || (left.includes(":") && /^[0-9a-f:.]+$/i.test(left))) {
      return classifyCidr(left, cidr[2] ?? "", mode);
    }
  }

  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
  if (hasScheme || !/\s/.test(text)) {
    const extracted = extractAuthorityHost(text);
    if ("error" in extracted) return extracted.error;
    return classifyHostLike(extracted.host, mode);
  }
  return classifyOrganization(text, false);
}
