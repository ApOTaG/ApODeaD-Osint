// @part W01 Security core + HTTP resilience | author: writer-01
/**
 * SSRF primitives: strict IP literal parsing, the blocked-address policy and URL allowlist checks.
 *
 * Policy: anything that is not an unambiguous, canonical, publicly routable address is blocked.
 * Non-canonical IPv4 literals (decimal `2130706433`, octal `0177.0.0.1`, hex `0x7f.1`, short `127.1`,
 * leading zeros) are NOT interpreted - they are rejected outright, because different parsers disagree on
 * their meaning and that disagreement is the classic SSRF bypass.
 */
import { HttpError } from "./http";

const IPV4_CANONICAL = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

/** Parses a canonical dotted-quad IPv4 address to an unsigned 32-bit number, or null for anything else. */
export function parseIPv4(input: string): number | null {
  if (typeof input !== "string" || !IPV4_CANONICAL.test(input)) return null;
  let n = 0;
  for (const part of input.split(".")) {
    const v = Number(part);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function formatIPv4(n: number): string {
  return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join(".");
}

/**
 * Parses an RFC 4291 textual IPv6 address into eight 16-bit groups, or null. Zone ids (`%eth0`), brackets,
 * whitespace and non-canonical embedded IPv4 tails are rejected.
 */
export function parseIPv6(input: string): number[] | null {
  if (typeof input !== "string" || input.length < 2 || input.length > 45) return null;
  if (!/^[0-9a-fA-F:.]+$/.test(input)) return null;
  let text = input;
  const lastColon = text.lastIndexOf(":");
  if (lastColon === -1) return null;
  if (text.includes(".")) {
    const v4 = parseIPv4(text.slice(lastColon + 1));
    if (v4 === null) return null;
    text = `${text.slice(0, lastColon + 1)}${Math.floor(v4 / 65536).toString(16)}:${(v4 % 65536).toString(16)}`;
  }
  const dbl = text.indexOf("::");
  let parts: string[];
  if (dbl === -1) {
    parts = text.split(":");
    if (parts.length !== 8) return null;
  } else {
    if (dbl !== text.lastIndexOf("::")) return null;
    const left = text.slice(0, dbl);
    const right = text.slice(dbl + 2);
    const l = left === "" ? [] : left.split(":");
    const r = right === "" ? [] : right.split(":");
    if (l.length + r.length > 7) return null;
    parts = [...l, ...Array.from({ length: 8 - l.length - r.length }, () => "0"), ...r];
  }
  const groups: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
    groups.push(Number.parseInt(p, 16));
  }
  return groups;
}

/** RFC 5952 canonical text (lowercase, longest zero run compressed). */
export function formatIPv6(groups: readonly number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

function mustV4(ip: string): number {
  const n = parseIPv4(ip);
  if (n === null) throw new Error(`invalid built-in IPv4 constant: ${ip}`);
  return n;
}

/** IANA special-purpose / non-global IPv4 space (RFC 6890 and friends). */
const V4_BLOCKED_CIDRS: readonly (readonly [string, number])[] = [
  ["0.0.0.0", 8], // "this network"
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // CGNAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, incl. cloud metadata 169.254.169.254
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // TEST-NET-1
  ["192.88.99.0", 24], // 6to4 relay anycast (deprecated)
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24], // TEST-NET-3
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved + limited broadcast 255.255.255.255
];

const V4_BLOCKED_RANGES: readonly (readonly [number, number])[] = V4_BLOCKED_CIDRS.map(([base, prefix]) => {
  const start = mustV4(base);
  return [start, start + 2 ** (32 - prefix) - 1] as const;
});

export function isBlockedIPv4(n: number): boolean {
  return V4_BLOCKED_RANGES.some(([s, e]) => n >= s && n <= e);
}

/** True when the inclusive range [start, end] overlaps any blocked IPv4 space. */
export function ipv4RangeTouchesBlocked(start: number, end: number): boolean {
  return V4_BLOCKED_RANGES.some(([s, e]) => start <= e && end >= s);
}

/** RFC 5737 documentation networks: no public data exists for them, and they stay blocked for egress. */
const V4_DOCUMENTATION_RANGES: readonly (readonly [number, number])[] = (
  [
    ["192.0.2.0", 24],
    ["198.51.100.0", 24],
    ["203.0.113.0", 24],
  ] as const
).map(([base, prefix]) => {
  const start = mustV4(base);
  return [start, start + 2 ** (32 - prefix) - 1] as const;
});

/** True when the inclusive range [start, end] lies entirely inside one IPv4 documentation network. */
export function ipv4RangeInsideDocumentation(start: number, end: number): boolean {
  return V4_DOCUMENTATION_RANGES.some(([s, e]) => start >= s && end <= e);
}

/** True when the network `groups/prefix` lies entirely inside the IPv6 documentation prefix 2001:db8::/32. */
export function isDocumentationIPv6(groups: readonly number[], prefix: number): boolean {
  return prefix >= 32 && groups[0] === 0x2001 && groups[1] === 0x0db8;
}

const v4FromGroups = (hi: number, lo: number): number => hi * 65536 + lo;

/** Blocked prefixes inside 2000::/3 (everything outside 2000::/3 is blocked wholesale). */
const V6_BLOCKED_PREFIXES: readonly (readonly [readonly number[], number])[] = [
  [[0x2001, 0, 0, 0, 0, 0, 0, 0], 23], // IETF protocol assignments (Teredo, ORCHID, benchmarking, ...)
  [[0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32], // documentation
  [[0x3fff, 0, 0, 0, 0, 0, 0, 0], 20], // documentation
];

export function isBlockedIPv6Groups(g: readonly number[]): boolean {
  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = g;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0) {
    // ::ffff:a.b.c.d (IPv4-mapped): judged by the embedded IPv4 address.
    if (g5 === 0xffff) return isBlockedIPv4(v4FromGroups(g6, g7));
    // ::/96 - unspecified, loopback and deprecated IPv4-compatible addresses.
    if (g5 === 0) return true;
  }
  // 64:ff9b::/96 (NAT64): judged by the embedded IPv4; 64:ff9b:1::/48 (local-use NAT64) is blocked.
  if (g0 === 0x0064 && g1 === 0xff9b) {
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return isBlockedIPv4(v4FromGroups(g6, g7));
    return true;
  }
  // Only global unicast 2000::/3 can be public. Excludes ULA fc00::/7, link-local fe80::/10,
  // site-local fec0::/10, multicast ff00::/8, discard 100::/64, SRv6 5f00::/16, ...
  if ((g0 & 0xe000) !== 0x2000) return true;
  if (V6_BLOCKED_PREFIXES.some(([base, prefix]) => prefixesOverlap(g, prefix, base, prefix))) return true;
  // 6to4 (2002::/16) embeds an IPv4 address in bits 16..47.
  if (g0 === 0x2002) return isBlockedIPv4(v4FromGroups(g1, g2));
  return false;
}

function prefixesOverlap(a: readonly number[], pa: number, b: readonly number[], pb: number): boolean {
  const n = Math.min(pa, pb);
  const full = Math.floor(n / 16);
  for (let i = 0; i < full; i++) if (a[i] !== b[i]) return false;
  const rem = n % 16;
  if (rem === 0) return true;
  return ((a[full] ?? 0) >> (16 - rem)) === ((b[full] ?? 0) >> (16 - rem));
}

/** True when the IPv6 network `groups/prefix` contains or is contained by any blocked IPv6 space. */
export function ipv6PrefixTouchesBlocked(groups: readonly number[], prefix: number): boolean {
  if (prefix < 3) return true;
  const masked = maskIPv6(groups, prefix);
  if (isBlockedIPv6Groups(masked)) return true;
  return V6_BLOCKED_PREFIXES.some(([base, bp]) => prefixesOverlap(masked, prefix, base, bp));
}

export function maskIPv6(groups: readonly number[], prefix: number): number[] {
  return groups.map((g, i) => {
    const bitsInGroup = Math.max(0, Math.min(16, prefix - i * 16));
    if (bitsInGroup === 16) return g;
    if (bitsInGroup === 0) return 0;
    return g & ((0xffff << (16 - bitsInGroup)) & 0xffff);
  });
}

/**
 * True if connecting to `ip` must be refused. Fails closed: anything that is not a canonical IPv4/IPv6
 * literal (including hex/octal/decimal/short IPv4 forms, zone ids, brackets, whitespace) is blocked.
 */
export function isBlockedIp(ip: string): boolean {
  if (typeof ip !== "string") return true;
  const v4 = parseIPv4(ip);
  if (v4 !== null) return isBlockedIPv4(v4);
  const v6 = parseIPv6(ip);
  if (v6 !== null) return isBlockedIPv6Groups(v6);
  return true;
}

/** True for hostnames that are IP literals in any form the WHATWG URL parser would have normalized. */
function isIpLiteralHost(hostname: string): boolean {
  return hostname.startsWith("[") || parseIPv4(hostname) !== null;
}

const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** Programmer-error guard: allowlist entries must be exact, lowercase, fully qualified, non-IP hostnames. */
export function assertValidAllowlist(allowedHosts: readonly string[]): void {
  if (allowedHosts.length === 0) throw new TypeError("allowedHosts must not be empty");
  for (const host of allowedHosts) {
    if (typeof host !== "string" || !HOSTNAME_RE.test(host) || parseIPv4(host) !== null) {
      throw new TypeError(`Invalid allowlist entry (exact lowercase hostnames only): ${String(host)}`);
    }
  }
}

const blocked = (message: string): HttpError => new HttpError(message, "blocked");

/**
 * Validates `url` against the policy and returns the parsed URL (fragment removed).
 * https only, exact (case-insensitive) host allowlist, no userinfo, no non-443 port, no IP-literal hosts.
 */
export function assertAllowedUrl(url: string, allowedHosts: readonly string[]): URL {
  if (typeof url !== "string" || url.length === 0 || url.length > 2048) throw blocked("Invalid URL");
  // Whitespace, control characters and backslashes make URL parsers disagree with each other.
  if (/[\u0000- \u007f-\u009f\\]/.test(url)) throw blocked("Invalid URL");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw blocked("Invalid URL");
  }
  if (parsed.protocol !== "https:") throw blocked("Only https URLs are allowed");
  if (parsed.username !== "" || parsed.password !== "") throw blocked("Credentials in URLs are not allowed");
  if (parsed.port !== "") throw blocked("Non-default ports are not allowed");
  const host = parsed.hostname;
  if (isIpLiteralHost(host)) throw blocked("IP literal hosts are not allowed");
  if (!allowedHosts.some((h) => typeof h === "string" && h.toLowerCase() === host)) {
    throw blocked(`Host is not allowlisted: ${host}`);
  }
  parsed.hash = "";
  return parsed;
}
