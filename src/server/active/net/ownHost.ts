// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Own-host and forbidden-address denylist for everything the active layer might contact.
 *
 * The decision "is this a public unicast address" is NOT re-implemented here: it is `isBlockedIp` from core/ssrf (which
 * covers loopback, RFC 1918, link-local incl. 169.254.169.254, CGNAT, multicast, reserved, documentation, v4-mapped,
 * NAT64, 6to4 and every non-canonical literal). This module adds
 *  - well-known metadata endpoints that lie in otherwise public space (Azure wireserver 168.63.129.16),
 *  - the app's own addresses (interfaces, `ACTIVE_SCANNER_IP`, addresses learned from its own hostnames), and
 *  - the app's own hostnames (`APP_URL`, `ALLOWED_HOSTS`, `REDIS_URL` hosts) plus internal-only names,
 * and gives each refusal a coarse reason for the audit trail and the exclusion list in the UI.
 *
 * Env values are not read here: callers pass `OwnHostSources` (writer-A1 owns env/config parsing).
 */
import { networkInterfaces } from "node:os";
import { domainToASCII } from "node:url";
import { ipIdentityKey } from "../../core/pinnedHttp";
import { INTERNAL_TLDS } from "../../core/seed";
import { isBlockedIp, parseIPv4, parseIPv6 } from "../../core/ssrf";

export type ForbiddenReason = "invalid" | "loopback" | "private" | "link_local" | "metadata" | "cgnat" | "multicast" | "reserved" | "own_address";

export type AddressVerdict = { forbidden: false } | { forbidden: true; reason: ForbiddenReason };

export type HostnameReason = "invalid" | "ip_literal" | "internal_name" | "own_host";

export type HostnameVerdict = { forbidden: false; host: string } | { forbidden: true; reason: HostnameReason };

/** Metadata / management endpoints that are not (all) covered by the IANA special-purpose blocks. */
const METADATA_ADDRESSES: readonly string[] = [
  "168.63.129.16", // Azure wireserver / health probe (public range)
  "169.254.169.254", // AWS / GCP / Azure / OpenStack IMDS (also link-local)
  "169.254.170.2", // AWS ECS task metadata
  "100.100.100.200", // Alibaba Cloud metadata (CGNAT range)
  "fd00:ec2::254", // AWS IMDS over IPv6
];
const METADATA_KEYS: ReadonlySet<string> = new Set(METADATA_ADDRESSES.map((a) => ipIdentityKey(a)).filter((k): k is string => k !== null));

const inCidr4 = (n: number, base: string, prefix: number): boolean => {
  const b = parseIPv4(base);
  if (b === null) throw new Error(`invalid built-in constant ${base}`);
  return n >= b && n < b + 2 ** (32 - prefix);
};

function classifyV4(n: number): ForbiddenReason {
  if (inCidr4(n, "127.0.0.0", 8)) return "loopback";
  if (inCidr4(n, "10.0.0.0", 8) || inCidr4(n, "172.16.0.0", 12) || inCidr4(n, "192.168.0.0", 16)) return "private";
  if (inCidr4(n, "169.254.0.0", 16)) return "link_local";
  if (inCidr4(n, "100.64.0.0", 10)) return "cgnat";
  if (inCidr4(n, "224.0.0.0", 4)) return "multicast";
  return "reserved";
}

function classifyV6(g: readonly number[]): ForbiddenReason {
  const [g0 = 0, , , , , g5 = 0, g6 = 0, g7 = 0] = g;
  if (g.slice(0, 5).every((x) => x === 0) && g5 === 0xffff) return classifyV4(g6 * 65536 + g7);
  if (g.slice(0, 7).every((x) => x === 0) && g7 === 1) return "loopback";
  if ((g0 & 0xffc0) === 0xfe80) return "link_local";
  if ((g0 & 0xfe00) === 0xfc00) return "private";
  if ((g0 & 0xff00) === 0xff00) return "multicast";
  return "reserved";
}

/** Why `ip` is not a public unicast address, or null when it is one (per core/ssrf). Metadata endpoints win. */
export function describeForbiddenAddress(ip: string): ForbiddenReason | null {
  const key = typeof ip === "string" ? ipIdentityKey(ip) : null;
  if (key === null) return "invalid";
  if (METADATA_KEYS.has(key)) return "metadata";
  const canonical = ip.trim().replace(/%.*$/, "");
  // @fix RA-m14 | author: writer-A2  A zone id ("fe80::1%eth0") is never part of a public target: an address that the policy
  // would allow once the zone is stripped is still refused, so this predicate is a true superset of isBlockedIp.
  if (!isBlockedIp(canonical)) return ip.includes("%") ? "invalid" : null;
  const v4 = parseIPv4(canonical);
  if (v4 !== null) return classifyV4(v4);
  const v6 = parseIPv6(canonical);
  return v6 ? classifyV6(v6) : "invalid";
}

/** Lowercase ASCII (IDNA) form without brackets or a trailing dot, or null when it cannot be a host. */
function normalizeHost(raw: string): string | null {
  const t = raw.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (t.length === 0 || t.length > 253 || /[\s/\\@?#]/.test(t)) return null;
  if (ipIdentityKey(t) !== null) return t;
  const ascii = domainToASCII(t);
  return ascii === "" ? null : ascii;
}

/**
 * Host part of a URL, `host:port`, `[v6]:port` or bare host; credentials, paths and ports are dropped. Null when nothing
 * host-like can be extracted.
 */
export function hostFromUrlish(value: string): string | null {
  const text = value.trim();
  if (text === "") return null;
  if (text.includes("://")) {
    try {
      return normalizeHost(new URL(text).hostname);
    } catch {
      return null;
    }
  }
  const bracket = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(text);
  if (bracket?.[1]) return normalizeHost(bracket[1]);
  const colons = text.split(":").length - 1;
  if (colons === 1) return normalizeHost(text.split(":")[0] ?? "");
  return normalizeHost(text);
}

export interface OwnHostSources {
  /** APP_URL (a URL or host). */
  appUrl?: string;
  /** ALLOWED_HOSTS entries (hosts or host:port). */
  allowedHosts?: readonly string[];
  /** REDIS_URL. */
  redisUrl?: string;
  /** ACTIVE_SCANNER_IP. */
  scannerIp?: string;
  extraHostnames?: readonly string[];
  extraAddresses?: readonly string[];
}

export interface OwnHostGuardDeps {
  /** Addresses of the machine's network interfaces. Defaults to `os.networkInterfaces()`. */
  interfaces?: () => readonly string[];
}

export interface OwnHostGuard {
  /** Verdict with a coarse reason: not public unicast, a metadata endpoint, or one of the app's own addresses. */
  checkAddress(ip: string): AddressVerdict;
  /** True when connecting to `ip` must be refused (superset of `isBlockedIp`). */
  isForbiddenAddress(ip: string): boolean;
  /** True for the app's own addresses only (interfaces, scanner IP, learned). */
  isOwnAddress(ip: string): boolean;
  /** Host-level verdict: IP literals, internal-only names and the app's own hostnames are refused. */
  checkHostname(host: string): HostnameVerdict;
  isOwnHostname(host: string): boolean;
  /** Adds addresses (e.g. resolved from the app's own hostnames at boot). Invalid literals are ignored. */
  learnOwnAddresses(ips: readonly string[]): void;
  /** Hostnames the guard treats as the app itself (normalized, sorted). */
  ownHostnames(): readonly string[];
}

function defaultInterfaces(): readonly string[] {
  const out: string[] = [];
  for (const list of Object.values(networkInterfaces())) for (const i of list ?? []) out.push(i.address);
  return out;
}

export function createOwnHostGuard(sources: OwnHostSources = {}, deps: OwnHostGuardDeps = {}): OwnHostGuard {
  const interfaces = deps.interfaces ?? defaultInterfaces;
  const hostnames = new Set<string>();
  const learned = new Set<string>();
  const learn = (raw: string | undefined): void => {
    const key = raw ? ipIdentityKey(raw) : null;
    if (key !== null) learned.add(key);
  };
  // A configured app host is either a name (own hostname) or an IP literal (own address).
  const addHost = (raw: string | undefined): void => {
    const h = raw ? hostFromUrlish(raw) : null;
    if (!h) return;
    if (ipIdentityKey(h) !== null) learn(h);
    else hostnames.add(h);
  };

  addHost(sources.appUrl);
  addHost(sources.redisUrl);
  for (const h of sources.allowedHosts ?? []) addHost(h);
  for (const h of sources.extraHostnames ?? []) addHost(h);
  learn(sources.scannerIp);
  for (const a of sources.extraAddresses ?? []) learn(a);

  const isOwnAddress = (ip: string): boolean => {
    const key = typeof ip === "string" ? ipIdentityKey(ip) : null;
    if (key === null) return false;
    if (learned.has(key)) return true;
    return interfaces().some((a) => ipIdentityKey(a) === key);
  };

  const checkAddress = (ip: string): AddressVerdict => {
    const reason = describeForbiddenAddress(ip);
    if (reason) return { forbidden: true, reason };
    return isOwnAddress(ip) ? { forbidden: true, reason: "own_address" } : { forbidden: false };
  };

  const isOwnHostname = (host: string): boolean => {
    const h = typeof host === "string" ? normalizeHost(host) : null;
    if (h === null) return false;
    return hostnames.has(h);
  };

  return {
    checkAddress,
    isForbiddenAddress: (ip) => checkAddress(ip).forbidden,
    isOwnAddress,
    checkHostname(host) {
      const h = typeof host === "string" ? normalizeHost(host) : null;
      if (h === null) return { forbidden: true, reason: "invalid" };
      const labels = h.split(".");
      const tld = labels[labels.length - 1] as string;
      // Any all-numeric/hex last label is how non-canonical IPv4 spellings hide ("0x7f.1", "2130706433").
      if (ipIdentityKey(h) !== null || /^(?:\d+|0x[0-9a-f]*)$/.test(tld)) return { forbidden: true, reason: "ip_literal" };
      if (labels.length === 1 || INTERNAL_TLDS.has(tld)) return { forbidden: true, reason: "internal_name" };
      return isOwnHostname(h) ? { forbidden: true, reason: "own_host" } : { forbidden: false, host: h };
    },
    isOwnHostname,
    learnOwnAddresses(ips) {
      for (const ip of ips) learn(ip);
    },
    ownHostnames: () => [...hostnames].sort(),
  };
}
