// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import type { GraphNode } from "../core/types";

export type SharedInfraKind = "cdn" | "cloud" | "dns-provider" | "parking";
export type SharedInfraVerdict = { shared: boolean; kind?: SharedInfraKind; provider?: string; reason?: string };

interface Entry {
  provider: string;
  kind: SharedInfraKind;
}

/**
 * ASN of the fictional "Demo CDN" used by the bundled demo dataset. It lies in the private-use range 64496-64511
 * (RFC 5398) so it cannot clash with a real network. Listed explicitly so the demo shows shared-infrastructure
 * handling without attributing fictional prefixes to a real company.
 */
export const DEMO_CDN_ASN = 64502;

/** Curated ASNs of CDNs and large multi-tenant hosting/cloud networks. */
const ASN_TABLE: ReadonlyMap<number, Entry> = new Map<number, Entry>([
  [13335, { provider: "Cloudflare", kind: "cdn" }],
  [DEMO_CDN_ASN, { provider: "Demo CDN (fictional stand-in)", kind: "cdn" }],
  [20940, { provider: "Akamai", kind: "cdn" }],
  [16625, { provider: "Akamai", kind: "cdn" }],
  [54113, { provider: "Fastly", kind: "cdn" }],
  [19551, { provider: "Incapsula (Imperva)", kind: "cdn" }],
  [30148, { provider: "Sucuri", kind: "cdn" }],
  [15133, { provider: "Edgio (Edgecast)", kind: "cdn" }],
  [60068, { provider: "CDN77", kind: "cdn" }],
  [16509, { provider: "Amazon Web Services", kind: "cloud" }],
  [14618, { provider: "Amazon Web Services", kind: "cloud" }],
  [15169, { provider: "Google", kind: "cloud" }],
  [396982, { provider: "Google Cloud", kind: "cloud" }],
  [8075, { provider: "Microsoft Azure", kind: "cloud" }],
  [14061, { provider: "DigitalOcean", kind: "cloud" }],
  [16276, { provider: "OVH", kind: "cloud" }],
  [24940, { provider: "Hetzner", kind: "cloud" }],
  [63949, { provider: "Linode (Akamai Connected Cloud)", kind: "cloud" }],
  [20473, { provider: "Vultr", kind: "cloud" }],
  [31898, { provider: "Oracle Cloud", kind: "cloud" }],
  [45102, { provider: "Alibaba Cloud", kind: "cloud" }],
]);

/**
 * Holder-name hints for ASN and netblock nodes whose ASN is not in the table. Patterns are word-anchored on the
 * company's registered name so unrelated organizations ("Google Fiber", "Amazon Logistics Ltd") do not match.
 */
const HOLDER_PATTERNS: readonly { re: RegExp; entry: Entry }[] = [
  { re: /\bcloudflare\b/i, entry: { provider: "Cloudflare", kind: "cdn" } },
  { re: /\bakamai\b/i, entry: { provider: "Akamai", kind: "cdn" } },
  { re: /\bfastly\b/i, entry: { provider: "Fastly", kind: "cdn" } },
  { re: /\bincapsula\b|\bimperva\b/i, entry: { provider: "Incapsula (Imperva)", kind: "cdn" } },
  { re: /\bamazon (?:web services|technologies|data services)\b|\bamazon\.com\b|\baws\b/i, entry: { provider: "Amazon Web Services", kind: "cloud" } },
  { re: /\bgoogle (?:llc|cloud|inc)\b|\bgoogle\b(?! fiber)(?=.*\b(?:llc|cloud)\b)/i, entry: { provider: "Google", kind: "cloud" } },
  { re: /\bmicrosoft (?:corp|corporation|azure)\b|\bmicrosoft-corp\b|\bazure\b/i, entry: { provider: "Microsoft Azure", kind: "cloud" } },
  { re: /\bdigitalocean\b/i, entry: { provider: "DigitalOcean", kind: "cloud" } },
  { re: /\bovh(?:cloud)?\b/i, entry: { provider: "OVH", kind: "cloud" } },
  { re: /\bhetzner\b/i, entry: { provider: "Hetzner", kind: "cloud" } },
];

interface SuffixRule extends Entry {
  suffixes: readonly string[];
  /** When set, the rule applies only to these node types. */
  only?: readonly GraphNode["type"][];
}

const HOST_RULES: readonly SuffixRule[] = [
  { provider: "Amazon CloudFront", kind: "cdn", suffixes: ["cloudfront.net"] },
  { provider: "Akamai", kind: "cdn", suffixes: ["akamaiedge.net", "akamai.net", "akamaihd.net", "edgekey.net", "edgesuite.net"] },
  { provider: "Fastly", kind: "cdn", suffixes: ["fastly.net", "fastlylb.net"] },
  { provider: "Cloudflare", kind: "cdn", suffixes: ["cdn.cloudflare.net", "cloudflare.net", "pages.dev", "workers.dev"] },
  { provider: "Azure Front Door / CDN", kind: "cdn", suffixes: ["azureedge.net", "azurefd.net"] },
  { provider: "Incapsula (Imperva)", kind: "cdn", suffixes: ["incapdns.net"] },
  { provider: "Edgio (Edgecast)", kind: "cdn", suffixes: ["edgecastcdn.net", "edgio.net"] },
  { provider: "Sucuri", kind: "cdn", suffixes: ["sucuri.net"] },
  { provider: "StackPath", kind: "cdn", suffixes: ["stackpathcdn.com", "stackpathdns.com"] },
  { provider: "bunny.net", kind: "cdn", suffixes: ["b-cdn.net"] },
  { provider: "CDN77", kind: "cdn", suffixes: ["cdn77.org"] },
  { provider: "Amazon Web Services", kind: "cloud", suffixes: ["amazonaws.com", "elasticbeanstalk.com", "awsglobalaccelerator.com"] },
  { provider: "Google Cloud", kind: "cloud", suffixes: ["googleusercontent.com", "appspot.com", "run.app", "web.app", "firebaseapp.com"] },
  { provider: "Microsoft Azure", kind: "cloud", suffixes: ["azurewebsites.net", "cloudapp.azure.com", "cloudapp.net", "trafficmanager.net", "blob.core.windows.net"] },
  { provider: "Heroku", kind: "cloud", suffixes: ["herokuapp.com", "herokudns.com"] },
  { provider: "GitHub Pages", kind: "cloud", suffixes: ["github.io"] },
  { provider: "Netlify", kind: "cloud", suffixes: ["netlify.app"] },
  { provider: "Vercel", kind: "cloud", suffixes: ["vercel.app"] },
  { provider: "Cloudflare DNS", kind: "dns-provider", suffixes: ["ns.cloudflare.com"], only: ["nameserver"] },
  { provider: "NS1", kind: "dns-provider", suffixes: ["nsone.net"], only: ["nameserver"] },
  { provider: "Oracle Dyn", kind: "dns-provider", suffixes: ["dynect.net"], only: ["nameserver"] },
  { provider: "UltraDNS", kind: "dns-provider", suffixes: ["ultradns.net", "ultradns.com", "ultradns.org", "ultradns.biz"], only: ["nameserver"] },
  { provider: "Azure DNS", kind: "dns-provider", suffixes: ["azure-dns.com", "azure-dns.net", "azure-dns.org", "azure-dns.info"], only: ["nameserver"] },
  { provider: "Google Cloud DNS", kind: "dns-provider", suffixes: ["googledomains.com"], only: ["nameserver"] },
  { provider: "GoDaddy DNS", kind: "dns-provider", suffixes: ["domaincontrol.com"], only: ["nameserver"] },
  { provider: "Namecheap DNS", kind: "dns-provider", suffixes: ["registrar-servers.com"], only: ["nameserver"] },
  { provider: "ClouDNS", kind: "dns-provider", suffixes: ["cloudns.net"], only: ["nameserver"] },
  { provider: "Hurricane Electric DNS", kind: "dns-provider", suffixes: ["he.net"], only: ["nameserver"] },
  { provider: "Google Workspace mail", kind: "cloud", suffixes: ["aspmx.l.google.com", "googlemail.com"], only: ["mailserver"] },
  { provider: "Microsoft 365 mail", kind: "cloud", suffixes: ["mail.protection.outlook.com"], only: ["mailserver"] },
  { provider: "Proofpoint", kind: "cloud", suffixes: ["pphosted.com"], only: ["mailserver"] },
  { provider: "Mimecast", kind: "cloud", suffixes: ["mimecast.com"], only: ["mailserver"] },
  { provider: "Sedo parking", kind: "parking", suffixes: ["sedoparking.com"] },
  { provider: "ParkingCrew", kind: "parking", suffixes: ["parkingcrew.net"] },
  { provider: "Bodis parking", kind: "parking", suffixes: ["bodis.com"] },
  { provider: "ParkLogic", kind: "parking", suffixes: ["parklogic.com"] },
  { provider: "Afternic / GoDaddy parking", kind: "parking", suffixes: ["afternic.com"] },
  { provider: "HugeDomains", kind: "parking", suffixes: ["hugedomains.com"] },
];

/** Amazon Route 53 name servers are sharded: ns-123.awsdns-45.com / .net / .org / .co.uk. */
const AWSDNS_RE = /(^|\.)awsdns-\d+\.(com|net|org|co\.uk)$/;

/**
 * Tags a provider can attach to an IP that say "many tenants share this address". InternetDB reports `cdn` and `cloud`
 * in `attrs.tags`; node tags set by an earlier sweep use the same words.
 */
const IP_TAG_KINDS: ReadonlyMap<string, SharedInfraKind> = new Map<string, SharedInfraKind>([
  ["cdn", "cdn"],
  ["cloud", "cloud"],
]);

function tagStrings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string").map((v) => v.trim().toLowerCase()) : [];
}

/**
 * @fix Q1-1 | author: fixer-01
 * Provider-reported tags (InternetDB `attrs.tags`) or tags already on the node (`cdn`, `cloud`) mark an IP as shared
 * infrastructure on their own, without needing a second ASN provider to agree.
 */
function classifyIpByTags(node: GraphNode): SharedInfraVerdict | undefined {
  for (const tag of [...tagStrings(node.attrs["tags"]), ...node.tags.map((t) => t.toLowerCase())]) {
    const kind = IP_TAG_KINDS.get(tag);
    if (kind) return verdict({ provider: kind === "cdn" ? "CDN (provider tag)" : "Cloud hosting (provider tag)", kind }, `tag "${tag}" reported for ${node.value}`);
  }
  return undefined;
}

const HOSTLIKE: ReadonlySet<GraphNode["type"]> = new Set(["domain", "subdomain", "nameserver", "mailserver"]);

function parseAsn(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isInteger(v) && v > 0) return v;
  if (typeof v === "string") {
    const m = /^(?:as)?(\d{1,10})$/i.exec(v.trim());
    if (m) return Number(m[1]);
  }
  return undefined;
}

function hostMatches(host: string, suffix: string): boolean {
  return host === suffix || host.endsWith(`.${suffix}`);
}

function verdict(entry: Entry, reason: string): SharedInfraVerdict {
  return { shared: true, kind: entry.kind, provider: entry.provider, reason };
}

/** Classifies an AS number ("AS13335", "13335" or 13335) against the curated list of shared networks. */
export function classifySharedAsn(value: unknown): SharedInfraVerdict {
  const asn = parseAsn(value);
  const hit = asn === undefined ? undefined : ASN_TABLE.get(asn);
  return hit ? verdict(hit, `AS${asn} is ${hit.provider} (${hit.kind})`) : { shared: false };
}

/**
 * Classifies a node as belonging to shared (multi-tenant) infrastructure: CDN, big cloud, managed DNS or a
 * parking service. Many unrelated organizations share these, so the node says little about the investigated org
 * and the engine should not expand it further. Looks at the ASN (node value or `attrs.asn`), holder-name attrs and
 * hostname suffixes. Pure; never mutates the node.
 */
export function classifySharedInfra(node: GraphNode): SharedInfraVerdict {
  const byAsn = classifySharedAsn(node.type === "asn" ? node.value : node.attrs["asn"]);
  if (byAsn.shared) return byAsn;
  if (node.type === "ip" || node.type === "netblock" || node.type === "asn") {
    if (node.type === "ip") {
      const byTag = classifyIpByTags(node); // @fix Q1-1 | author: fixer-01
      if (byTag) return byTag;
    }
    // Only the registered holder of an ASN or netblock is trusted; free-form org/isp strings on IPs are not.
    if (node.type !== "ip") {
      for (const key of ["holder", "asnName"]) {
        const v = node.attrs[key];
        if (typeof v !== "string") continue;
        const hit = HOLDER_PATTERNS.find((p) => p.re.test(v));
        if (hit) return verdict(hit.entry, `holder "${v}" matches ${hit.entry.provider} (${hit.entry.kind})`);
      }
    }
    return { shared: false };
  }
  if (HOSTLIKE.has(node.type)) {
    const host = node.value.toLowerCase();
    if (node.type === "nameserver" && AWSDNS_RE.test(host)) {
      return verdict({ provider: "Amazon Route 53", kind: "dns-provider" }, `${host} is an Amazon Route 53 name server`);
    }
    for (const rule of HOST_RULES) {
      if (rule.only && !rule.only.includes(node.type)) continue;
      const suffix = rule.suffixes.find((s) => hostMatches(host, s));
      if (suffix) return verdict(rule, `${host} is under ${suffix} (${rule.provider}, ${rule.kind})`);
    }
  }
  return { shared: false };
}

const WILDCARD_MIN_GENERATED = 4;
const WILDCARD_MIN_SHARE = 0.5;

/** Words that make a label a human choice ("web01prod", "app1node2"), never a random probe name. */
const NAME_WORDS: readonly string[] = [
  "web", "www", "prod", "production", "stage", "staging", "dev", "test", "qa", "uat", "demo", "api", "app", "mail", "smtp",
  "imap", "pop", "vpn", "git", "ci", "db", "sql", "node", "host", "srv", "server", "cdn", "img", "static", "assets", "cache",
  "auth", "sso", "login", "admin", "portal", "shop", "store", "blog", "docs", "wiki", "help", "support", "status", "ns", "mx",
  "backup", "bak", "old", "new", "beta", "alpha", "edge", "lb", "proxy", "gw", "gateway", "intranet", "office", "cloud",
];

/**
 * Machine-generated looking label: 8+ lowercase alphanumerics that alternate between digits and letters at least 4
 * times (r4n7q1k8, 9f3a1c77) and contain no recognisable word segment (web01prod, app1node2 are human names).
 */
function looksGenerated(label: string): boolean {
  if (!/^[a-z0-9]{8,}$/.test(label)) return false;
  let transitions = 0;
  for (let i = 1; i < label.length; i++) {
    if (/\d/.test(label[i] as string) !== /\d/.test(label[i - 1] as string)) transitions++;
  }
  if (transitions < 4) return false;
  const segments = label.split(/\d+/).filter((seg) => seg.length >= 2);
  return !segments.some((seg) => NAME_WORDS.some((w) => seg.includes(w)));
}

/**
 * Passive wildcard heuristic over the subdomains of ONE parent. A wildcard DNS record makes any name resolve to one
 * address, so the evidence is machine-generated, non-dictionary labels (random probe or preview names) that all
 * resolve solely to the same IP: at least 4 such names, making up at least half of the whole set. Many ordinary
 * hostnames sharing one server is NOT evidence (a single-server organization looks like that), so it never fires
 * without generated-looking names; explicit markers (`attrs.wildcard`, wildcard certificates) are handled by callers.
 * Ties between IPs resolve to the lexicographically smallest.
 */
export function detectWildcard(subdomains: readonly { name: string; ips: readonly string[] }[]): { wildcard: boolean; ip?: string } {
  const total = subdomains.length;
  if (total < WILDCARD_MIN_GENERATED) return { wildcard: false };
  const generatedBySoleIp = new Map<string, number>();
  for (const s of subdomains) {
    const distinct = [...new Set(s.ips)];
    if (distinct.length !== 1 || !looksGenerated(s.name.toLowerCase().split(".")[0] ?? "")) continue;
    const ip = distinct[0] as string;
    generatedBySoleIp.set(ip, (generatedBySoleIp.get(ip) ?? 0) + 1);
  }
  let bestIp: string | undefined;
  let best = 0;
  for (const [ip, count] of generatedBySoleIp) {
    if (count > best || (count === best && bestIp !== undefined && ip < bestIp)) {
      bestIp = ip;
      best = count;
    }
  }
  if (bestIp === undefined || best < WILDCARD_MIN_GENERATED || best / total < WILDCARD_MIN_SHARE) return { wildcard: false };
  return { wildcard: true, ip: bestIp };
}
