// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
/**
 * Deterministic generator for the ApODeaD Osint demo dataset and the 5k-node performance snapshot.
 *
 *   node --experimental-strip-types scripts/gen-demo-fixtures.ts
 *
 * Writes `fixtures/demo/<providerId>/<type>__<sanitized value>.json` (each file is a `ProviderOutput[]`),
 * `fixtures/demo/manifest.json` and `fixtures/perf/graph-5k.json`. Running it twice yields byte-identical files.
 *
 * Fictional organization "Acme Demo Corp" on acme-demo.example. Only reserved or private-use values appear:
 * 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, ASNs 64496-64511 (64502 is the fictional "Demo CDN"),
 * and `.example` hostnames.
 *
 * DATES. Nothing here reads the system clock. Every timestamp is `DEMO_REFERENCE_DATE` plus a fixed number of days
 * (see `daysFromRef`). The reference date is written into `fixtures/demo/manifest.json`. Relative to it, the
 * certificate for vpn.acme-demo.example expires in 18 days (observation `expiring_cert`, medium) and the legacy
 * certificate expired 12 days earlier (high). Callers that want those findings to look "expiring" instead of
 * "expired" must pass the reference date as `now` to `buildObservations`.
 *
 * Constraints (so Node's type stripping can run this file): no enums, namespaces or parameter properties, and only
 * `import type` for project types. Key and id derivation below mirrors `src/server/core/types.ts` and
 * `src/server/graph/ids.ts`; the test suite asserts they agree.
 */
import { createHash } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { EdgeType, GraphEdge, GraphNode, GraphSnapshot, NodeType, ProviderOutput } from "../src/server/core/types";

export const DEMO_REFERENCE_DATE = "2026-06-01T12:00:00.000Z";
export const DEMO_SEED_DOMAIN = "acme-demo.example";
export const DEMO_ORG = "Acme Demo Corp";

/** Entity types each demo provider can be queried with (mirrors the real providers' `supports`). */
export const DEMO_PROVIDER_SUPPORT: Readonly<Record<string, readonly NodeType[]>> = {
  doh: ["domain", "subdomain", "nameserver", "mailserver"],
  crtsh: ["domain"],
  rdap: ["domain", "ip", "asn"],
  ripestat: ["ip", "netblock", "asn"],
  bgpview: ["ip", "asn"],
  internetdb: ["ip"],
  urlscan: ["domain"],
  otx: ["domain", "subdomain", "ip"],
  wayback: ["domain", "subdomain"],
  github: ["organization", "domain"],
};

const REF_MS = Date.parse(DEMO_REFERENCE_DATE);
const DAY_MS = 86_400_000;
const daysFromRef = (days: number): string => new Date(REF_MS + days * DAY_MS).toISOString();
const ROOT = DEMO_SEED_DOMAIN;

// ---------------------------------------------------------------------------------------------------------------
// canonical keys / ids (mirror of the frozen contract helpers)
// ---------------------------------------------------------------------------------------------------------------
type Attrs = Record<string, unknown>;
interface Ref {
  type: NodeType;
  value: string;
}

function canon(type: NodeType, value: string): string {
  let v = value.trim();
  switch (type) {
    case "domain":
    case "subdomain":
    case "nameserver":
    case "mailserver":
      v = v.toLowerCase().replace(/\.$/, "").replace(/^\*\./, "");
      break;
    case "ip":
    case "netblock":
      v = v.toLowerCase();
      break;
    case "asn": {
      const m = /^(?:as)?(\d{1,10})$/i.exec(v);
      v = m ? `AS${m[1]}` : v.toUpperCase();
      break;
    }
    case "certificate":
      v = v.toLowerCase().replace(/[^a-f0-9]/g, "") || v.toLowerCase();
      break;
    case "url":
      v = v.replace(/#.*$/, "");
      break;
    default:
      break;
  }
  return v;
}
const keyOf = (r: Ref): string => `${r.type}:${canon(r.type, r.value)}`;
const edgeKeyOf = (type: EdgeType, a: Ref, b: Ref): string => `${type}|${keyOf(a)}|${keyOf(b)}`;
const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");
const idOf = (key: string): string => sha256(key).slice(0, 16);
const evidenceIdOf = (about: string[], source: string, snippet: string): string =>
  idOf(`${[...new Set(about)].sort().join("\u0001")}\u0000${source}\u0000${snippet}`);
const sanitize = (value: string): string => value.toLowerCase().replace(/[^a-z0-9.-]/g, "_");
const ref = (type: NodeType, value: string): Ref => ({ type, value });

// ---------------------------------------------------------------------------------------------------------------
// world: networks
// ---------------------------------------------------------------------------------------------------------------
interface AsnDef {
  asn: number;
  name: string;
  org: string;
}
const ASNS: AsnDef[] = [
  { asn: 64496, name: "ACME-DEMO-AS", org: DEMO_ORG },
  { asn: 64497, name: "EXAMPLE-COLO", org: "Example Colocation GmbH" },
  { asn: 64498, name: "SAMPLE-CLOUD", org: "Sample Cloud Compute Ltd" },
  { asn: 64499, name: "DEMO-TRANSIT", org: "Demo Transit and Hosting SA" },
  { asn: 64502, name: "DEMO-CDN", org: "Demo CDN Network Inc." },
  { asn: 64500, name: "EXAMPLE-MAIL", org: "Example Mail Services LLC" },
  { asn: 64501, name: "EXAMPLE-V6", org: "Example Transit Networks AG" },
];
interface BlockDef {
  cidr: string;
  asn: number;
  aggregate?: boolean;
}
const BLOCKS: BlockDef[] = [
  { cidr: "203.0.113.0/24", asn: 64496, aggregate: true },
  { cidr: "203.0.113.0/26", asn: 64496 },
  { cidr: "203.0.113.64/26", asn: 64497 },
  { cidr: "203.0.113.128/25", asn: 64498 },
  { cidr: "198.51.100.0/24", asn: 64499 },
  { cidr: "192.0.2.0/25", asn: 64502 },
  { cidr: "192.0.2.128/25", asn: 64500 },
  { cidr: "2001:db8:100::/48", asn: 64501 },
];
const asnDef = (asn: number): AsnDef => ASNS.find((a) => a.asn === asn) as AsnDef;

function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, part) => acc * 256 + Number(part), 0);
}
function blockFor(ip: string): BlockDef {
  if (ip.includes(":")) return BLOCKS.find((b) => b.cidr.includes(":")) as BlockDef;
  const n = ipv4ToInt(ip);
  let best: BlockDef | undefined;
  let bestBits = -1;
  for (const b of BLOCKS) {
    if (b.cidr.includes(":") || b.aggregate) continue;
    const [base, bitsText] = b.cidr.split("/") as [string, string];
    const bits = Number(bitsText);
    const size = 2 ** (32 - bits);
    const start = ipv4ToInt(base);
    if (n >= start && n < start + size && bits > bestBits) {
      best = b;
      bestBits = bits;
    }
  }
  if (!best) throw new Error(`no demo netblock for ${ip}`);
  return best;
}

// ---------------------------------------------------------------------------------------------------------------
// world: hosts
// ---------------------------------------------------------------------------------------------------------------
interface Host {
  name: string;
  type: "subdomain" | "nameserver" | "mailserver";
  ips: string[];
  cname?: string;
  dangling?: boolean;
  wildcard?: boolean;
  /** Which discovery providers know the host: o = otx, u = urlscan, w = wayback. crt.sh knowledge comes from certificates. */
  sees: string;
  /** Technologies urlscan reports for the host. */
  techs?: string[];
}
const sub = (label: string, ips: string[], sees: string, techs: string[] = [], extra: Partial<Host> = {}): Host => ({
  name: `${label}.${ROOT}`,
  type: "subdomain",
  ips,
  sees,
  techs,
  ...extra,
});

const PREVIEW_LABELS = ["r4n7q1k8", "b8x2k9m3", "c3m5z7p6", "d9p1w4t2", "e2t6y8v5", "f7h3j5w9"];
const PREVIEW_IP = "198.51.100.77";

const HOSTS: Host[] = [
  // behind the fictional Demo CDN (AS64502)
  sub("www", ["192.0.2.10", "192.0.2.11", "2001:db8:100::10"], "ouw", ["nginx", "react"]),
  sub("cdn", ["192.0.2.10", "192.0.2.12"], "o", ["nginx"]),
  sub("assets", ["192.0.2.11", "192.0.2.12"], "ow", ["nginx"]),
  sub("static", ["192.0.2.12", "192.0.2.13"], "", ["nginx"]),
  sub("shop", ["192.0.2.10", "192.0.2.13"], "ou", ["nginx", "php"]),
  sub("status", [], "o", [], { cname: "acme-demo.status-sample.example" }),
  // own network (AS64496)
  sub("origin", ["203.0.113.10"], "o", ["nginx", "openssh"]),
  sub("app", ["203.0.113.11"], "u", ["nginx", "react"]),
  sub("api", ["203.0.113.12", "2001:db8:100::12"], "u", ["nginx"]),
  sub("admin", ["203.0.113.18"], "w", ["nginx", "php"]),
  sub("vpn", ["203.0.113.19"], "u", ["openvpn"]),
  sub("git", ["203.0.113.15"], "ou", ["gitlab", "openssh"]),
  sub("ci", ["203.0.113.16"], "u", ["jenkins"]),
  sub("grafana", ["203.0.113.17"], "ou", ["grafana"]),
  sub("portal", ["203.0.113.11"], "u", ["nginx"]),
  sub("sso", ["203.0.113.13"], "", ["nginx"]),
  // cloud tenant (AS64498)
  sub("staging", ["203.0.113.130"], "o", ["nginx", "react"]),
  sub("dev", ["203.0.113.131"], "", ["nginx"]),
  sub("test", ["203.0.113.132"], "w", ["apache-httpd"]),
  sub("docs", ["203.0.113.133"], "ou", ["nginx"]),
  sub("support", ["203.0.113.134"], "o", ["nginx"]),
  sub("jobs", ["203.0.113.135"], "w", ["apache-httpd", "php"]),
  // mail front end
  sub("mail", ["203.0.113.72"], "u", ["apache-httpd", "php"]),
  // legacy hosting (AS64499)
  sub("legacy", ["198.51.100.44"], "w", ["apache-httpd"]),
  sub("old-blog", ["198.51.100.50"], "ouw", ["wordpress", "php"]),
  sub("partner", ["198.51.100.60"], "u", ["apache-httpd"]),
  sub("ftp", ["198.51.100.21"], "w"),
  sub("old-shop", [], "ow", [], { cname: "acme-demo-shop.hosting-sample.example" }),
  sub("help", [], "ou", [], { cname: "acme-demo.helpdesk-sample.example" }),
  // wildcard-looking host: a wildcard certificate name plus machine-named children on one address
  sub("preview", [PREVIEW_IP], "", [], { wildcard: true }),
  ...PREVIEW_LABELS.map((l) => sub(`${l}.preview`, [PREVIEW_IP], "o")),
  // CNAME targets operated by third parties
  { name: "acme-demo-shop.hosting-sample.example", type: "subdomain", ips: [], dangling: true, sees: "" },
  { name: "acme-demo.helpdesk-sample.example", type: "subdomain", ips: ["198.51.100.61"], sees: "" },
  { name: "acme-demo.status-sample.example", type: "subdomain", ips: ["192.0.2.13"], sees: "" },
  // name servers and mail servers
  { name: `ns1.${ROOT}`, type: "nameserver", ips: ["203.0.113.70"], sees: "" },
  { name: `ns2.${ROOT}`, type: "nameserver", ips: ["203.0.113.71"], sees: "" },
  { name: "ns-a.dns-sample.example", type: "nameserver", ips: ["192.0.2.140"], sees: "" },
  { name: "ns-b.dns-sample.example", type: "nameserver", ips: ["192.0.2.141"], sees: "" },
  { name: `mx1.${ROOT}`, type: "mailserver", ips: ["203.0.113.73"], sees: "" },
  { name: `mx2.${ROOT}`, type: "mailserver", ips: ["203.0.113.74"], sees: "" },
  { name: "mailfilter1.mailsec-sample.example", type: "mailserver", ips: ["192.0.2.130"], sees: "" },
];
const HOST_BY_NAME = new Map(HOSTS.map((h) => [h.name, h]));
const APEX_IPS = ["192.0.2.10", "192.0.2.11"];
const NAMESERVERS = [`ns1.${ROOT}`, `ns2.${ROOT}`, "ns-a.dns-sample.example", "ns-b.dns-sample.example"];
const MAILSERVERS: [string, number][] = [[`mx1.${ROOT}`, 10], [`mx2.${ROOT}`, 20], ["mailfilter1.mailsec-sample.example", 5]];
const DOMAINS = [ROOT, "acme-demo-shop.example", "hosting-sample.example", "helpdesk-sample.example", "status-sample.example"];

function hostRef(name: string): Ref {
  if (DOMAINS.includes(name)) return ref("domain", name);
  const h = HOST_BY_NAME.get(name);
  if (!h) throw new Error(`unknown demo host ${name}`);
  return ref(h.type, name);
}
function parentName(name: string): string {
  const rest = name.slice(name.indexOf(".") + 1);
  return rest;
}
const hostIps = (h: Host): string[] => {
  if (!h.cname) return h.ips;
  const target = HOST_BY_NAME.get(h.cname);
  return target ? target.ips : [];
};

// ---------------------------------------------------------------------------------------------------------------
// world: IP services, technologies, certificates, URLs, repositories
// ---------------------------------------------------------------------------------------------------------------
const IP_PORTS: Record<string, number[]> = {
  "203.0.113.10": [22, 80, 443],
  "203.0.113.15": [22, 80, 443],
  "203.0.113.16": [22, 8080],
  "203.0.113.19": [1194],
  "203.0.113.70": [53],
  "203.0.113.71": [53],
  "203.0.113.73": [25, 465, 587, 993],
  "203.0.113.74": [25, 465, 587, 993],
  "198.51.100.21": [21],
  "198.51.100.44": [21, 22, 80, 445, 3389, 6379, 9200],
  "192.0.2.130": [25, 587],
  "192.0.2.140": [53],
  "192.0.2.141": [53],
};
const IP_VULNS: Record<string, string[]> = {
  "198.51.100.44": ["CVE-2019-0708", "CVE-2017-0144", "CVE-2015-1427"],
};
const IP_CPES: Record<string, [string, string][]> = {
  "203.0.113.10": [["nginx", "1.24.0"], ["openssh", "9.6"]],
  "203.0.113.15": [["nginx", "1.24.0"], ["openssh", "9.6"]],
  "203.0.113.11": [["nginx", "1.24.0"]],
  "203.0.113.12": [["nginx", "1.24.0"]],
  "203.0.113.130": [["nginx", "1.22.1"]],
  "203.0.113.131": [["nginx", "1.22.1"]],
  "203.0.113.132": [["apache-httpd", "2.4.57"]],
  "203.0.113.135": [["apache-httpd", "2.4.57"], ["php", "8.1"]],
  "198.51.100.44": [["apache-httpd", "2.2.34"], ["mysql", "5.5.62"], ["redis", "3.2.12"], ["elasticsearch", "1.7.6"], ["openssh", "5.3"]],
  "198.51.100.50": [["apache-httpd", "2.4.41"], ["php", "7.4"]],
  "203.0.113.73": [["postfix", "3.7.3"]],
  "203.0.113.74": [["postfix", "3.7.3"]],
  "192.0.2.130": [["exim", "4.96"]],
};
const portsOf = (ip: string): number[] => IP_PORTS[ip] ?? [80, 443];

const TECH_CATEGORY: Record<string, string> = {
  nginx: "web server",
  "apache-httpd": "web server",
  openssh: "remote access",
  openvpn: "remote access",
  php: "language",
  react: "javascript framework",
  wordpress: "cms",
  gitlab: "devops",
  jenkins: "devops",
  grafana: "monitoring",
  mysql: "database",
  redis: "database",
  elasticsearch: "database",
  postfix: "mail server",
  exim: "mail server",
};

interface CertDef {
  n: number;
  issuer: string;
  sans: string[];
  notBeforeDays: number;
  notAfterDays: number;
}
const CERTS: CertDef[] = [
  { n: 1, issuer: "Example Trust CA R3", sans: [ROOT, `www.${ROOT}`, `cdn.${ROOT}`, `assets.${ROOT}`, `static.${ROOT}`, `shop.${ROOT}`, `status.${ROOT}`], notBeforeDays: -150, notAfterDays: 40 },
  { n: 2, issuer: "Example Trust CA R3", sans: ["api", "app", "portal", "sso", "admin", "origin"].map((l) => `${l}.${ROOT}`), notBeforeDays: -60, notAfterDays: 45 },
  { n: 3, issuer: "Demo Authority G2", sans: [`vpn.${ROOT}`], notBeforeDays: -347, notAfterDays: 18 },
  { n: 4, issuer: "Example Trust CA R3", sans: ["git", "ci", "grafana"].map((l) => `${l}.${ROOT}`), notBeforeDays: -120, notAfterDays: 60 },
  { n: 5, issuer: "Demo Authority G2", sans: ["staging", "dev", "test", "docs", "support", "jobs"].map((l) => `${l}.${ROOT}`), notBeforeDays: -80, notAfterDays: 85 },
  { n: 6, issuer: "Demo Authority G2", sans: ["legacy", "old-blog", "partner", "ftp"].map((l) => `${l}.${ROOT}`), notBeforeDays: -480, notAfterDays: -12 },
  { n: 7, issuer: "Example Trust CA R3", sans: [`preview.${ROOT}`], notBeforeDays: -40, notAfterDays: 50 },
  { n: 8, issuer: "Example Trust CA R3", sans: ["acme-demo-shop.example", `shop.${ROOT}`], notBeforeDays: -200, notAfterDays: 100 },
  { n: 9, issuer: "Demo Authority G2", sans: [`mail.${ROOT}`, `mx1.${ROOT}`, `mx2.${ROOT}`], notBeforeDays: -30, notAfterDays: 60 },
];
const certValue = (n: number): string => sha256(`acme-demo-cert-${n}`);

interface UrlDef {
  url: string;
  host: string;
  by: ("urlscan" | "wayback" | "otx")[];
  /** Wayback: days relative to the reference date of the last capture. */
  last?: number;
  first?: number;
}
const U = (host: string, path: string): string => `https://${host}${path}`;
const URLS: UrlDef[] = [
  { url: U(`www.${ROOT}`, "/"), host: `www.${ROOT}`, by: ["urlscan", "wayback"], last: -2, first: -2400 },
  { url: U(`www.${ROOT}`, "/about"), host: `www.${ROOT}`, by: ["urlscan"] },
  { url: U(`www.${ROOT}`, "/old-promo"), host: `www.${ROOT}`, by: ["wayback"], last: -420, first: -1900 },
  { url: U(`shop.${ROOT}`, "/checkout"), host: `shop.${ROOT}`, by: ["urlscan", "otx"] },
  { url: U(`shop.${ROOT}`, "/products"), host: `shop.${ROOT}`, by: ["urlscan"] },
  { url: U(`app.${ROOT}`, "/login"), host: `app.${ROOT}`, by: ["urlscan"] },
  { url: U(`api.${ROOT}`, "/v1/health"), host: `api.${ROOT}`, by: ["urlscan"] },
  { url: U(`api.${ROOT}`, "/v1/docs"), host: `api.${ROOT}`, by: ["urlscan"] },
  { url: U(`portal.${ROOT}`, "/"), host: `portal.${ROOT}`, by: ["urlscan"] },
  { url: U(`ci.${ROOT}`, "/login"), host: `ci.${ROOT}`, by: ["urlscan"] },
  { url: U(`docs.${ROOT}`, "/"), host: `docs.${ROOT}`, by: ["urlscan", "otx"] },
  { url: U(`mail.${ROOT}`, "/webmail/"), host: `mail.${ROOT}`, by: ["urlscan"] },
  { url: U(`admin.${ROOT}`, "/login"), host: `admin.${ROOT}`, by: ["wayback"], last: -210, first: -1500 },
  { url: U(`jobs.${ROOT}`, "/careers"), host: `jobs.${ROOT}`, by: ["wayback"], last: -130, first: -900 },
  { url: `http://legacy.${ROOT}/admin/login.php`, host: `legacy.${ROOT}`, by: ["wayback"], last: -400, first: -2200 },
  { url: `http://legacy.${ROOT}/phpmyadmin/`, host: `legacy.${ROOT}`, by: ["wayback"], last: -380, first: -2100 },
  { url: U(`old-blog.${ROOT}`, "/wp-login.php"), host: `old-blog.${ROOT}`, by: ["urlscan", "wayback"], last: -330, first: -1800 },
  { url: U(`old-shop.${ROOT}`, "/cart"), host: `old-shop.${ROOT}`, by: ["wayback", "otx"], last: -300, first: -1700 },
  { url: `ftp://ftp.${ROOT}/pub/`, host: `ftp.${ROOT}`, by: ["wayback"], last: -500, first: -2600 },
  { url: U(`partner.${ROOT}`, "/"), host: `partner.${ROOT}`, by: ["urlscan"] },
  { url: U(`old-blog.${ROOT}`, "/2019/05/launch-day/"), host: `old-blog.${ROOT}`, by: ["wayback"], last: -600, first: -2300 },
  { url: U(`help.${ROOT}`, "/hc/en"), host: `help.${ROOT}`, by: ["urlscan", "otx"] },
];

interface RepoDef {
  slug: string;
  language: string;
  stars: number;
  pushedDays: number;
  mentionsDomain: boolean;
  homepage?: string;
}
const REPOS: RepoDef[] = [
  { slug: "acme-demo-corp/website", language: "TypeScript", stars: 14, pushedDays: -9, mentionsDomain: true, homepage: U(`www.${ROOT}`, "/") },
  { slug: "acme-demo-corp/infra-terraform", language: "HCL", stars: 3, pushedDays: -21, mentionsDomain: true },
  { slug: "acme-demo-corp/internal-tools", language: "Python", stars: 1, pushedDays: -75, mentionsDomain: true },
  { slug: "acme-demo-corp/legacy-shop", language: "PHP", stars: 6, pushedDays: -640, mentionsDomain: false },
  { slug: "acme-demo-corp/docs", language: "Markdown", stars: 9, pushedDays: -30, mentionsDomain: false, homepage: U(`docs.${ROOT}`, "/") },
  { slug: "acme-demo-corp/mobile-app", language: "Kotlin", stars: 22, pushedDays: -4, mentionsDomain: false },
];

// ---------------------------------------------------------------------------------------------------------------
// world registry: labels and static attributes of shared entities
// ---------------------------------------------------------------------------------------------------------------
const WORLD_LABELS = new Map<string, string>();
const WORLD_ATTRS = new Map<string, Attrs>();
function describe(r: Ref, label: string | undefined, attrs: Attrs): void {
  const key = keyOf(r);
  if (label) WORLD_LABELS.set(key, label);
  WORLD_ATTRS.set(key, attrs);
}
for (const a of ASNS) {
  describe(ref("asn", `AS${a.asn}`), `AS${a.asn}`, { name: a.name, holder: a.org, country: "ZZ" });
  describe(ref("organization", a.org), a.org, {});
}
for (const b of BLOCKS) {
  describe(ref("netblock", b.cidr), undefined, { asn: `AS${b.asn}`, name: asnDef(b.asn).name });
}
for (const [tech, category] of Object.entries(TECH_CATEGORY)) describe(ref("technology", tech), tech, { category });
for (const c of CERTS) {
  describe(ref("certificate", certValue(c.n)), `CN=${c.sans[0]} (${certValue(c.n).slice(0, 12)})`, {
    issuer: c.issuer,
    notBefore: daysFromRef(c.notBeforeDays),
    notAfter: daysFromRef(c.notAfterDays),
    sanCount: c.sans.length,
    serial: sha256(`serial-${c.n}`).slice(0, 20),
  });
}
for (const r of REPOS) describe(ref("repository", r.slug), r.slug, { host: "github", language: r.language, stars: r.stars, pushedAt: daysFromRef(r.pushedDays), visibility: "public" });
describe(ref("domain", ROOT), undefined, {});

// ---------------------------------------------------------------------------------------------------------------
// output builder
// ---------------------------------------------------------------------------------------------------------------
interface Section {
  entities: NonNullable<ProviderOutput["entities"]>;
  edges: NonNullable<ProviderOutput["edges"]>;
  evidence: NonNullable<ProviderOutput["evidence"]>;
}
interface EntOpts {
  conf?: number;
  attrs?: Attrs;
  snippet?: string;
}
interface Builder {
  ent(r: Ref, o?: EntOpts): void;
  link(type: EdgeType, from: Ref, to: Ref, o?: EntOpts): void;
  chunk(): void;
  done(): ProviderOutput[];
}

const PROVIDER_CONF: Record<string, number> = {
  doh: 0.95, crtsh: 0.85, rdap: 0.9, ripestat: 0.9, bgpview: 0.88, internetdb: 0.8, urlscan: 0.7, otx: 0.6, wayback: 0.55, github: 0.65,
};
const PROVIDER_ORDER = Object.keys(PROVIDER_CONF);

function builder(provider: string, apiUrl: string): Builder {
  const conf = PROVIDER_CONF[provider] as number;
  const observedAt = new Date(REF_MS - (PROVIDER_ORDER.indexOf(provider) + 1) * 60_000).toISOString();
  const sections: Section[] = [];
  let cur: Section = { entities: [], edges: [], evidence: [] };
  const seen = new Set<string>();
  const evidence = (about: string, snippet: string): void => {
    cur.evidence.push({ about: [about], source: provider, observedAt, snippet: snippet.slice(0, 4000), apiUrl });
  };
  const b: Builder = {
    ent(r, o = {}) {
      const key = keyOf(r);
      if (seen.has(key)) return;
      seen.add(key);
      const attrs = { ...(WORLD_ATTRS.get(key) ?? {}), ...(o.attrs ?? {}) };
      const e: Section["entities"][number] = { type: r.type, value: r.value, attrs, confidence: o.conf ?? conf };
      const label = WORLD_LABELS.get(key);
      if (label) e.label = label;
      cur.entities.push(e);
      evidence(key, o.snippet ?? `${provider}: ${r.type} ${r.value}`);
    },
    link(type, from, to, o = {}) {
      b.ent(from, { snippet: `${provider}: ${from.type} ${from.value} referenced by ${type} record` });
      b.ent(to, { snippet: `${provider}: ${to.type} ${to.value} referenced by ${type} record` });
      const key = edgeKeyOf(type, from, to);
      if (seen.has(key)) return;
      seen.add(key);
      cur.edges.push({ type, from, to, attrs: o.attrs ?? {}, confidence: o.conf ?? conf });
      evidence(key, o.snippet ?? `${provider}: ${type} ${from.value} -> ${to.value}`);
    },
    chunk() {
      if (cur.entities.length + cur.edges.length + cur.evidence.length > 0) sections.push(cur);
      cur = { entities: [], edges: [], evidence: [] };
    },
    done() {
      b.chunk();
      return sections;
    },
  };
  return b;
}

const addrRecord = (ip: string): string => (ip.includes(":") ? "AAAA" : "A");
const q = encodeURIComponent;

// ---------------------------------------------------------------------------------------------------------------
// providers
// ---------------------------------------------------------------------------------------------------------------
function dohHost(host: Host): ProviderOutput[] {
  const b = builder("doh", `https://cloudflare-dns.com/dns-query?name=${q(host.name)}&type=A`);
  const me = hostRef(host.name);
  if (host.dangling) {
    b.ent(me, { attrs: { dangling: true, nxdomain: true }, snippet: `${host.name}. IN A: status NXDOMAIN (no answer, no CNAME chain)` });
  } else {
    b.ent(me, { snippet: `${host.name}. 300 IN ${host.cname ? "CNAME" : "A"} (answer section present)` });
  }
  if (host.type === "subdomain") {
    b.link("subdomain_of", me, hostRef(parentName(host.name)), { snippet: `${host.name} sits under ${parentName(host.name)} in the DNS tree` });
  }
  if (host.cname) {
    const target = HOST_BY_NAME.get(host.cname) as Host;
    if (target.dangling) b.ent(hostRef(target.name), { attrs: { dangling: true, nxdomain: true }, snippet: `${target.name}. IN A: status NXDOMAIN` });
    b.link("cname_to", me, hostRef(host.cname), { snippet: `${host.name}. 300 IN CNAME ${host.cname}.` });
  }
  b.chunk();
  for (const ip of host.ips) b.link("resolves_to", me, ref("ip", ip), { snippet: `${host.name}. 300 IN ${addrRecord(ip)} ${ip}` });
  return b.done();
}

function dohApex(): ProviderOutput[] {
  const b = builder("doh", `https://cloudflare-dns.com/dns-query?name=${q(ROOT)}&type=ANY`);
  const me = ref("domain", ROOT);
  b.ent(me, { snippet: `${ROOT}. 300 IN SOA ns1.${ROOT}. hostmaster.${ROOT}.` });
  for (const ip of APEX_IPS) b.link("resolves_to", me, ref("ip", ip), { snippet: `${ROOT}. 300 IN A ${ip}` });
  b.chunk();
  for (const ns of NAMESERVERS) b.link("uses_nameserver", me, ref("nameserver", ns), { snippet: `${ROOT}. 3600 IN NS ${ns}.` });
  b.chunk();
  for (const [mx, pref] of MAILSERVERS) b.link("mail_for", ref("mailserver", mx), me, { attrs: { priority: pref }, snippet: `${ROOT}. 3600 IN MX ${pref} ${mx}.` });
  return b.done();
}

const crtshCertId = (n: number): number => 7_100_000_000 + n * 1337;

function crtshRoot(): ProviderOutput[] {
  const b = builder("crtsh", `https://crt.sh/?q=${q(`%.${ROOT}`)}&output=json`);
  for (const c of CERTS) {
    const certRef = ref("certificate", certValue(c.n));
    b.ent(certRef, { attrs: { crtshId: crtshCertId(c.n) }, snippet: `crt.sh id ${crtshCertId(c.n)} issuer "${c.issuer}" not_after ${daysFromRef(c.notAfterDays).slice(0, 10)} sans ${c.sans.length}` });
    for (const san of c.sans) {
      const host = hostRef(san);
      const wildcard = HOST_BY_NAME.get(san)?.wildcard === true;
      b.ent(host, { attrs: wildcard ? { wildcard: true } : {}, snippet: `${wildcard ? "*." : ""}${san} listed in crt.sh certificate ${crtshCertId(c.n)}` });
      if (host.type === "subdomain" && san.endsWith(`.${ROOT}`)) {
        b.link("subdomain_of", host, hostRef(parentName(san)), { snippet: `${san} is a name under ${parentName(san)} in certificate ${crtshCertId(c.n)}` });
      }
      b.link("issued_for", certRef, host, { attrs: wildcard ? { wildcard: true } : {}, snippet: `certificate ${crtshCertId(c.n)} name_value includes ${wildcard ? "*." : ""}${san}` });
    }
    b.chunk();
  }
  return b.done();
}

function rdapDomain(domain: string): ProviderOutput[] {
  const b = builder("rdap", `https://rdap.org/domain/${q(domain)}`);
  const me = ref("domain", domain);
  b.ent(me, {
    attrs: { registrar: "Example Registrar, Inc.", registeredAt: daysFromRef(-2900), expiresAt: daysFromRef(300), status: ["client transfer prohibited"] },
    snippet: `{"ldhName":"${domain}","status":["client transfer prohibited"],"events":[{"eventAction":"registration"}]}`,
  });
  b.link("registered_by", me, ref("organization", DEMO_ORG), { attrs: { role: "registrant" }, snippet: `entity roles ["registrant"] fn "${DEMO_ORG}"` });
  if (domain === ROOT) {
    for (const ns of NAMESERVERS) b.link("uses_nameserver", me, ref("nameserver", ns), { snippet: `nameservers[].ldhName = ${ns}` });
  }
  return b.done();
}

function rdapIp(ip: string): ProviderOutput[] {
  const b = builder("rdap", `https://rdap.org/ip/${q(ip)}`);
  const block = blockFor(ip);
  const holder = asnDef(block.asn).org;
  b.ent(ref("ip", ip), { snippet: `{"objectClassName":"ip network","handle":"${block.cidr}"}` });
  b.link("within_netblock", ref("ip", ip), ref("netblock", block.cidr), { snippet: `{"startAddress":"${block.cidr.split("/")[0]}","cidr0_cidrs":["${block.cidr}"]}` });
  b.link("registered_by", ref("netblock", block.cidr), ref("organization", holder), { attrs: { role: "registrant" }, snippet: `entity roles ["registrant"] fn "${holder}"` });
  return b.done();
}

function rdapAsn(asn: number): ProviderOutput[] {
  const def = asnDef(asn);
  const b = builder("rdap", `https://rdap.org/autnum/${asn}`);
  b.ent(ref("asn", `AS${asn}`), { snippet: `{"objectClassName":"autnum","handle":"AS${asn}","name":"${def.name}"}` });
  b.link("registered_by", ref("asn", `AS${asn}`), ref("organization", def.org), { attrs: { role: "registrant" }, snippet: `entity roles ["registrant"] fn "${def.org}"` });
  return b.done();
}

function ripestatIp(ip: string): ProviderOutput[] {
  const block = blockFor(ip);
  const def = asnDef(block.asn);
  const b = builder("ripestat", `https://stat.ripe.net/data/prefix-overview/data.json?resource=${q(ip)}`);
  b.ent(ref("ip", ip), { attrs: { asn: `AS${block.asn}` }, snippet: `prefix-overview resource ${ip}` });
  b.link("within_netblock", ref("ip", ip), ref("netblock", block.cidr), { snippet: `{"resource":"${block.cidr}","announced":true}` });
  b.link("announced_by", ref("netblock", block.cidr), ref("asn", `AS${block.asn}`), { snippet: `{"asns":[{"asn":${block.asn},"holder":"${def.name} - ${def.org}"}]}` });
  b.link("registered_by", ref("asn", `AS${block.asn}`), ref("organization", def.org), { conf: 0.8, snippet: `{"asn":${block.asn},"holder":"${def.name} - ${def.org}"}` });
  return b.done();
}

function ripestatAsn(asn: number): ProviderOutput[] {
  const def = asnDef(asn);
  const b = builder("ripestat", `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${asn}`);
  b.ent(ref("asn", `AS${asn}`), { snippet: `{"resource":"${asn}","holder":"${def.name} - ${def.org}"}` });
  b.link("registered_by", ref("asn", `AS${asn}`), ref("organization", def.org), { conf: 0.8, snippet: `as-overview holder "${def.org}"` });
  for (const blk of BLOCKS.filter((x) => x.asn === asn)) {
    b.link("announced_by", ref("netblock", blk.cidr), ref("asn", `AS${asn}`), { snippet: `announced-prefixes: {"prefix":"${blk.cidr}"}` });
  }
  return b.done();
}

function ripestatBlock(blk: BlockDef): ProviderOutput[] {
  const b = builder("ripestat", `https://stat.ripe.net/data/prefix-overview/data.json?resource=${q(blk.cidr)}`);
  b.link("announced_by", ref("netblock", blk.cidr), ref("asn", `AS${blk.asn}`), { snippet: `{"resource":"${blk.cidr}","announced":true,"asns":[{"asn":${blk.asn}}]}` });
  return b.done();
}

function bgpviewIp(ip: string): ProviderOutput[] {
  const block = blockFor(ip);
  const def = asnDef(block.asn);
  const b = builder("bgpview", `https://api.bgpview.io/ip/${q(ip)}`);
  b.ent(ref("ip", ip), { attrs: { asn: `AS${block.asn}` }, snippet: `{"ip":"${ip}","rir_allocation":{"prefix":"${block.cidr}"}}` });
  b.link("within_netblock", ref("ip", ip), ref("netblock", block.cidr), { snippet: `{"prefixes":[{"prefix":"${block.cidr}","name":"${def.name}"}]}` });
  b.link("announced_by", ref("netblock", block.cidr), ref("asn", `AS${block.asn}`), { snippet: `{"prefix":"${block.cidr}","asn":{"asn":${block.asn},"name":"${def.name}","description":"${def.org}"}}` });
  b.link("registered_by", ref("asn", `AS${block.asn}`), ref("organization", def.org), { conf: 0.85, snippet: `{"asn":${block.asn},"description":"${def.org}"}` });
  return b.done();
}

function bgpviewAsn(asn: number): ProviderOutput[] {
  const def = asnDef(asn);
  const b = builder("bgpview", `https://api.bgpview.io/asn/${asn}/prefixes`);
  b.ent(ref("asn", `AS${asn}`), { snippet: `{"asn":${asn},"name":"${def.name}","description_short":"${def.org}"}` });
  b.link("registered_by", ref("asn", `AS${asn}`), ref("organization", def.org), { conf: 0.85, snippet: `{"asn":${asn},"description_short":"${def.org}"}` });
  for (const blk of BLOCKS.filter((x) => x.asn === asn)) {
    b.link("announced_by", ref("netblock", blk.cidr), ref("asn", `AS${asn}`), { snippet: `ipv${blk.cidr.includes(":") ? 6 : 4}_prefixes: {"prefix":"${blk.cidr}"}` });
  }
  return b.done();
}

function internetdbIp(ip: string, allIpHosts: Map<string, Host[]>): ProviderOutput[] {
  const b = builder("internetdb", `https://internetdb.shodan.io/${q(ip)}`);
  const ports = portsOf(ip);
  const vulns = IP_VULNS[ip];
  const attrs: Attrs = { ports };
  if (vulns) attrs.vulns = vulns;
  b.ent(ref("ip", ip), { attrs, snippet: `{"ip":"${ip}","ports":[${ports.join(",")}]${vulns ? `,"vulns":[${vulns.map((v) => `"${v}"`).join(",")}]` : ""}}` });
  b.chunk();
  for (const h of allIpHosts.get(ip) ?? []) {
    b.link("resolves_to", hostRef(h.name), ref("ip", ip), { conf: 0.7, snippet: `{"hostnames":["${h.name}"]}` });
  }
  b.chunk();
  for (const [tech, version] of IP_CPES[ip] ?? []) {
    b.link("runs_technology", ref("ip", ip), ref("technology", tech), { conf: 0.75, attrs: { version }, snippet: `{"cpes":["cpe:/a:${tech}:${tech}:${version}"]}` });
  }
  return b.done();
}

const urlHost = (u: UrlDef): Ref => hostRef(u.host);

function urlscanRoot(): ProviderOutput[] {
  const b = builder("urlscan", `https://urlscan.io/api/v1/search/?q=${q(`domain:${ROOT}`)}`);
  for (const h of HOSTS) {
    if (!h.sees.includes("u")) continue;
    const me = hostRef(h.name);
    b.ent(me, { snippet: `{"page":{"domain":"${h.name}"},"task":{"visibility":"public"}}` });
    b.link("subdomain_of", me, hostRef(parentName(h.name)), { snippet: `scan page.domain ${h.name} under ${parentName(h.name)}` });
    for (const ip of h.ips) b.link("resolves_to", me, ref("ip", ip), { snippet: `{"page":{"domain":"${h.name}","ip":"${ip}"}}` });
    for (const tech of h.techs ?? []) b.link("runs_technology", me, ref("technology", tech), { snippet: `{"meta":{"processors":{"wappa":{"data":[{"app":"${tech}"}]}}}}` });
    for (const u of URLS.filter((x) => x.host === h.name && x.by.includes("urlscan"))) {
      b.link("references", me, ref("url", u.url), { attrs: { status: 200 }, snippet: `{"page":{"url":"${u.url}","status":"200"}}` });
    }
    b.chunk();
  }
  return b.done();
}

function otxRoot(): ProviderOutput[] {
  const b = builder("otx", `https://otx.alienvault.com/api/v1/indicators/domain/${q(ROOT)}/passive_dns`);
  const me = ref("domain", ROOT);
  b.ent(me, { snippet: `{"indicator":"${ROOT}","type":"domain","pulse_info":{"count":0}}` });
  for (const ip of APEX_IPS) b.link("resolves_to", me, ref("ip", ip), { snippet: `passive_dns: {"hostname":"${ROOT}","address":"${ip}","record_type":"A"}` });
  b.chunk();
  for (const h of HOSTS) {
    if (!h.sees.includes("o")) continue;
    const host = hostRef(h.name);
    b.ent(host, { snippet: `passive_dns: {"hostname":"${h.name}"}` });
    b.link("subdomain_of", host, hostRef(parentName(h.name)), { snippet: `passive_dns hostname ${h.name} under ${parentName(h.name)}` });
    for (const ip of hostIps(h)) b.link("resolves_to", host, ref("ip", ip), { snippet: `passive_dns: {"hostname":"${h.name}","address":"${ip}","record_type":"${addrRecord(ip)}"}` });
    b.chunk();
  }
  for (const u of URLS.filter((x) => x.by.includes("otx"))) {
    b.link("references", urlHost(u), ref("url", u.url), { conf: 0.5, snippet: `url_list: {"url":"${u.url}"}` });
  }
  return b.done();
}

function otxSubdomain(h: Host): ProviderOutput[] {
  const b = builder("otx", `https://otx.alienvault.com/api/v1/indicators/hostname/${q(h.name)}/passive_dns`);
  const me = hostRef(h.name);
  b.ent(me, { snippet: `passive_dns: {"hostname":"${h.name}"}` });
  for (const ip of hostIps(h)) b.link("resolves_to", me, ref("ip", ip), { snippet: `passive_dns: {"hostname":"${h.name}","address":"${ip}"}` });
  return b.done();
}

function otxIp(ip: string, allIpHosts: Map<string, Host[]>): ProviderOutput[] {
  const b = builder("otx", `https://otx.alienvault.com/api/v1/indicators/IPv4/${q(ip)}/passive_dns`);
  b.ent(ref("ip", ip), { snippet: `{"indicator":"${ip}","type":"IPv4","pulse_info":{"count":0}}` });
  for (const h of (allIpHosts.get(ip) ?? []).filter((x) => x.sees.includes("o") || x.type === "subdomain")) {
    b.link("resolves_to", hostRef(h.name), ref("ip", ip), { snippet: `passive_dns: {"hostname":"${h.name}","address":"${ip}"}` });
  }
  return b.done();
}

function waybackRoot(): ProviderOutput[] {
  const b = builder("wayback", `https://web.archive.org/cdx/search/cdx?url=${q(`*.${ROOT}`)}&output=json&collapse=urlkey`);
  const me = ref("domain", ROOT);
  b.ent(me, { snippet: `cdx: ${ROOT} captured since ${daysFromRef(-3000).slice(0, 10)}` });
  b.chunk();
  for (const h of HOSTS) {
    if (!h.sees.includes("w")) continue;
    const host = hostRef(h.name);
    b.ent(host, { snippet: `cdx: captures for ${h.name}` });
    b.link("subdomain_of", host, hostRef(parentName(h.name)), { snippet: `cdx urlkey host ${h.name} under ${parentName(h.name)}` });
    waybackUrls(b, h.name);
    b.chunk();
  }
  return b.done();
}

function waybackUrls(b: Builder, host: string): void {
  for (const u of URLS.filter((x) => x.host === host && x.by.includes("wayback"))) {
    const attrs = { firstArchived: daysFromRef(u.first ?? -1000), lastObserved: daysFromRef(u.last ?? -100) };
    const snippet = `cdx: ["${u.url}","${daysFromRef(u.last ?? -100).slice(0, 10).replace(/-/g, "")}","200"]`;
    b.ent(ref("url", u.url), { attrs, snippet });
    b.link("references", hostRef(host), ref("url", u.url), { attrs, snippet });
  }
}

function waybackSubdomain(h: Host): ProviderOutput[] {
  const b = builder("wayback", `https://web.archive.org/cdx/search/cdx?url=${q(`${h.name}/*`)}&output=json&collapse=urlkey`);
  b.ent(hostRef(h.name), { snippet: `cdx: captures for ${h.name}` });
  waybackUrls(b, h.name);
  return b.done();
}

function githubOrg(): ProviderOutput[] {
  const b = builder("github", "https://api.github.com/orgs/acme-demo-corp/repos?per_page=100");
  const org = ref("organization", DEMO_ORG);
  b.ent(org, { snippet: `{"login":"acme-demo-corp","type":"Organization","public_repos":${REPOS.length}}` });
  for (const r of REPOS) {
    b.link("references", org, ref("repository", r.slug), { attrs: { relation: "owner" }, snippet: `{"full_name":"${r.slug}","language":"${r.language}","pushed_at":"${daysFromRef(r.pushedDays)}"}` });
    if (r.homepage) b.link("references", ref("repository", r.slug), ref("url", r.homepage), { attrs: { relation: "homepage" }, snippet: `{"full_name":"${r.slug}","homepage":"${r.homepage}"}` });
  }
  return b.done();
}

function githubDomain(): ProviderOutput[] {
  const b = builder("github", `https://api.github.com/search/code?q=${q(`"${ROOT}" org:acme-demo-corp`)}`);
  const me = ref("domain", ROOT);
  b.ent(me, { snippet: `{"total_count":${REPOS.filter((r) => r.mentionsDomain).length}}` });
  for (const r of REPOS.filter((x) => x.mentionsDomain)) {
    b.link("references", me, ref("repository", r.slug), { attrs: { relation: "code-mention" }, snippet: `code search hit for "${ROOT}" in ${r.slug}` });
  }
  return b.done();
}

// ---------------------------------------------------------------------------------------------------------------
// demo fixture assembly
// ---------------------------------------------------------------------------------------------------------------
export interface DemoFile {
  /** Path relative to fixtures/demo, forward slashes. */
  path: string;
  outputs: ProviderOutput[];
}

export function buildDemoFixtures(): DemoFile[] {
  const files: DemoFile[] = [];
  const add = (provider: string, r: Ref, outputs: ProviderOutput[]): void => {
    files.push({ path: `${provider}/${r.type}__${sanitize(canon(r.type, r.value))}.json`, outputs });
  };
  const allIps = [...new Set([...APEX_IPS, ...HOSTS.flatMap((h) => hostIps(h))])].sort((a, b) => (a < b ? -1 : 1));
  const ipHosts = new Map<string, Host[]>();
  for (const h of HOSTS) for (const ip of hostIps(h)) ipHosts.set(ip, [...(ipHosts.get(ip) ?? []), h]);

  add("doh", ref("domain", ROOT), dohApex());
  for (const h of HOSTS) add("doh", hostRef(h.name), dohHost(h));
  add("crtsh", ref("domain", ROOT), crtshRoot());
  for (const d of [ROOT, "acme-demo-shop.example"]) add("rdap", ref("domain", d), rdapDomain(d));
  for (const ip of allIps) add("rdap", ref("ip", ip), rdapIp(ip));
  for (const a of ASNS) add("rdap", ref("asn", `AS${a.asn}`), rdapAsn(a.asn));
  for (const ip of allIps) add("ripestat", ref("ip", ip), ripestatIp(ip));
  for (const a of ASNS) add("ripestat", ref("asn", `AS${a.asn}`), ripestatAsn(a.asn));
  for (const blk of BLOCKS) add("ripestat", ref("netblock", blk.cidr), ripestatBlock(blk));
  for (const ip of allIps) add("bgpview", ref("ip", ip), bgpviewIp(ip));
  for (const a of ASNS) add("bgpview", ref("asn", `AS${a.asn}`), bgpviewAsn(a.asn));
  for (const ip of allIps) add("internetdb", ref("ip", ip), internetdbIp(ip, ipHosts));
  add("urlscan", ref("domain", ROOT), urlscanRoot());
  add("otx", ref("domain", ROOT), otxRoot());
  for (const h of HOSTS.filter((x) => x.sees.includes("o"))) add("otx", hostRef(h.name), otxSubdomain(h));
  for (const ip of allIps.filter((x) => (ipHosts.get(x) ?? []).some((h) => h.sees.includes("o")))) add("otx", ref("ip", ip), otxIp(ip, ipHosts));
  add("wayback", ref("domain", ROOT), waybackRoot());
  for (const h of HOSTS.filter((x) => x.sees.includes("w"))) add("wayback", hostRef(h.name), waybackSubdomain(h));
  add("github", ref("organization", DEMO_ORG), githubOrg());
  add("github", ref("domain", ROOT), githubDomain());

  const paths = new Set<string>();
  for (const f of files) {
    if (paths.has(f.path)) throw new Error(`duplicate fixture path ${f.path}`);
    paths.add(f.path);
  }
  return files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

export function buildManifest(fileCount: number): Record<string, unknown> {
  return {
    name: "ApODeaD Osint demo dataset",
    organization: DEMO_ORG,
    seed: DEMO_SEED_DOMAIN,
    referenceDate: DEMO_REFERENCE_DATE,
    note: "All timestamps are the reference date plus fixed offsets; pass referenceDate as `now` to buildObservations to see the certificate as expiring rather than expired.",
    generator: "scripts/gen-demo-fixtures.ts",
    providers: DEMO_PROVIDER_SUPPORT,
    fixtureFiles: fileCount,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// 5k-node performance snapshot
// ---------------------------------------------------------------------------------------------------------------
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Picks an index with probability proportional to 1 / (rank + 1)^s. */
function zipfPicker(count: number, s: number, rnd: () => number): () => number {
  const cumulative: number[] = [];
  let total = 0;
  for (let i = 0; i < count; i++) {
    total += 1 / Math.pow(i + 1, s);
    cumulative.push(total);
  }
  return () => {
    const target = rnd() * total;
    let lo = 0;
    let hi = count - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((cumulative[mid] as number) < target) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
}

export const PERF_NODE_COUNT = 5000;

export function buildPerfSnapshot(): GraphSnapshot {
  const rnd = mulberry32(0xac3e5eed);
  // seconds-precision timestamps keep the 5k snapshot compact
  const ts = DEMO_REFERENCE_DATE.replace(".000Z", "Z");
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const nodeByKey = new Map<string, GraphNode>();
  const edgeKeys = new Set<string>();
  const int = (n: number): number => Math.floor(rnd() * n);
  const conf = (): number => Math.round((0.5 + rnd() * 0.49) * 100) / 100;

  const addNode = (type: NodeType, value: string, depth: number, sources: string[], attrs: Attrs = {}, tags: string[] = []): GraphNode => {
    const key = keyOf({ type, value });
    const existing = nodeByKey.get(key);
    if (existing) return existing;
    const n: GraphNode = {
      id: idOf(key), key, type, value: canon(type, value), label: canon(type, value), firstSeen: ts, lastSeen: ts,
      sources, confidence: conf(), attrs, tags, depth, evidenceCount: 0,
    };
    nodes.push(n);
    nodeByKey.set(key, n);
    return n;
  };
  const addEdge = (type: EdgeType, from: GraphNode, to: GraphNode, sources: string[]): void => {
    const key = `${type}|${from.key}|${to.key}`;
    if (edgeKeys.has(key) || from === to) return;
    edgeKeys.add(key);
    edges.push({ id: idOf(key), key, type, source: from.id, target: to.id, firstSeen: ts, lastSeen: ts, sources, confidence: conf(), attrs: {} });
  };

  // autonomous systems: the CDN stand-in first (largest hub), then private-use ASNs
  // the fictional Demo CDN (64502) comes first: it is the largest hub
  const asnNumbers = [64502, ...[64496, 64497, 64498, 64499, 64500, 64501, 64503, 64504, 64505, 64506, 64507, 64508, 64509, 64510, 64511], ...Array.from({ length: 24 }, (_, i) => 4200000000 + i)];
  const asns = asnNumbers.map((n, i) => addNode("asn", `AS${n}`, 3, ["bgpview", "ripestat"], { holder: `Net ${i + 1}` }));
  // organizations
  const orgs = Array.from({ length: 70 }, (_, i) => addNode("organization", `Perf Org ${i + 1}`, 2, ["rdap"]));
  // netblocks: 48 IPv4 /28 inside the three documentation /24s, 212 IPv6 /48
  const v4Prefixes = ["192.0.2", "198.51.100", "203.0.113"];
  const blocks: GraphNode[] = [];
  for (let i = 0; i < 48; i++) {
    const prefix = v4Prefixes[i % 3] as string;
    blocks.push(addNode("netblock", `${prefix}.${Math.floor(i / 3) * 16}/28`, 3, ["bgpview"]));
  }
  for (let i = 0; i < 212; i++) blocks.push(addNode("netblock", `2001:db8:${(0x100 + i).toString(16)}::/48`, 3, ["ripestat"]));
  const pickAsn = zipfPicker(asns.length, 1.0, rnd);
  const asnOfBlock = new Map<GraphNode, GraphNode>();
  blocks.forEach((blk, i) => {
    const asn = i < asns.length ? (asns[i] as GraphNode) : (asns[pickAsn()] as GraphNode);
    asnOfBlock.set(blk, asn);
    addEdge("announced_by", blk, asn, ["bgpview", "ripestat"]);
  });
  asns.forEach((asn, i) => addEdge("registered_by", asn, orgs[i % orgs.length] as GraphNode, ["rdap"]));

  // IPs: 768 IPv4 (16 per /28) + 232 IPv6, grouped per ASN
  const ipsByAsn = new Map<GraphNode, GraphNode[]>();
  const placeIp = (ip: GraphNode, blk: GraphNode): void => {
    addEdge("within_netblock", ip, blk, ["ripestat"]);
    const asn = asnOfBlock.get(blk) as GraphNode;
    const list = ipsByAsn.get(asn);
    if (list) list.push(ip);
    else ipsByAsn.set(asn, [ip]);
  };
  for (let i = 0; i < 48; i++) {
    const blk = blocks[i] as GraphNode;
    const [base] = blk.value.split("/") as [string];
    const parts = base.split(".");
    const start = Number(parts[3]);
    for (let j = 0; j < 16; j++) {
      const ip = addNode("ip", `${parts[0]}.${parts[1]}.${parts[2]}.${start + j}`, 2, ["internetdb", "doh"], { ports: [80, 443] });
      placeIp(ip, blk);
    }
  }
  const pickV6Block = zipfPicker(212, 0.8, rnd);
  for (let i = 0; i < 232; i++) {
    const blk = blocks[48 + pickV6Block()] as GraphNode;
    const hextet = blk.value.split(":")[2] as string;
    placeIp(addNode("ip", `2001:db8:${hextet}::${(i + 1).toString(16)}`, 2, ["internetdb", "doh"], { ports: [443] }), blk);
  }
  const cdnAsn = asns[0] as GraphNode;
  const cdnIps = ipsByAsn.get(cdnAsn) ?? [];
  for (const ip of cdnIps) ip.tags.push("shared-infra", "cdn");
  const pickCdnIp = zipfPicker(Math.max(cdnIps.length, 1), 1.1, rnd);

  // domains, name servers, mail servers
  const pickDomainIdx = zipfPicker(80, 0.8, rnd);
  const domains = Array.from({ length: 80 }, (_, i) => addNode("domain", `corp-${i + 1}.example`, i === 0 ? 0 : 1, ["crtsh", "doh"]));
  const homeAsns = domains.map(() => [asns[1 + int(asns.length - 1)] as GraphNode, asns[1 + int(asns.length - 1)] as GraphNode]);
  const nameservers = Array.from({ length: 50 }, (_, i) => addNode("nameserver", `ns${i + 1}.dns-perf.example`, 1, ["doh"]));
  const mailservers = Array.from({ length: 50 }, (_, i) => addNode("mailserver", `mx${i + 1}.mail-perf.example`, 1, ["doh"]));
  const pickNs = zipfPicker(nameservers.length, 1.0, rnd);
  const pickMx = zipfPicker(mailservers.length, 1.0, rnd);
  const pickOrg = zipfPicker(orgs.length, 0.8, rnd);

  const ipFor = (domainIdx: number): GraphNode => {
    if (cdnIps.length > 0 && rnd() < 0.28) return cdnIps[pickCdnIp()] as GraphNode;
    const homes = homeAsns[domainIdx] as GraphNode[];
    const pool = ipsByAsn.get(homes[int(2)] as GraphNode) ?? [];
    if (pool.length === 0) return cdnIps[pickCdnIp()] as GraphNode;
    return pool[Math.floor(Math.pow(rnd(), 1.8) * pool.length)] as GraphNode;
  };
  const mailServing = new Set<GraphNode>();
  for (const d of domains) {
    addEdge("registered_by", d, orgs[pickOrg()] as GraphNode, ["rdap"]);
    addEdge("uses_nameserver", d, nameservers[pickNs()] as GraphNode, ["doh"]);
    addEdge("uses_nameserver", d, nameservers[int(nameservers.length)] as GraphNode, ["rdap"]);
    const mx = mailservers[pickMx()] as GraphNode;
    mailServing.add(mx);
    addEdge("mail_for", mx, d, ["doh"]);
  }
  for (const ns of nameservers) addEdge("resolves_to", ns, ipFor(int(domains.length)), ["doh"]);
  for (const mx of mailservers) {
    addEdge("resolves_to", mx, ipFor(int(domains.length)), ["doh"]);
    if (!mailServing.has(mx)) addEdge("mail_for", mx, domains[int(domains.length)] as GraphNode, ["doh"]);
  }

  // technologies
  const techs = Array.from({ length: 60 }, (_, i) => addNode("technology", `tech-${i + 1}`, 2, ["urlscan"], {}));
  const pickTech = zipfPicker(techs.length, 1.0, rnd);

  // subdomains
  const words = ["www", "api", "app", "mail", "dev", "stage", "cdn", "img", "vpn", "git", "ci", "db", "auth", "pay", "docs", "blog", "shop", "crm", "erp", "wiki"];
  const subs: GraphNode[] = [];
  const subDomain: number[] = [];
  for (let i = 0; i < 2000; i++) {
    const di = pickDomainIdx();
    const d = domains[di] as GraphNode;
    const label = `${words[i % words.length]}${i}`;
    // some subdomains are nested under an earlier subdomain of the same domain
    const nestedParent = i > 40 && rnd() < 0.1 ? subs.find((s, k) => subDomain[k] === di) : undefined;
    const parent = nestedParent ?? d;
    const s = addNode("subdomain", `${label}.${parent.value}`, 1, rnd() < 0.5 ? ["crtsh"] : ["crtsh", "otx"]);
    subs.push(s);
    subDomain.push(di);
    addEdge("subdomain_of", s, parent, ["crtsh"]);
  }
  // resolution: ~6% CNAME to another subdomain, ~5% unresolved, the rest resolve to an IP
  subs.forEach((s, i) => {
    const roll = rnd();
    if (roll < 0.06) {
      const target = subs[int(subs.length)] as GraphNode;
      addEdge("cname_to", s, target, ["doh"]);
    } else if (roll >= 0.95) {
      return;
    } else {
      addEdge("resolves_to", s, ipFor(subDomain[i] as number), ["doh"]);
    }
    if (rnd() < 0.08) addEdge("runs_technology", s, techs[pickTech()] as GraphNode, ["urlscan"]);
  });

  // certificates (one per cert, issued for one host)
  for (let i = 0; i < 450; i++) {
    const c = addNode("certificate", sha256(`perf-cert-${i}`), 2, ["crtsh"], { notAfter: daysFromRef(30 + int(300)) });
    addEdge("issued_for", c, rnd() < 0.15 ? (domains[int(domains.length)] as GraphNode) : (subs[int(subs.length)] as GraphNode), ["crtsh"]);
  }
  // repositories and urls
  for (let i = 0; i < 140; i++) {
    const r = addNode("repository", `perf-org/repo-${i + 1}`, 2, ["github"], {});
    addEdge("references", domains[pickDomainIdx()] as GraphNode, r, ["github"]);
  }
  for (let i = 0; i < 800; i++) {
    const host = subs[int(subs.length)] as GraphNode;
    const u = addNode("url", `https://${host.value}/${i}`, 2, ["urlscan"]);
    addEdge("references", host, u, ["urlscan"]);
  }

  // no orphans: attach any technology, organization or other node the random draws missed
  const touched = new Set<string>();
  for (const e of edges) {
    touched.add(e.source);
    touched.add(e.target);
  }
  for (const n of nodes) {
    if (touched.has(n.id)) continue;
    if (n.type === "technology") addEdge("runs_technology", subs[int(subs.length)] as GraphNode, n, ["urlscan"]);
    else if (n.type === "organization") addEdge("registered_by", domains[int(domains.length)] as GraphNode, n, ["rdap"]);
    else if (n.type === "nameserver") addEdge("uses_nameserver", domains[int(domains.length)] as GraphNode, n, ["doh"]);
    else if (n.type === "ip") addEdge("resolves_to", subs[int(subs.length)] as GraphNode, n, ["doh"]);
    else throw new Error(`orphan perf node ${n.key}`);
  }

  // evidence for a deterministic subset of nodes
  const evidence: GraphSnapshot["evidence"] = [];
  for (const n of nodes.slice(0, 150)) {
    const snippet = `perf fixture observation of ${n.value}`;
    const source = n.sources[0] as string;
    evidence.push({ id: evidenceIdOf([n.key], source, snippet), about: [n.key], source, observedAt: ts, snippet });
    n.evidenceCount = 1;
  }
  if (nodes.length !== PERF_NODE_COUNT) throw new Error(`perf graph has ${nodes.length} nodes, expected ${PERF_NODE_COUNT}`);
  return { nodes, edges, evidence };
}

// ---------------------------------------------------------------------------------------------------------------
// output
// ---------------------------------------------------------------------------------------------------------------
export function renderDemoFile(f: DemoFile): string {
  return `${JSON.stringify(f.outputs, null, 2)}\n`;
}
export function renderPerfSnapshot(): string {
  return `${JSON.stringify(buildPerfSnapshot())}\n`;
}

export function writeAll(root: string): { demoFiles: number; perfBytes: number } {
  const demoRoot = join(root, "fixtures", "demo");
  rmSync(demoRoot, { recursive: true, force: true });
  const files = buildDemoFixtures();
  for (const f of files) {
    const target = join(demoRoot, f.path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, renderDemoFile(f), "utf8");
  }
  writeFileSync(join(demoRoot, "manifest.json"), `${JSON.stringify(buildManifest(files.length), null, 2)}\n`, "utf8");
  const perf = renderPerfSnapshot();
  mkdirSync(join(root, "fixtures", "perf"), { recursive: true });
  writeFileSync(join(root, "fixtures", "perf", "graph-5k.json"), perf, "utf8");
  return { demoFiles: files.length, perfBytes: Buffer.byteLength(perf) };
}

const isMain = process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const result = writeAll(root);
  console.log(`wrote ${result.demoFiles} demo fixture files and fixtures/perf/graph-5k.json (${result.perfBytes} bytes)`);
}
