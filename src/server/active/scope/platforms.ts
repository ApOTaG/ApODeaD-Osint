// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Platform CNAME / PTR pattern tables for the exposure classifier (design section C2.4).
 *
 * Data only, plus the matching functions. Three sources are consulted, most specific first:
 *  1. `PLATFORM_RULES` below: explicit patterns with a provider label and a class (cdn | paas);
 *  2. `classifySharedInfra` (graph/sharedInfra.ts): its CDN rules and its cloud / PaaS suffixes;
 *  3. `platformSuffix` (core/publicSuffix.ts): every multi-tenant suffix the seed policy already treats as a platform.
 * Instance-style reverse-DNS names (`ec2-1-2-3-4...compute.amazonaws.com`) are a different thing: they name a customer's
 * own virtual machine, are matched by `INSTANCE_PTR_RULES`, and only count when the IP embedded in the name equals the IP
 * being classified (a third party cannot forge a PTR for an address it does not control, and a name copied from another
 * address will not match).
 *
 * Adding a rule needs an `examples` entry: the table test feeds every example through the classifier.
 */
import type { GraphNode } from "../../core/types";
import { platformSuffix } from "../../core/publicSuffix";
import { classifySharedInfra } from "../../graph/sharedInfra";

export type NameClass = "cdn" | "paas";

export interface PlatformRule {
  id: string;
  provider: string;
  class: NameClass;
  /** Tested against the lowercase name without trailing dot. */
  test: RegExp;
  examples: readonly string[];
}

export const PLATFORM_RULES: readonly PlatformRule[] = [
  // --- CDN / edge / DDoS proxies not covered by graph/sharedInfra.ts -----------------------------------------------
  { id: "akamai-akamaized", provider: "Akamai", class: "cdn", test: /(?:^|\.)(?:akamaized|akamaitechnologies|akadns)\.(?:net|com)$/, examples: ["assets.example.com.akamaized.net", "e1234.a.akamaitechnologies.com", "www.example.com.akadns.net"] },
  { id: "imperva", provider: "Imperva", class: "cdn", test: /(?:^|\.)impervadns\.net$/, examples: ["abc123.x.impervadns.net"] },
  { id: "limelight", provider: "Edgio (Limelight)", class: "cdn", test: /(?:^|\.)(?:llnwd|lldns|llnwi)\.net$/, examples: ["example.vo.llnwd.net"] },
  { id: "cdnetworks", provider: "CDNetworks", class: "cdn", test: /(?:^|\.)(?:cdngc|gccdn|cdnga)\.net$/, examples: ["www.example.com.cdngc.net"] },
  { id: "keycdn", provider: "KeyCDN", class: "cdn", test: /(?:^|\.)kxcdn\.com$/, examples: ["example-1234.kxcdn.com"] },
  { id: "gcore", provider: "Gcore", class: "cdn", test: /(?:^|\.)gcdn\.co$/, examples: ["cdn.example.com.gcdn.co"] },
  { id: "cachefly", provider: "CacheFly", class: "cdn", test: /(?:^|\.)cachefly\.net$/, examples: ["example.cachefly.net"] },
  { id: "highwinds", provider: "StackPath (Highwinds)", class: "cdn", test: /(?:^|\.)hwcdn\.net$/, examples: ["example.hwcdn.net"] },
  { id: "ddos-guard", provider: "DDoS-Guard", class: "cdn", test: /(?:^|\.)ddos-guard\.net$/, examples: ["example.ddos-guard.net"] },
  { id: "alibaba-cdn", provider: "Alibaba Cloud CDN", class: "cdn", test: /(?:^|\.)(?:alikunlun|kunlunar|kunlunca|aliyunddos\d*)\.com$/, examples: ["example.com.w.alikunlun.com"] },
  { id: "tencent-cdn", provider: "Tencent Cloud CDN", class: "cdn", test: /(?:^|\.)cdn\.dnsv1\.com$/, examples: ["example.com.cdn.dnsv1.com"] },
  { id: "cloudflare-saas", provider: "Cloudflare", class: "cdn", test: /(?:^|\.)(?:cloudflare-dns|cloudflare)\.com$/, examples: ["customers.cloudflare.com"] },

  // --- Load balancers and managed front doors ----------------------------------------------------------------------
  { id: "aws-elb", provider: "AWS Elastic Load Balancing", class: "paas", test: /(?:^|\.)elb(?:\.[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?$/, examples: ["my-lb-123.us-east-1.elb.amazonaws.com", "legacy-lb.elb.amazonaws.com"] },
  { id: "aws-s3", provider: "Amazon S3", class: "paas", test: /(?:^|\.)s3(?:-website)?[.-][a-z0-9.-]*amazonaws\.com(?:\.cn)?$/, examples: ["bucket.s3.amazonaws.com", "bucket.s3.eu-west-1.amazonaws.com", "bucket.s3-website-us-east-1.amazonaws.com", "bucket.s3-us-west-2.amazonaws.com"] },
  { id: "aws-api-gateway", provider: "Amazon API Gateway", class: "paas", test: /(?:^|\.)execute-api\.[a-z0-9-]+\.amazonaws\.com$/, examples: ["abc123.execute-api.us-east-1.amazonaws.com"] },
  { id: "aws-lambda-url", provider: "AWS Lambda URL", class: "paas", test: /(?:^|\.)lambda-url\.[a-z0-9-]+\.on\.aws$/, examples: ["abc123.lambda-url.us-east-1.on.aws"] },
  { id: "aws-amplify", provider: "AWS Amplify", class: "paas", test: /(?:^|\.)amplifyapp\.com$/, examples: ["main.d123.amplifyapp.com"] },
  { id: "aws-apprunner", provider: "AWS App Runner", class: "paas", test: /(?:^|\.)awsapprunner\.com$/, examples: ["abc.us-east-1.awsapprunner.com"] },
  { id: "azure-static", provider: "Azure Static Web Apps", class: "paas", test: /(?:^|\.)azurestaticapps\.net$/, examples: ["happy-sea-123.azurestaticapps.net"] },
  { id: "azure-storage-web", provider: "Azure Storage", class: "paas", test: /(?:^|\.)(?:web|blob|file|queue|table)\.core\.windows\.net$/, examples: ["acct.z13.web.core.windows.net", "acct.blob.core.windows.net"] },
  { id: "azure-apim", provider: "Azure API Management", class: "paas", test: /(?:^|\.)azure-api\.net$/, examples: ["example.azure-api.net"] },
  { id: "azure-containers", provider: "Azure Container Apps", class: "paas", test: /(?:^|\.)(?:azurecontainerapps\.io|azurecontainer\.io)$/, examples: ["app.wonderful-123.westeurope.azurecontainerapps.io"] },
  { id: "gcp-functions", provider: "Google Cloud Functions", class: "paas", test: /(?:^|\.)cloudfunctions\.net$/, examples: ["europe-west1-proj.cloudfunctions.net"] },
  { id: "gcp-storage", provider: "Google Cloud Storage", class: "paas", test: /(?:^|\.)storage\.googleapis\.com$/, examples: ["bucket.storage.googleapis.com"] },
  { id: "gcp-hosted", provider: "Google hosted services", class: "paas", test: /(?:^|\.)(?:ghs\.googlehosted\.com|ghs\.google\.com|1e100\.net)$/, examples: ["ghs.googlehosted.com", "lb-in-f1.1e100.net"] },

  // --- PaaS / hosting platforms --------------------------------------------------------------------------------------
  { id: "heroku-ssl", provider: "Heroku", class: "paas", test: /(?:^|\.)herokussl\.com$/, examples: ["example-1234.herokussl.com"] },
  { id: "vercel-dns", provider: "Vercel", class: "paas", test: /(?:^|\.)vercel-dns\.com$/, examples: ["cname.vercel-dns.com"] },
  { id: "netlify-com", provider: "Netlify", class: "paas", test: /(?:^|\.)netlify\.com$/, examples: ["example.netlify.com"] },
  { id: "railway", provider: "Railway", class: "paas", test: /(?:^|\.)railway\.app$/, examples: ["web-production-1234.up.railway.app"] },
  { id: "digitalocean-apps", provider: "DigitalOcean App Platform", class: "paas", test: /(?:^|\.)(?:ondigitalocean\.app|digitaloceanspaces\.com)$/, examples: ["app-abc.ondigitalocean.app", "space.fra1.digitaloceanspaces.com"] },
  { id: "deno-deploy", provider: "Deno Deploy", class: "paas", test: /(?:^|\.)deno\.dev$/, examples: ["project.deno.dev"] },
  { id: "koyeb", provider: "Koyeb", class: "paas", test: /(?:^|\.)koyeb\.app$/, examples: ["app-org.koyeb.app"] },
  { id: "wix", provider: "Wix", class: "paas", test: /(?:^|\.)(?:wixdns\.net|wix\.com|editorx\.io)$/, examples: ["cdn1.wixdns.net"] },
  { id: "wpengine", provider: "WP Engine", class: "paas", test: /(?:^|\.)(?:wpengine\.com|wpenginepowered\.com)$/, examples: ["site.wpengine.com"] },
  { id: "pantheon", provider: "Pantheon", class: "paas", test: /(?:^|\.)(?:pantheonsite\.io|getpantheon\.com)$/, examples: ["live-site.pantheonsite.io"] },
  { id: "kinsta", provider: "Kinsta", class: "paas", test: /(?:^|\.)kinsta\.cloud$/, examples: ["site.kinsta.cloud"] },
  { id: "ghost", provider: "Ghost(Pro)", class: "paas", test: /(?:^|\.)ghost\.io$/, examples: ["blog.ghost.io"] },
  { id: "hubspot", provider: "HubSpot", class: "paas", test: /(?:^|\.)(?:hubspot\.net|hs-sites\.com|hscoscdn\d*\.net)$/, examples: ["example.hs-sites.com"] },
  { id: "saas-support", provider: "Hosted help / landing pages", class: "paas", test: /(?:^|\.)(?:freshdesk\.com|helpscoutdocs\.com|unbouncepages\.com|intercom\.help|desk\.com)$/, examples: ["support.freshdesk.com", "docs.helpscoutdocs.com"] },
  { id: "platform-sh", provider: "Platform.sh", class: "paas", test: /(?:^|\.)platform\.sh$/, examples: ["main-abc.eu.platform.sh"] },
  { id: "bubble", provider: "Bubble", class: "paas", test: /(?:^|\.)bubbleapps\.io$/, examples: ["app.bubbleapps.io"] },
];

// ---------------------------------------------------------------------------
// Instance-style PTR names (customer VMs on IaaS)
// ---------------------------------------------------------------------------

export interface InstancePtrRule {
  id: string;
  provider: string;
  test: RegExp;
  /** The IPv4 address the name encodes, from the match groups, or null. */
  embeddedIp: (m: RegExpExecArray) => string | null;
  examples: readonly { name: string; ip: string }[];
}

const octets = (m: RegExpExecArray, reverse: boolean): string | null => {
  const parts = [m[1], m[2], m[3], m[4]].map((p) => (p === undefined ? NaN : Number(p)));
  if (parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return (reverse ? parts.reverse() : parts).join(".");
};

export const INSTANCE_PTR_RULES: readonly InstancePtrRule[] = [
  {
    id: "aws-ec2",
    provider: "Amazon Web Services",
    test: /^ec2-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\.(?:compute-1|[a-z0-9-]+\.compute)\.amazonaws\.com(?:\.cn)?$/,
    embeddedIp: (m) => octets(m, false),
    examples: [
      { name: "ec2-3-120-45-67.eu-central-1.compute.amazonaws.com", ip: "3.120.45.67" },
      { name: "ec2-54-1-2-3.compute-1.amazonaws.com", ip: "54.1.2.3" },
    ],
  },
  {
    id: "gcp-compute",
    provider: "Google Cloud",
    test: /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.bc\.googleusercontent\.com$/,
    embeddedIp: (m) => octets(m, true),
    examples: [{ name: "34.2.1.35.bc.googleusercontent.com", ip: "35.1.2.34" }],
  },
  {
    id: "hetzner-static",
    provider: "Hetzner",
    test: /^static\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.clients\.your-server\.de$/,
    embeddedIp: (m) => octets(m, true),
    examples: [{ name: "static.4.3.2.65.clients.your-server.de", ip: "65.2.3.4" }],
  },
  {
    id: "linode-default",
    provider: "Linode (Akamai Connected Cloud)",
    test: /^(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\.ip\.linodeusercontent\.com$/,
    embeddedIp: (m) => octets(m, false),
    examples: [{ name: "172-105-1-2.ip.linodeusercontent.com", ip: "172.105.1.2" }],
  },
];

const normalizeName = (name: string): string => name.trim().toLowerCase().replace(/\.$/, "");

/** True when `name` has the shape of a customer-instance reverse name of some provider (embedded IP not checked). */
export function looksLikeInstancePtr(name: string): boolean {
  const n = normalizeName(name);
  return INSTANCE_PTR_RULES.some((r) => r.test.test(n));
}

/** An instance-style name whose embedded IPv4 address equals `ip` (canonical dotted quad), or null. */
export function matchInstancePtr(name: string, ip: string): { id: string; provider: string } | null {
  const n = normalizeName(name);
  for (const rule of INSTANCE_PTR_RULES) {
    const m = rule.test.exec(n);
    if (m && rule.embeddedIp(m) === ip) return { id: rule.id, provider: rule.provider };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Name classification
// ---------------------------------------------------------------------------

export type PlatformMatch = { class: NameClass; provider: string; via: "table" | "sharedInfra" | "publicSuffix"; rule: string };

function syntheticNode(type: GraphNode["type"], value: string): GraphNode {
  const t = "1970-01-01T00:00:00.000Z";
  return { id: value, key: `${type}:${value}`, type, value, label: value, firstSeen: t, lastSeen: t, sources: [], confidence: 1, attrs: {}, tags: [], depth: 0, evidenceCount: 0 };
}

/**
 * Classifies a CNAME target or PTR name as CDN / edge or PaaS / shared platform, or null when it names neither.
 * Instance-style names return null (they are matched with `matchInstancePtr`).
 */
export function classifyPlatformName(name: string): PlatformMatch | null {
  const n = normalizeName(name);
  if (n === "" || n.length > 253 || looksLikeInstancePtr(n)) return null;
  const rule = PLATFORM_RULES.find((r) => r.test.test(n));
  if (rule) return { class: rule.class, provider: rule.provider, via: "table", rule: rule.id };
  const shared = classifySharedInfra(syntheticNode("subdomain", n));
  if (shared.shared) return { class: shared.kind === "cdn" ? "cdn" : "paas", provider: shared.provider ?? "shared infrastructure", via: "sharedInfra", rule: shared.kind ?? "shared" };
  const suffix = platformSuffix(n);
  if (suffix) return { class: "paas", provider: suffix, via: "publicSuffix", rule: suffix };
  return null;
}
