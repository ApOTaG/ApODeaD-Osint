// @part Q1 fixes | author: fixer-01
import type { NodeType } from "@/server/core/types";

/**
 * @fix U-12 | author: fixer-01
 * Which data sources "Expand further" runs for each node type (the providers whose `supports(type)` is true). Kept as plain
 * data so the drawer can explain the button before it is clicked; `expand-help.test.ts` fails if it drifts from the registry.
 */
export const EXPAND_PROVIDERS: Readonly<Record<NodeType, readonly string[]>> = {
  domain: ["doh", "crtsh", "certspotter", "rdap", "urlscan", "otx", "wayback", "github", "localbin"],
  subdomain: ["doh", "otx"],
  ip: ["rdap", "ripestat", "bgpview", "internetdb", "otx"],
  netblock: ["ripestat"],
  asn: ["rdap", "ripestat", "bgpview"],
  certificate: [],
  nameserver: ["doh"],
  mailserver: ["doh"],
  organization: ["github"],
  technology: [],
  repository: [],
  url: [],
};

const TYPE_NAME: Readonly<Record<NodeType, string>> = {
  domain: "domain",
  subdomain: "subdomain",
  ip: "IP address",
  netblock: "network block",
  asn: "AS number",
  certificate: "certificate",
  nameserver: "name server",
  mailserver: "mail server",
  organization: "organization",
  technology: "technology",
  repository: "repository",
  url: "URL",
};

/** One plain sentence under the Expand button. `label` turns a provider id into its display name. */
export function describeExpand(type: NodeType, label: (providerId: string) => string): string {
  const providers = EXPAND_PROVIDERS[type];
  const name = TYPE_NAME[type];
  if (providers.length === 0) {
    return `Expand has nothing to do for a ${name}: no data source can look it up. Its neighbours in the graph can be expanded instead.`;
  }
  return `Expand asks ${providers.map(label).join(", ")} about this ${name} and adds whatever is new to the graph. Sources that already answered for it are skipped.`;
}
