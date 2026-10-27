// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import {
  Building2, Cpu, FileKey, Globe, GitBranch, Hash, Link2, Mail, Network, Server, Waypoints, Workflow,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { NodeType } from "@/server/core/types";

export interface NodeTypeMeta {
  label: string;
  Icon: LucideIcon;
  /** CSS value resolving to the node-type token (one of the --n-* custom properties). */
  color: string;
}

const meta = (label: string, Icon: LucideIcon, type: NodeType): NodeTypeMeta => ({
  label,
  Icon,
  color: `var(--n-${type})`,
});

export const NODE_TYPE_META: Readonly<Record<NodeType, NodeTypeMeta>> = {
  domain: meta("Domain", Globe, "domain"),
  subdomain: meta("Subdomain", Workflow, "subdomain"),
  ip: meta("IP address", Server, "ip"),
  netblock: meta("Netblock", Network, "netblock"),
  asn: meta("ASN", Hash, "asn"),
  certificate: meta("Certificate", FileKey, "certificate"),
  nameserver: meta("Nameserver", Waypoints, "nameserver"),
  mailserver: meta("Mail server", Mail, "mailserver"),
  organization: meta("Organization", Building2, "organization"),
  technology: meta("Technology", Cpu, "technology"),
  repository: meta("Repository", GitBranch, "repository"),
  url: meta("URL", Link2, "url"),
};
