// @part W07 Design system, landing, scope gate, shell | author: writer-07
import type { SeedDetection, SeedInvalidReason } from "@/lib/seed-detect";
import type { SeedType } from "@/server/core/types";

export const INDIVIDUALS_NOTICE = "ApODeaD Osint maps organizational and network infrastructure only - no individuals";
export const PERSON_HINT = "Searching a company? Add its legal suffix (Inc, Ltd, GmbH) or use org:Name.";
export const EMPTY_PROMPT = "Enter a target to continue.";

export const TYPE_LABEL: Readonly<Record<SeedType, string>> = {
  domain: "Domain",
  ip: "IP address",
  cidr: "CIDR range",
  asn: "ASN",
  organization: "Organization",
};

export const INVALID_MESSAGE: Readonly<Record<SeedInvalidReason, string>> = {
  unrecognized: "Enter a domain, IP, CIDR, ASN or organization name, for example Acme Corp Ltd.",
  private_target: "Private, loopback and reserved addresses are out of scope. Only public infrastructure can be assessed.",
  documentation: "Documentation and example ranges have no public data. They can only be used in demo mode.",
  public_suffix: "That is a public suffix shared by many owners (like co.uk or github.io). Enter a name under it, for example example.co.uk.",
  single_word: "Add a legal suffix (Inc, Ltd, GmbH, ...) or prefix the name with org: to search an organization.",
  too_long: "That is too long to be a valid target.",
  multiline: "Enter a single target on one line.",
};

/**
 * Text for the screen-reader live region. The caller only publishes it once typing has settled, so a user typing
 * "acme.com" hears one result instead of one announcement per keystroke.
 */
export function announcementFor(detection: SeedDetection, attempted: boolean): string {
  switch (detection.kind) {
    case "empty":
      return attempted ? EMPTY_PROMPT : "";
    case "email":
    case "person":
      return INDIVIDUALS_NOTICE;
    case "invalid":
      return INVALID_MESSAGE[detection.reason ?? "unrecognized"];
    default:
      return detection.normalized
        ? `${TYPE_LABEL[detection.kind]} detected: ${detection.normalized}`
        : `${TYPE_LABEL[detection.kind]} detected`;
  }
}
