// @part Q1 fixes | author: fixer-01
// @fix Q1-8 | author: fixer-01 Pure data, shared by the server seed classifier and the client-side hint (no imports).
/** Words that mark a name as a business or institution when the user wrote `org:` ("Acme Systems"). Not exhaustive. */
export const ORG_WORDS: ReadonlySet<string> = new Set([
  "systems", "group", "bank", "foundation", "technologies", "technology", "holdings", "labs", "media", "networks", "network",
  "software", "solutions", "services", "partners", "industries", "airlines", "airways", "university", "institute", "capital",
  "telecom", "telecommunications", "energy", "motors", "pharma", "pharmaceuticals", "logistics", "consulting", "ventures",
  "association", "society", "company", "corporation", "enterprises", "international", "global", "cloud", "digital", "hosting",
  "insurance", "hospital", "college", "school", "ministry", "department", "agency", "council", "federation", "fund", "trust",
  "telekom", "brands", "foods", "stores", "mobile", "wireless", "broadband", "satellite", "aerospace", "automotive", "chemicals",
  "mining", "railway",
  "studios", "interactive", "entertainment", "robotics", "semiconductor", "semiconductors", "electronics", "communications",
]);

/**
 * @fix N1 | author: fixer-01
 * Well-known company names whose words are also surnames or ordinary words ("Hewlett Packard", "Red Hat"). Matched as a
 * whole, case-insensitively, hyphens and extra spaces ignored. Adding the single words to ORG_WORDS instead would let
 * `org:Anna Packard` or `org:Emily Post` through.
 */
export const KNOWN_ORG_NAMES: ReadonlySet<string> = new Set([
  "red hat", "hewlett packard", "deutsche telekom", "deutsche bank", "deutsche post", "deutsche bahn", "magyar telekom",
  "procter gamble", "palo alto networks", "bank of america", "johnson johnson", "american express", "general electric",
  "general motors", "western union", "royal dutch shell", "morgan stanley", "goldman sachs",
]);

/** True when `name` is, as a whole, one of the KNOWN_ORG_NAMES. */
export function isKnownOrgName(name: string): boolean {
  const key = name.toLowerCase().replace(/[&,.'’()-]+/g, " ").replace(/\s+/g, " ").trim();
  return KNOWN_ORG_NAMES.has(key);
}
