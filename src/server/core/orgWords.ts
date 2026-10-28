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

/**
 * @fix U-5 | author: fixer-01
 * Corporate-form suffixes added for the Nordic, Baltic and Slavic registries (Danish ApS/IVS, Lithuanian UAB, Latvian SIA,
 * Ukrainian ТОВ/ПАТ, Russian ООО/ОАО/ЗАО/ПАО, Polish SP, Balkan DD/OOD ...), compared after stripping punctuation.
 */
export const EXTRA_ORG_SUFFIXES: ReadonlySet<string> = new Set([
  "uab", "sia", "tov", "тов", "ооо", "оао", "зао", "пао", "ao", "ivs", "kb", "hf",
]);

/** Short forms that are also names or words: they count only in capitals or with dots ("A/S", "AS", "MB"). */
export const EXTRA_AMBIGUOUS_ORG_SUFFIXES: ReadonlySet<string> = new Set(["as", "mb", "ad", "dd", "ood", "eood", "ик", "ат", "ат"]);

/**
 * @fix U-5 | author: fixer-01
 * Words that clearly mark an organization even WITHOUT the `org:` prefix (several European languages and Cyrillic). Stricter
 * than ORG_WORDS: nothing here is a common surname, so "Samantha Power", "Jane Doe" and "Emily Post" stay refused while
 * "Nordhavn Bank", "Lietuvos draudimas" and "Київський університет" are recognised.
 */
export const STRONG_ORG_WORDS: ReadonlySet<string> = new Set([
  // English / international
  "bank", "group", "holding", "holdings", "telecom", "telecommunications", "airlines", "airways", "insurance", "assurance",
  "university", "institute", "capital", "foundation", "association", "corporation", "enterprises", "technologies", "systems",
  "laboratories", "pharmaceuticals", "pharma", "logistics", "industries", "ventures", "partners", "consulting", "solutions",
  "networks", "software", "ministry", "municipality", "hospital", "railways",
  // Danish / Norwegian / Swedish / Dutch / German / French / Spanish / Italian / Portuguese
  "forsikring", "forsikringsselskab", "banken", "bankas", "banka", "banque", "banco", "banca", "gruppe", "gruppen", "koncern",
  "versicherung", "universität", "universitet", "universite", "université", "universidad", "universita", "università", "universidade",
  "kommune", "stiftung", "genossenschaft", "fluggesellschaft", "sparkasse", "kapital", "finans", "finanz", "assicurazioni",
  "seguros", "assurances", "energie", "energi", "energia", "telekomunikacje",
  // Lithuanian / Latvian / Polish
  "grupė", "grupa", "draudimas", "universitetas", "bankas", "koncernas", "įmonė", "fondas", "asociacija", "ubezpieczenia", "uniwersytet",
  // Ukrainian / Russian
  "банк", "групп", "група", "группа", "холдинг", "страхування", "страхование", "університет", "университет", "телеком",
  "авіалінії", "авиалинии", "компанія", "компания", "корпорація", "корпорация", "інститут", "институт", "фонд", "асоціація",
  "ассоциация", "енерго", "энерго", "металург", "металлург", "агро",
]);

/** True when any whitespace-separated word of `name` is a STRONG_ORG_WORD (case-insensitive). */
export function hasStrongOrgWord(name: string): boolean {
  return name
    .toLowerCase()
    .split(/\s+/)
    .some((word) => STRONG_ORG_WORDS.has(word.replace(/^[(,.&'’"]+|[),.&'’"]+$/g, "")));
}
