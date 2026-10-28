// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { DEMO_SEED_EXAMPLES, examplesFor, SEED_EXAMPLES } from "@/components/landing/examples";
import { classifySeed, type SeedClassification } from "@/server/core/seed";
import { detectSeed, type SeedDetection } from "./seed-detect";

/**
 * Drift guard: the client hint (detectSeed) and the authoritative server classifier (classifySeed) must put every
 * input in the same category, and agree on the canonical form of accepted seeds.
 */
type Category = `accept:${string}` | "email" | "person" | "private" | "invalid";

const serverCategory = (r: SeedClassification): Category => {
  if (r.ok) return `accept:${r.seedType}`;
  switch (r.code) {
    case "personal_email":
      return "email";
    case "person_name":
      return "person";
    case "private_target":
      return "private";
    case "invalid":
      return "invalid";
  }
};

const clientCategory = (d: SeedDetection): Category => {
  switch (d.kind) {
    case "email":
    case "person":
      return d.kind;
    case "invalid":
      return d.reason === "private_target" || d.reason === "documentation" ? "private" : "invalid";
    case "empty":
      return "invalid";
    default:
      return `accept:${d.kind}`;
  }
};

const INPUTS: readonly string[] = [
  // domains and URL-shaped input
  "example.com", "Example.COM", "sub.deep.example.co.uk", "acme.com.", "*.acme.com", "bücher.example", "xn--bcher-kva.example",
  "acme-demo.example", "http://acme.com", "https://Acme.com/path?q=1", "acme.com/path", "https://acme.com:8443/", "ftp://acme.com",
  "-bad.com", "bad-.com", "a..b.com", "under_score.com", "acme.c", "acme.123", "ac%6de.com", "acme.com:abc", `${"a".repeat(64)}.com`,
  "localhost", "server.internal", "printer.local", "nas.lan", "x.test", "4.3.2.1.in-addr.arpa", "Cloudflare", ".com",
  // IPv4
  "8.8.8.8", "9.9.9.9", "10.0.0.1", "127.0.0.1", "169.254.169.254", "172.16.5.4", "172.32.0.1", "192.168.1.1", "100.64.0.1",
  "100.128.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "256.1.1.1", "1.2.3", "01.2.3.4", "0x7f.0.0.1", "2130706433",
  "203.0.113.7", "192.0.2.1", "198.51.100.200",
  // IPv6
  "2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111", "[2606:4700:4700::1111]", "::1", "::", "fe80::1", "fc00::1", "ff02::1",
  "::ffff:10.0.0.1", "::ffff:8.8.8.8", "64:ff9b::7f00:1", "2001:db8::1", "1:2:3:4:5:6:7", "1::2::3", "12345::1", "g::1",
  // CIDR
  "9.9.9.0/24", "9.9.9.77/24", "8.8.8.0/24", "10.0.0.0/8", "192.168.0.0/16", "172.0.0.0/8", "100.0.0.0/8", "9.9.9.0/33", "9.9.9.0/7",
  "9.9.9.0/024", "9.9.9/24", "203.0.113.0/24", "192.0.2.128/25", "198.51.0.0/16", "2606:4700::/32", "2606:4700::/16", "2606:4700::/15",
  "2606:4700::/129", "fd00::/16", "2001::/16", "2001:db8::/32", "/24",
  // ASN
  "AS19281", "as19281", "AS 19281", "19281", "AS13335", "AS0", "AS4294967295", "AS4294967294", "AS", "AS12x", "12345678901",
  "AS23456", "AS64512", "AS65534", "AS65552", "AS4200000000", "AS64496", "AS64511", "AS65536", "AS65551",
  // email and person
  "jane.doe@acme.com", "mailto:a@b.co", "@acme", "jane@", "a b@c.com", "John Smith", "john smith", "Mary-Jane O'Brien",
  "Zoë Müller", "Anna Maria Lopez", "J. Smith", "one two three four five",
  // organizations
  "Acme Corp Ltd", "Acme Corp", "Acme  Demo   Corp", "Acme GmbH", "Foo Bar Inc.", "Beta Systems S.A.", "Initech LLC", "Umbrella plc",
  "org:Cloudflare", "ORG: John Smith", "organization: Acme", "org:", "org:1234", "org:<script>", `org:${"x".repeat(81)}`,
  "Corp Acme", "Acme Corp Holdings", "Acme Industries", "x",
  // @fix Q1-8 | author: fixer-01 the org: prefix no longer bypasses the person-name guard; path-like names are refused
  "org:Jane Doe", "org:Jane Doe LLC", "org:Jane Q Doe", "org:Acme Systems", "org:The Linux Foundation", "org:../../etc/passwd",
  "org:Acme//Corp", "org:Petrobras S/A", "org:Wei Ou", "org:Wei OU",
  // @fix F1-6 | author: fixer-01
  "org:Deutsche Telekom", "org:Red Hat", "org:Hewlett Packard", "Procter & Gamble Co", "Procter & Gamble", "Smith & Co", "org:Jane Doe Foundation",
  // @fix N1 | author: fixer-01 surname-prone single words do not make a person an organization; known names still pass
  "org:Samantha Power", "org:Danielle Steel", "org:Emily Post", "org:Anna Packard", "org:Tom Cable", "org:Anna Hat", "org:red  hat",
  "org:Hewlett-Packard", "org:Deutsche Post",
  // @fix U-5 | author: fixer-01 organization words and Nordic/Baltic/Slavic suffixes without org:
  "Nordhavn Bank", "Nordhavn Bank A/S", "Lietuvos draudimas", "Vilnius Group UAB", "Ощадбанк ТОВ", "Київський університет", "Сбербанк ООО",
  "Novo Nordisk A/S", "Bank", "Mads Mikkelsen", "Иван Петров", "Samantha Power",
  // @fix N3 | author: fixer-01 bare public suffixes are not domains, names under them are
  "co.uk", "org.uk", "com.pl", "com.ua", "org.il", "gov.br", "co.id", "com.es", "github.io", "amazonaws.com", "vercel.app",
  "herokuapp.com", "pages.dev", "cloudfront.net", "*.github.io", "https://vercel.app/", "example.co.uk", "company.com.pl",
  "acme.github.io", "bucket.s3.amazonaws.com",
  // empty and degenerate
  "", "   ", "acme.com\nexample.org", "a".repeat(254),
];

type ClassifyWith = (input: string, opts?: { allowDocumentation?: boolean }) => SeedClassification;
const classifyWith = classifySeed as ClassifyWith;
/** True once W01 ships `classifySeed(input, { allowDocumentation })`; the demo-mode table activates automatically. */
const serverSupportsDemoMode = true;

describe("seed-detect agrees with the real classifySeed (live mode)", () => {
  it.each(INPUTS.map((input) => [input.length > 40 ? `${input.slice(0, 37)}...` : JSON.stringify(input), input] as const))(
    "%s",
    (_label, input) => {
      const server = classifySeed(input);
      const client = detectSeed(input);
      if (input.trim() === "") return; // empty is a client-only state; the server just refuses it
      expect(clientCategory(client), `server said ${JSON.stringify(server)}`).toBe(serverCategory(server));
      if (server.ok) expect(client.normalized).toBe(server.normalized);
    },
  );
});

describe.runIf(serverSupportsDemoMode)("seed-detect agrees with classifySeed in demo mode", () => {
  it.each(INPUTS.filter((i) => i.trim() !== "").map((input) => [input.length > 40 ? `${input.slice(0, 37)}...` : JSON.stringify(input), input] as const))(
    "%s",
    (_label, input) => {
      const server = classifyWith(input, { allowDocumentation: true });
      const client = detectSeed(input, { allowDocumentation: true });
      expect(clientCategory(client), `server said ${JSON.stringify(server)}`).toBe(serverCategory(server));
      if (server.ok) expect(client.normalized).toBe(server.normalized);
    },
  );
});

describe("landing examples", () => {
  it.each(SEED_EXAMPLES.map((e) => [e] as const))("%s is accepted by both the client hint and the live server", (example) => {
    const server = classifySeed(example);
    expect(server.ok, JSON.stringify(server)).toBe(true);
    expect(clientCategory(detectSeed(example))).toBe(serverCategory(server));
  });

  it("never offers documentation ranges or reserved ASNs as examples", () => {
    for (const example of SEED_EXAMPLES) expect(detectSeed(example).reason).toBeUndefined();
  });
});

describe("demo-mode examples", () => {
  it.each(DEMO_SEED_EXAMPLES.map((e) => [e] as const))("%s is accepted by the client hint and the server, in both modes", (example) => {
    for (const allowDocumentation of [false, true]) {
      const server = classifyWith(example, { allowDocumentation });
      expect(server.ok, JSON.stringify(server)).toBe(true);
      expect(clientCategory(detectSeed(example, { allowDocumentation }))).toBe(serverCategory(server));
    }
  });

  it("offers the demo seed only in demo mode and the live examples otherwise", () => {
    expect(examplesFor(true)).toEqual(DEMO_SEED_EXAMPLES);
    expect(examplesFor(false)).toEqual(SEED_EXAMPLES);
    expect(examplesFor(true)).toContain("acme-demo.example");
    expect(examplesFor(false)).not.toContain("acme-demo.example");
  });
});
