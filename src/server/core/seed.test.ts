// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it } from "vitest";
import { classifySeed, hasOrgSuffix } from "./seed";

type Accepted = { seedType: string; type: string; value: string };

function accepted(input: string): Accepted | { refused: string; message: string } {
  const r = classifySeed(input);
  if (!r.ok) return { refused: r.code, message: r.message };
  expect(r.normalized).toBe(r.entity.value);
  return { seedType: r.seedType, type: r.entity.type, value: r.entity.value };
}

const ok = (seedType: string, type: string, value: string): Accepted => ({ seedType, type, value });

describe("classifySeed: accepted seeds", () => {
  it.each<[string, Accepted]>([
    // domains
    ["example.com", ok("domain", "domain", "example.com")],
    ["EXAMPLE.COM", ok("domain", "domain", "example.com")],
    ["  Example.Com  ", ok("domain", "domain", "example.com")],
    ["example.com.", ok("domain", "domain", "example.com")],
    ["sub.deep.example.co.uk", ok("domain", "domain", "sub.deep.example.co.uk")],
    ["*.example.com", ok("domain", "domain", "example.com")],
    ["acme-demo.example", ok("domain", "domain", "acme-demo.example")],
    ["xn--bcher-kva.de", ok("domain", "domain", "xn--bcher-kva.de")],
    ["bücher.de", ok("domain", "domain", "xn--bcher-kva.de")],
    ["BÜCHER.DE", ok("domain", "domain", "xn--bcher-kva.de")],
    ["例え.jp", ok("domain", "domain", "xn--r8jz45g.jp")],
    ["example.com:8443", ok("domain", "domain", "example.com")],
    ["https://www.Example.com/path/x?y=1#z", ok("domain", "domain", "www.example.com")],
    ["http://example.com", ok("domain", "domain", "example.com")],
    ["HTTPS://EXAMPLE.COM:8443/a", ok("domain", "domain", "example.com")],
    ["example.com/some/path", ok("domain", "domain", "example.com")],
    ["example.com?x=1", ok("domain", "domain", "example.com")],
    ["a--b.example.com", ok("domain", "domain", "a--b.example.com")],
    ["1password.com", ok("domain", "domain", "1password.com")],
    // IPs
    ["8.8.8.8", ok("ip", "ip", "8.8.8.8")],
    ["  93.184.216.34 ", ok("ip", "ip", "93.184.216.34")],
    ["https://8.8.8.8/dns-query", ok("ip", "ip", "8.8.8.8")],
    ["2606:4700:4700::1111", ok("ip", "ip", "2606:4700:4700::1111")],
    ["2606:4700:4700:0:0:0:0:1111", ok("ip", "ip", "2606:4700:4700::1111")],
    ["2606:4700:4700::1111", ok("ip", "ip", "2606:4700:4700::1111")],
    ["[2606:4700:4700::1111]", ok("ip", "ip", "2606:4700:4700::1111")],
    ["[2606:4700:4700::1111]:443", ok("ip", "ip", "2606:4700:4700::1111")],
    ["https://[2606:4700:4700::1111]/x", ok("ip", "ip", "2606:4700:4700::1111")],
    ["2001:4860:4860::8888", ok("ip", "ip", "2001:4860:4860::8888")],
    // CIDR
    ["203.0.112.0/24", ok("cidr", "netblock", "203.0.112.0/24")],
    ["8.8.8.8/32", ok("cidr", "netblock", "8.8.8.8/32")],
    ["8.8.8.77/24", ok("cidr", "netblock", "8.8.8.0/24")],
    ["8.0.0.0/8", ok("cidr", "netblock", "8.0.0.0/8")],
    ["93.184.216.0/22", ok("cidr", "netblock", "93.184.216.0/22")],
    ["2606:4700::/32", ok("cidr", "netblock", "2606:4700::/32")],
    ["2606:4700:abcd:ef01::1/48", ok("cidr", "netblock", "2606:4700:abcd::/48")],
    ["2a00:1450::/16", ok("cidr", "netblock", "2a00::/16")],
    // ASN
    ["AS13335", ok("asn", "asn", "AS13335")],
    ["as13335", ok("asn", "asn", "AS13335")],
    ["As13335", ok("asn", "asn", "AS13335")],
    ["13335", ok("asn", "asn", "AS13335")],
    ["AS 15169", ok("asn", "asn", "AS15169")],
    ["AS0015169", ok("asn", "asn", "AS15169")],
    ["AS4199999999", ok("asn", "asn", "AS4199999999")],
    // organizations
    ["Acme Inc", ok("organization", "organization", "Acme Inc")],
    ["Acme Inc.", ok("organization", "organization", "Acme Inc.")],
    ["Acme, Inc.", ok("organization", "organization", "Acme, Inc.")],
    ["Acme Demo Corp", ok("organization", "organization", "Acme Demo Corp")],
    ["Acme   Demo   LLC", ok("organization", "organization", "Acme Demo LLC")],
    ["Example Ltd", ok("organization", "organization", "Example Ltd")],
    ["Siemens AG", ok("organization", "organization", "Siemens AG")],
    ["Müller GmbH", ok("organization", "organization", "Müller GmbH")],
    ["Foo Bar S.A.", ok("organization", "organization", "Foo Bar S.A.")],
    ["Vodafone Group PLC", ok("organization", "organization", "Vodafone Group PLC")],
    ["Smith & Co.", ok("organization", "organization", "Smith & Co.")],
    ["Peugeot SA", ok("organization", "organization", "Peugeot SA")],
    ["Beiersdorf AG", ok("organization", "organization", "Beiersdorf AG")],
    ["Nokia Oy.", ok("organization", "organization", "Nokia Oy.")],
    ["acme widgets pty ltd", ok("organization", "organization", "acme widgets pty ltd")],
    ["org:Acme", ok("organization", "organization", "Acme")],
    ["ORG: Acme Systems", ok("organization", "organization", "Acme Systems")],
    ["organization:Cloudflare", ok("organization", "organization", "Cloudflare")],
    ["Organisation : The Linux Foundation", ok("organization", "organization", "The Linux Foundation")],
  ])("%j", (input, expected) => {
    expect(accepted(input)).toEqual(expected);
  });
});

describe("classifySeed: refusals", () => {
  it.each([
    "john@example.com",
    "John.Smith@Example.COM",
    "  a@b.co  ",
    "mailto:jane@example.org",
    "user+tag@gmail.com",
  ])("refuses email %j as personal_email", (input) => {
    const r = classifySeed(input);
    expect(r).toMatchObject({ ok: false, code: "personal_email" });
    if (!r.ok) expect(r.message).toMatch(/domain/i);
  });

  it.each([
    "John Smith",
    "john smith",
    "Mary Jane Watson",
    "Anne-Marie O'Neil",
    "José García",
    "Jean Claude Van Damme",
    "Ann Lee",
  ])("refuses person-like name %j as person_name", (input) => {
    const r = classifySeed(input);
    expect(r).toMatchObject({ ok: false, code: "person_name" });
    if (!r.ok) expect(r.message).toMatch(/org:/);
  });

  it.each([
    "10.0.0.1", "10.255.255.255", "127.0.0.1", "169.254.169.254", "172.16.5.4", "192.168.1.1", "100.64.0.1",
    "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1",
    "::1", "::", "fe80::1", "fd00::1", "fc00::1234", "ff02::1", "[::1]", "http://127.0.0.1/", "http://[::1]:8080/",
    "https://169.254.169.254/latest/meta-data", "2001:db8::1", "64:ff9b::7f00:1",
    "10.0.0.0/8", "10.1.2.0/24", "192.168.0.0/16", "172.16.0.0/12", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "172.0.0.0/8", "192.0.0.0/8", "0.0.0.0/8", "224.0.0.0/8", "240.0.0.0/8",
    "fd00::/16", "fe80::/16", "2001:db8::/32", "2001::/16", "ff00::/16", "fc00::/16",
    "localhost", "LOCALHOST", "foo.localhost", "printer.local", "nas.local.", "db.internal", "svc.corp",
    "router.lan", "intranet", "wiki.intranet", "x.home", "a.localdomain", "something.test", "x.invalid",
    "AS64512", "AS65000", "AS65534", "AS65535", "AS23456", "AS64496", "AS4200000000", "AS4294967294",
  ])("refuses private/internal target %j", (input) => {
    expect(classifySeed(input)).toMatchObject({ ok: false, code: "private_target" });
  });

  it.each([
    "",
    "   ",
    "\n",
    "a\nb.com",
    "exam ple.com",
    "-bad.example.com",
    "bad-.example.com",
    "exa_mple.com",
    "exa mple.com",
    "a..b.com",
    ".example.com",
    "..",
    "example.c",
    "example.123",
    "example.com..",
    "foo*.example.com",
    "*.*.example.com",
    "*",
    `${"a".repeat(64)}.com`,
    `${"a.".repeat(130)}com`,
    "x".repeat(254),
    "ftp://example.com/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://user:pw@example.com/",
    "foo@bar@baz",
    "example.com:99999999",
    "foo:bar",
    "not_a_domain",
    "cloudflare",
    "intranetish",
    "AS0",
    "AS4294967295",
    "AS99999999999",
    "AS-1",
    "1.2.3",
    "127.1",
    "0x7f.0.0.1",
    "0x7f000001",
    "0177.0.0.1",
    "127.0.0.01",
    "1.2.3.4.5",
    "256.1.1.1",
    "https://2130706433/",
    "https://0x7f.1/",
    "http://127.1/",
    "1.2.3.4/33",
    "1.2.3.4/024",
    "1.2.3/24",
    "0x7f.0.0.1/8",
    "0.0.0.0/0",
    "8.0.0.0/7",
    "1.0.0.0/1",
    "8.8.8.0/0",
    "2606:4700::/15",
    "2606:4700::/129",
    "2606:4700::/0",
    "::ffff:8.8.8.8",
    "::ffff:7f00:1",
    "fe80::1%eth0",
    "2001:db8:::1",
    "12345::1",
    "[::1",
    "reverse.in-addr.arpa",
    "8.8.8.8.in-addr.arpa",
    "Totally not an organization at all",
    "Acme 123",
    "acme!!",
    "Dr. John Smith",
    "J. Smith",
    "A B C D E F",
    "One Two Three Four Five",
    "org:",
    "org:   ",
    "org:x",
    `org:${"a".repeat(81)}`,
    "org:12345",
    "org:<script>",
    "org:Acme\u0000",
    "山田太郎",
  ])("refuses invalid seed %j", (input) => {
    const r = classifySeed(input);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(["invalid", "private_target"]).toContain(r.code);
  });

  it("uses the invalid code for the typical malformed inputs", () => {
    for (const input of ["", "exa_mple.com", "1.2.3", "127.1", "0x7f000001", "8.0.0.0/7", "0.0.0.0/0", "::ffff:8.8.8.8", "cloudflare", "AS0"]) {
      expect(classifySeed(input), input).toMatchObject({ ok: false, code: "invalid" });
    }
  });

  it("rejects non-string input", () => {
    expect(classifySeed(undefined as unknown as string)).toMatchObject({ ok: false, code: "invalid" });
    expect(classifySeed(42 as unknown as string)).toMatchObject({ ok: false, code: "invalid" });
  });

  it("gives actionable messages", () => {
    const tooBroad = classifySeed("8.0.0.0/7");
    expect(tooBroad.ok === false && tooBroad.message).toMatch(/too broad/);
    const nonCanonical = classifySeed("127.1");
    expect(nonCanonical.ok === false && nonCanonical.message).toMatch(/canonical|dotted/i);
    const single = classifySeed("cloudflare");
    expect(single.ok === false && single.message).toMatch(/org:/);
  });
});

describe("classifySeed: documentation ranges (allowDocumentation)", () => {
  const DOC_SEEDS: [string, string, string][] = [
    ["192.0.2.1", "ip", "192.0.2.1"],
    ["198.51.100.77", "ip", "198.51.100.77"],
    ["203.0.113.5", "ip", "203.0.113.5"],
    ["203.0.113.0/24", "netblock", "203.0.113.0/24"],
    ["198.51.100.0/25", "netblock", "198.51.100.0/25"],
    ["192.0.2.9/32", "netblock", "192.0.2.9/32"],
    ["203.0.113.77/24", "netblock", "203.0.113.0/24"],
    ["2001:db8::1", "ip", "2001:db8::1"],
    ["2001:DB8:0:0:0:0:0:5", "ip", "2001:db8::5"],
    ["2001:db8::/32", "netblock", "2001:db8::/32"],
    ["2001:db8:1234::/48", "netblock", "2001:db8:1234::/48"],
    ["AS64496", "asn", "AS64496"],
    ["AS64511", "asn", "AS64511"],
    ["AS65536", "asn", "AS65536"],
    ["65551", "asn", "AS65551"],
  ];

  it.each(DOC_SEEDS)("live mode (default) refuses %s with a demo-mode hint", (input) => {
    for (const opts of [undefined, {}, { allowDocumentation: false }]) {
      const r = classifySeed(input, opts);
      expect(r, input).toMatchObject({ ok: false, code: "private_target" });
      if (!r.ok) expect(r.message).toMatch(/demo mode/i);
    }
  });

  it.each(DOC_SEEDS)("demo mode accepts %s", (input, type, value) => {
    const r = classifySeed(input, { allowDocumentation: true });
    expect(r.ok, input).toBe(true);
    if (r.ok) expect([r.entity.type, r.entity.value, r.normalized]).toEqual([type, value, value]);
  });

  it.each([
    "10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "192.168.1.1", "192.0.0.5", "198.18.0.1", "224.0.0.1",
    "10.0.0.0/8", "192.0.2.0/23", "203.0.0.0/8", "198.51.0.0/16", "192.0.0.0/24",
    "::1", "fd00::1", "fe80::1", "ff02::1", "2001::1", "2001:db8::/31", "2001::/16", "fd00::/16",
    "AS64512", "AS65000", "AS65535", "AS23456", "AS4200000000",
    "localhost", "printer.local",
  ])("demo mode still refuses real private/reserved target %j", (input) => {
    expect(classifySeed(input, { allowDocumentation: true })).toMatchObject({ ok: false, code: "private_target" });
  });

  it("does not change non-documentation behaviour", () => {
    for (const input of ["example.com", "8.8.8.8", "8.8.8.0/24", "AS13335", "Acme Inc", "john@example.com", "John Smith", "127.1"]) {
      expect(classifySeed(input, { allowDocumentation: true })).toEqual(classifySeed(input));
    }
  });
});

describe("classifySeed: organization suffix ambiguity", () => {
  it.each([
    "Wei Ou", "Anna Se", "Juan Sa", "Tom Ab", "Maria Garcia Co", "Li Kg", "Sam Lp", "Ola Oy", "Eva Ug", "Rui Sl",
    "Jan Bv", "Kim Nv", "Yuki Kk", "Wei Ag", "Max Sas", "Maria Co",
  ])("refuses %j as person_name", (input) => {
    expect(classifySeed(input)).toMatchObject({ ok: false, code: "person_name" });
  });

  it.each([
    "Peugeot SA", "Beiersdorf AG", "Muller KG", "Telia AB", "Philips NV", "Heineken B.V.", "Foo S.A.", "Foo S.A.S.", "Acme Co.",
    "Nokia OY", "Siemens SE", "Smith & Co.", "Foo Bar OU", "Vodafone Group PLC", "Acme Inc", "Acme, Inc.", "Example Ltd", "Müller GmbH",
  ])("accepts %j as an organization", (input) => {
    expect(classifySeed(input)).toMatchObject({ ok: true, seedType: "organization" });
  });

  // @fix Q1-8 | author: fixer-01
  it("the org: prefix does not bypass the person-name refusal; a legal suffix or a single word does", () => {
    expect(classifySeed("org:Wei Ou")).toMatchObject({ ok: false, code: "person_name" });
    expect(classifySeed("org:Jane Doe")).toMatchObject({ ok: false, code: "person_name" });
    expect(classifySeed("organization: Anna Müller")).toMatchObject({ ok: false, code: "person_name" });
    const refused = classifySeed("org:Jane Doe");
    expect(refused.ok === false && refused.message).toMatch(/legal suffix/);
    expect(classifySeed("org:Jane Doe LLC")).toMatchObject({ ok: true, seedType: "organization" });
    expect(classifySeed("org:Wei OU")).toMatchObject({ ok: true, seedType: "organization" });
    expect(classifySeed("org:Acme")).toMatchObject({ ok: true, seedType: "organization" });
    expect(classifySeed("org:Acme Systems")).toMatchObject({ ok: true, seedType: "organization" });
    expect(classifySeed("org:The Linux Foundation")).toMatchObject({ ok: true, seedType: "organization" });
    expect(classifySeed("org:Acme & Sons, Inc.")).toMatchObject({ ok: true, seedType: "organization" });
  });

  // @fix N1 | author: fixer-01
  it.each([
    "org:Samantha Power", "org:Danielle Steel", "org:Emily Post", "org:Anna Packard", "org:Tom Cable", "org:Kate Water",
    "org:Sam Gas", "org:Ed Rail", "org:Joe Oil", "org:Ann Works", "org:Anna Hat", "org:Jane Power Smith",
  ])("surname-prone words no longer let %j through as an organization", (input) => {
    expect(classifySeed(input)).toMatchObject({ ok: false, code: "person_name" });
  });

  // @fix N1 | author: fixer-01
  it.each([
    "org:Red Hat", "org:red  hat", "org:Hewlett Packard", "org:Hewlett-Packard", "org:Deutsche Telekom", "org:Deutsche Post",
    "org:Palo Alto Networks", "Procter & Gamble Co", "org:Bank of America",
  ])("known company name %j still passes", (input) => {
    expect(classifySeed(input), input).toMatchObject({ ok: true, seedType: "organization" });
  });

  // @fix F1-6 | author: fixer-01
  it("accepts well-known two-word company names after org: and a title-case Co after an ampersand pair", () => {
    for (const input of ["org:Deutsche Telekom", "org:Red Hat", "org:Hewlett Packard", "Procter & Gamble Co", "Johnson & Johnson Co"]) {
      expect(classifySeed(input), input).toMatchObject({ ok: true, seedType: "organization" });
    }
    expect(classifySeed("Procter & Gamble")).toMatchObject({ ok: false });
    expect(classifySeed("Smith & Co")).toMatchObject({ ok: false });
  });

  // @fix Q1-8 | author: fixer-01
  it.each(["org:../../etc/passwd", "org:..", "org:/etc/passwd", "org:Acme//Corp", "org:Acme/../Corp", "org:Acme/"])(
    "refuses path-like organization name %j",
    (input) => {
      expect(classifySeed(input)).toMatchObject({ ok: false, code: "invalid" });
    },
  );

  it("still accepts a slash inside a legal form such as S/A", () => {
    expect(classifySeed("org:Petrobras S/A")).toMatchObject({ ok: true, seedType: "organization" });
  });

  it("person_name message is soft and actionable", () => {
    const r = classifySeed("John Smith");
    expect(r.ok === false && r.message).toMatch(/org:/);
    expect(r.ok === false && r.message).toMatch(/legal suffix/);
  });
});

// @fix U-5 | author: fixer-01
describe("classifySeed: organizations with obvious organization words need no org: prefix", () => {
  it.each([
    "Nordhavn Bank", "Nordhavn Bank A/S", "Nordea Bank Abp", "Swedbank AB", "Deutsche Bank AG", "Allianz Versicherung", "Santander Banco",
    "Lietuvos draudimas", "Šiaulių bankas", "Vilnius Group UAB", "SEB banka", "Ignitis Grupė", "Telia Lietuva AB", "Maxima Grupė UAB",
    "Приват Банк", "Ощадбанк ТОВ", "Київстар ТОВ", "Київський університет", "Газпром банк", "Сбербанк ООО", "Укрнафта холдинг",
    "Acme Holding", "Air Baltic airlines", "Carlsberg Group", "Novo Nordisk A/S", "Maersk Line ApS", "Nokia Telecom",
  ])("accepts %j", (input) => {
    expect(classifySeed(input), input).toMatchObject({ ok: true, seedType: "organization" });
  });

  it.each(["Samantha Power", "Jane Doe", "Emily Post", "Danielle Steel", "Anna Packard", "Tom Cable", "Іван Петренко", "Иван Петров", "Mads Mikkelsen"])(
    "still refuses the person-like name %j",
    (input) => {
      expect(classifySeed(input), input).toMatchObject({ ok: false, code: "person_name" });
    },
  );

  it("a single organization word alone still needs a suffix or org:", () => {
    expect(classifySeed("Bank")).toMatchObject({ ok: false });
    expect(classifySeed("org:Bank")).toMatchObject({ ok: true });
  });
});

// @fix N3 | author: fixer-01
describe("classifySeed: bare public suffixes are not domains", () => {
  it.each([
    "co.uk", "org.uk", "com.pl", "com.ua", "org.il", "gov.br", "co.id", "com.es", "github.io", "amazonaws.com", "vercel.app",
    "herokuapp.com", "pages.dev", "cloudfront.net", "CO.UK", "*.github.io", "https://vercel.app/", "com.pl.",
  ])("refuses %j with a clear message", (input) => {
    const r = classifySeed(input);
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.code).toBe("invalid");
    expect(r.ok === false && r.message).toMatch(/public suffix/);
  });

  it.each(["example.co.uk", "company.com.pl", "acme.github.io", "x.vercel.app", "example.com", "bucket.s3.amazonaws.com"])(
    "still accepts a name under a suffix: %j",
    (input) => {
      expect(classifySeed(input)).toMatchObject({ ok: true, seedType: "domain" });
    },
  );
});

describe("hasOrgSuffix (shared rule)", () => {
  it.each(["Inc", "Inc.", "LLC", "Ltd,", "GmbH", "PLC", "AG", "SA", "S.A.", "Co.", "B.V.", "KG", "SE", "OU"])("accepts %j", (t) => {
    expect(hasOrgSuffix(t)).toBe(true);
  });
  it.each(["Ou", "Se", "Co", "Sa", "Ab", "Kg", "ou", "se", "co", "Smith", "Bank", "", "Industries"])("rejects %j", (t) => {
    expect(hasOrgSuffix(t)).toBe(false);
  });
});

describe("classifySeed: unresolvable TLDs", () => {
  it("refuses .onion as invalid", () => {
    expect(classifySeed("abcdefghij234567.onion")).toMatchObject({ ok: false, code: "invalid" });
  });
});

describe("classifySeed: normalization contract", () => {
  it("always returns an entity whose value equals normalized", () => {
    for (const input of ["Example.COM.", "AS123", "as 123", "8.8.8.77/24", "ORG:Acme", "[2606:4700:4700::1111]"]) {
      const r = classifySeed(input);
      expect(r.ok, input).toBe(true);
      if (r.ok) expect(r.entity.value).toBe(r.normalized);
    }
  });

  it("maps seed types to entity types", () => {
    const pairs: [string, string, string][] = [
      ["example.com", "domain", "domain"],
      ["8.8.8.8", "ip", "ip"],
      ["8.8.8.0/24", "cidr", "netblock"],
      ["AS13335", "asn", "asn"],
      ["Acme Inc", "organization", "organization"],
    ];
    for (const [input, seedType, nodeType] of pairs) {
      const r = classifySeed(input);
      expect(r.ok && [r.seedType, r.entity.type]).toEqual([seedType, nodeType]);
    }
  });

  it("is idempotent on its own normalized output", () => {
    for (const input of ["Example.COM.", "AS123", "8.8.8.77/24", "bücher.de", "2606:4700:4700:0:0:0:0:1111", "Acme, Inc."]) {
      const first = classifySeed(input);
      expect(first.ok, input).toBe(true);
      if (!first.ok) continue;
      const second = classifySeed(first.normalized);
      expect(second.ok && second.normalized).toBe(first.normalized);
    }
  });
});
