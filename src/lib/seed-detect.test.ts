// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { detectSeed, isSeedType, MAX_SEED_LENGTH } from "./seed-detect";

const demo = { allowDocumentation: true } as const;

describe("detectSeed: empty and malformed", () => {
  it("treats blank input as empty", () => {
    expect(detectSeed("")).toEqual({ kind: "empty" });
    expect(detectSeed("   ")).toEqual({ kind: "empty" });
  });
  it("rejects multi-line and control-character input", () => {
    expect(detectSeed("acme.com\nexample.org")).toEqual({ kind: "invalid", reason: "multiline" });
    expect(detectSeed("acme\u0000.com")).toEqual({ kind: "invalid", reason: "multiline" });
  });
  it("rejects over-long input", () => {
    expect(detectSeed("a".repeat(MAX_SEED_LENGTH + 1))).toEqual({ kind: "invalid", reason: "too_long" });
  });
});

describe("detectSeed: domains", () => {
  it.each([
    ["acme.com", "acme.com"],
    ["  Acme.COM  ", "acme.com"],
    ["sub.deep.example.co.uk", "sub.deep.example.co.uk"],
    ["acme.com.", "acme.com"],
    ["*.acme.com", "acme.com"],
    ["xn--bcher-kva.example", "xn--bcher-kva.example"],
    ["bücher.example", "xn--bcher-kva.example"],
    ["a-b.example.io", "a-b.example.io"],
    ["acme-demo.example", "acme-demo.example"],
  ])("accepts %s", (input, normalized) => {
    expect(detectSeed(input)).toEqual({ kind: "domain", normalized });
  });

  it.each([
    ["http://acme.com", "acme.com"],
    ["https://Acme.com/path?q=1#x", "acme.com"],
    ["acme.com/some/path", "acme.com"],
    ["https://acme.com:8443/", "acme.com"],
  ])("extracts the host from the URL-shaped input %s", (input, normalized) => {
    expect(detectSeed(input)).toEqual({ kind: "domain", normalized });
  });

  it.each(["-bad.com", "bad-.com", "a..b.com", "under_score.com", "acme.c", "acme.123", "ftp://acme.com", "acme.com:abc"])(
    "refuses %s",
    (input) => {
      expect(detectSeed(input).kind).toBe("invalid");
    },
  );

  it("rejects labels longer than 63 characters", () => {
    expect(detectSeed(`${"a".repeat(64)}.com`).kind).toBe("invalid");
  });
  it("refuses internal names as private targets", () => {
    for (const host of ["localhost", "server.internal", "printer.local", "nas.lan", "x.test"]) {
      expect(detectSeed(host)).toEqual({ kind: "invalid", reason: "private_target" });
    }
  });
  it("refuses reverse-DNS zones and bare labels", () => {
    expect(detectSeed("4.3.2.1.in-addr.arpa").kind).toBe("invalid");
    expect(detectSeed("Cloudflare")).toEqual({ kind: "invalid", reason: "single_word" });
  });
});

describe("detectSeed: IP addresses", () => {
  it("accepts public IPv4", () => {
    expect(detectSeed("8.8.8.8")).toEqual({ kind: "ip", normalized: "8.8.8.8" });
    expect(detectSeed("9.9.9.9")).toEqual({ kind: "ip", normalized: "9.9.9.9" });
  });
  it.each([
    "10.0.0.1", "127.0.0.1", "169.254.169.254", "172.16.5.4", "172.31.255.255", "192.168.1.1", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "255.255.255.255", "198.18.0.1",
  ])("flags %s as a private target", (ip) => {
    expect(detectSeed(ip)).toEqual({ kind: "invalid", reason: "private_target" });
  });
  it("does not flag neighbours of private ranges", () => {
    for (const ip of ["172.32.0.1", "172.15.0.1", "100.128.0.1", "100.63.255.255"]) expect(detectSeed(ip).kind).toBe("ip");
  });
  it("rejects out-of-range, short and non-canonical IPv4", () => {
    for (const bad of ["256.1.1.1", "1.2.3", "01.2.3.4", "0x7f.0.0.1", "2130706433"]) {
      expect(detectSeed(bad).kind).not.toBe("ip");
    }
  });
  it("accepts and canonicalizes public IPv6", () => {
    expect(detectSeed("2606:4700:4700::1111")).toEqual({ kind: "ip", normalized: "2606:4700:4700::1111" });
    expect(detectSeed("2606:4700:4700:0:0:0:0:1111")).toEqual({ kind: "ip", normalized: "2606:4700:4700::1111" });
    expect(detectSeed("[2606:4700:4700::1111]")).toEqual({ kind: "ip", normalized: "2606:4700:4700::1111" });
  });
  it.each(["::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:7f00:1", "64:ff9b::7f00:1"])(
    "flags IPv6 %s as private",
    (ip) => {
      expect(detectSeed(ip)).toEqual({ kind: "invalid", reason: "private_target" });
    },
  );
  it.each(["1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", ":::", "12345::1", "g::1", "1:2:3:4:5:6:7:"])(
    "rejects malformed IPv6 %s",
    (ip) => {
      expect(detectSeed(ip).kind).toBe("invalid");
    },
  );
});

describe("detectSeed: CIDR", () => {
  it("accepts public ranges and masks host bits", () => {
    expect(detectSeed("9.9.9.0/24")).toEqual({ kind: "cidr", normalized: "9.9.9.0/24" });
    expect(detectSeed("9.9.9.77/24")).toEqual({ kind: "cidr", normalized: "9.9.9.0/24" });
    expect(detectSeed("2606:4700::/32")).toEqual({ kind: "cidr", normalized: "2606:4700::/32" });
  });
  it("flags ranges that are, or merely touch, private space", () => {
    for (const range of ["10.0.0.0/8", "192.168.0.0/16", "172.0.0.0/8", "100.0.0.0/8", "fd00::/16", "2001::/16"]) {
      expect(detectSeed(range)).toEqual({ kind: "invalid", reason: "private_target" });
    }
  });
  it("rejects bad or too-broad prefixes", () => {
    for (const bad of ["9.9.9.0/33", "9.9.9.0/7", "9.9.9.0/024", "2606:4700::/129", "2606:4700::/15", "9.9.9/24", "/24"]) {
      expect(detectSeed(bad).kind).toBe("invalid");
    }
  });
});

describe("detectSeed: ASN", () => {
  it.each([
    ["AS19281", "AS19281"],
    ["as19281", "AS19281"],
    ["AS 19281", "AS19281"],
    ["19281", "AS19281"],
    [" AS13335 ", "AS13335"],
  ])("accepts %s", (input, normalized) => {
    expect(detectSeed(input)).toEqual({ kind: "asn", normalized });
  });
  it("rejects out-of-range and malformed forms", () => {
    for (const bad of ["AS0", "AS4294967295", "AS", "AS12x", "12345678901"]) expect(detectSeed(bad).kind).toBe("invalid");
  });
  it("refuses private and reserved ASNs", () => {
    for (const asn of ["AS23456", "AS64512", "AS65534", "AS4200000000", "AS4294967294"]) {
      expect(detectSeed(asn)).toEqual({ kind: "invalid", reason: "private_target" });
    }
  });
});

describe("detectSeed: documentation space needs demo mode", () => {
  it.each(["203.0.113.7", "192.0.2.1", "198.51.100.200", "2001:db8::1", "203.0.113.0/24", "192.0.2.128/25", "2001:db8::/32", "AS64496", "AS64511", "AS65536", "AS65551"])(
    "refuses %s in live mode with a distinct reason",
    (input) => {
      expect(detectSeed(input)).toEqual({ kind: "invalid", reason: "documentation" });
    },
  );
  it("accepts documentation space when demo mode is on", () => {
    expect(detectSeed("203.0.113.0/24", demo)).toEqual({ kind: "cidr", normalized: "203.0.113.0/24" });
    expect(detectSeed("203.0.113.7", demo)).toEqual({ kind: "ip", normalized: "203.0.113.7" });
    expect(detectSeed("2001:DB8::1", demo)).toEqual({ kind: "ip", normalized: "2001:db8::1" });
    expect(detectSeed("AS64496", demo)).toEqual({ kind: "asn", normalized: "AS64496" });
  });
  it("keeps real private space refused in demo mode", () => {
    for (const input of ["10.0.0.1", "192.168.0.0/16", "AS64512", "198.51.0.0/16", "127.0.0.1"]) {
      expect(detectSeed(input, demo)).toEqual({ kind: "invalid", reason: "private_target" });
    }
  });
});

describe("detectSeed: email and person (refused)", () => {
  it("flags email addresses, including mailto:", () => {
    expect(detectSeed("jane.doe@acme.com")).toEqual({ kind: "email" });
    expect(detectSeed("mailto:a@b.co")).toEqual({ kind: "email" });
  });
  it("treats a stray @ as unrecognized rather than email", () => {
    for (const bad of ["@acme", "jane@", "a b@c.com"]) expect(detectSeed(bad).kind).toBe("invalid");
  });
  it("flags two to four plain words as a person, capitalized or not", () => {
    for (const name of ["John Smith", "john smith", "Mary-Jane O'Brien", "Zoë Müller", "Anna Maria Lopez"]) {
      expect(detectSeed(name)).toEqual({ kind: "person" });
    }
  });
  it("does not flag dotted initials or long phrases as a person", () => {
    expect(detectSeed("J. Smith").kind).toBe("invalid");
    expect(detectSeed("one two three four five").kind).toBe("invalid");
  });
});

describe("detectSeed: organizations", () => {
  it.each([
    ["Acme Corp Ltd", "Acme Corp Ltd"],
    ["Acme Corp", "Acme Corp"],
    ["Acme  Demo   Corp", "Acme Demo Corp"],
    ["Acme GmbH", "Acme GmbH"],
    ["Foo Bar Inc.", "Foo Bar Inc."],
    ["Beta Systems S.A.", "Beta Systems S.A."],
    ["Initech LLC", "Initech LLC"],
    ["Umbrella plc", "Umbrella plc"],
  ])("accepts %s", (input, normalized) => {
    expect(detectSeed(input)).toEqual({ kind: "organization", normalized });
  });
  // @fix N3 | author: fixer-01
  it("flags a bare public suffix with its own reason and still detects names under it", () => {
    for (const input of ["co.uk", "com.pl", "github.io", "amazonaws.com", "vercel.app", "*.github.io"]) {
      expect(detectSeed(input), input).toEqual({ kind: "invalid", reason: "public_suffix" });
    }
    expect(detectSeed("example.co.uk")).toEqual({ kind: "domain", normalized: "example.co.uk" });
    expect(detectSeed("acme.github.io")).toEqual({ kind: "domain", normalized: "acme.github.io" });
  });

  // @fix N1 | author: fixer-01
  it("surname-prone words do not turn a person-like name into an organization after org:", () => {
    for (const input of ["org:Samantha Power", "org:Danielle Steel", "org:Emily Post", "org:Anna Packard", "org:Tom Cable"]) {
      expect(detectSeed(input), input).toEqual({ kind: "person" });
    }
    for (const input of ["org:Red Hat", "org:Hewlett Packard", "org:Deutsche Telekom"]) {
      expect(detectSeed(input).kind, input).toBe("organization");
    }
  });

  // @fix Q1-8 | author: fixer-01
  it("accepts the explicit org: prefix for single words and business names, but not for person-like names", () => {
    expect(detectSeed("org:Cloudflare")).toEqual({ kind: "organization", normalized: "Cloudflare" });
    expect(detectSeed("organization: Acme")).toEqual({ kind: "organization", normalized: "Acme" });
    expect(detectSeed("org:Acme Systems")).toEqual({ kind: "organization", normalized: "Acme Systems" });
    expect(detectSeed("ORG: John Smith")).toEqual({ kind: "person" });
    expect(detectSeed("org:John Smith LLC")).toEqual({ kind: "organization", normalized: "John Smith LLC" });
    expect(detectSeed("org:../../etc/passwd").kind).toBe("invalid");
  });
  it("only counts a legal suffix at the end of a multi-word name", () => {
    expect(detectSeed("Corp Acme").kind).toBe("person");
    expect(detectSeed("Acme Corp Holdings").kind).toBe("organization"); // @fix U-5 | author: fixer-01 "Holdings" is a clear organization word now
  });
  it("rejects org names that are empty, too long, or contain odd characters", () => {
    expect(detectSeed("org:").kind).toBe("invalid");
    expect(detectSeed(`org:${"x".repeat(81)}`)).toEqual({ kind: "invalid", reason: "too_long" });
    expect(detectSeed("org:<script>").kind).toBe("invalid");
    expect(detectSeed("org:1234").kind).toBe("invalid");
  });
});

describe("isSeedType", () => {
  it("narrows to server seed types only", () => {
    for (const k of ["domain", "ip", "cidr", "asn", "organization"] as const) expect(isSeedType(k)).toBe(true);
    for (const k of ["email", "person", "invalid", "empty"] as const) expect(isSeedType(k)).toBe(false);
  });
});
