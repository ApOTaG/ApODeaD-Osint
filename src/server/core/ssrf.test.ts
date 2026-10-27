// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it } from "vitest";
import { HttpError } from "./http";
import {
  assertAllowedUrl,
  assertValidAllowlist,
  formatIPv4,
  formatIPv6,
  ipv4RangeTouchesBlocked,
  ipv6PrefixTouchesBlocked,
  isBlockedIp,
  maskIPv6,
  parseIPv4,
  parseIPv6,
} from "./ssrf";

const BLOCKED_V4 = [
  "0.0.0.0", "0.1.2.3", "0.255.255.255",
  "10.0.0.0", "10.0.0.1", "10.255.255.255",
  "100.64.0.0", "100.64.0.1", "100.127.255.255",
  "127.0.0.1", "127.0.0.0", "127.255.255.254",
  "169.254.0.1", "169.254.169.254", "169.254.255.255",
  "172.16.0.0", "172.16.0.1", "172.31.255.255",
  "192.0.0.1", "192.0.2.5", "192.88.99.1",
  "192.168.0.1", "192.168.255.255",
  "198.18.0.1", "198.19.255.255", "198.51.100.7", "203.0.113.9",
  "224.0.0.1", "232.1.2.3", "239.255.255.255",
  "240.0.0.1", "250.1.1.1", "255.255.255.254", "255.255.255.255",
];

const PUBLIC_V4 = [
  "1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.1", "93.184.216.34",
  "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.1",
  "169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0",
  "192.0.1.1", "192.169.0.1", "198.17.255.255", "198.20.0.0",
  "203.0.112.255", "203.0.114.0", "223.255.255.255",
];

const NON_CANONICAL = [
  "127.1", "127.0.1", "2130706433", "017700000001", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001",
  "0x7F.0x0.0x0.0x1", "127.0.0.01", "01.1.1.1", "08.8.8.8", "1.2.3", "1.2.3.4.5", "256.1.1.1",
  "1.1.1.256", "-1.1.1.1", "+1.1.1.1", "1.1.1.1/24", "1.1.1.1:80", " 8.8.8.8", "8.8.8.8 ", "8.8.8.8\n",
  "8.8.8.8.", ".8.8.8.8", "1..1.1", "１２７.0.0.1", "0.0.0.0.0", "8.8.8.8\u0000", "",
  "localhost", "example.com", "[::1]", "[2606:4700:4700::1111]", "::1%eth0", "fe80::1%25eth0",
];

const BLOCKED_V6 = [
  "::", "::1", "0:0:0:0:0:0:0:1", "0000:0000:0000:0000:0000:0000:0000:0001",
  "fc00::1", "fd12:3456:789a::1", "fdff:ffff:ffff:ffff::1", "FD00::1",
  "fe80::1", "fe80::dead:beef", "febf::1", "fec0::1",
  "ff00::", "ff02::1", "ff0e::1",
  "::ffff:127.0.0.1", "::ffff:7f00:1", "::FFFF:7F00:0001", "0:0:0:0:0:ffff:127.0.0.1",
  "::ffff:10.0.0.1", "::ffff:192.168.1.1", "::ffff:169.254.169.254", "::ffff:a9fe:a9fe",
  "::ffff:0.0.0.0", "::ffff:100.64.0.1", "::ffff:255.255.255.255",
  "::127.0.0.1", "::8.8.8.8", "::0.0.0.2", "::a00:1",
  "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::169.254.169.254", "64:ff9b::192.168.0.1",
  "64:ff9b:1::1", "64:ff9b:1:2:3:4:5:6",
  "100::1", "100::", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:1::1", "2001:1ff::1",
  "2001:db8::1", "2001:0db8:ffff::1", "3fff::1", "3fff:fff:ffff::1",
  "2002:7f00:1::1", "2002:a00:1::", "2002:c0a8:101::1", "2002:a9fe:a9fe::1",
  "5f00::1", "4000::1", "1::1", "8000::1", "e000::1",
];

const PUBLIC_V6 = [
  "2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4001:81b::200e", "2620:fe::fe",
  "2001:200::1", "2400:cb00::1", "3000::1", "3ffe::1",
  "::ffff:8.8.8.8", "::ffff:808:808", "64:ff9b::808:808", "64:ff9b::8.8.8.8",
  "2002:808:808::1", "2001:4860:4860:0:0:0:0:8888",
];

const MALFORMED_V6 = [
  "2001:db8:::1", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "g::1", "::1::2", "::ffff:127.1", "::ffff:01.1.1.1",
  ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "12345::1", "1:2:3:4:5:6:7::8", "::ffff:1.2.3.4.5", "1.2.3.4::", ":::", ":",
];

describe("parseIPv4 / formatIPv4", () => {
  it("parses canonical addresses only", () => {
    expect(parseIPv4("0.0.0.0")).toBe(0);
    expect(parseIPv4("255.255.255.255")).toBe(4294967295);
    expect(parseIPv4("1.2.3.4")).toBe(16909060);
    expect(parseIPv4("01.2.3.4")).toBeNull();
    expect(parseIPv4("1.2.3")).toBeNull();
  });
  it("round-trips", () => {
    for (const ip of ["0.0.0.0", "8.8.8.8", "203.0.113.5", "255.255.255.255"]) {
      expect(formatIPv4(parseIPv4(ip) ?? -1)).toBe(ip);
    }
  });
});

describe("parseIPv6 / formatIPv6 / maskIPv6", () => {
  it("parses compressed, expanded and embedded-v4 forms to the same groups", () => {
    const expected = [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1];
    expect(parseIPv6("2001:db8::1")).toEqual(expected);
    expect(parseIPv6("2001:0db8:0000:0000:0000:0000:0000:0001")).toEqual(expected);
    expect(parseIPv6("2001:DB8:0:0:0:0:0:1")).toEqual(expected);
    expect(parseIPv6("::ffff:1.2.3.4")).toEqual([0, 0, 0, 0, 0, 0xffff, 0x102, 0x304]);
    expect(parseIPv6("::")).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
  });
  it("rejects malformed text", () => {
    for (const bad of MALFORMED_V6) expect(parseIPv6(bad), bad).toBeNull();
  });
  it("formats per RFC 5952", () => {
    expect(formatIPv6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])).toBe("2001:db8::1");
    expect(formatIPv6([0, 0, 0, 0, 0, 0, 0, 0])).toBe("::");
    expect(formatIPv6([0, 0, 0, 0, 0, 0, 0, 1])).toBe("::1");
    expect(formatIPv6([1, 0, 0, 2, 0, 0, 0, 3])).toBe("1:0:0:2::3");
    expect(formatIPv6([1, 0, 2, 0, 3, 0, 4, 0])).toBe("1:0:2:0:3:0:4:0");
    expect(formatIPv6([0x2606, 0x4700, 0, 0, 0, 0, 0, 0])).toBe("2606:4700::");
  });
  it("masks to a prefix", () => {
    expect(maskIPv6([0x2606, 0x4700, 0x1234, 0x5678, 1, 2, 3, 4], 32)).toEqual([0x2606, 0x4700, 0, 0, 0, 0, 0, 0]);
    expect(maskIPv6([0x2606, 0x4777, 0, 0, 0, 0, 0, 1], 28)).toEqual([0x2606, 0x4770, 0, 0, 0, 0, 0, 0]);
    expect(maskIPv6([0xffff, 0xffff, 0, 0, 0, 0, 0, 1], 128)).toEqual([0xffff, 0xffff, 0, 0, 0, 0, 0, 1]);
  });
});

describe("isBlockedIp", () => {
  it.each(BLOCKED_V4)("blocks IPv4 %s", (ip) => expect(isBlockedIp(ip)).toBe(true));
  it.each(PUBLIC_V4)("allows public IPv4 %s", (ip) => expect(isBlockedIp(ip)).toBe(false));
  it.each(NON_CANONICAL)("blocks non-canonical / non-IP literal %j", (ip) => expect(isBlockedIp(ip)).toBe(true));
  it.each(BLOCKED_V6)("blocks IPv6 %s", (ip) => expect(isBlockedIp(ip)).toBe(true));
  it.each(PUBLIC_V6)("allows public IPv6 %s", (ip) => expect(isBlockedIp(ip)).toBe(false));
  it.each(MALFORMED_V6)("blocks malformed IPv6 %j", (ip) => expect(isBlockedIp(ip)).toBe(true));

  it("fails closed for non-strings", () => {
    expect(isBlockedIp(undefined as unknown as string)).toBe(true);
    expect(isBlockedIp(null as unknown as string)).toBe(true);
    expect(isBlockedIp(127 as unknown as string)).toBe(true);
  });
});

describe("range overlap helpers", () => {
  it("detects IPv4 ranges that touch blocked space", () => {
    expect(ipv4RangeTouchesBlocked(parseIPv4("10.1.0.0") ?? 0, parseIPv4("10.1.255.255") ?? 0)).toBe(true);
    expect(ipv4RangeTouchesBlocked(parseIPv4("8.0.0.0") ?? 0, parseIPv4("8.255.255.255") ?? 0)).toBe(false);
    expect(ipv4RangeTouchesBlocked(parseIPv4("172.0.0.0") ?? 0, parseIPv4("172.255.255.255") ?? 0)).toBe(true);
    expect(ipv4RangeTouchesBlocked(parseIPv4("203.0.112.0") ?? 0, parseIPv4("203.0.112.255") ?? 0)).toBe(false);
  });
  it("detects IPv6 prefixes that touch blocked space", () => {
    expect(ipv6PrefixTouchesBlocked([0x2606, 0x4700, 0, 0, 0, 0, 0, 0], 32)).toBe(false);
    expect(ipv6PrefixTouchesBlocked([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32)).toBe(true);
    expect(ipv6PrefixTouchesBlocked([0x2001, 0, 0, 0, 0, 0, 0, 0], 16)).toBe(true);
    expect(ipv6PrefixTouchesBlocked([0xfd00, 0, 0, 0, 0, 0, 0, 0], 16)).toBe(true);
    expect(ipv6PrefixTouchesBlocked([0x2000, 0, 0, 0, 0, 0, 0, 0], 3)).toBe(true);
    expect(ipv6PrefixTouchesBlocked([0, 0, 0, 0, 0, 0, 0, 0], 2)).toBe(true);
  });
});

const ALLOWED = ["api.example.com", "Other.Example.org"];

function blockedKind(fn: () => unknown): void {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(HttpError);
    expect((e as HttpError).kind).toBe("blocked");
    expect((e as HttpError).retryable).toBe(false);
    return;
  }
  throw new Error("expected a blocked HttpError");
}

describe("assertAllowedUrl", () => {
  it("accepts allowlisted https URLs and normalizes", () => {
    expect(assertAllowedUrl("https://api.example.com/v1/x?q=1", ALLOWED).href).toBe("https://api.example.com/v1/x?q=1");
    expect(assertAllowedUrl("https://API.EXAMPLE.COM/path", ALLOWED).hostname).toBe("api.example.com");
    expect(assertAllowedUrl("https://other.example.org/", ALLOWED).hostname).toBe("other.example.org");
    expect(assertAllowedUrl("https://api.example.com:443/", ALLOWED).port).toBe("");
    expect(assertAllowedUrl("https://api.example.com/a#frag", ALLOWED).hash).toBe("");
  });

  it.each([
    ["http scheme", "http://api.example.com/"],
    ["ftp scheme", "ftp://api.example.com/"],
    ["javascript scheme", "javascript:alert(1)"],
    ["data scheme", "data:text/plain,hi"],
    ["file scheme", "file:///etc/passwd"],
    ["scheme-relative", "//api.example.com/"],
    ["relative", "/v1/x"],
    ["empty", ""],
    ["userinfo", "https://user:pw@api.example.com/"],
    ["userinfo only user", "https://user@api.example.com/"],
    ["userinfo host confusion", "https://api.example.com@evil.example.net/"],
    ["non-443 port", "https://api.example.com:8443/"],
    ["port 80", "https://api.example.com:80/"],
    ["host not allowlisted", "https://evil.example.net/"],
    ["subdomain of allowed", "https://x.api.example.com/"],
    ["suffix trick", "https://api.example.com.evil.net/"],
    ["prefix trick", "https://evilapi.example.com/"],
    ["allowed host only in path", "https://evil.net/api.example.com"],
    ["allowed host only in path after @", "https://evil.net/@api.example.com"],
    ["trailing-dot host", "https://api.example.com./"],
    ["backslash", "https://api.example.com\\@evil.net/"],
    ["whitespace", "https://api.example.com/a b"],
    ["newline", "https://api.example.com/\nhttp://evil.net"],
    ["tab", "https://api.example.com\t/"],
    ["null byte", "https://api.example.com/\u0000"],
    ["IPv4 literal", "https://93.184.216.34/"],
    ["loopback", "https://127.0.0.1/"],
    ["decimal IPv4", "https://2130706433/"],
    ["hex IPv4", "https://0x7f.0.0.1/"],
    ["short IPv4", "https://127.1/"],
    ["IPv6 literal", "https://[::1]/"],
    ["IPv6 mapped literal", "https://[::ffff:127.0.0.1]/"],
    ["unicode homograph host", "https://Αpi.example.com/"],
    ["garbage", "not a url"],
  ])("rejects %s", (_name, url) => blockedKind(() => assertAllowedUrl(url, ALLOWED)));

  it("rejects overlong URLs and non-strings", () => {
    blockedKind(() => assertAllowedUrl(`https://api.example.com/${"a".repeat(2100)}`, ALLOWED));
    blockedKind(() => assertAllowedUrl(undefined as unknown as string, ALLOWED));
  });

  it("rejects everything when the allowlist is empty", () => {
    blockedKind(() => assertAllowedUrl("https://api.example.com/", []));
  });

  it("never echoes the query string (which may hold API keys) in errors", () => {
    try {
      assertAllowedUrl("https://evil.net/?apikey=SECRET123", ALLOWED);
    } catch (e) {
      expect((e as Error).message).not.toContain("SECRET123");
    }
  });
});

describe("assertValidAllowlist", () => {
  it("accepts exact lowercase hostnames", () => {
    expect(() => assertValidAllowlist(["crt.sh", "api.github.com", "internetdb.shodan.io"])).not.toThrow();
  });
  it.each([[[]], [["*.example.com"]], [["Example.com"]], [["1.2.3.4"]], [["localhost"]], [[""]], [["a b.com"]], [["https://x.com"]], [["x.com/"]], [["x.com:443"]]])(
    "rejects %j",
    (hosts) => expect(() => assertValidAllowlist(hosts)).toThrow(TypeError),
  );
});
