// @part A2 Net primitives and findings types | author: writer-A2
import { describe, expect, it } from "vitest";
import { createOwnHostGuard, describeForbiddenAddress, hostFromUrlish, type ForbiddenReason } from "./ownHost";

describe("describeForbiddenAddress", () => {
  const table: [string, ForbiddenReason | null][] = [
    ["93.184.216.34", null],
    ["1.1.1.1", null],
    ["2606:2800:220:1:248:1893:25c8:1946", null],
    ["127.0.0.1", "loopback"],
    ["127.255.255.254", "loopback"],
    ["::1", "loopback"],
    ["::ffff:127.0.0.1", "loopback"],
    ["10.1.2.3", "private"],
    ["172.16.0.1", "private"],
    ["172.31.255.255", "private"],
    ["192.168.1.1", "private"],
    ["fd12:3456::1", "private"],
    ["fc00::1", "private"],
    ["::ffff:192.168.0.9", "private"],
    ["169.254.1.1", "link_local"],
    ["fe80::1", "link_local"],
    ["fe80::1%eth0", "link_local"],
    ["2001:4860:4860::8888%eth0", "invalid"],
    ["93.184.216.34%eth0", "invalid"],
    ["100.64.0.1", "cgnat"],
    ["100.127.255.255", "cgnat"],
    ["224.0.0.1", "multicast"],
    ["239.255.255.250", "multicast"],
    ["ff02::1", "multicast"],
    ["0.0.0.0", "reserved"],
    ["255.255.255.255", "reserved"],
    ["240.0.0.1", "reserved"],
    ["198.18.0.1", "reserved"],
    ["192.0.2.1", "reserved"],
    ["2001:db8::1", "reserved"],
    ["::", "reserved"],
    ["64:ff9b::7f00:1", "reserved"],
    ["169.254.169.254", "metadata"],
    ["169.254.170.2", "metadata"],
    ["168.63.129.16", "metadata"],
    ["100.100.100.200", "metadata"],
    ["fd00:ec2::254", "metadata"],
    ["::ffff:169.254.169.254", "metadata"],
    ["127.1", "invalid"],
    ["0177.0.0.1", "invalid"],
    ["0x7f.0.0.1", "invalid"],
    ["2130706433", "invalid"],
    ["[::1]", "invalid"],
    ["example.com", "invalid"],
    ["", "invalid"],
  ];
  it.each(table)("%s -> %s", (ip, reason) => {
    expect(describeForbiddenAddress(ip)).toBe(reason);
  });

  it("is total over non-string input", () => {
    expect(describeForbiddenAddress(undefined as unknown as string)).toBe("invalid");
    expect(describeForbiddenAddress(null as unknown as string)).toBe("invalid");
  });
});

describe("hostFromUrlish", () => {
  it.each([
    ["https://Scan.Example.com:3000/path?x=1", "scan.example.com"],
    ["http://user:pw@host.example.org:8080", "host.example.org"],
    ["redis://:secret@cache.example.net:6379/0", "cache.example.net"],
    ["app.example.com:3000", "app.example.com"],
    ["app.example.com", "app.example.com"],
    ["APP.EXAMPLE.COM.", "app.example.com"],
    ["[::1]:3000", "::1"],
    ["http://[2001:db8::1]:80/", "2001:db8::1"],
    ["203.0.113.9:3000", "203.0.113.9"],
    ["2001:db8::5", "2001:db8::5"],
    ["bücher.example", "xn--bcher-kva.example"],
  ])("%s -> %s", (input, out) => expect(hostFromUrlish(input)).toBe(out));

  it.each(["", "   ", "http://", "a b.example", "http://exa mple.com"])("rejects %j", (input) => expect(hostFromUrlish(input)).toBeNull());
});

describe("createOwnHostGuard", () => {
  const guard = createOwnHostGuard(
    {
      appUrl: "https://scan.example.com:3000",
      allowedHosts: ["app.example.com:3000", "localhost:3000", "203.0.113.9"],
      redisUrl: "redis://:pw@cache.example.net:6379/0",
      scannerIp: "198.51.100.77",
      extraHostnames: ["Extra.Example.Org."],
      extraAddresses: ["2001:db8::dead"],
    },
    { interfaces: () => ["192.168.1.20", "fe80::1%eth0", "93.184.216.99"] },
  );

  it("collects own hostnames from every source and exposes them normalized", () => {
    expect(guard.ownHostnames()).toEqual(["app.example.com", "cache.example.net", "extra.example.org", "localhost", "scan.example.com"]);
    for (const h of ["scan.example.com", "APP.example.com", "cache.example.net.", "extra.example.org", "localhost"]) {
      expect(guard.isOwnHostname(h)).toBe(true);
    }
    expect(guard.isOwnHostname("other.example.com")).toBe(false);
    // Exact hosts only: the scanned customer's tree under the same registrable domain stays scannable.
    expect(guard.isOwnHostname("deep.scan.example.com")).toBe(false);
  });

  it("treats configured IP literals, the scanner IP and interface addresses as own addresses", () => {
    for (const ip of ["203.0.113.9", "198.51.100.77", "2001:db8::dead", "93.184.216.99", "::ffff:93.184.216.99", "2001:0db8:0:0:0:0:0:dead"]) {
      expect(guard.isOwnAddress(ip)).toBe(true);
    }
    expect(guard.isOwnAddress("93.184.216.34")).toBe(false);
    expect(guard.isOwnAddress("not-an-ip")).toBe(false);
  });

  it("checkAddress reports reasons with policy first, then own address", () => {
    expect(guard.checkAddress("93.184.216.34")).toEqual({ forbidden: false });
    expect(guard.checkAddress("93.184.216.99")).toEqual({ forbidden: true, reason: "own_address" });
    expect(guard.checkAddress("10.0.0.1")).toEqual({ forbidden: true, reason: "private" });
    expect(guard.checkAddress("168.63.129.16")).toEqual({ forbidden: true, reason: "metadata" });
    expect(guard.isForbiddenAddress("127.0.0.1")).toBe(true);
    expect(guard.isForbiddenAddress("93.184.216.34")).toBe(false);
    expect(guard.isForbiddenAddress("garbage")).toBe(true);
  });

  it("checkHostname refuses IP literals, internal names and own hosts, and returns the normalized host otherwise", () => {
    expect(guard.checkHostname("WWW.Customer.com.")).toEqual({ forbidden: false, host: "www.customer.com" });
    expect(guard.checkHostname("scan.example.com")).toEqual({ forbidden: true, reason: "own_host" });
    for (const h of ["10.0.0.1", "127.1", "0x7f.1", "2130706433", "[::1]", "::1"]) expect(guard.checkHostname(h)).toEqual({ forbidden: true, reason: "ip_literal" });
    for (const h of ["localhost", "db", "printer.local", "svc.internal", "x.localhost", "corp.lan"]) expect(guard.checkHostname(h)).toEqual({ forbidden: true, reason: "internal_name" });
    for (const h of ["", "a b.example.com", "x/y.example.com"]) expect(guard.checkHostname(h)).toEqual({ forbidden: true, reason: "invalid" });
  });

  it("learns addresses at runtime and ignores invalid literals", () => {
    const g = createOwnHostGuard({}, { interfaces: () => [] });
    expect(g.isOwnAddress("93.184.216.50")).toBe(false);
    g.learnOwnAddresses(["93.184.216.50", "bogus", "0177.0.0.1"]);
    expect(g.isOwnAddress("93.184.216.50")).toBe(true);
    expect(g.isOwnAddress("bogus")).toBe(false);
  });

  it("reads the machine's interfaces on each check by default (no throw)", () => {
    const g = createOwnHostGuard();
    expect(typeof g.isOwnAddress("127.0.0.1")).toBe("boolean");
    expect(g.isForbiddenAddress("127.0.0.1")).toBe(true);
  });

  it("re-reads interfaces so a changed address is picked up", () => {
    let ifaces = ["93.184.216.1"];
    const g = createOwnHostGuard({}, { interfaces: () => ifaces });
    expect(g.isOwnAddress("93.184.216.2")).toBe(false);
    ifaces = ["93.184.216.2"];
    expect(g.isOwnAddress("93.184.216.2")).toBe(true);
  });
});
