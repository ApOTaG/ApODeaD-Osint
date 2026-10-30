// @part A2 Net primitives and findings types | author: writer-A2
import { describe, expect, it, vi } from "vitest";
import type { DohAddressLookup, DohClient } from "../../core/dohQuery";
import { compareAddressSets, createResolver, learnOwnHostAddresses, type ResolvedHost } from "./resolve";
import { createOwnHostGuard } from "./ownHost";

const PUB1 = "93.184.216.34";
const PUB2 = "93.184.216.35";
const PUB6 = "2606:2800:220:1:248:1893:25c8:1946";

const dohAnswer = (...values: string[]): DohAddressLookup => ({ outcome: "answer", values, consulted: ["cloudflare"], cnameChain: [] });
const dohNone = (outcome: "empty" | "nxdomain" | "unavailable"): DohAddressLookup => ({ outcome, values: [], consulted: [], cnameChain: [] });

function setup(opts: { system?: string[] | Error; doh?: DohAddressLookup | Error; guardOpts?: Parameters<typeof createOwnHostGuard>[0] } = {}) {
  const guard = createOwnHostGuard(opts.guardOpts ?? { appUrl: "https://scanner.example.org:3000" }, { interfaces: () => ["192.168.1.5"] });
  const systemLookup = vi.fn(async (): Promise<string[]> => {
    if (opts.system instanceof Error) throw opts.system;
    return opts.system ?? [PUB1];
  });
  const addresses = vi.fn(async (): Promise<DohAddressLookup> => {
    if (opts.doh instanceof Error) throw opts.doh;
    return opts.doh ?? dohAnswer(PUB1);
  });
  const doh: Pick<DohClient, "addresses"> = { addresses };
  const resolver = createResolver({ guard, doh, systemLookup, now: () => 42 });
  return { resolver, guard, systemLookup, addresses };
}

describe("resolvePublic", () => {
  it("returns the public addresses (canonical, de-duplicated, resolver order) with metadata", async () => {
    const s = setup({ system: [PUB2, PUB1, PUB2, "2606:2800:0220:0001:0248:1893:25c8:1946"], doh: { ...dohAnswer(PUB1, PUB6), cnameChain: ["lb.cdn.example.net"] } });
    const r = await s.resolver.resolvePublic("WWW.Customer.com.");
    expect(r).toEqual({
      ok: true,
      value: {
        host: "www.customer.com",
        addresses: [PUB2, PUB1, PUB6],
        dohAddresses: [PUB1, PUB6],
        cnameChain: ["lb.cdn.example.net"],
        corroborated: true,
        resolvedAt: 42,
      },
    });
    expect(s.systemLookup).toHaveBeenCalledWith("www.customer.com");
  });

  it("flags answers that DoH does not corroborate", async () => {
    const r = await setup({ system: [PUB1], doh: dohAnswer(PUB2) }).resolver.resolvePublic("a.customer.com");
    expect(r.ok && r.value.corroborated).toBe(false);
  });

  it.each(["10.0.0.7", "127.0.0.1", "169.254.169.254", "168.63.129.16", "100.64.0.9", "::1", "fd00::1", "::ffff:10.0.0.1", "192.168.1.5", "0177.0.0.1", "2130706433"])(
    "refuses the whole name when the system resolver includes %s next to a public address",
    async (bad) => {
      const r = await setup({ system: [PUB1, bad] }).resolver.resolvePublic("a.customer.com");
      expect(r).toMatchObject({ ok: false, code: "blocked_address" });
      expect(r.ok === false && r.blocked.map((b) => b.ip)).toHaveLength(1);
    },
  );

  it("refuses when DoH returns a forbidden address even if the system resolver looks clean", async () => {
    const r = await setup({ system: [PUB1], doh: dohAnswer(PUB1, "10.1.1.1") }).resolver.resolvePublic("a.customer.com");
    expect(r).toMatchObject({ ok: false, code: "blocked_address", blocked: [{ ip: "10.1.1.1", reason: "private" }] });
  });

  it("refuses the app's own address (interface) with reason own_address", async () => {
    const r = await setup({ system: ["192.168.1.5"] }).resolver.resolvePublic("a.customer.com");
    expect(r).toMatchObject({ ok: false, code: "blocked_address" });
    const learned = setup({ system: [PUB1], guardOpts: { scannerIp: PUB1 } });
    expect(await learned.resolver.resolvePublic("a.customer.com")).toMatchObject({ ok: false, code: "blocked_address", blocked: [{ reason: "own_address" }] });
  });

  it("refuses names the system resolver knows but DoH does not (split horizon)", async () => {
    for (const outcome of ["empty", "nxdomain"] as const) {
      const r = await setup({ doh: dohNone(outcome) }).resolver.resolvePublic("intranet-only.customer.com");
      expect(r).toMatchObject({ ok: false, code: "split_horizon" });
    }
  });

  it("reports dns_unresolved when nothing resolves or DoH is down", async () => {
    expect(await setup({ system: [], doh: dohNone("nxdomain") }).resolver.resolvePublic("gone.customer.com")).toMatchObject({ ok: false, code: "dns_unresolved" });
    expect(await setup({ system: new Error("ENOTFOUND") }).resolver.resolvePublic("gone.customer.com")).toMatchObject({ ok: false, code: "dns_unresolved" });
    expect(await setup({ doh: dohNone("unavailable") }).resolver.resolvePublic("a.customer.com")).toMatchObject({ ok: false, code: "dns_unresolved" });
  });

  it("refuses unusable and internal names before any lookup", async () => {
    const s = setup();
    for (const h of ["", "10.0.0.1", "localhost", "db.internal", "0x7f.1", "a b.example.com"]) {
      expect(await s.resolver.resolvePublic(h)).toMatchObject({ ok: false, code: "invalid_host" });
    }
    expect(await s.resolver.resolvePublic("scanner.example.org")).toMatchObject({ ok: false, code: "own_host" });
    expect(s.systemLookup).not.toHaveBeenCalled();
    expect(s.addresses).not.toHaveBeenCalled();
  });

  it("stops waiting when the signal aborts", async () => {
    const ctl = new AbortController();
    const hang = new Promise<string[]>(() => undefined);
    const guard = createOwnHostGuard({}, { interfaces: () => [] });
    const resolver = createResolver({ guard, doh: { addresses: () => new Promise<DohAddressLookup>(() => undefined) }, systemLookup: () => hang });
    const pending = resolver.resolvePublic("a.customer.com", { signal: ctl.signal });
    ctl.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });

  it("adapts to pinnedHttp: addresses on success, coarse codes otherwise", async () => {
    const ctl = new AbortController();
    const ok = await setup().resolver.forPinnedHttp()("a.customer.com", ctl.signal);
    expect(ok).toEqual({ ok: true, addresses: [PUB1] });
    expect(await setup({ system: ["10.0.0.1"] }).resolver.forPinnedHttp()("a.customer.com", ctl.signal)).toEqual({ ok: false, code: "blocked_address" });
    expect(await setup({ doh: dohNone("empty") }).resolver.forPinnedHttp()("a.customer.com", ctl.signal)).toEqual({ ok: false, code: "dns_unresolved" });
    expect(await setup().resolver.forPinnedHttp()("scanner.example.org", ctl.signal)).toEqual({ ok: false, code: "blocked_address" });
  });

  // @fix RA-m13 | author: writer-A2
  it("pins only addresses that the system resolver and DoH agree on", async () => {
    const ctl = new AbortController();
    const agree = setup({ system: [PUB2, PUB1], doh: dohAnswer(PUB1) });
    expect(await agree.resolver.forPinnedHttp()("a.customer.com", ctl.signal)).toEqual({ ok: true, addresses: [PUB1] });
    const disagree = setup({ system: [PUB1], doh: dohAnswer(PUB2) });
    expect(await disagree.resolver.forPinnedHttp()("a.customer.com", ctl.signal)).toEqual({ ok: false, code: "dns_unresolved" });
    // resolvePublic itself still reports the uncorroborated answer, with the flag, for callers that accept it.
    const r = await disagree.resolver.resolvePublic("a.customer.com");
    expect(r.ok && r.value.corroborated).toBe(false);
  });

  it("refuses a name whose CNAME chain reaches one of the app's own hosts", async () => {
    const s = setup({ doh: { ...dohAnswer(PUB1), cnameChain: ["edge.cdn.example.net", "scanner.example.org"] } });
    expect(await s.resolver.resolvePublic("a.customer.com")).toMatchObject({ ok: false, code: "own_host" });
    expect(await s.resolver.forPinnedHttp()("a.customer.com", new AbortController().signal)).toEqual({ ok: false, code: "blocked_address" });
  });
});

describe("re-resolution (DNS rebinding check)", () => {
  const prev: ResolvedHost = { host: "a.customer.com", addresses: [PUB1, PUB2], dohAddresses: [PUB1], cnameChain: [], corroborated: true, resolvedAt: 1 };

  it("compareAddressSets: stable for equal or subset answers, changed for new public addresses, failed when empty", () => {
    expect(compareAddressSets([PUB1, PUB2], [PUB2, PUB1])).toEqual({ verdict: "stable", added: [], removed: [], forbidden: [] });
    expect(compareAddressSets([PUB1, PUB2], [PUB1])).toEqual({ verdict: "stable", added: [], removed: [PUB2], forbidden: [] });
    expect(compareAddressSets([PUB1], [PUB1, PUB2])).toEqual({ verdict: "changed", added: [PUB2], removed: [], forbidden: [] });
    expect(compareAddressSets([PUB1], [PUB6])).toMatchObject({ verdict: "changed", added: [PUB6], removed: [PUB1] });
    expect(compareAddressSets([PUB1], [])).toMatchObject({ verdict: "failed" });
    expect(compareAddressSets(["2606:2800:0220:1::1"], ["2606:2800:220:1::1"]).verdict).toBe("stable");
  });

  it("recheck: stable, changed, rebinding to a private address, and failure", async () => {
    expect((await setup({ system: [PUB1], doh: dohAnswer(PUB1) }).resolver.recheck(prev)).verdict).toBe("stable");
    expect(await setup({ system: [PUB1, "93.184.216.77"], doh: dohAnswer(PUB1) }).resolver.recheck(prev)).toMatchObject({ verdict: "changed", added: ["93.184.216.77"] });
    expect(await setup({ system: ["127.0.0.1"], doh: dohAnswer(PUB1) }).resolver.recheck(prev)).toMatchObject({ verdict: "rebinding", forbidden: ["127.0.0.1"] });
    expect(await setup({ system: [PUB1, "169.254.169.254"] }).resolver.recheck(prev)).toMatchObject({ verdict: "rebinding" });
    expect(await setup({ system: [], doh: dohNone("nxdomain") }).resolver.recheck(prev)).toMatchObject({ verdict: "failed" });
    expect(await setup({ doh: new Error("boom") }).resolver.recheck(prev)).toMatchObject({ verdict: "failed" });
  });

  it("simulated rebinding: first answer public, second answer private", async () => {
    let n = 0;
    const guard = createOwnHostGuard({}, { interfaces: () => [] });
    const resolver = createResolver({
      guard,
      doh: { addresses: async () => dohAnswer(PUB1) },
      systemLookup: async () => (n++ === 0 ? [PUB1] : ["10.0.0.1"]),
    });
    const first = await resolver.resolvePublic("a.customer.com");
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect((await resolver.recheck(first.value)).verdict).toBe("rebinding");
  });
});

describe("learnOwnHostAddresses", () => {
  it("adds the addresses of the app's own hostnames to the guard and survives lookup failures", async () => {
    const guard = createOwnHostGuard({ appUrl: "https://scan.example.org", allowedHosts: ["broken.example.org"] }, { interfaces: () => [] });
    const lookup = vi.fn(async (h: string) => {
      if (h === "broken.example.org") throw new Error("ENOTFOUND");
      return [PUB2];
    });
    expect(guard.isOwnAddress(PUB2)).toBe(false);
    expect(await learnOwnHostAddresses(guard, lookup)).toBe(1);
    expect(guard.isOwnAddress(PUB2)).toBe(true);
    expect(guard.isForbiddenAddress(PUB2)).toBe(true);
  });
});
