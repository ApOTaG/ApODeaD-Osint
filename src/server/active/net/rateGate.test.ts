// @part A2 Net primitives and findings types | author: writer-A2
import { describe, expect, it } from "vitest";
import { createRateGate, normalizeGateKey } from "./rateGate";

function clock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

const k = (ownerId: string, host: string) => ({ ownerId, host });

describe("createRateGate", () => {
  it("allows a burst, then refuses with an exact retry-after, then refills", () => {
    const c = clock();
    const gate = createRateGate({ perOwner: { requests: 10, perMs: 3_600_000 } }, { now: c.now });
    for (let i = 0; i < 10; i++) expect(gate.take(k("o1", "a.example.com")).allowed).toBe(true);
    const refused = gate.take(k("o1", "a.example.com"));
    expect(refused).toEqual({ allowed: false, scope: "owner", retryAfterMs: 360_000 });
    c.advance(359_999);
    expect(gate.take(k("o1", "a.example.com")).allowed).toBe(false);
    c.advance(1);
    expect(gate.take(k("o1", "a.example.com")).allowed).toBe(true);
    expect(gate.take(k("o1", "a.example.com")).allowed).toBe(false);
  });

  it("keeps owners independent", () => {
    const gate = createRateGate({ perOwner: { requests: 1, perMs: 1000 } }, { now: clock().now });
    expect(gate.take(k("a", "x.example.com")).allowed).toBe(true);
    expect(gate.take(k("a", "x.example.com")).allowed).toBe(false);
    expect(gate.take(k("b", "x.example.com")).allowed).toBe(true);
  });

  it("applies a per-host bucket across owners and names the scope", () => {
    const gate = createRateGate({ perHost: { requests: 2, perMs: 1000 } }, { now: clock().now });
    expect(gate.take(k("a", "x.example.com")).allowed).toBe(true);
    expect(gate.take(k("b", "x.example.com")).allowed).toBe(true);
    expect(gate.take(k("c", "x.example.com"))).toMatchObject({ allowed: false, scope: "host" });
    expect(gate.take(k("c", "y.example.com")).allowed).toBe(true);
  });

  it("enforces a pair cooldown (1 per 15 s per owner+value)", () => {
    const c = clock();
    const gate = createRateGate({ perPair: { requests: 1, perMs: 15_000 }, perOwner: { requests: 10, perMs: 3_600_000 } }, { now: c.now });
    expect(gate.take(k("o", "x.example.com")).allowed).toBe(true);
    expect(gate.take(k("o", "x.example.com"))).toEqual({ allowed: false, scope: "pair", retryAfterMs: 15_000 });
    expect(gate.take(k("o", "y.example.com")).allowed).toBe(true);
    c.advance(15_000);
    expect(gate.take(k("o", "x.example.com")).allowed).toBe(true);
  });

  it("does not consume any bucket when one of them refuses", () => {
    const c = clock();
    const gate = createRateGate({ perOwner: { requests: 5, perMs: 1000 }, perHost: { requests: 1, perMs: 1_000_000 } }, { now: c.now });
    expect(gate.take(k("o", "x.example.com")).allowed).toBe(true);
    for (let i = 0; i < 20; i++) expect(gate.take(k("o", "x.example.com")).allowed).toBe(false);
    // The owner bucket still has 4 tokens: other hosts are not penalized by the refused attempts.
    for (let i = 0; i < 4; i++) expect(gate.take(k("o", `h${i}.example.com`)).allowed).toBe(true);
    expect(gate.take(k("o", "z.example.com"))).toMatchObject({ allowed: false, scope: "owner" });
  });

  it("reports the longest wait when several buckets refuse", () => {
    const gate = createRateGate({ perOwner: { requests: 1, perMs: 10_000 }, perHost: { requests: 1, perMs: 60_000 } }, { now: clock().now });
    gate.take(k("o", "x.example.com"));
    expect(gate.take(k("o", "x.example.com"))).toEqual({ allowed: false, scope: "host", retryAfterMs: 60_000 });
  });

  it("peek never consumes", () => {
    const gate = createRateGate({ perOwner: { requests: 1, perMs: 1000 } }, { now: clock().now });
    for (let i = 0; i < 5; i++) expect(gate.peek(k("o", "x.example.com")).allowed).toBe(true);
    expect(gate.take(k("o", "x.example.com")).allowed).toBe(true);
    expect(gate.peek(k("o", "x.example.com")).allowed).toBe(false);
  });

  it("supports costs and refuses a cost above capacity forever", () => {
    const gate = createRateGate({ perOwner: { requests: 100, perMs: 1000, burst: 100 } }, { now: clock().now });
    expect(gate.take(k("o", "x.example.com"), 60).allowed).toBe(true);
    expect(gate.take(k("o", "x.example.com"), 60)).toMatchObject({ allowed: false, retryAfterMs: 200 });
    expect(gate.take(k("o", "x.example.com"), 101)).toMatchObject({ allowed: false, retryAfterMs: Number.POSITIVE_INFINITY });
    expect(() => gate.take(k("o", "x.example.com"), 0)).toThrow(RangeError);
    expect(() => gate.take(k("o", "x.example.com"), Number.NaN)).toThrow(RangeError);
  });

  it("respelling a host does not buy a second budget", () => {
    const gate = createRateGate({ perHost: { requests: 1, perMs: 1_000_000 } }, { now: clock().now });
    expect(gate.take(k("o", "Bücher.Example.")).allowed).toBe(true);
    for (const h of ["bücher.example", "XN--BCHER-KVA.EXAMPLE", " xn--bcher-kva.example. "]) expect(gate.take(k("p", h)).allowed).toBe(false);
    expect(normalizeGateKey("WWW.Example.COM.")).toBe("www.example.com");
  });

  it("bounds memory by evicting the least recently used keys", () => {
    const gate = createRateGate({ perOwner: { requests: 1, perMs: 1000 }, perHost: { requests: 1, perMs: 1000 } }, { now: clock().now, maxKeys: 50 });
    for (let i = 0; i < 500; i++) gate.take(k(`o${i}`, `h${i}.example.com`));
    expect(gate.size().owner).toBeLessThanOrEqual(50);
    expect(gate.size().host).toBeLessThanOrEqual(50);
  });

  it("with no buckets configured everything is allowed", () => {
    const gate = createRateGate({});
    expect(gate.take(k("o", "x.example.com"))).toEqual({ allowed: true });
    expect(gate.size()).toEqual({ owner: 0, host: 0, pair: 0 });
  });

  it("validates bucket specs", () => {
    expect(() => createRateGate({ perOwner: { requests: 0, perMs: 1000 } })).toThrow(RangeError);
    expect(() => createRateGate({ perOwner: { requests: 1, perMs: 0 } })).toThrow(RangeError);
    expect(() => createRateGate({ perOwner: { requests: 1, perMs: 1000, burst: 0.5 } })).toThrow(RangeError);
  });

  it("asPinnedHook maps the hostname to the host key and returns a boolean", () => {
    const gate = createRateGate({ perPair: { requests: 1, perMs: 15_000 } }, { now: clock().now });
    const hook = gate.asPinnedHook();
    expect(hook({ ownerId: "o", hostname: "x.example.com" })).toBe(true);
    expect(hook({ ownerId: "o", hostname: "X.EXAMPLE.COM" })).toBe(false);
  });

  // @fix RA-m15 | author: writer-A2
  describe("key flooding cannot erase debt", () => {
    it("refused calls and peeks do not insert keys", () => {
      const gate = createRateGate({ perHost: { requests: 1, perMs: 1_000_000 } }, { now: clock().now });
      gate.take(k("o", "victim.example.com"));
      for (let i = 0; i < 100; i++) {
        gate.take(k("o", "victim.example.com"));
        gate.peek(k(`p${i}`, `peek${i}.example.com`));
      }
      expect(gate.size()).toEqual({ owner: 0, host: 1, pair: 0 });
    });

    it("an exhausted host bucket survives a flood of other hosts and owners (maxKeys 50)", () => {
      const c = clock();
      const gate = createRateGate({ perHost: { requests: 1, perMs: 1_000_000 }, perOwner: { requests: 1000, perMs: 1000 } }, { now: c.now, maxKeys: 50 });
      expect(gate.take(k("o", "victim.example.com")).allowed).toBe(true);
      expect(gate.take(k("o", "victim.example.com")).allowed).toBe(false);
      let refusedNew = 0;
      for (let i = 0; i < 500; i++) {
        const d = gate.take(k(`sybil${i}`, `h${i}.example.com`));
        if (!d.allowed) refusedNew++;
        expect(gate.take(k("o", "victim.example.com")).allowed).toBe(false);
      }
      expect(refusedNew).toBeGreaterThan(400); // new hosts are refused once the map is full of indebted buckets
      expect(gate.size().host).toBeLessThanOrEqual(50);
      expect(gate.take(k("o", "victim.example.com")).allowed).toBe(false);
    });

    // @fix RA2-n11 | author: writer-A2
    it("a flood against a full map is refused in O(1) per request and recovers exactly when a slot refills", () => {
      const c = clock();
      const gate = createRateGate({ perOwner: { requests: 10, perMs: 3_600_000, burst: 1 } }, { now: c.now, maxKeys: 2000 });
      for (let i = 0; i < 2000; i++) expect(gate.take(k(`o${i}`, "x.example.com")).allowed).toBe(true);
      const started = performance.now();
      let retry = 0;
      for (let i = 0; i < 20_000; i++) {
        const d = gate.take(k(`flood${i}`, "x.example.com"));
        expect(d.allowed).toBe(false);
        if (!d.allowed) retry = d.retryAfterMs;
      }
      expect(performance.now() - started).toBeLessThan(1500);
      expect(retry).toBeGreaterThan(0);
      expect(gate.size().owner).toBe(2000);
      c.advance(retry - 1);
      expect(gate.take(k("late", "x.example.com")).allowed).toBe(false);
      c.advance(1);
      expect(gate.take(k("late", "x.example.com")).allowed).toBe(true);
    });

    it("evicts only buckets that have refilled, so capacity frees up with time", () => {
      const c = clock();
      const gate = createRateGate({ perHost: { requests: 1, perMs: 1000 } }, { now: c.now, maxKeys: 3 });
      for (const h of ["a", "b", "c"]) expect(gate.take(k("o", `${h}.example.com`)).allowed).toBe(true);
      const refused = gate.take(k("o", "d.example.com"));
      expect(refused).toMatchObject({ allowed: false, scope: "host" });
      expect(refused.allowed === false && refused.retryAfterMs).toBeGreaterThan(0);
      expect(gate.take(k("o", "a.example.com")).allowed).toBe(false); // existing key keeps its debt
      c.advance(1000);
      expect(gate.take(k("o", "d.example.com")).allowed).toBe(true); // a refilled bucket was evicted to make room
      expect(gate.size().host).toBe(3);
    });
  });
});
