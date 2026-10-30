// @part A2 Net primitives and findings types | author: writer-A2
import { EventEmitter } from "node:events";
import type { request as httpsRequest, RequestOptions } from "node:https";
import { describe, expect, it, vi } from "vitest";
import {
  bodyMatches,
  createPinnedHttp as createProductionPinnedHttp,
  ipIdentityKey,
  normalizeVerifyHostname,
  PINNED_LIMITS,
  PinnedTransportError,
  sameIpAddress,
  VERIFY_PATH,
  type PinnedDeps,
  type PinnedResolveResult,
} from "./pinnedHttp";
import {
  createPinnedHttpWithTransport,
  createTestTransport,
  type PinnedTransport,
  type PinnedTransportRequest,
  type PinnedTransportResponse,
} from "./pinnedHttp.testing";

/** Test shim: the facade has no transport hook, so tests build the checker around a fake transport. */
type TestDeps = Omit<PinnedDeps, "rateLimit"> & { transport: PinnedTransport; rateLimit?: PinnedDeps["rateLimit"] };
const createPinnedHttp = ({ transport, rateLimit, ...rest }: TestDeps) => createPinnedHttpWithTransport({ rateLimit: rateLimit ?? (() => true), ...rest }, transport);

const PUBLIC = "93.184.216.34";
const EXPECTED = "apodead-verify=abcDEF123";

describe("normalizeVerifyHostname", () => {
  it.each([
    ["Example.COM", "example.com"],
    ["example.com.", "example.com"],
    ["  www.example.com ", "www.example.com"],
    ["bücher.example", "xn--bcher-kva.example"],
    ["BÜCHER.example.", "xn--bcher-kva.example"],
    ["a-b.c-d.example", "a-b.c-d.example"],
  ])("accepts %s", (input, out) => expect(normalizeVerifyHostname(input)).toBe(out));

  it.each([
    "",
    "a.b",
    "localhost",
    "example",
    "10.0.0.1",
    "127.1",
    "0x7f.0.0.1",
    "2130706433",
    "[::1]",
    "example.com..",
    "-a.example.com",
    "a-.example.com",
    "exa mple.com",
    "example.com/path",
    "example.com:8443",
    "user@example.com",
    "https://example.com",
    "example.com?x=1",
    "*.example.com",
    "a%2eb.example.com",
    "router.local",
    "host.internal",
    "svc.localhost",
    "corp.lan",
    "com",
    "co.uk",
    "github.io",
    "x".repeat(64) + ".example.com",
    `${"a.".repeat(130)}com`,
    "ex\u0000ample.com",
    "example.com\r\nHost: evil.example",
  ])("rejects %j", (input) => expect(normalizeVerifyHostname(input)).toBeNull());

  it("rejects non-strings", () => {
    expect(normalizeVerifyHostname(undefined)).toBeNull();
    expect(normalizeVerifyHostname(42)).toBeNull();
    expect(normalizeVerifyHostname({})).toBeNull();
  });

  it("maps respellings to one key", () => {
    const keys = new Set(["Example.com", "EXAMPLE.COM.", "example.com", "EXAMPLE.com"].map((h) => normalizeVerifyHostname(h)));
    expect(keys.size).toBe(1);
  });
});

describe("ip identity", () => {
  it("treats v4-mapped v6 and non-canonical v6 spellings as the same address", () => {
    expect(sameIpAddress("93.184.216.34", "::ffff:93.184.216.34")).toBe(true);
    expect(sameIpAddress("::ffff:5db8:d822", "93.184.216.34")).toBe(true);
    expect(sameIpAddress("2001:0db8:0:0:0:0:0:1", "2001:db8::1")).toBe(true);
    expect(sameIpAddress("fe80::1%eth0", "fe80::1")).toBe(true);
    expect(sameIpAddress("93.184.216.34", "93.184.216.35")).toBe(false);
    expect(sameIpAddress("2001:db8::1", "2001:db8::2")).toBe(false);
  });

  it("rejects anything that is not a strict literal", () => {
    for (const bad of ["", "127.1", "0177.0.0.1", "example.com", "1.2.3", "::g", "[::1]"]) expect(ipIdentityKey(bad)).toBeNull();
    expect(sameIpAddress("127.1", "127.1")).toBe(false);
  });
});

describe("bodyMatches", () => {
  it("matches the whole trimmed body or any trimmed line", () => {
    expect(bodyMatches(`${EXPECTED}\n`, EXPECTED)).toBe(true);
    expect(bodyMatches(`  ${EXPECTED}  `, EXPECTED)).toBe(true);
    expect(bodyMatches(`# note\r\n${EXPECTED}\r\nmore`, EXPECTED)).toBe(true);
    expect(bodyMatches("﻿" + EXPECTED, EXPECTED)).toBe(true);
  });
  it("does not match substrings, case changes or other tokens", () => {
    expect(bodyMatches(`x${EXPECTED}`, EXPECTED)).toBe(false);
    expect(bodyMatches(`${EXPECTED}x`, EXPECTED)).toBe(false);
    expect(bodyMatches(EXPECTED.toUpperCase(), EXPECTED)).toBe(false);
    expect(bodyMatches("", EXPECTED)).toBe(false);
    expect(bodyMatches("apodead-verify=other", EXPECTED)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------

function fakeTransport(reply: PinnedTransportResponse | Error | ((r: PinnedTransportRequest) => Promise<PinnedTransportResponse>)) {
  const calls: PinnedTransportRequest[] = [];
  const transport: PinnedTransport = {
    get(req) {
      calls.push(req);
      if (typeof reply === "function") return reply(req);
      return reply instanceof Error ? Promise.reject(reply) : Promise.resolve(reply);
    },
  };
  return { transport, calls };
}

const okBody: PinnedTransportResponse = { status: 200, body: EXPECTED, bodyTruncated: false };
const resolveTo = (...addresses: string[]) => vi.fn(async (): Promise<PinnedResolveResult> => ({ ok: true, addresses }));

function make(over: Partial<Parameters<typeof createPinnedHttp>[0]> = {}) {
  const t = fakeTransport(okBody);
  const resolve = resolveTo(PUBLIC);
  const http = createPinnedHttp({ resolve, transport: t.transport, ...over });
  return { http, resolve, ...t };
}
const req = (over: Partial<Parameters<ReturnType<typeof createPinnedHttp>["checkHostFile"]>[0]> = {}) => ({
  ownerId: "owner-1",
  hostname: "www.example.com",
  expected: EXPECTED,
  ...over,
});

describe("createPinnedHttp", () => {
  it("returns only a boolean and a code, and sends the fixed request to the pinned address", async () => {
    const { http, calls } = make();
    const r = await http.checkHostFile(req({ hostname: "WWW.Example.com." }));
    expect(r).toEqual({ ok: true, code: "ok" });
    expect(Object.keys(r).sort()).toEqual(["code", "ok"]);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      hostname: "www.example.com",
      ip: PUBLIC,
      path: VERIFY_PATH,
      maxHeaderBytes: 8192,
      maxBodyBytes: 1024,
    });
    expect(VERIFY_PATH).toBe("/.well-known/apodead-verify.txt");
    expect(calls[0]?.userAgent).toMatch(/^ApODeaD-Osint-Verify/);
  });

  it("pins the first resolved address even if the resolver answers differently later (rebinding)", async () => {
    let n = 0;
    const resolve = vi.fn(async (): Promise<PinnedResolveResult> => ({ ok: true, addresses: n++ === 0 ? [PUBLIC] : ["10.0.0.1"] }));
    const t = fakeTransport(okBody);
    const http = createPinnedHttp({ resolve, transport: t.transport });
    await http.checkHostFile(req());
    expect(t.calls[0]?.ip).toBe(PUBLIC);
    expect(resolve).toHaveBeenCalledTimes(1);
  });

  it("refuses hostnames that are not plain public hostnames before any DNS or socket work", async () => {
    const { http, resolve, calls } = make();
    for (const hostname of ["10.0.0.1", "localhost", "https://example.com", "example.com:443", "a.internal"]) {
      expect(await http.checkHostFile(req({ hostname }))).toEqual({ ok: false, code: "invalid_host" });
    }
    expect(resolve).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);
  });

  it.each([
    ["10.0.0.1"],
    ["127.0.0.1"],
    ["169.254.169.254"],
    ["100.64.0.1"],
    ["::1"],
    ["fd00:ec2::254"],
    ["::ffff:10.0.0.1"],
    ["0177.0.0.1"],
  ])("refuses a resolver answer containing %s", async (bad) => {
    const { http, calls } = make({ resolve: resolveTo(PUBLIC, bad) });
    expect(await http.checkHostFile(req())).toEqual({ ok: false, code: "blocked_address" });
    expect(calls).toHaveLength(0);
  });

  it("applies the own-address predicate on top of the SSRF policy", async () => {
    const { http, calls } = make({ isOwnAddress: (ip) => ip === PUBLIC });
    expect(await http.checkHostFile(req())).toEqual({ ok: false, code: "blocked_address" });
    expect(calls).toHaveLength(0);
  });

  it("maps resolver failures and empty answers to dns_unresolved / blocked_address", async () => {
    for (const [resolve, code] of [
      [vi.fn(async (): Promise<PinnedResolveResult> => ({ ok: false, code: "dns_unresolved" })), "dns_unresolved"],
      [vi.fn(async (): Promise<PinnedResolveResult> => ({ ok: false, code: "blocked_address" })), "blocked_address"],
      [resolveTo(), "dns_unresolved"],
      [vi.fn(async (): Promise<PinnedResolveResult> => Promise.reject(new Error("boom"))), "dns_unresolved"],
    ] as const) {
      const { http, calls } = make({ resolve });
      expect(await http.checkHostFile(req())).toEqual({ ok: false, code });
      expect(calls).toHaveLength(0);
    }
  });

  it("origin proof: connects to the supplied IP, validated, without resolving", async () => {
    const { http, resolve, calls } = make();
    expect(await http.checkHostFile(req({ pinTo: "198.18.0.1" }))).toEqual({ ok: false, code: "blocked_address" });
    expect(await http.checkHostFile(req({ pinTo: "not-an-ip" }))).toEqual({ ok: false, code: "blocked_address" });
    expect(await http.checkHostFile(req({ pinTo: "127.0.0.1" }))).toEqual({ ok: false, code: "blocked_address" });
    expect(calls).toHaveLength(0);
    expect(await http.checkHostFile(req({ pinTo: "203.0.114.7" }))).toEqual({ ok: true, code: "ok" });
    expect(calls[0]?.ip).toBe("203.0.114.7");
    expect(resolve).not.toHaveBeenCalled();
  });

  it.each([
    [{ status: 404, body: "", bodyTruncated: false }, "not_found"],
    [{ status: 301, body: "", bodyTruncated: false }, "not_found"],
    [{ status: 302, body: EXPECTED, bodyTruncated: false }, "not_found"],
    [{ status: 500, body: EXPECTED, bodyTruncated: false }, "not_found"],
    [{ status: 200, body: "something else", bodyTruncated: false }, "token_mismatch"],
    [{ status: 200, body: EXPECTED, bodyTruncated: true }, "token_mismatch"],
  ] as [PinnedTransportResponse, string][])("maps response %j to %s", async (reply, code) => {
    const { http } = make({ transport: fakeTransport(reply).transport });
    expect(await http.checkHostFile(req())).toEqual({ ok: false, code });
  });

  it.each(["tls_error", "timeout", "blocked_address", "network_error"] as const)("maps transport failure %s through unchanged", async (code) => {
    const { http } = make({ transport: fakeTransport(new PinnedTransportError(code)).transport });
    expect(await http.checkHostFile(req())).toEqual({ ok: false, code });
  });

  it("maps unexpected transport exceptions to network_error without leaking the message", async () => {
    const { http } = make({ transport: fakeTransport(new Error("secret internal detail")).transport });
    const r = await http.checkHostFile(req());
    expect(r).toEqual({ ok: false, code: "network_error" });
  });

  it("enforces the total deadline even when resolver or transport ignore the signal", async () => {
    const hang = new Promise<never>(() => undefined);
    const slowTransport = fakeTransport(() => hang).transport;
    const a = make({ transport: slowTransport, deadlineMs: 20 });
    expect(await a.http.checkHostFile(req())).toEqual({ ok: false, code: "timeout" });
    const b = make({ resolve: vi.fn(() => hang), deadlineMs: 20 });
    expect(await b.http.checkHostFile(req())).toEqual({ ok: false, code: "timeout" });
  });

  it("clamps the deadline to 5 seconds", async () => {
    vi.useFakeTimers();
    try {
      const hang = new Promise<never>(() => undefined);
      const { http } = make({ transport: fakeTransport(() => hang).transport, deadlineMs: 60_000 });
      const pending = http.checkHostFile(req());
      await vi.advanceTimersByTimeAsync(PINNED_LIMITS.deadlineMs + 1);
      expect(await pending).toEqual({ ok: false, code: "timeout" });
    } finally {
      vi.useRealTimers();
    }
  });

  it("calls the rate-limit hook with owner and normalized hostname; refusal stops before DNS", async () => {
    const rateLimit = vi.fn(async () => false);
    const { http, resolve, calls } = make({ rateLimit });
    expect(await http.checkHostFile(req({ hostname: "WWW.EXAMPLE.COM." }))).toEqual({ ok: false, code: "rate_limited" });
    expect(rateLimit).toHaveBeenCalledWith({ ownerId: "owner-1", hostname: "www.example.com" });
    expect(resolve).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);
    const allow = make({ rateLimit: () => true });
    expect((await allow.http.checkHostFile(req())).ok).toBe(true);
  });

  it("allows one in-flight check per owner+hostname (respelling does not bypass) and four globally", async () => {
    let release: (r: PinnedTransportResponse) => void = () => undefined;
    const gate = new Promise<PinnedTransportResponse>((r) => (release = r));
    const t = fakeTransport(() => gate);
    const http = createPinnedHttp({ resolve: resolveTo(PUBLIC), transport: t.transport });
    const first = http.checkHostFile(req());
    await Promise.resolve();
    expect(await http.checkHostFile(req({ hostname: "WWW.example.com." }))).toEqual({ ok: false, code: "rate_limited" });
    const others = ["a", "b", "c"].map((p) => http.checkHostFile(req({ hostname: `${p}.example.com` })));
    await new Promise((r) => setTimeout(r, 5));
    expect(await http.checkHostFile(req({ hostname: "d.example.com" }))).toEqual({ ok: false, code: "rate_limited" });
    release(okBody);
    expect((await first).ok).toBe(true);
    await Promise.all(others);
    // Slots are released: a new check runs.
    expect((await http.checkHostFile(req({ hostname: "d.example.com" }))).ok).toBe(true);
  });

  it("releases the in-flight slot after a failure", async () => {
    const { http } = make({ transport: fakeTransport(new PinnedTransportError("tls_error")).transport });
    await http.checkHostFile(req());
    expect((await http.checkHostFile(req())).code).toBe("tls_error");
  });

  it("validates caller programming errors", async () => {
    const { http } = make();
    await expect(http.checkHostFile(req({ expected: "" }))).rejects.toThrow(TypeError);
    await expect(http.checkHostFile(req({ expected: "a\nb" }))).rejects.toThrow(TypeError);
    await expect(http.checkHostFile(req({ ownerId: "" }))).rejects.toThrow(TypeError);
  });

  it("sanitizes the configured user agent", async () => {
    const { http, calls } = make({ userAgent: "Bad\r\nAgent/1.0" });
    await http.checkHostFile(req());
    expect(calls[0]?.userAgent).toBe("BadAgent/1.0");
  });
});

// ---------------------------------------------------------------------------------------------------------------
// createTestTransport with a scripted fake of node:https (no sockets)

type Script = (ctx: { req: EventEmitter & { destroy: ReturnType<typeof vi.fn> }; cb: (res: never) => void; options: RequestOptions }) => void;

function fakeHttps(script: Script) {
  const created: { options: RequestOptions; req: EventEmitter & { destroy: ReturnType<typeof vi.fn>; end: () => void } }[] = [];
  const impl = ((options: RequestOptions, cb: (res: never) => void) => {
    const req = Object.assign(new EventEmitter(), {
      destroy: vi.fn(),
      end() {
        queueMicrotask(() => script({ req, cb, options }));
      },
    });
    created.push({ options, req });
    return req;
  }) as unknown as typeof httpsRequest;
  return { impl, created };
}

class FakeRes extends EventEmitter {
  destroy = vi.fn();
  constructor(
    readonly statusCode: number,
    remote: string | undefined,
  ) {
    super();
    this.socket = { remoteAddress: remote };
  }
  socket: { remoteAddress: string | undefined };
}

const tReq = (over: Partial<PinnedTransportRequest> = {}): PinnedTransportRequest => ({
  hostname: "www.example.com",
  ip: PUBLIC,
  path: VERIFY_PATH,
  userAgent: "UA/1",
  maxHeaderBytes: 8192,
  maxBodyBytes: 1024,
  signal: new AbortController().signal,
  ...over,
});

describe("createTestTransport (scripted node:https)", () => {
  it("issues a pinned, validated, redirect-free GET and returns the body", async () => {
    const f = fakeHttps(({ cb }) => {
      const res = new FakeRes(200, PUBLIC);
      cb(res as never);
      res.emit("data", Buffer.from(EXPECTED));
      res.emit("end");
    });
    const out = await createTestTransport({ requestImpl: f.impl }).get(tReq());
    expect(out).toEqual({ status: 200, body: EXPECTED, bodyTruncated: false });
    const o = f.created[0]?.options as RequestOptions;
    expect(o).toMatchObject({
      host: "www.example.com",
      servername: "www.example.com",
      port: 443,
      method: "GET",
      path: VERIFY_PATH,
      agent: false,
      rejectUnauthorized: true,
      maxHeaderSize: 8192,
      family: 4,
    });
    expect(o.headers).toEqual({ Host: "www.example.com", "User-Agent": "UA/1", Accept: "text/plain", Connection: "close" });
    expect(o.ca).toBeUndefined();
  });

  it("answers every lookup with the pin only, in both callback forms, whatever name is asked", async () => {
    const f = fakeHttps(({ cb }) => {
      const res = new FakeRes(200, "2001:db8::1");
      cb(res as never);
      res.emit("end");
    });
    await createTestTransport({ requestImpl: f.impl }).get(tReq({ ip: "2001:db8::1" }));
    const o = f.created[0]?.options as RequestOptions & { lookup: (h: string, o: { all?: boolean }, cb: (...a: unknown[]) => void) => void };
    expect(o.family).toBe(6);
    const single = vi.fn();
    o.lookup("anything.else.example", {}, single);
    expect(single).toHaveBeenCalledWith(null, "2001:db8::1", 6);
    const all = vi.fn();
    o.lookup("rebind.example", { all: true }, all);
    expect(all).toHaveBeenCalledWith(null, [{ address: "2001:db8::1", family: 6 }]);
  });

  it("aborts when the socket connects to a different address than the pin", async () => {
    const f = fakeHttps(({ req }) => {
      const socket = Object.assign(new EventEmitter(), { remoteAddress: "10.0.0.5" });
      req.emit("socket", socket);
      socket.emit("connect");
    });
    await expect(createTestTransport({ requestImpl: f.impl }).get(tReq())).rejects.toMatchObject({ code: "blocked_address" });
    expect(f.created[0]?.req.destroy).toHaveBeenCalled();
  });

  it("does not fail at connect time while the remote address is not yet known, and accepts v4-mapped spellings", async () => {
    const f = fakeHttps(({ req, cb }) => {
      const socket = Object.assign(new EventEmitter(), { remoteAddress: undefined as string | undefined });
      req.emit("socket", socket);
      socket.emit("connect");
      socket.remoteAddress = `::ffff:${PUBLIC}`;
      socket.emit("secureConnect");
      const res = new FakeRes(200, `::ffff:${PUBLIC}`);
      cb(res as never);
      res.emit("end");
    });
    await expect(createTestTransport({ requestImpl: f.impl }).get(tReq())).resolves.toMatchObject({ status: 200 });
  });

  it.each([["10.0.0.5"], [undefined], ["93.184.216.35"]])("rejects a response whose socket remote address is %s", async (remote) => {
    const f = fakeHttps(({ cb }) => cb(new FakeRes(200, remote) as never));
    await expect(createTestTransport({ requestImpl: f.impl }).get(tReq())).rejects.toMatchObject({ code: "blocked_address" });
  });

  it.each([301, 302, 307, 404, 500])("returns status %i without reading the body", async (status) => {
    let res!: FakeRes;
    const f = fakeHttps(({ cb }) => {
      res = new FakeRes(status, PUBLIC);
      cb(res as never);
    });
    const out = await createTestTransport({ requestImpl: f.impl }).get(tReq());
    expect(out).toEqual({ status, body: "", bodyTruncated: false });
    expect(res.destroy).toHaveBeenCalled();
    expect(f.created).toHaveLength(1);
  });

  it("caps the body at maxBodyBytes and destroys the response", async () => {
    let res!: FakeRes;
    const f = fakeHttps(({ cb }) => {
      res = new FakeRes(200, PUBLIC);
      cb(res as never);
      res.emit("data", Buffer.alloc(600, 0x61));
      res.emit("data", Buffer.alloc(600, 0x62));
      res.emit("data", Buffer.alloc(600, 0x63));
    });
    const out = await createTestTransport({ requestImpl: f.impl }).get(tReq());
    expect(out.bodyTruncated).toBe(true);
    expect(out.body.length).toBe(1024);
    expect(res.destroy).toHaveBeenCalled();
  });

  it("does not flag a body of exactly the cap as truncated", async () => {
    const f = fakeHttps(({ cb }) => {
      const res = new FakeRes(200, PUBLIC);
      cb(res as never);
      res.emit("data", Buffer.alloc(1024, 0x61));
      res.emit("end");
    });
    const out = await createTestTransport({ requestImpl: f.impl }).get(tReq());
    expect(out).toMatchObject({ bodyTruncated: false });
    expect(out.body.length).toBe(1024);
  });

  it.each([
    ["CERT_HAS_EXPIRED", "tls_error"],
    ["DEPTH_ZERO_SELF_SIGNED_CERT", "tls_error"],
    ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "tls_error"],
    ["ERR_TLS_CERT_ALTNAME_INVALID", "tls_error"],
    ["ERR_SSL_WRONG_VERSION_NUMBER", "tls_error"],
    ["ECONNREFUSED", "network_error"],
    ["ECONNRESET", "network_error"],
    ["HPE_HEADER_OVERFLOW", "network_error"],
    ["ETIMEDOUT", "timeout"],
  ])("classifies request error %s as %s", async (code, expected) => {
    const f = fakeHttps(({ req }) => req.emit("error", Object.assign(new Error("x"), { code })));
    await expect(createTestTransport({ requestImpl: f.impl }).get(tReq())).rejects.toMatchObject({ code: expected });
  });

  it("fails with network_error when the response closes before it ends, and when request creation throws", async () => {
    const f = fakeHttps(({ cb }) => {
      const res = new FakeRes(200, PUBLIC);
      cb(res as never);
      res.emit("data", Buffer.from("partial"));
      res.emit("close");
    });
    await expect(createTestTransport({ requestImpl: f.impl }).get(tReq())).rejects.toMatchObject({ code: "network_error" });
    const throwing = (() => {
      throw new TypeError("bad options");
    }) as unknown as typeof httpsRequest;
    await expect(createTestTransport({ requestImpl: throwing }).get(tReq())).rejects.toMatchObject({ code: "network_error" });
  });

  it("times out and destroys the request when the signal aborts, and refuses an already aborted signal", async () => {
    const f = fakeHttps(() => undefined);
    const ctl = new AbortController();
    const pending = createTestTransport({ requestImpl: f.impl }).get(tReq({ signal: ctl.signal }));
    await Promise.resolve();
    ctl.abort();
    await expect(pending).rejects.toMatchObject({ code: "timeout" });
    expect(f.created[0]?.req.destroy).toHaveBeenCalled();
    const dead = new AbortController();
    dead.abort();
    await expect(createTestTransport({ requestImpl: f.impl }).get(tReq({ signal: dead.signal }))).rejects.toMatchObject({ code: "timeout" });
    expect(f.created).toHaveLength(1);
  });

  it("uses port 443 unless a test overrides it", async () => {
    const f = fakeHttps(({ cb }) => {
      const res = new FakeRes(404, PUBLIC);
      cb(res as never);
    });
    await createTestTransport({ requestImpl: f.impl }).get(tReq());
    await createTestTransport({ requestImpl: f.impl, port: 8443 }).get(tReq());
    expect(f.created.map((c) => c.options.port)).toEqual([443, 8443]);
  });
});

// @fix RA-m11, RA-m12 | author: writer-A2
describe("production facade", () => {
  it("requires a rate-limit hook (type and runtime)", () => {
    const resolve = resolveTo(PUBLIC);
    // @ts-expect-error rateLimit is mandatory
    expect(() => createProductionPinnedHttp({ resolve })).toThrow(TypeError);
    expect(() => createProductionPinnedHttp({ resolve, rateLimit: () => true })).not.toThrow();
  });

  it("builds a checker that refuses bad input without touching the network", async () => {
    const http = createProductionPinnedHttp({ resolve: resolveTo(PUBLIC), rateLimit: () => true });
    expect(await http.checkHostFile({ ownerId: "o", hostname: "10.0.0.1", expected: EXPECTED })).toEqual({ ok: false, code: "invalid_host" });
  });

  it("a rate-limit hook that throws fails closed", async () => {
    const { http, calls } = make({
      rateLimit: () => {
        throw new Error("store down");
      },
    });
    expect(await http.checkHostFile(req())).toEqual({ ok: false, code: "network_error" });
    expect(calls).toHaveLength(0);
  });
});
