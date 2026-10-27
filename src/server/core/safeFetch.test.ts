// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it, vi } from "vitest";
import { HttpError } from "./http";
import { assertOk, createSafeHttp, USER_AGENT, type SafeHttpOptions } from "./safeFetch";
import { CircuitBreaker } from "../resilience/circuitBreaker";
import { MemoryTtlCache, type ResponseCache } from "../resilience/cache";

const HOST = "api.example.com";
const OTHER = "static.example.com";
const URL1 = `https://${HOST}/v1/things?q=1`;
const PUBLIC_IP = "93.184.216.34";

type FetchCall = { url: string; init: RequestInit };
type Responder = (call: FetchCall, n: number) => Response | Promise<Response> | Error;

const res = (status: number, body: string | null = "", headers: Record<string, string> = {}): Response =>
  new Response(body, { status, headers });

function setup(responder: Responder, extra: Partial<SafeHttpOptions> = {}) {
  const calls: FetchCall[] = [];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const call = { url: String(input), init: init ?? {} };
    calls.push(call);
    const out = await responder(call, calls.length);
    if (out instanceof Error) throw out;
    return out;
  });
  const lookup = vi.fn<(host: string) => Promise<string[]>>(async () => [PUBLIC_IP]);
  const sleeps: number[] = [];
  const sleep = vi.fn(async (ms: number) => {
    sleeps.push(ms);
  });
  let clock = 1_000_000;
  const http = createSafeHttp({
    providerId: "test",
    allowedHosts: [HOST, OTHER],
    rateLimit: { requests: 1000, perMs: 1000 },
    ttlMs: 0,
    lookup,
    fetchImpl: fetchImpl as unknown as typeof fetch,
    random: () => 0.5,
    now: () => clock,
    sleep,
    ...extra,
  });
  return { http, calls, fetchImpl, lookup, sleeps, sleep, advance: (ms: number) => (clock += ms) };
}

async function kindOf(p: Promise<unknown>): Promise<HttpError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(HttpError);
    return e as HttpError;
  }
  throw new Error("expected rejection");
}

describe("request construction", () => {
  it("performs a GET with the fixed User-Agent, manual redirects and no credentials", async () => {
    const { http, calls } = setup(() => res(200, '{"a":1}', { "content-type": "application/json" }));
    const r = await http.get(URL1);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ a: 1 });
    expect(await r.text()).toBe('{"a":1}');
    expect(r.headers["content-type"]).toBe("application/json");
    expect(calls).toHaveLength(1);
    const { url, init } = calls[0] as FetchCall;
    expect(url).toBe(URL1);
    expect(init.method).toBe("GET");
    expect(init.redirect).toBe("manual");
    expect(init.credentials).toBe("omit");
    expect(init.body).toBeUndefined();
    expect((init.headers as Record<string, string>)["user-agent"]).toBe(USER_AGENT);
    expect(USER_AGENT).toBe("ApODeaD-Osint/0.1 (+passive)");
  });

  it("passes allowlisted headers (any case) and merges defaults; User-Agent cannot be overridden", async () => {
    const { http, calls } = setup(() => res(200), { defaultHeaders: { Accept: "application/json", "X-API-Key": "default" } });
    await http.get(URL1, { headers: { "Accept-Language": "en", "x-api-key": "override" } });
    expect(calls[0]?.init.headers).toEqual({
      accept: "application/json",
      "x-api-key": "override",
      "accept-language": "en",
      "user-agent": USER_AGENT,
    });
    await expect(http.get(URL1, { headers: { "User-Agent": "evil" } })).rejects.toMatchObject({ kind: "blocked" });
  });

  it.each([
    ["Cookie", "a=b"],
    ["Host", "evil.net"],
    ["Proxy-Authorization", "x"],
    ["X-Forwarded-For", "127.0.0.1"],
    ["Content-Length", "5"],
    ["Transfer-Encoding", "chunked"],
    ["X-Custom", "1"],
    ["Accept", "a\r\nX-Injected: 1"],
    ["Authorization", "Bearer a\nb"],
  ])("rejects request header %s", async (name, value) => {
    const { http, calls } = setup(() => res(200));
    const e = await kindOf(http.get(URL1, { headers: { [name]: value } }));
    expect(e.kind).toBe("blocked");
    expect(calls).toHaveLength(0);
  });

  it("rejects bad default headers at creation", () => {
    expect(() => setup(() => res(200), { defaultHeaders: { Cookie: "a=b" } })).toThrow(HttpError);
  });

  it("rejects an invalid allowlist at creation", () => {
    expect(() => setup(() => res(200), { allowedHosts: ["*.example.com"] })).toThrow(TypeError);
    expect(() => setup(() => res(200), { allowedHosts: [] })).toThrow(TypeError);
  });

  it("does not expose Set-Cookie to callers", async () => {
    const { http } = setup(() => res(200, "x", { "set-cookie": "sid=1", "x-ok": "1" }));
    const r = await http.get(URL1);
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(r.headers["x-ok"]).toBe("1");
  });

  it("json() reports malformed bodies as a typed, non-retryable error", async () => {
    const { http } = setup(() => res(200, "<html>"));
    const r = await http.get(URL1);
    const e = await kindOf(r.json());
    expect([e.kind, e.retryable, e.status]).toEqual(["status", false, 200]);
  });

  it("decodes UTF-8 bodies", async () => {
    const { http } = setup(() => res(200, "héllo ☃"));
    expect(await (await http.get(URL1)).text()).toBe("héllo ☃");
  });
});

describe("URL policy", () => {
  it.each([
    ["http scheme", `http://${HOST}/`],
    ["unlisted host", "https://evil.example.net/"],
    ["userinfo", `https://u:p@${HOST}/`],
    ["port", `https://${HOST}:8443/`],
    ["IP literal", `https://${PUBLIC_IP}/`],
    ["IPv6 literal", "https://[2606:4700:4700::1111]/"],
    ["decimal IP", "https://2130706433/"],
    ["subdomain", `https://x.${HOST}/`],
  ])("blocks %s before any DNS or network activity", async (_n, url) => {
    const { http, lookup, calls } = setup(() => res(200));
    const e = await kindOf(http.get(url));
    expect([e.kind, e.retryable]).toEqual(["blocked", false]);
    expect(lookup).not.toHaveBeenCalled();
    expect(calls).toHaveLength(0);
  });
});

describe("DNS validation", () => {
  it.each([
    ["loopback", ["127.0.0.1"]],
    ["metadata", ["169.254.169.254"]],
    ["private", ["10.0.0.5"]],
    ["IPv6 loopback", ["::1"]],
    ["IPv4-mapped private", ["::ffff:192.168.1.1"]],
    ["ULA", ["fd00::1"]],
    ["mixed public + private", [PUBLIC_IP, "10.0.0.5"]],
    ["private listed second", ["2606:4700:4700::1111", "127.0.0.1"]],
    ["garbage address", ["not-an-ip"]],
    ["non-canonical", ["0x7f.1"]],
  ])("blocks a host resolving to %s without connecting and without retrying", async (_n, addrs) => {
    const { http, calls, lookup, sleep } = setup(() => res(200));
    lookup.mockResolvedValue(addrs);
    const e = await kindOf(http.get(URL1));
    expect([e.kind, e.retryable]).toEqual(["blocked", false]);
    expect(calls).toHaveLength(0);
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(sleep).not.toHaveBeenCalled();
  });

  it("accepts public IPv4 and IPv6 answers", async () => {
    const { http, lookup } = setup(() => res(200));
    lookup.mockResolvedValue([PUBLIC_IP, "2606:4700:4700::1111"]);
    expect((await http.get(URL1)).status).toBe(200);
  });

  it("treats DNS failure and empty answers as retryable network errors", async () => {
    const a = setup(() => res(200), { retry: { retries: 1 } });
    a.lookup.mockRejectedValue(new Error("ENOTFOUND"));
    const e1 = await kindOf(a.http.get(URL1));
    expect([e1.kind, e1.retryable]).toEqual(["network", true]);
    expect(a.lookup).toHaveBeenCalledTimes(2);
    const b = setup(() => res(200), { retry: { retries: 0 } });
    b.lookup.mockResolvedValue([]);
    expect((await kindOf(b.http.get(URL1))).kind).toBe("network");
    expect(b.calls).toHaveLength(0);
  });
});

describe("redirects", () => {
  it("follows allowlisted redirects, re-resolving DNS on every hop", async () => {
    const { http, calls, lookup } = setup((_c, n) =>
      n === 1 ? res(302, null, { location: `https://${OTHER}/moved` }) : n === 2 ? res(301, null, { location: "/final" }) : res(200, "done"),
    );
    const r = await http.get(URL1);
    expect(await r.text()).toBe("done");
    expect(calls.map((c) => c.url)).toEqual([URL1, `https://${OTHER}/moved`, `https://${OTHER}/final`]);
    expect(lookup.mock.calls.map((c) => c[0])).toEqual([HOST, OTHER, OTHER]);
  });

  it("allows exactly three redirects and blocks the fourth", async () => {
    const hop = (n: number) => res(307, null, { location: `https://${HOST}/h${n}` });
    const three = setup((_c, n) => (n <= 3 ? hop(n) : res(200, "end")));
    expect(await (await three.http.get(URL1)).text()).toBe("end");
    expect(three.calls).toHaveLength(4);
    const four = setup((_c, n) => hop(n));
    const e = await kindOf(four.http.get(URL1));
    expect([e.kind, e.retryable]).toEqual(["blocked", false]);
    expect(four.calls).toHaveLength(4);
  });

  it.each([
    ["off-allowlist host", "https://evil.example.net/x"],
    ["http downgrade", `http://${HOST}/x`],
    ["IP literal", "https://127.0.0.1/x"],
    ["userinfo", `https://u:p@${HOST}/x`],
    ["port", `https://${HOST}:444/x`],
    ["javascript scheme", "javascript:alert(1)"],
    ["file scheme", "file:///etc/passwd"],
  ])("blocks a redirect to %s", async (_n, location) => {
    const { http, calls } = setup(() => res(302, null, { location }));
    const e = await kindOf(http.get(URL1));
    expect(e.kind).toBe("blocked");
    expect(calls).toHaveLength(1);
  });

  it("blocks a redirect whose target resolves to a private address", async () => {
    const { http, calls, lookup } = setup((_c, n) => (n === 1 ? res(302, null, { location: `https://${OTHER}/x` }) : res(200)));
    lookup.mockImplementation(async (host) => (host === OTHER ? ["10.1.1.1"] : [PUBLIC_IP]));
    const e = await kindOf(http.get(URL1));
    expect(e.kind).toBe("blocked");
    expect(calls).toHaveLength(1);
  });

  it("fails a redirect without Location and does not retry it", async () => {
    const { http, calls } = setup(() => res(302));
    const e = await kindOf(http.get(URL1));
    expect([e.kind, e.status, e.retryable]).toEqual(["status", 302, false]);
    expect(calls).toHaveLength(1);
  });

  it("drops credential headers when a redirect changes host but keeps them on the same host", async () => {
    const { http, calls } = setup((_c, n) =>
      n === 1 ? res(302, null, { location: "/same" }) : n === 2 ? res(302, null, { location: `https://${OTHER}/cross` }) : res(200),
    );
    await http.get(URL1, { headers: { Authorization: "Bearer k", "X-API-Key": "k2", Accept: "application/json" } });
    const sent = calls.map((c) => c.init.headers as Record<string, string>);
    expect(sent[1]).toMatchObject({ authorization: "Bearer k", "x-api-key": "k2" });
    expect(sent[2]).toMatchObject({ accept: "application/json" });
    expect(sent[2]).not.toHaveProperty("authorization");
    expect(sent[2]).not.toHaveProperty("x-api-key");
  });
});

describe("retry behaviour", () => {
  it("retries 5xx with jittered exponential backoff, then succeeds", async () => {
    const { http, calls, sleeps } = setup((_c, n) => (n < 3 ? res(503) : res(200, "ok")));
    expect(await (await http.get(URL1)).text()).toBe("ok");
    expect(calls).toHaveLength(3);
    expect(sleeps).toEqual([225, 450]); // random=0.5: 0.75 * (300, 600)
  });

  it("honours Retry-After (seconds) over the computed backoff and caps it", async () => {
    const a = setup((_c, n) => (n === 1 ? res(429, null, { "retry-after": "2" }) : res(200)));
    await a.http.get(URL1);
    expect(a.sleeps).toEqual([2000]);
    const b = setup((_c, n) => (n === 1 ? res(429, null, { "retry-after": "86400" }) : res(200)));
    await b.http.get(URL1);
    expect(b.sleeps).toEqual([30_000]);
    const c = setup((_c, n) => (n === 1 ? res(503, null, { "retry-after": "999" }) : res(200)), { retry: { retryAfterCapMs: 1500 } });
    await c.http.get(URL1);
    expect(c.sleeps).toEqual([1500]);
  });

  it("honours Retry-After given as an HTTP date", async () => {
    const date = new Date(1_000_000 + 4000).toUTCString();
    const { http, sleeps } = setup((_c, n) => (n === 1 ? res(429, null, { "retry-after": date }) : res(200)));
    await http.get(URL1);
    expect(sleeps[0]).toBeGreaterThanOrEqual(3000);
    expect(sleeps[0]).toBeLessThanOrEqual(4000);
  });

  it("gives up after the configured retries and reports rate_limited / status", async () => {
    const a = setup(() => res(429));
    const e1 = await kindOf(a.http.get(URL1));
    expect([e1.kind, e1.status, e1.retryable]).toEqual(["rate_limited", 429, true]);
    expect(a.calls).toHaveLength(3);
    const b = setup(() => res(502), { retry: { retries: 1 } });
    const e2 = await kindOf(b.http.get(URL1));
    expect([e2.kind, e2.status, e2.retryable]).toEqual(["status", 502, true]);
    expect(b.calls).toHaveLength(2);
  });

  it("does not retry other 4xx or 501 and returns the response for the caller to inspect", async () => {
    for (const status of [400, 401, 403, 404, 410, 422]) {
      const { http, calls } = setup(() => res(status, `{"error":${status}}`));
      const r = await http.get(URL1);
      expect(r.status).toBe(status);
      expect(await r.json()).toEqual({ error: status });
      expect(calls).toHaveLength(1);
    }
    const nr = setup(() => res(501));
    expect((await nr.http.get(URL1)).status).toBe(501);
    expect(nr.calls).toHaveLength(1);
  });

  it("retries 408 and network errors", async () => {
    const a = setup((_c, n) => (n === 1 ? res(408) : res(200)));
    expect((await a.http.get(URL1)).status).toBe(200);
    const b = setup((_c, n) => (n < 3 ? new TypeError("fetch failed") : res(200, "ok")));
    expect(await (await b.http.get(URL1)).text()).toBe("ok");
    expect(b.calls).toHaveLength(3);
    const c = setup(() => new TypeError("fetch failed", { cause: Object.assign(new Error("reset"), { code: "ECONNRESET" }) }));
    const e = await kindOf(c.http.get(URL1));
    expect([e.kind, e.retryable]).toEqual(["network", true]);
    expect(e.message).toContain("ECONNRESET");
    expect(c.calls).toHaveLength(3);
  });

  it("never puts the query string (API keys) in error messages", async () => {
    const { http } = setup(() => res(500));
    const e = await kindOf(http.get(`https://${HOST}/p?apikey=SEKRET123`));
    expect(e.message).not.toContain("SEKRET123");
    const n = setup(() => new TypeError("fetch failed"));
    const e2 = await kindOf(n.http.get(`https://${HOST}/p?apikey=SEKRET123`));
    expect(e2.message).not.toContain("SEKRET123");
  });
});

describe("size cap", () => {
  it("rejects a declared Content-Length above maxBytes without reading", async () => {
    const { http } = setup(() => res(200, "x".repeat(10), { "content-length": "1000000" }));
    const e = await kindOf(http.get(URL1, { maxBytes: 100 }));
    expect([e.kind, e.retryable]).toEqual(["too_large", false]);
  });

  it("aborts a streamed body that exceeds maxBytes even without Content-Length", async () => {
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        controller.enqueue(new Uint8Array(1024).fill(97));
        if (pulled > 1000) controller.close();
      },
    });
    const { http, calls } = setup(() => new Response(stream, { status: 200 }));
    const e = await kindOf(http.get(URL1, { maxBytes: 4096 }));
    expect(e.kind).toBe("too_large");
    expect(pulled).toBeLessThan(20);
    expect(calls).toHaveLength(1);
  });

  it("accepts a body exactly at the cap and applies the 5 MiB default", async () => {
    const a = setup(() => res(200, "y".repeat(100)));
    expect((await (await a.http.get(URL1, { maxBytes: 100 })).text()).length).toBe(100);
    const b = setup(() => res(200, "y".repeat(5 * 1024 * 1024 + 1)));
    expect((await kindOf(b.http.get(URL1))).kind).toBe("too_large");
  });

  it("counts bytes, not characters", async () => {
    const { http } = setup(() => res(200, "é".repeat(60)));
    expect((await kindOf(http.get(URL1, { maxBytes: 100 }))).kind).toBe("too_large");
  });
});

describe("timeouts and aborts", () => {
  const hang: Responder = (call) =>
    new Promise<Response>((_resolve, reject) => {
      call.init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    });

  it("times out a hanging request as a retryable timeout error", async () => {
    const { http, calls } = setup(hang, { retry: { retries: 1 } });
    const e = await kindOf(http.get(URL1, { timeoutMs: 20 }));
    expect([e.kind, e.retryable]).toEqual(["timeout", true]);
    expect(calls).toHaveLength(2);
  });

  it("times out a body that stalls mid-stream", async () => {
    const stalled: Responder = (call) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array([97]));
          call.init.signal?.addEventListener("abort", () => controller.error(new DOMException("aborted", "AbortError")));
        },
      });
      return new Response(stream, { status: 200 });
    };
    const { http } = setup(stalled, { retry: { retries: 0 } });
    expect((await kindOf(http.get(URL1, { timeoutMs: 20 }))).kind).toBe("timeout");
  });

  it("aborts promptly when the caller's signal fires and does not retry", async () => {
    const { http, calls } = setup(hang);
    const c = new AbortController();
    const p = http.get(URL1, { signal: c.signal, timeoutMs: 5000 });
    setTimeout(() => c.abort(), 10);
    const e = await kindOf(p);
    expect([e.kind, e.retryable]).toEqual(["network", false]);
    expect(calls).toHaveLength(1);
  });

  it("rejects immediately for an already-aborted signal", async () => {
    const { http, calls, lookup } = setup(() => res(200));
    const c = new AbortController();
    c.abort();
    const e = await kindOf(http.get(URL1, { signal: c.signal }));
    expect(e.retryable).toBe(false);
    expect(calls).toHaveLength(0);
    expect(lookup).not.toHaveBeenCalled();
  });

  it("clamps absurd timeouts and sizes instead of trusting the caller", async () => {
    const { http } = setup(() => res(200, "ok"));
    await expect(http.get(URL1, { timeoutMs: Number.MAX_SAFE_INTEGER, maxBytes: Number.MAX_SAFE_INTEGER })).resolves.toMatchObject({ status: 200 });
  });
});

describe("caching", () => {
  const ttl = { ttlMs: 60_000 };

  it("serves repeated identical GETs from cache and honours TTL", async () => {
    const t = { now: 0 };
    const cache = new MemoryTtlCache({ now: () => t.now });
    const { http, calls } = setup(() => res(200, '{"n":1}'), { ...ttl, cache });
    const first = await http.get(URL1);
    const second = await http.get(URL1);
    expect(await second.json()).toEqual(await first.json());
    expect(calls).toHaveLength(1);
    t.now = 60_001;
    await http.get(URL1);
    expect(calls).toHaveLength(2);
  });

  it("never caches non-2xx responses or failures", async () => {
    for (const status of [201, 404, 400, 302]) {
      const { http, calls } = setup(() => (status === 302 ? res(302, null, { location: "/x" }) : res(status, "body")), ttl);
      if (status === 302) {
        await expect(http.get(URL1)).rejects.toBeInstanceOf(HttpError);
        await expect(http.get(URL1)).rejects.toBeInstanceOf(HttpError);
      } else {
        await http.get(URL1);
        await http.get(URL1);
      }
      expect(calls.length, String(status)).toBeGreaterThanOrEqual(status === 201 ? 1 : 2);
    }
    const e = setup(() => res(500), { ...ttl, retry: { retries: 0 } });
    await expect(e.http.get(URL1)).rejects.toBeInstanceOf(HttpError);
    await expect(e.http.get(URL1)).rejects.toBeInstanceOf(HttpError);
    expect(e.calls).toHaveLength(2);
  });

  it("caches only 2xx", async () => {
    const { http, calls } = setup((_c, n) => (n === 1 ? res(404, "nf") : res(200, "ok")), ttl);
    expect((await http.get(URL1)).status).toBe(404);
    expect((await http.get(URL1)).status).toBe(200);
    expect((await http.get(URL1)).status).toBe(200);
    expect(calls).toHaveLength(2);
  });

  it("does not cache when ttlMs is 0", async () => {
    const { http, calls } = setup(() => res(200));
    await http.get(URL1);
    await http.get(URL1);
    expect(calls).toHaveLength(2);
  });

  it("keys on URL and on relevant headers (accept, accept-language, credentials)", async () => {
    const { http, calls } = setup(() => res(200, "x"), ttl);
    await http.get(URL1);
    await http.get(`https://${HOST}/v1/things?q=2`);
    await http.get(URL1, { headers: { Accept: "text/csv" } });
    await http.get(URL1, { headers: { "Accept-Language": "de" } });
    await http.get(URL1, { headers: { Authorization: "Bearer one" } });
    await http.get(URL1, { headers: { Authorization: "Bearer two" } });
    expect(calls).toHaveLength(6);
    await http.get(URL1, { headers: { authorization: "Bearer one" } });
    await http.get(URL1);
    expect(calls).toHaveLength(6);
  });

  it("keys per provider", async () => {
    const cache = new MemoryTtlCache();
    const a = setup(() => res(200, "a"), { ...ttl, cache, providerId: "alpha" });
    const b = setup(() => res(200, "b"), { ...ttl, cache, providerId: "beta" });
    await a.http.get(URL1);
    expect(await (await b.http.get(URL1)).text()).toBe("b");
  });

  it("never writes secrets into cache keys or values", async () => {
    const keys: string[] = [];
    const values: string[] = [];
    const spy: ResponseCache = {
      get: async () => undefined,
      set: async (k, v) => {
        keys.push(k);
        values.push(v);
      },
    };
    const { http } = setup(() => res(200, "payload"), { ...ttl, cache: spy });
    await http.get(`https://${HOST}/p?apikey=SEKRET123`, { headers: { Authorization: "Bearer SEKRET456", "X-API-Key": "SEKRET789" } });
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatch(/^safefetch:v1:test:[0-9a-f]{64}$/);
    for (const blob of [...keys, ...values]) expect(blob).not.toMatch(/SEKRET/);
  });

  it("treats corrupt, invalid or oversize cache entries as misses and survives a failing cache", async () => {
    for (const stored of ["not json", '{"status":500,"headers":{},"body":"x"}', '{"status":200}', "x".repeat(10)]) {
      const cache: ResponseCache = { get: async () => stored, set: async () => undefined };
      const { http, calls } = setup(() => res(200, "fresh"), { ...ttl, cache });
      expect(await (await http.get(URL1)).text()).toBe("fresh");
      expect(calls).toHaveLength(1);
    }
    const big: ResponseCache = { get: async () => JSON.stringify({ status: 200, headers: {}, body: "x".repeat(500) }), set: async () => undefined };
    const b = setup(() => res(200, "small"), { ...ttl, cache: big });
    expect(await (await b.http.get(URL1, { maxBytes: 100 })).text()).toBe("small");
    const broken: ResponseCache = {
      get: async () => {
        throw new Error("db down");
      },
      set: async () => {
        throw new Error("db down");
      },
    };
    const c = setup(() => res(200, "fine"), { ...ttl, cache: broken });
    expect(await (await c.http.get(URL1)).text()).toBe("fine");
  });

  it("serves cache hits without DNS, rate limiting or the breaker", async () => {
    const { http, lookup } = setup(() => res(200, "x"), ttl);
    await http.get(URL1);
    lookup.mockClear();
    await http.get(URL1);
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe("rate limiting", () => {
  it("draws from the provider token bucket for every network attempt (including retries)", async () => {
    const { http, sleeps } = setup((_c, n) => (n === 1 ? res(500) : res(200)), { rateLimit: { requests: 1, perMs: 1000 } });
    await http.get(URL1);
    await http.get(`https://${HOST}/second`);
    // initial token, retry waits for refill, third request waits again: bucket-debt sleeps appear alongside backoff
    expect(sleeps.filter((s) => s >= 1000).length).toBeGreaterThanOrEqual(2);
  });

  it("fails fast as retryable rate_limited when the queue wait is aborted by the deadline", async () => {
    const neverRefills = {
      acquire: (signal?: AbortSignal) =>
        new Promise<void>((_r, reject) => signal?.addEventListener("abort", () => reject(new DOMException("a", "AbortError")))),
      tryAcquire: () => false,
    };
    const { http, calls } = setup(() => res(200), { limiter: neverRefills as never, retry: { retries: 0 } });
    vi.useFakeTimers();
    try {
      const p = kindOf(http.get(URL1));
      await vi.advanceTimersByTimeAsync(30_001);
      const e = await p;
      expect([e.kind, e.retryable]).toEqual(["rate_limited", true]);
      expect(calls).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("circuit breaker", () => {
  const retry0 = { retries: 0 };

  it("opens after repeated upstream failures and then fails fast without touching the network", async () => {
    const t = { now: 0 };
    const breaker = new CircuitBreaker({ failureThreshold: 3, cooldownMs: 1000, now: () => t.now, isFailure: (e) => e instanceof HttpError && e.retryable });
    const { http, calls, lookup } = setup(() => res(503), { breaker, retry: retry0 });
    for (let i = 0; i < 3; i++) await kindOf(http.get(URL1));
    expect(breaker.state).toBe("open");
    lookup.mockClear();
    const e = await kindOf(http.get(URL1));
    expect([e.kind, e.retryable]).toEqual(["circuit_open", true]);
    expect(calls).toHaveLength(3);
    expect(lookup).not.toHaveBeenCalled();
  });

  it("recovers through half-open after the cooldown", async () => {
    const t = { now: 0 };
    const breaker = new CircuitBreaker({ failureThreshold: 2, cooldownMs: 1000, now: () => t.now, isFailure: (e) => e instanceof HttpError && e.retryable });
    const { http, calls } = setup((_c, n) => (n <= 2 ? res(500) : res(200, "back")), { breaker, retry: retry0 });
    await kindOf(http.get(URL1));
    await kindOf(http.get(URL1));
    expect((await kindOf(http.get(URL1))).kind).toBe("circuit_open");
    t.now = 1000;
    expect(await (await http.get(URL1)).text()).toBe("back");
    expect(breaker.state).toBe("closed");
    expect(calls).toHaveLength(3);
  });

  it("does not count policy violations or 4xx answers as upstream failures (default breaker)", async () => {
    const { http } = setup((_c, n) => res(n % 2 ? 404 : 200), { retry: retry0 });
    for (let i = 0; i < 20; i++) await http.get(`https://${HOST}/n${i}`);
    for (let i = 0; i < 20; i++) await kindOf(http.get("https://evil.example.net/"));
    expect((await http.get(URL1)).status).toBeGreaterThanOrEqual(200);
  });

  it("the default breaker opens after 5 consecutive 5xx outcomes", async () => {
    const { http, calls } = setup(() => res(500), { retry: retry0 });
    for (let i = 0; i < 5; i++) await kindOf(http.get(URL1));
    expect((await kindOf(http.get(URL1))).kind).toBe("circuit_open");
    expect(calls).toHaveLength(5);
  });
});

describe("assertOk", () => {
  it("passes 2xx and throws a non-retryable status error otherwise", async () => {
    const { http } = setup((_c, n) => (n === 1 ? res(200) : res(404)));
    const ok = await http.get(URL1);
    expect(() => assertOk(ok)).not.toThrow();
    const nf = await http.get(URL1);
    try {
      assertOk(nf, "lookup");
      throw new Error("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(HttpError);
      expect([(e as HttpError).kind, (e as HttpError).status, (e as HttpError).retryable]).toEqual(["status", 404, false]);
    }
  });
});

const hangUntilAbort: Responder = (call) =>
  new Promise<Response>((_resolve, reject) => {
    call.init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
  });
const never = (): Promise<string[]> => new Promise<string[]>(() => undefined);

describe("breaker classification on a bare shared breaker", () => {
  const bare = () => new CircuitBreaker({ failureThreshold: 1, cooldownMs: 60_000 });

  it("caller aborts, blocked requests, oversize bodies and 4xx answers never trip the circuit", async () => {
    const breaker = bare();
    const a = setup(hangUntilAbort, { breaker });
    const c = new AbortController();
    const p = kindOf(a.http.get(URL1, { signal: c.signal, timeoutMs: 5000 }));
    setTimeout(() => c.abort(), 10);
    expect((await p).retryable).toBe(false);
    expect(breaker.state).toBe("closed");

    await kindOf(a.http.get("https://evil.example.net/"));
    expect(breaker.state).toBe("closed");

    const big = setup(() => res(200, "x".repeat(50)), { breaker });
    expect((await kindOf(big.http.get(URL1, { maxBytes: 10 }))).kind).toBe("too_large");
    expect(breaker.state).toBe("closed");

    const blockedDns = setup(() => res(200), { breaker });
    blockedDns.lookup.mockResolvedValue(["10.0.0.1"]);
    expect((await kindOf(blockedDns.http.get(URL1))).kind).toBe("blocked");
    expect(breaker.state).toBe("closed");

    const notFound = setup(() => res(404, "nf"), { breaker });
    expect((await notFound.http.get(URL1)).status).toBe(404);
    expect(breaker.state).toBe("closed");

    const badJson = setup(() => res(200, "<html>"), { breaker });
    await kindOf((await badJson.http.get(URL1)).json());
    expect(breaker.state).toBe("closed");
  });

  it("a local rate-limit queue timeout is not an upstream failure", async () => {
    const breaker = bare();
    const stuck = {
      acquire: (signal?: AbortSignal) =>
        new Promise<void>((_r, reject) => signal?.addEventListener("abort", () => reject(new DOMException("a", "AbortError")))),
      tryAcquire: () => false,
    };
    const { http } = setup(() => res(200), { breaker, retry: { retries: 0 }, limiter: stuck as never });
    vi.useFakeTimers();
    try {
      const p = kindOf(http.get(URL1));
      await vi.advanceTimersByTimeAsync(30_001);
      expect((await p).kind).toBe("rate_limited");
    } finally {
      vi.useRealTimers();
    }
    expect(breaker.state).toBe("closed");
  });

  it.each([
    ["5xx", () => res(503), "status"],
    ["429", () => res(429), "rate_limited"],
    ["network error", () => new TypeError("fetch failed"), "network"],
  ] as [string, () => Response | Error, string][])("%s does trip the circuit", async (_n, respond, kind) => {
    const breaker = bare();
    const { http, calls } = setup(() => respond(), { breaker, retry: { retries: 0 } });
    expect((await kindOf(http.get(URL1))).kind).toBe(kind);
    expect(breaker.state).toBe("open");
    expect((await kindOf(http.get(URL1))).kind).toBe("circuit_open");
    expect(calls).toHaveLength(1);
  });

  it("a timeout trips the circuit", async () => {
    const breaker = bare();
    const { http } = setup(hangUntilAbort, { breaker, retry: { retries: 0 } });
    expect((await kindOf(http.get(URL1, { timeoutMs: 20 }))).kind).toBe("timeout");
    expect(breaker.state).toBe("open");
  });
});

describe("cache poisoning guards", () => {
  const ttl = { ttlMs: 60_000 };
  const cases: [string, () => Response, Record<string, string>][] = [
    ["HTML error page served as 200", () => res(200, "<html>busy</html>", { "content-type": "text/html; charset=utf-8" }), {}],
    ["truncated JSON with JSON content-type", () => res(200, '[{"id":1},{"id"', { "content-type": "application/json" }), {}],
    ["truncated JSON when the request asked for JSON", () => res(200, '{"a":[1,2', {}), { Accept: "application/json" }],
    ["empty body", () => res(200, ""), {}],
  ];
  it.each(cases)("does not cache: %s", async (_n, make, headers) => {
    const { http, calls } = setup(() => make(), ttl);
    await http.get(URL1, { headers });
    await http.get(URL1, { headers });
    expect(calls).toHaveLength(2);
  });

  it("caches valid JSON and plain text, and a retry after a bad page reaches the network", async () => {
    const { http, calls } = setup(
      (_c, n) => (n === 1 ? res(200, "<html>", { "content-type": "text/html" }) : res(200, '{"ok":true}', { "content-type": "application/json" })),
      ttl,
    );
    expect((await http.get(URL1)).status).toBe(200);
    expect(await (await http.get(URL1)).json()).toEqual({ ok: true });
    await http.get(URL1);
    expect(calls).toHaveLength(2);
    const text = setup(() => res(200, "line1\nline2", { "content-type": "text/plain" }), ttl);
    await text.http.get(URL1);
    await text.http.get(URL1);
    expect(text.calls).toHaveLength(1);
  });

  it("a custom cacheable hook can only narrow the rule", async () => {
    const json = { "content-type": "application/json" };
    const no = setup(() => res(200, '{"a":1}', json), { ...ttl, cacheable: () => false });
    await no.http.get(URL1);
    await no.http.get(URL1);
    expect(no.calls).toHaveLength(2);
    const widen = setup(() => res(200, "<html>", { "content-type": "text/html" }), { ...ttl, cacheable: () => true });
    await widen.http.get(URL1);
    await widen.http.get(URL1);
    expect(widen.calls).toHaveLength(2);
    const seen: unknown[] = [];
    const inspect = setup(() => res(201, '{"a":1}', json), {
      ...ttl,
      cacheable: (r) => {
        seen.push(r);
        return r.body.includes('"a"');
      },
    });
    await inspect.http.get(URL1);
    await inspect.http.get(URL1);
    expect(inspect.calls).toHaveLength(1);
    expect(seen[0]).toMatchObject({ status: 201, body: '{"a":1}' });
  });

  it("does not cache bodies above the 2 MiB validation bound (no big synchronous JSON.parse)", async () => {
    const big = `[${"1,".repeat(1_100_000)}1]`;
    const { http, calls } = setup(() => res(200, big, { "content-type": "application/json" }), { ...ttl });
    await http.get(URL1, { maxBytes: 8 * 1024 * 1024 });
    await http.get(URL1, { maxBytes: 8 * 1024 * 1024 });
    expect(calls).toHaveLength(2);
    const ok = `[${"1,".repeat(1000)}1]`;
    const small = setup(() => res(200, ok, { "content-type": "application/json" }), { ...ttl });
    await small.http.get(URL1);
    await small.http.get(URL1);
    expect(small.calls).toHaveLength(1);
  });

  it("keys on every allowlisted header (x-github-api-version, if-none-match, if-modified-since)", async () => {
    const { http, calls } = setup(() => res(200, "x"), ttl);
    await http.get(URL1);
    await http.get(URL1, { headers: { "X-GitHub-Api-Version": "2022-11-28" } });
    await http.get(URL1, { headers: { "If-None-Match": '"abc"' } });
    await http.get(URL1, { headers: { "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT" } });
    expect(calls).toHaveLength(4);
    await http.get(URL1, { headers: { "x-github-api-version": "2022-11-28" } });
    expect(calls).toHaveLength(4);
  });
});

describe("DNS under the deadline", () => {
  it("times out a hung resolver instead of waiting for it", async () => {
    const { http, lookup, calls } = setup(() => res(200), { retry: { retries: 0 } });
    lookup.mockImplementation(never);
    const started = Date.now();
    const e = await kindOf(http.get(URL1, { timeoutMs: 30 }));
    expect([e.kind, e.retryable]).toEqual(["timeout", true]);
    expect(Date.now() - started).toBeLessThan(1000);
    expect(calls).toHaveLength(0);
  });

  it("applies the deadline on every redirect hop", async () => {
    const { http, lookup } = setup((_c, n) => (n === 1 ? res(302, null, { location: `https://${OTHER}/x` }) : res(200)), {
      retry: { retries: 0 },
    });
    lookup.mockImplementation((host) => (host === OTHER ? never() : Promise.resolve([PUBLIC_IP])));
    expect((await kindOf(http.get(URL1, { timeoutMs: 30 }))).kind).toBe("timeout");
  });

  it("aborts a hung resolver when the caller aborts, without retrying or counting a failure", async () => {
    const breaker = new CircuitBreaker({ failureThreshold: 1, cooldownMs: 60_000 });
    const { http, lookup } = setup(() => res(200), { breaker });
    lookup.mockImplementation(never);
    const c = new AbortController();
    const p = kindOf(http.get(URL1, { signal: c.signal, timeoutMs: 5000 }));
    setTimeout(() => c.abort(), 10);
    const e = await p;
    expect([e.kind, e.retryable]).toEqual(["network", false]);
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(breaker.state).toBe("closed");
  });

  it("tolerates an abandoned lookup that fails later (no unhandled rejection)", async () => {
    const { http, lookup } = setup(() => res(200), { retry: { retries: 0 } });
    let fail: (e: Error) => void = () => undefined;
    lookup.mockImplementation(() => new Promise<string[]>((_r, rej) => (fail = rej)));
    await kindOf(http.get(URL1, { timeoutMs: 20 }));
    fail(new Error("late ENOTFOUND"));
    await new Promise((r) => setTimeout(r, 10));
  });
});

describe("untrusted numeric limits", () => {
  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -5, 0.5])(
    "maxBytes=%s falls back to the 5 MiB default",
    async (maxBytes) => {
      const big = setup(() => res(200, "y".repeat(5 * 1024 * 1024 + 1)));
      expect((await kindOf(big.http.get(URL1, { maxBytes }))).kind).toBe("too_large");
      const small = setup(() => res(200, "ok"));
      expect(await (await small.http.get(URL1, { maxBytes })).text()).toBe("ok");
    },
  );

  it.each([Number.NaN, Number.POSITIVE_INFINITY, 0, -1])("timeoutMs=%s falls back to the default", async (timeoutMs) => {
    const { http } = setup(() => res(200, "ok"));
    expect(await (await http.get(URL1, { timeoutMs })).text()).toBe("ok");
  });

  it("clamps huge but finite values to the hard maximum", async () => {
    const { http } = setup(() => res(200, "z".repeat(26 * 1024 * 1024)));
    expect((await kindOf(http.get(URL1, { maxBytes: 1e12 }))).kind).toBe("too_large");
  });
});
