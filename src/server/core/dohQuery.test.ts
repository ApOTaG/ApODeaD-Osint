// @part A2 Net primitives and findings types | author: writer-A2
import { describe, expect, it } from "vitest";
import {
  createDohClient,
  decodeTxt,
  DOH_ENDPOINTS,
  parseDohResponse,
  queryDohFallback,
  reverseName,
  RR_TYPES,
} from "./dohQuery";
import { HttpError, type HttpClient, type HttpResponse } from "./http";

type Reply = { status?: number; body?: unknown; throws?: unknown };

function resp(reply: Reply): HttpResponse {
  const status = reply.status ?? 200;
  return {
    status,
    headers: {},
    text: async () => JSON.stringify(reply.body ?? null),
    json: async () => {
      if (reply.body === undefined) throw new Error("no body");
      return reply.body;
    },
  };
}

/** In-memory transport: routes are matched by resolver host + name + type; unmatched requests fail loudly. */
function stub(routes: Record<string, Reply>): { http: HttpClient; calls: string[] } {
  const calls: string[] = [];
  const http: HttpClient = {
    get(url) {
      calls.push(url);
      const u = new URL(url);
      const key = `${u.hostname === "dns.google" ? "google" : "cloudflare"}|${u.searchParams.get("name")}|${u.searchParams.get("type")}`;
      const reply = routes[key];
      if (!reply) return Promise.reject(new Error(`stub: unexpected ${key}`));
      if (reply.throws) return Promise.reject(reply.throws);
      return Promise.resolve(resp(reply));
    },
  };
  return { http, calls };
}

const ans = (name: string, type: number, data: string) => ({ name, type, TTL: 60, data });
const ok = (...answers: ReturnType<typeof ans>[]): Reply => ({ body: { Status: 0, Answer: answers } });
const nodata: Reply = { body: { Status: 0 } };
const nx: Reply = { body: { Status: 3 } };

describe("parsing helpers", () => {
  it("drops malformed answer rows and rejects a malformed envelope", () => {
    expect(parseDohResponse({ Status: 0, Answer: [{ name: "a", type: 1, data: "1.2.3.4" }, { nope: 1 }] })?.answers).toHaveLength(1);
    expect(parseDohResponse({ Answer: [] })).toBeNull();
    expect(parseDohResponse("x")).toBeNull();
  });

  it("decodes TXT character-strings and escapes", () => {
    expect(decodeTxt('"abc" "def"')).toBe("abcdef");
    expect(decodeTxt('"a\\"b\\065"')).toBe('a"bA');
    expect(decodeTxt("plain")).toBe("plain");
  });

  it("builds reverse names", () => {
    expect(reverseName("93.184.216.34")).toBe("34.216.184.93.in-addr.arpa");
    expect(reverseName("2001:db8::1")).toBe("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
    expect(reverseName("not-an-ip")).toBeNull();
    expect(reverseName("127.1")).toBeNull();
  });

  it("exposes Cloudflare first and Google second", () => {
    expect(DOH_ENDPOINTS.map((e) => e.id)).toEqual(["cloudflare", "google"]);
    expect(DOH_ENDPOINTS[0]?.url("a b.example", "TXT")).toBe("https://cloudflare-dns.com/dns-query?name=a%20b.example&type=TXT");
    expect(DOH_ENDPOINTS[1]?.url("x.example", "PTR")).toBe("https://dns.google/resolve?name=x.example&type=PTR");
  });
});

describe("queryDohFallback", () => {
  it("returns the first endpoint's NOERROR and NXDOMAIN answers", async () => {
    const a = stub({ "cloudflare|x.example|A": ok(ans("x.example.", 1, "93.184.216.34")) });
    const r = await queryDohFallback(a.http, "x.example", "A");
    expect(r.resolver).toBe("cloudflare");
    expect(r.parsed.answers).toHaveLength(1);
    expect(a.calls).toHaveLength(1);
    const b = stub({ "cloudflare|x.example|A": nx });
    expect((await queryDohFallback(b.http, "x.example", "A")).parsed.status).toBe(3);
  });

  it.each<[string, Reply]>([
    ["HTTP 500", { status: 500, body: {} }],
    ["SERVFAIL", { body: { Status: 2 } }],
    ["unreadable body", { status: 200 }],
    ["transport error", { throws: new HttpError("net", "network", undefined, true) }],
  ])("falls back to Google on %s", async (_label, first) => {
    const s = stub({ "cloudflare|x.example|A": first, "google|x.example|A": ok(ans("x.example.", 1, "1.1.1.1")) });
    const r = await queryDohFallback(s.http, "x.example", "A");
    expect(r.resolver).toBe("google");
    expect(r.url).toContain("dns.google");
  });

  it("throws the last HttpError when every endpoint fails", async () => {
    const s = stub({ "cloudflare|x.example|A": { status: 503, body: {} }, "google|x.example|A": { body: { Status: 5 } } });
    await expect(queryDohFallback(s.http, "x.example", "A")).rejects.toMatchObject({ kind: "status", message: expect.stringContaining("RCODE 5") });
  });

  it("does not start another endpoint once aborted and propagates non-HttpError failures", async () => {
    const ctl = new AbortController();
    const s = stub({ "cloudflare|x.example|A": { status: 500, body: {} } });
    const http: HttpClient = {
      get: (url, o) => {
        ctl.abort();
        return s.http.get(url, o);
      },
    };
    await expect(queryDohFallback(http, "x.example", "A", { signal: ctl.signal })).rejects.toBeInstanceOf(HttpError);
    expect(s.calls).toHaveLength(1);
    const boom = stub({ "cloudflare|x.example|A": { throws: new TypeError("bug") } });
    await expect(queryDohFallback(boom.http, "x.example", "A")).rejects.toBeInstanceOf(TypeError);
  });
});

describe("createDohClient.txt", () => {
  const name = "_apodead-challenge.example.com";

  it("returns decoded TXT values from the first resolver that has data", async () => {
    const s = stub({ [`cloudflare|${name}|TXT`]: ok(ans(`${name}.`, RR_TYPES.TXT, '"apodead-verify=" "abc"'), ans(`${name}.`, RR_TYPES.TXT, '"other"')) });
    const r = await createDohClient(s.http).txt(name);
    expect(r).toEqual({ outcome: "answer", values: ["apodead-verify=abc", "other"], consulted: ["cloudflare"] });
    expect(s.calls).toHaveLength(1);
  });

  it("asks Google when Cloudflare says no data, no such name or fails", async () => {
    for (const first of [nodata, nx, { status: 500, body: {} } as Reply]) {
      const s = stub({ [`cloudflare|${name}|TXT`]: first, [`google|${name}|TXT`]: ok(ans(name, RR_TYPES.TXT, '"v"')) });
      const r = await createDohClient(s.http).txt(name);
      expect(r.values).toEqual(["v"]);
      expect(s.calls).toHaveLength(2);
    }
  });

  it("reports the best non-answer outcome", async () => {
    const both = (a: Reply, b: Reply) => stub({ [`cloudflare|${name}|TXT`]: a, [`google|${name}|TXT`]: b });
    expect((await createDohClient(both(nodata, nodata).http).txt(name)).outcome).toBe("empty");
    expect((await createDohClient(both(nx, nx).http).txt(name)).outcome).toBe("nxdomain");
    expect((await createDohClient(both(nx, nodata).http).txt(name)).outcome).toBe("empty");
    const down = { status: 500, body: {} } as Reply;
    const r = await createDohClient(both(down, down).http).txt(name);
    expect(r).toEqual({ outcome: "unavailable", values: [], consulted: [] });
  });

  it("ignores records owned by another name and matches the owner case-insensitively", async () => {
    const s = stub({
      [`cloudflare|${name}|TXT`]: ok(ans("evil.example.net.", RR_TYPES.TXT, '"x"'), ans(name.toUpperCase() + ".", RR_TYPES.TXT, '"y"'), ans(name, RR_TYPES.A, "1.2.3.4")),
    });
    expect((await createDohClient(s.http).txt(name)).values).toEqual(["y"]);
  });

  it("stops asking once the signal is aborted", async () => {
    const ctl = new AbortController();
    ctl.abort();
    const s = stub({});
    const r = await createDohClient(s.http).txt(name, { signal: ctl.signal });
    expect(r.outcome).toBe("unavailable");
    expect(s.calls).toHaveLength(0);
  });
});

describe("createDohClient.addresses", () => {
  it("collects canonical A and AAAA addresses through the CNAME chain and ignores foreign owners", async () => {
    const s = stub({
      "cloudflare|www.example.com|A": ok(
        ans("www.example.com.", RR_TYPES.CNAME, "lb.cdn.example.net."),
        ans("lb.cdn.example.net.", RR_TYPES.A, "93.184.216.34"),
        ans("other.example.org.", RR_TYPES.A, "10.0.0.1"),
        ans("lb.cdn.example.net.", RR_TYPES.A, "0177.0.0.1"),
      ),
      "cloudflare|www.example.com|AAAA": ok(ans("www.example.com.", RR_TYPES.CNAME, "lb.cdn.example.net."), ans("lb.cdn.example.net.", RR_TYPES.AAAA, "2606:2800:220:1:248:1893:25c8:1946")),
    });
    const r = await createDohClient(s.http).addresses("www.example.com");
    expect(r.outcome).toBe("answer");
    expect(r.values).toEqual(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]);
    expect(r.cnameChain).toEqual(["lb.cdn.example.net"]);
  });

  it("reports nxdomain / empty / unavailable without addresses", async () => {
    const mk = (a: Reply) => stub({ "cloudflare|x.example|A": a, "google|x.example|A": a, "cloudflare|x.example|AAAA": a, "google|x.example|AAAA": a });
    expect((await createDohClient(mk(nx).http).addresses("x.example")).outcome).toBe("nxdomain");
    expect((await createDohClient(mk(nodata).http).addresses("x.example")).outcome).toBe("empty");
    expect((await createDohClient(mk({ status: 500, body: {} }).http).addresses("x.example")).outcome).toBe("unavailable");
  });
});

describe("createDohClient.cname and ptr", () => {
  it("returns the CNAME target", async () => {
    const s = stub({ "cloudflare|app.example.com|CNAME": ok(ans("app.example.com.", RR_TYPES.CNAME, "Example.herokuapp.com.")) });
    expect((await createDohClient(s.http).cname("app.example.com")).values).toEqual(["example.herokuapp.com"]);
  });

  it("queries the reverse name and returns hostnames", async () => {
    const s = stub({
      "cloudflare|34.216.184.93.in-addr.arpa|PTR": ok(ans("34.216.184.93.in-addr.arpa.", RR_TYPES.PTR, "host.example.com."), ans("evil.", RR_TYPES.PTR, "x.example.org.")),
    });
    const r = await createDohClient(s.http).ptr("93.184.216.34");
    expect(r.values).toEqual(["host.example.com"]);
  });

  it("does not query for an invalid IP literal or a malformed PTR target", async () => {
    const s = stub({});
    const r = await createDohClient(s.http).ptr("0x7f.1");
    expect(r.outcome).toBe("unavailable");
    expect(s.calls).toHaveLength(0);
    const t = stub({
      "cloudflare|1.1.1.1.in-addr.arpa|PTR": ok(ans("1.1.1.1.in-addr.arpa.", RR_TYPES.PTR, "bad host name.")),
      "google|1.1.1.1.in-addr.arpa|PTR": nodata,
    });
    expect((await createDohClient(t.http).ptr("1.1.1.1")).values).toEqual([]);
  });
});
