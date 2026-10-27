// @part W01 Security core + HTTP resilience | author: writer-01
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { redact } from "./redact";

const SAVED = { ...process.env };

beforeEach(() => {
  process.env["URLSCAN_API_KEY"] = "us-1234567890abcdef";
  process.env["GITHUB_TOKEN"] = "tok_Zy9+/secretvalue=";
  process.env["DB_PASSWORD"] = "p@ss w0rd!";
  process.env["MY_SECRET"] = "s3cr3t-value";
  process.env["SHORT_KEY"] = "abc";
  process.env["FLAG_KEY"] = "true";
  process.env["EMPTY_TOKEN"] = "";
  process.env["PLAIN_SETTING"] = "visible-value";
});

afterEach(() => {
  for (const k of Object.keys(process.env)) if (!(k in SAVED)) delete process.env[k];
  Object.assign(process.env, SAVED);
});

describe("redact: environment secret values", () => {
  it("removes the values of KEY/TOKEN/SECRET/PASSWORD variables wherever they appear", () => {
    const out = redact("calling with us-1234567890abcdef and tok_Zy9+/secretvalue= plus p@ss w0rd! and s3cr3t-value");
    expect(out).not.toContain("us-1234567890abcdef");
    expect(out).not.toContain("tok_Zy9+/secretvalue=");
    expect(out).not.toContain("p@ss w0rd!");
    expect(out).not.toContain("s3cr3t-value");
    expect(out.match(/\[REDACTED\]/g)?.length).toBeGreaterThanOrEqual(4);
  });

  it("also removes the URL-encoded form", () => {
    expect(redact(`https://x.test/?q=${encodeURIComponent("p@ss w0rd!")}`)).not.toContain("w0rd");
  });

  it("leaves non-secret variables, trivial and very short values alone", () => {
    const out = redact("visible-value abc true");
    expect(out).toBe("visible-value abc true");
  });

  it("picks up variables set after module load (read at call time)", () => {
    process.env["LATE_API_KEY"] = "late-binding-key-123";
    expect(redact("x late-binding-key-123 y")).toBe("x [REDACTED] y");
  });
});

describe("redact: headers and credentials", () => {
  it("redacts Authorization headers in several shapes", () => {
    expect(redact("Authorization: Bearer abc.def.ghi")).toBe("Authorization: [REDACTED]");
    expect(redact("authorization=Basic dXNlcjpwdw==")).toBe("authorization=[REDACTED]");
    expect(redact('{"Authorization":"Bearer abc123"}')).not.toContain("abc123");
    expect(redact("Proxy-Authorization: Basic Zm9v")).toBe("Proxy-Authorization: [REDACTED]");
  });

  it("redacts bare Bearer/Basic credentials in free text", () => {
    const out = redact("request failed: Bearer eyJhbGciOi.payload.sig was rejected");
    expect(out).toBe("request failed: Bearer [REDACTED] was rejected");
    expect(redact("sent basic dXNlcjpwYXNz now")).toBe("sent basic [REDACTED] now");
  });

  it("redacts API-key style headers and cookies", () => {
    expect(redact("X-API-Key: k-98765")).toBe("X-API-Key: [REDACTED]");
    expect(redact("X-OTX-API-KEY: abcdef\nAccept: */*")).toBe("X-OTX-API-KEY: [REDACTED]\nAccept: */*");
    expect(redact("Cookie: sid=abc; theme=dark")).toBe("Cookie: [REDACTED]");
    expect(redact("Set-Cookie: sid=abc; HttpOnly")).toBe("Set-Cookie: [REDACTED]");
  });
});

describe("redact: query parameters", () => {
  it.each([
    ["https://a.test/x?apikey=SEKRET&q=1", "https://a.test/x?apikey=[REDACTED]&q=1"],
    ["https://a.test/x?q=1&api_key=SEKRET", "https://a.test/x?q=1&api_key=[REDACTED]"],
    ["https://a.test/x?api-key=SEKRET#f", "https://a.test/x?api-key=[REDACTED]#f"],
    ["https://a.test/x?token=SEKRET&b=2", "https://a.test/x?token=[REDACTED]&b=2"],
    ["https://a.test/x?access_token=SEKRET", "https://a.test/x?access_token=[REDACTED]"],
    ["https://a.test/x?key=SEKRET", "https://a.test/x?key=[REDACTED]"],
    ["https://a.test/x?APIKEY=SEKRET", "https://a.test/x?APIKEY=[REDACTED]"],
    ["https://a.test/x?password=SEKRET&u=1", "https://a.test/x?password=[REDACTED]&u=1"],
    ["GET /v1?q=a;token=SEKRET", "GET /v1?q=a;token=[REDACTED]"],
  ])("%s", (input, expected) => expect(redact(input)).toBe(expected));

  it("does not touch lookalike parameter names", () => {
    expect(redact("https://a.test/?monkey=1&tokens_total=5&keyword=x")).toBe("https://a.test/?monkey=1&tokens_total=5&keyword=x");
  });
});

describe("redact: other secret shapes", () => {
  it("strips URL userinfo", () => {
    expect(redact("redis://user:pw@host:6379/0")).toBe("redis://[REDACTED]@host:6379/0");
    expect(redact("https://token@github.com/x")).toBe("https://[REDACTED]@github.com/x");
  });

  it("strips well-known token formats", () => {
    expect(redact("leaked ghp_abcdefghijklmnopqrstuvwxyz0123456789 here")).toBe("leaked [REDACTED] here");
    expect(redact("github_pat_11AAAAAAA0abcdefghijklmnop")).toBe("[REDACTED]");
  });
});

describe("redact: review round shapes", () => {
  it.each([
    ["redis://:hunter2secret@localhost:6379/0", "redis://[REDACTED]@localhost:6379/0"],
    ["rediss://default:p4ss@cache.example.net:6380", "rediss://[REDACTED]@cache.example.net:6380"],
    ["postgres://app:pw@db/x", "postgres://[REDACTED]@db/x"],
    ["https://a.test/x?refresh_token=SEKRET&q=1", "https://a.test/x?refresh_token=[REDACTED]&q=1"],
    ["https://a.test/x?id_token=SEKRET", "https://a.test/x?id_token=[REDACTED]"],
    ["https://a.test/x?client_secret=SEKRET", "https://a.test/x?client_secret=[REDACTED]"],
    ["https://a.test/x?x-api-key=SEKRET", "https://a.test/x?x-api-key=[REDACTED]"],
    ["https://a.test/x?private_key=SEKRET", "https://a.test/x?private_key=[REDACTED]"],
    ["https://a.test/x?X-Amz-Signature=SEKRET&a=1", "https://a.test/x?X-Amz-Signature=[REDACTED]&a=1"],
    ["https://a.test/x?credential=SEKRET", "https://a.test/x?credential=[REDACTED]"],
    ["Key: abc123", "Key: [REDACTED]"],
    ["key: abc123", "key: [REDACTED]"],
  ])("%s", (input, expected) => expect(redact(input)).toBe(expected));

  it.each([
    ["JWT", "tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk end"],
    ["AWS access key", "id AKIAIOSFODNN7EXAMPLE end"],
    ["AWS temp key", "id ASIAIOSFODNN7EXAMPLE end"],
    ["Google API key", "k AIzaSyA1234567890abcdefghijklmnopqrstuv end"],
    ["sk token", "k sk-abcdefghijklmnopqrstuvwxyz0123 end"],
    ["sk-ant token", "k sk-ant-api03-abcdefghijklmnopqrstuvwxyz-0123 end"],
    ["GitHub fine-grained", "k github_pat_11AAAAAAA0abcdefghijklmnopqrstuv end"],
    ["Slack", "k xoxb-1234567890-abcdefghij end"],
  ])("redacts %s", (_n, input) => {
    const out = redact(input);
    expect(out).toContain("[REDACTED]");
    expect(out).toMatch(/ end$/);
    expect(out).not.toMatch(/eyJhb|AKIAIOS|ASIAIOS|AIzaSy|sk-abc|sk-ant|github_pat|xoxb/);
  });

  it("does not eat ordinary prose or lookalike names", () => {
    expect(redact("Basic usage of the tool")).toBe("Basic usage of the tool");
    expect(redact("Basic configuration is required")).toBe("Basic configuration is required");
    expect(redact("a risk-assessment-of-things report")).toBe("a risk-assessment-of-things report");
    expect(redact("https://a.test/?keyword=x&monkey=1&tokens_total=5&mykey2=3")).toBe("https://a.test/?keyword=x&monkey=1&tokens_total=5&mykey2=3");
    expect(redact("monkey: 5")).toBe("monkey: 5");
  });

  it("redacts a JSON-text key property", () => {
    const out = redact('{"key":"abc123","other":1}');
    expect(out).not.toContain("abc123");
    expect(out).toContain("[REDACTED]");
  });

  it("still redacts a real Basic credential in free text", () => {
    expect(redact("sent Basic dXNlcjpwYXNzd29yZA== now")).toBe("sent Basic [REDACTED] now");
  });

  it("scrubs credential-bearing URL environment variables but leaves plain URLs alone", () => {
    process.env["REDIS_URL"] = "redis://:topsecretpw@cache:6379/0";
    process.env["PUBLIC_SITE_URL"] = "https://apodead.example";
    expect(redact("connecting to redis://:topsecretpw@cache:6379/0 failed")).not.toContain("topsecretpw");
    expect(redact("see https://apodead.example")).toBe("see https://apodead.example");
  });

  it("scrubs secrets containing JSON-special characters after serialization", () => {
    process.env["WEIRD_SECRET"] = 'ab"cd\\ef-secret';
    const out = redact({ message: 'failed with ab"cd\\ef-secret in header' });
    expect(out).not.toContain("ef-secret");
    expect(out).not.toContain('ab\\"cd');
  });

  it("redacts sensitive object properties named key/auth/credential", () => {
    const out = redact({ key: "k1", auth: "a1", credentials: { u: "x" }, keyword: "visible", monkey: "visible2" });
    for (const leaked of ["k1", "a1", '"u"']) expect(out).not.toContain(leaked);
    expect(out).toContain("visible");
    expect(out).toContain("visible2");
  });
});

describe("redact: linear time and input cap", () => {
  const KB200 = 200_000;
  const hostile: [string, string][] = [
    ["dotted run", "a.".repeat(100_000)],
    ["hyphen run ending in =", `${"a-".repeat(100_000)}=`],
    ["scheme then dotted run", `http://${"a.".repeat(50_000)}`],
    ["repeated scheme prefix", "http://".repeat(30_000)],
    ["scheme with colon-heavy authority", `http://${"a:".repeat(100_000)}`],
    ["scheme without end", `https://${"u".repeat(KB200)}`],
    ["jwt prefixes", "eyJ-".repeat(50_000)],
    ["jwt long first segment", `eyJ${"a".repeat(KB200)}`],
    ["jwt long second segment", `eyJaaaaaaaaaa.${"b".repeat(KB200)}`],
    ["whitespace", " ".repeat(KB200)],
    ["newlines", "\n".repeat(KB200)],
    ["colons", ":".repeat(KB200)],
    ["equals", "=".repeat(KB200)],
    ["key= repeated", "key=".repeat(50_000)],
    ["token= repeated", "token=".repeat(33_000)],
    ["compound name run", `${"api_key".repeat(28_000)}x`],
    ["name run of hyphens then =", `${"x-".repeat(100_000)}token=`],
    ["Bearer repeated", "Bearer ".repeat(28_000)],
    ["Bearer then whitespace", `Bearer${" ".repeat(KB200)}`],
    ["Bearer then long token", `Bearer ${"A".repeat(KB200)}`],
    ["Basic repeated", "Basic ".repeat(33_000)],
    ["Basic then long lowercase word", `Basic ${"a".repeat(KB200)}`],
    ["authorization repeated", "authorization:".repeat(14_000)],
    ["authorization with open quote", 'authorization: "'.repeat(12_000)],
    ["cookie then whitespace", `cookie${" ".repeat(KB200)}`],
    ["cookie repeated with quotes", "cookie:'".repeat(25_000)],
    ["x-api-key repeated", "x-api-key: ".repeat(18_000)],
    ["key header at line starts", "key:\n".repeat(40_000)],
    ["ghp_ repeated", "ghp_".repeat(50_000)],
    ["github_pat_ repeated", "github_pat_".repeat(18_000)],
    ["xox repeated", "xoxb-".repeat(40_000)],
    ["sk- repeated", "sk-".repeat(66_000)],
    ["AKIA repeated", "AKIA".repeat(50_000)],
    ["AIza repeated", "AIza".repeat(50_000)],
    ["single quotes", "'".repeat(KB200)],
    ["double quotes", '"'.repeat(KB200)],
    ["word soup", "lorem-ipsum_dolor.sit/amet+".repeat(8000)],
  ];

  it.each(hostile)("finishes 200 KB hostile input quickly: %s", (_name, input) => {
    expect(input.length).toBeGreaterThanOrEqual(100_000);
    let best = Number.POSITIVE_INFINITY;
    for (let i = 0; i < 2; i++) {
      const t0 = performance.now();
      redact(input);
      best = Math.min(best, performance.now() - t0);
    }
    expect(best).toBeLessThan(100);
  });

  it("caps the input, marks the truncation and still redacts the retained part", () => {
    const out = redact(`https://a.test/?apikey=SEKRET ${"x".repeat(200_000)} tail-secret?token=LATE`);
    expect(out).toContain("apikey=[REDACTED]");
    expect(out).not.toContain("SEKRET");
    expect(out).toMatch(/\[truncated \d+ chars\]$/);
    expect(out.length).toBeLessThan(70_000);
    expect(out).not.toContain("LATE");
  });

  it("does not truncate inputs at or below the cap", () => {
    const text = "y".repeat(64 * 1024);
    expect(redact(text)).toBe(text);
  });

  it("ignores huge URL-ish environment values instead of backtracking on them", () => {
    process.env["BIG_URL"] = `http://${":".repeat(200_000)}`;
    const t0 = performance.now();
    redact("hello");
    expect(performance.now() - t0).toBeLessThan(100);
  });
});

describe("redact: bare key rule is anchored", () => {
  it("leaves prose alone but still redacts line-start and JSON keys", () => {
    expect(redact("The key: value pair")).toBe("The key: value pair");
    expect(redact("a monkey: 5 and a key: b")).toBe("a monkey: 5 and a key: b");
    expect(redact("Key: abc123")).toBe("Key: [REDACTED]");
    expect(redact("X-Other: 1\nkey: abc123\nz: 2")).toBe("X-Other: 1\nkey: [REDACTED]\nz: 2");
    expect(redact('{"a":1,"key":"abc123"}')).not.toContain("abc123");
  });
});

describe("redact: non-string input", () => {
  it("serializes objects and redacts sensitive properties by name", () => {
    const out = redact({
      url: "https://a.test/?apikey=SEKRET",
      headers: { Authorization: "Bearer zzz", accept: "application/json", "x-api-key": "k1", cookie: "a=b" },
      nested: { password: "hunter2", apiKey: "k2", client_secret: "k3", ok: 1 },
    });
    for (const leaked of ["SEKRET", "zzz", "k1", "a=b", "hunter2", "k2", "k3"]) expect(out).not.toContain(leaked);
    expect(out).toContain("application/json");
    expect(out).toContain('"ok":1');
  });

  it("renders Errors without stacks and redacts their messages", () => {
    const err = new Error("failed for https://a.test/?token=SEKRET");
    const out = redact(err);
    expect(out).toBe("Error: failed for https://a.test/?token=[REDACTED]");
    expect(out).not.toContain("at ");
  });

  it("handles errors nested in objects, bigint, undefined, null, numbers and circular structures", () => {
    expect(redact({ e: new TypeError("bad Bearer abcdef") })).toBe('{"e":"TypeError: bad Bearer [REDACTED]"}');
    expect(redact({ n: 10n })).toBe('{"n":"10"}');
    expect(redact(undefined)).toBe("undefined");
    expect(redact(null)).toBe("null");
    expect(redact(42)).toBe("42");
    const loop: Record<string, unknown> = {};
    loop["self"] = loop;
    expect(redact(loop)).toBe("[Unserializable]");
  });

  it("never throws on hostile input", () => {
    const hostile = {
      get boom(): string {
        throw new Error("getter");
      },
    };
    expect(() => redact(hostile)).not.toThrow();
    expect(() => redact(Symbol("x"))).not.toThrow();
    expect(() => redact(() => 1)).not.toThrow();
  });
});
