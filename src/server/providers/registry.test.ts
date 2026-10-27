// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import { describe, expect, it } from "vitest";
import { ProviderRegistry, getProvider, getProviders, getRegistry } from "./registry";
import type { Provider } from "./types";

const provider = (id: string, extra: Partial<Provider> = {}): Provider => ({
  id,
  label: id.toUpperCase(),
  attribution: { name: id, url: "https://example.org" },
  allowedHosts: ["api.example.org"],
  rateLimit: { requests: 1, perMs: 1000 },
  ttlMs: 1000,
  supports: () => true,
  async *run() {},
  ...extra,
});

describe("default registry", () => {
  it("contains the twelve providers once each", () => {
    const ids = getProviders().map((p) => p.id);
    expect(ids).toEqual([
      "doh", "crtsh", "certspotter", "rdap", "ripestat", "bgpview", "internetdb", "urlscan", "otx", "wayback", "github", "localbin",
    ]);
    expect(getProvider("crtsh")?.id).toBe("crtsh");
    expect(getProvider("nope")).toBeUndefined();
  });

  it("restricts hosts to non-empty exact-host allowlists", () => {
    for (const p of getProviders()) {
      expect(p.allowedHosts.every((h) => /^[a-z0-9.-]+$/.test(h) && !h.includes("*"))).toBe(true);
    }
  });

  it("describes providers without ever including key values", async () => {
    const secret = "sk_live_REGISTRYSECRET";
    const info = await getRegistry().describe({ ctx: { getApiKey: () => secret } });
    expect(info).toHaveLength(12);
    expect(JSON.stringify(info)).not.toContain(secret);
    const keyed = info.filter((i) => i.keyConfigured);
    expect(keyed.length).toBeGreaterThan(0);
    expect(keyed.every((i) => getProvider(i.id)?.keyEnv)).toBe(true);
  });
});

describe("default registry key handling", () => {
  const KEYED = { certspotter: "CERTSPOTTER_API_KEY", github: "GITHUB_TOKEN", otx: "OTX_API_KEY", urlscan: "URLSCAN_API_KEY" } as const;

  it("exactly the four optional-key providers declare a key; none requires one", () => {
    const declared = Object.fromEntries(getProviders().filter((p) => p.keyEnv).map((p) => [p.id, p.keyEnv]));
    expect(declared).toEqual(KEYED);
    expect(getProviders().filter((p) => p.keyRequired)).toEqual([]);
  });

  it("without keys every keyless-capable provider is available and reports keyConfigured=false (localbin needs a binary, bgpview is deprecated)", async () => {
    const info = await getRegistry().describe({ ctx: { getApiKey: () => undefined } });
    expect(info.filter((i) => i.keyConfigured)).toEqual([]);
    expect(info.filter((i) => i.status === "needs_key")).toEqual([]);
    // @fix Q1-11 | author: fixer-01 bgpview is off unless ENABLE_BGPVIEW=1; ripestat carries ASN attribution.
    for (const i of info) if (i.id !== "localbin" && i.id !== "bgpview") expect(i.status, i.id).toBe("available");
    expect(info.find((i) => i.id === "bgpview")?.status).toBe("disabled");
    expect(info.find((i) => i.id === "ripestat")?.status).toBe("available");
  });

  it("with keys the four keyed providers report keyConfigured and the listing never carries the values", async () => {
    const secrets = new Map<string, string>(Object.values(KEYED).map((name, i) => [name, `SECRET-VALUE-${i}-xyz`]));
    const info = await getRegistry().describe({ ctx: { getApiKey: (name) => secrets.get(name) } });
    expect(info.filter((i) => i.keyConfigured).map((i) => i.id).sort()).toEqual(Object.keys(KEYED).sort());
    const text = JSON.stringify(info);
    for (const value of secrets.values()) expect(text).not.toContain(value);
    for (const i of info) expect(Object.keys(i).sort()).toEqual(["attribution", "id", "keyConfigured", "label", "rateLimit", "status", "ttlMs"]);
  });
});

describe("ProviderRegistry", () => {
  it("rejects duplicate ids", () => {
    expect(() => new ProviderRegistry([provider("a"), provider("a")])).toThrow(/Duplicate/);
  });

  it("computes status: available, needs_key, disabled", async () => {
    const free = provider("free");
    const optional = provider("optional", { keyEnv: "OPT_KEY" });
    const required = provider("required", { keyEnv: "REQ_KEY", keyRequired: true });
    const probe = Object.assign(provider("local"), { isAvailable: async () => false });
    const registry = new ProviderRegistry([free, optional, required, probe]);
    const noKeys = { getApiKey: () => undefined };
    const withKeys = { getApiKey: () => "value" };

    expect(await Promise.all([free, optional, required, probe].map((p) => registry.status(p, noKeys)))).toEqual([
      "available", "available", "needs_key", "disabled",
    ]);
    expect(await registry.status(required, withKeys)).toBe("available");
    expect(registry.keyConfigured(optional, withKeys)).toBe(true);
    expect(registry.keyConfigured(free, withKeys)).toBe(false);
  });

  it("caches availability probes for 30 seconds", async () => {
    let now = 0;
    let probes = 0;
    const probe = Object.assign(provider("local"), {
      isAvailable: async () => {
        probes += 1;
        return true;
      },
    });
    const registry = new ProviderRegistry([probe], () => now);
    await registry.status(probe);
    await registry.status(probe);
    now = 29_000;
    await registry.status(probe);
    expect(probes).toBe(1);
    now = 31_000;
    await registry.status(probe);
    expect(probes).toBe(2);
  });

  it("reports everything available in demo mode", async () => {
    const registry = new ProviderRegistry([provider("req", { keyEnv: "K", keyRequired: true })]);
    expect((await registry.describe({ ctx: { getApiKey: () => undefined } }))[0]?.status).toBe("needs_key");
    expect((await registry.describe({ demo: true, ctx: { getApiKey: () => undefined } }))[0]?.status).toBe("available");
  });
});
