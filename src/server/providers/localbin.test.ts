// @part W03 Providers B: local binaries | author: writer-03
import { describe, expect, it, vi } from "vitest";
import { resetEnvForTests } from "../core/env";
import { EvidenceSchema, ProviderOutputSchema, edgeKey, nodeKey } from "../core/types";
import type { ProviderOutput } from "../core/types";
import type { ProviderContext } from "./types";
import outputs from "./__fixtures__/localbin/outputs.json";
import { isAbsolute } from "node:path";
import {
  LocalbinError,
  createLocalbinProvider,
  defaultResolveBinary,
  execFileRunner,
  localbinProvider,
  normalizeDomain,
  parseHostnames,
} from "./localbin";
import type { BinaryName, BinaryRunner, LocalbinDeps, RunnerResult } from "./localbin";
import { MAX_FINDINGS_PER_TOOL } from "./localbin";
import { TOOL_MANIFESTS, manifestFor } from "./localtools/manifest";

const DOMAIN = { type: "domain", value: "example.com" } as const;

function makeCtx(signal: AbortSignal = new AbortController().signal): ProviderContext {
  const http = { get: vi.fn(() => Promise.reject(new Error("localbin must not use ctx.http"))) };
  return { http, signal, now: () => new Date("2026-10-26T12:00:00.000Z"), log: vi.fn() };
}

async function collect(iter: AsyncIterable<ProviderOutput>): Promise<Required<ProviderOutput>> {
  const merged: Required<ProviderOutput> = { entities: [], edges: [], evidence: [] };
  for await (const o of iter) {
    merged.entities.push(...(o.entities ?? []));
    merged.edges.push(...(o.edges ?? []));
    merged.evidence.push(...(o.evidence ?? []));
  }
  return merged;
}

function deps(
  over: Partial<LocalbinDeps> & { present?: BinaryName[] } = {},
): LocalbinDeps & { runner: ReturnType<typeof vi.fn> } {
  const present = over.present ?? ["subfinder", "amass"];
  const runner = vi.fn<BinaryRunner>(async (file) => ({
    stdout: file.includes("subfinder") ? outputs.subfinder : outputs.amass,
    truncated: false,
  }));
  return {
    getEnabled: over.getEnabled ?? (() => true),
    resolveBinary:
      over.resolveBinary ?? (async (name) => (present.includes(name) ? `/opt/bin/${name}` : null)),
    runner: (over.runner as typeof runner | undefined) ?? runner,
    // @fix U-9 | author: fixer-01 no real engine and no real venv lookups in unit tests
    launchArgs: over.launchArgs ?? (async () => []),
    engine: over.engine ?? (async (_enginePath, work) => work({})),
    ...(over.optedIn ? { optedIn: over.optedIn } : {}),
    ...(over.amassPollMs !== undefined ? { amassPollMs: over.amassPollMs } : {}),
    ...(over.amassStableMs !== undefined ? { amassStableMs: over.amassStableMs } : {}),
  };
}

// @fix U-8 | author: fixer-01
describe("localbinProvider with all four tools", () => {
  const TEXT = {
    subfinder: '{"host":"www.example.com","input":"example.com","source":"crtsh"}\n{"host":"api.example.com","input":"example.com","source":"alienvault"}\n',
    amass: "www.example.com\ndev.example.com (FQDN) --> a_record --> 192.0.2.20 (IPAddress)\n",
    theharvester: "[*] Emails found: 1\njane@example.com\n\n[*] Hosts found: 2\n---------------------\nshop.example.com:192.0.2.11\nwww.example.com\n",
    spiderfoot: JSON.stringify([
      { type: "Internet Name", data: "mx.example.com", module: "sfp_robtex" },
      { type: "Email Address", data: "jane@example.com", module: "sfp_dnsgrep" },
    ]),
  } as const;

  it("runs every installed tool with its manifest argv, merges the findings and keeps provenance", async () => {
    const calls: { file: string; args: readonly string[] }[] = [];
    const runner = vi.fn<BinaryRunner>(async (file, args) => {
      calls.push({ file, args });
      const name = (Object.keys(TEXT) as (keyof typeof TEXT)[]).find((k) => file.endsWith(k)) ?? "amass";
      return { stdout: TEXT[name], truncated: false };
    });
    const d: LocalbinDeps = {
      getEnabled: () => true,
      resolveBinary: async (name) => `/opt/tools/${name}`,
      runner,
      optedIn: () => true,
      launchArgs: async (name) => (name === "spiderfoot" ? ["/opt/tools/venvs/spiderfoot/src/sf.py"] : []),
      engine: async (_enginePath, work) => work({}),
    };
    const out = await collect(createLocalbinProvider(d).run(DOMAIN, makeCtx()));
    // @fix U-12 | author: fixer-01 tools start together and Amass is polled afterwards, so compare per tool, not by position
    expect([...new Set(calls.map((c) => c.file))].sort()).toEqual(["/opt/tools/amass", "/opt/tools/spiderfoot", "/opt/tools/subfinder", "/opt/tools/theharvester"]);
    expect(calls.filter((c) => c.file.endsWith("amass"))).toHaveLength(2);
    expect(calls.find((c) => c.file.endsWith("theharvester"))?.args).toEqual(["-d", "example.com", "-b", "hackertarget,rapiddns,subdomaincenter,thc,commoncrawl,arquivo", "-l", "200"]);
    expect(calls.find((c) => c.file.endsWith("spiderfoot"))?.args).toEqual(["/opt/tools/venvs/spiderfoot/src/sf.py", "-s", "example.com", "-m", "sfp_threatminer,sfp_mnemonic", "-o", "json", "-q"]);
    expect(out.entities.map((e) => e.value).sort()).toEqual(["api.example.com", "dev.example.com", "mx.example.com", "shop.example.com", "www.example.com"]); // completion order is not fixed any more
    const www = out.entities.find((e) => e.value === "www.example.com");
    expect(www?.attrs).toEqual({ discoveredBy: "subfinder", via: "crtsh" });
    expect(out.entities.find((e) => e.value === "mx.example.com")?.attrs).toEqual({ discoveredBy: "spiderfoot", via: "robtex" });
    expect(out.evidence.some((ev) => ev.snippet === "subfinder (passive, via crtsh): www.example.com")).toBe(true);
    // nothing personal reaches the output
    expect(JSON.stringify(out)).not.toContain("jane");
  });

  it("refuses to spawn when a manifest would produce a non-whitelisted flag (policy check before every run)", async () => {
    const manifest = manifestFor("amass");
    const original = manifest.argv;
    (manifest as { argv: typeof original }).argv = (domain) => [...original(domain), "-active"];
    try {
      const runner = vi.fn<BinaryRunner>(async () => ({ stdout: "", truncated: false }));
      const d: LocalbinDeps = { getEnabled: () => true, resolveBinary: async (name) => (name === "amass" ? "/opt/tools/amass" : null), runner };
      await expect(collect(createLocalbinProvider(d).run(DOMAIN, makeCtx()))).rejects.toThrow(/all local binaries failed/);
      expect(runner).not.toHaveBeenCalled();
    } finally {
      (manifest as { argv: typeof original }).argv = original;
    }
  });
});

describe("normalizeDomain", () => {
  it("accepts well-formed domains and lowercases them", () => {
    expect(normalizeDomain("Example.COM")).toBe("example.com");
    expect(normalizeDomain("a-b.example.co.uk.")).toBe("a-b.example.co.uk");
    expect(normalizeDomain("xn--bcher-kva.example")).toBe("xn--bcher-kva.example");
  });

  it("rejects anything that could be an option, a shell fragment or not a hostname", () => {
    for (const bad of [
      "-d evil.com",
      "--help.example.com",
      "-x.com",
      "example.com; rm -rf /",
      "example.com && id",
      "$(id).example.com",
      "`id`.example.com",
      "exa mple.com",
      "example..com",
      ".example.com",
      "example",
      "localhost",
      "192.0.2.10",
      "example.123",
      "*.example.com",
      "exa_mple.com",
      "example.com/path",
      "example.com:443",
      "",
      "a.b",
      `${"a".repeat(64)}.example.com`,
      `${"a.".repeat(130)}com`,
    ]) {
      expect(normalizeDomain(bad), bad).toBeNull();
    }
  });
});

describe("parseHostnames", () => {
  it("keeps only distinct valid hostnames strictly below the domain", () => {
    expect(parseHostnames(outputs.subfinder, "example.com")).toEqual([
      "www.example.com",
      "api.example.com",
      "mail.example.com",
    ]);
  });

  it("understands amass result lines", () => {
    expect(parseHostnames(outputs.amass, "example.com")).toEqual([
      "dev.example.com",
      "staging.eu.example.com",
      "www.example.com",
    ]);
  });

  it("drops the possibly incomplete last line of a truncated capture", () => {
    expect(parseHostnames("a.example.com\nb.exam", "example.com", true)).toEqual(["a.example.com"]);
    expect(parseHostnames("a.example.com\nb.example.com", "example.com", false)).toEqual([
      "a.example.com",
      "b.example.com",
    ]);
  });
});

describe("localbinProvider metadata", () => {
  it("has no HTTP hosts and supports only domains", () => {
    expect(localbinProvider.id).toBe("localbin");
    expect(localbinProvider.allowedHosts).toEqual([]);
    expect(localbinProvider.supports("domain")).toBe(true);
    for (const t of ["subdomain", "ip", "netblock", "asn", "organization"] as const)
      expect(localbinProvider.supports(t)).toBe(false);
    expect(localbinProvider.keyRequired).toBeFalsy();
  });
});

describe("isAvailable", () => {
  it("requires the opt-in flag and at least one binary", async () => {
    expect(await createLocalbinProvider(deps({ getEnabled: () => false })).isAvailable()).toBe(false);
    expect(await createLocalbinProvider(deps({ present: [] })).isAvailable()).toBe(false);
    expect(await createLocalbinProvider(deps({ present: ["amass"] })).isAvailable()).toBe(true);
    expect(await createLocalbinProvider(deps()).isAvailable()).toBe(true);
  });

  it("reads the validated ENABLE_LOCAL_BINARIES flag from getEnv() by default", async () => {
    const original = process.env.ENABLE_LOCAL_BINARIES;
    const provider = createLocalbinProvider({ resolveBinary: async () => "/opt/bin/subfinder" });
    try {
      // Only the values localbin relies on are asserted; the full flag grammar belongs to core/env.
      for (const [raw, expected] of [
        ["0", false],
        ["1", true],
      ] as const) {
        process.env.ENABLE_LOCAL_BINARIES = raw;
        resetEnvForTests();
        expect(await provider.isAvailable(), raw).toBe(expected);
      }
      delete process.env.ENABLE_LOCAL_BINARIES;
      resetEnvForTests();
      expect(await provider.isAvailable()).toBe(false);
    } finally {
      if (original === undefined) delete process.env.ENABLE_LOCAL_BINARIES;
      else process.env.ENABLE_LOCAL_BINARIES = original;
      resetEnvForTests();
    }
  });
});

describe("invalid unrelated environment", () => {
  it("treats a broken environment as disabled instead of throwing", async () => {
    const original = process.env.RATE_LIMIT_PER_MIN;
    const originalFlag = process.env.ENABLE_LOCAL_BINARIES;
    const d = deps({ resolveBinary: vi.fn(async () => "/opt/bin/subfinder") });
    const provider = createLocalbinProvider({ resolveBinary: d.resolveBinary, runner: d.runner });
    try {
      process.env.ENABLE_LOCAL_BINARIES = "1";
      process.env.RATE_LIMIT_PER_MIN = "not-a-number";
      resetEnvForTests();
      const ctx = makeCtx();
      expect(await provider.isAvailable()).toBe(false);
      expect(await collect(provider.run(DOMAIN, ctx))).toEqual({ entities: [], edges: [], evidence: [] });
      expect(ctx.log).toHaveBeenCalledWith("localbin disabled (environment configuration is invalid)");
      expect(d.resolveBinary).not.toHaveBeenCalled();
      expect(d.runner).not.toHaveBeenCalled();
    } finally {
      if (original === undefined) delete process.env.RATE_LIMIT_PER_MIN;
      else process.env.RATE_LIMIT_PER_MIN = original;
      if (originalFlag === undefined) delete process.env.ENABLE_LOCAL_BINARIES;
      else process.env.ENABLE_LOCAL_BINARIES = originalFlag;
      resetEnvForTests();
    }
  });

  it("also contains a throwing injected getEnabled", async () => {
    const provider = createLocalbinProvider(
      deps({
        getEnabled: () => {
          throw new Error("boom");
        },
      }),
    );
    expect(await provider.isAvailable()).toBe(false);
    expect(await collect(provider.run(DOMAIN, makeCtx()))).toEqual({ entities: [], edges: [], evidence: [] });
  });
});

describe("localbinProvider.run", () => {
  it("does nothing, and never resolves or spawns anything, when disabled", async () => {
    const d = deps({ getEnabled: () => false, resolveBinary: vi.fn(async () => "/opt/bin/subfinder") });
    const out = await collect(createLocalbinProvider(d).run(DOMAIN, makeCtx()));
    expect(out).toEqual({ entities: [], edges: [], evidence: [] });
    expect(d.resolveBinary).not.toHaveBeenCalled();
    expect(d.runner).not.toHaveBeenCalled();
  });

  it("does nothing when no binary is installed", async () => {
    const d = deps({ present: [] });
    expect(await collect(createLocalbinProvider(d).run(DOMAIN, makeCtx()))).toEqual({
      entities: [],
      edges: [],
      evidence: [],
    });
    expect(d.runner).not.toHaveBeenCalled();
  });

  it("refuses invalid domains and non-domain entities before spawning", async () => {
    const d = deps();
    const p = createLocalbinProvider(d);
    await collect(p.run({ type: "domain", value: "-d evil.com" }, makeCtx()));
    await collect(p.run({ type: "domain", value: "x; id" }, makeCtx()));
    await collect(p.run({ type: "ip", value: "192.0.2.10" }, makeCtx()));
    expect(d.runner).not.toHaveBeenCalled();
  });

  it("runs both tools with passive argv arrays only", async () => {
    const d = deps();
    await collect(createLocalbinProvider(d).run({ type: "domain", value: "Example.com" }, makeCtx()));
    expect(d.runner).toHaveBeenCalledTimes(3); // subfinder, then amass enum + amass subs (results are read back from its database)
    const calls = d.runner.mock.calls as [
      string,
      readonly string[],
      { timeoutMs: number; maxBytes: number; signal: AbortSignal },
    ][];
    expect(calls[0]?.[0]).toBe("/opt/bin/subfinder");
    // @fix U-8 | author: fixer-01 JSON output (-oJ) carries the reporting source for provenance.
    expect(calls[0]?.[1]).toEqual(["-d", "example.com", "-silent", "-oJ", "-nc", "-duc", "-timeout", "30", "-max-time", "2"]);
    expect(calls[1]?.[0]).toBe("/opt/bin/amass");
    expect(calls[1]?.[1]).toEqual(["enum", "-passive", "-d", "example.com", "-silent", "-nocolor", "-timeout", "2"]);
    expect(calls[2]?.[1]).toEqual(["subs", "-names", "-d", "example.com", "-nocolor"]);
    const forbidden = ["-active", "-brute", "-alts", "-w", "-r", "-p", "-ip", "-httpx", "-nmap"];
    for (const [, args] of calls) for (const f of forbidden) expect(args).not.toContain(f);
    for (const [, args, opts] of calls) {
      expect(args.every((a) => typeof a === "string")).toBe(true);
      expect(opts.timeoutMs).toBeGreaterThan(0);
      expect(opts.maxBytes).toBeGreaterThan(0);
    }
  });

  // @fix U-9 | author: fixer-01
  it("caps each tool so a chatty first tool cannot starve the others", async () => {
    const many = Array.from({ length: 400 }, (_, i) => `h${i}.example.com`).join(String.fromCharCode(10));
    const runner = vi.fn<BinaryRunner>(async (file) => ({ stdout: file.includes("subfinder") ? many : "late.example.com" + String.fromCharCode(10), truncated: false }));
    const out = await collect(createLocalbinProvider(deps({ runner })).run(DOMAIN, makeCtx()));
    expect(out.entities.filter((e) => e.attrs?.["discoveredBy"] === "subfinder")).toHaveLength(MAX_FINDINGS_PER_TOOL);
    expect(out.entities.map((e) => e.value)).toContain("late.example.com");
  });

  it("emits subdomain entities with subdomain_of edges and evidence, deduped across tools", async () => {
    const p = createLocalbinProvider(deps());
    const chunks: ProviderOutput[] = [];
    for await (const o of p.run(DOMAIN, makeCtx())) chunks.push(o);
    expect(chunks).toHaveLength(2);

    const out = await collect(p.run(DOMAIN, makeCtx()));
    expect(out.entities.map((e) => e.value)).toEqual([
      "www.example.com",
      "api.example.com",
      "mail.example.com",
      "dev.example.com",
      "staging.eu.example.com",
    ]);
    expect(out.entities.every((e) => e.type === "subdomain")).toBe(true);
    expect(
      out.edges.every(
        (e) => e.type === "subdomain_of" && e.to.type === "domain" && e.to.value === "example.com",
      ),
    ).toBe(true);
    expect(out.edges).toHaveLength(5);

    const about = new Set(out.evidence.flatMap((e) => e.about));
    for (const e of out.entities) expect(about.has(nodeKey(e))).toBe(true);
    for (const e of out.edges) expect(about.has(edgeKey(e.type, e.from, e.to))).toBe(true);
    for (const ev of out.evidence) {
      expect(EvidenceSchema.safeParse(ev).success).toBe(true);
      expect(ev.source).toBe("localbin");
      expect(ev.observedAt).toBe("2026-10-26T12:00:00.000Z");
      expect(ev.apiUrl).toBeUndefined();
    }
    expect(ProviderOutputSchema.safeParse(out).success).toBe(true);
  });

  it("works with a single installed tool", async () => {
    const d = deps({ present: ["amass"] });
    const out = await collect(createLocalbinProvider(d).run(DOMAIN, makeCtx()));
    expect(d.runner).toHaveBeenCalledTimes(2);
    expect(out.entities.map((e) => e.value)).toEqual([
      "dev.example.com",
      "staging.eu.example.com",
      "www.example.com",
    ]);
  });

  it("continues when one tool fails and throws only if every attempted tool failed", async () => {
    let n = 0;
    const flaky = vi.fn<BinaryRunner>(async () => {
      n += 1;
      if (n === 1) throw new LocalbinError("boom");
      return { stdout: outputs.amass, truncated: false };
    });
    const ctx = makeCtx();
    const out = await collect(createLocalbinProvider(deps({ runner: flaky })).run(DOMAIN, ctx));
    expect(out.entities).toHaveLength(3);
    expect(ctx.log).toHaveBeenCalledWith("localbin binary failed", { binary: "subfinder" });

    const allFail = vi.fn<BinaryRunner>(async () => {
      throw new LocalbinError("boom");
    });
    await expect(
      collect(createLocalbinProvider(deps({ runner: allFail })).run(DOMAIN, makeCtx())),
    ).rejects.toBeInstanceOf(LocalbinError);
  });

  it("propagates cancellation instead of swallowing it", async () => {
    const ac = new AbortController();
    const runner = vi.fn<BinaryRunner>(async () => {
      ac.abort();
      throw new DOMException("aborted", "AbortError");
    });
    await expect(
      collect(createLocalbinProvider(deps({ runner })).run(DOMAIN, makeCtx(ac.signal))),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(runner).toHaveBeenCalled(); // @fix U-11 | author: fixer-01 tools start concurrently
  });

  it("logs a warning when a tool exits cleanly but yields no parseable hostnames", async () => {
    const runner = vi.fn<BinaryRunner>(async () => ({
      stdout: "OWASP Amass banner\nno results here\n",
      truncated: false,
    }));
    const ctx = makeCtx();
    const out = await collect(createLocalbinProvider(deps({ runner, present: ["amass"] })).run(DOMAIN, ctx));
    expect(out.entities).toEqual([]);
    expect(ctx.log).toHaveBeenCalledWith("localbin tool produced no parseable hostnames", {
      binary: "amass",
    });
  });

  it("caps every tool at 150 findings (and the run at 500 entities)", async () => {
    // @fix U-9 | author: fixer-01 each tool contributes at most MAX_FINDINGS_PER_TOOL; the run as a whole at most 500
    let n = 0;
    const runner = vi.fn<BinaryRunner>(async () => {
      const base = n * 1000;
      n += 1;
      return { stdout: Array.from({ length: 800 }, (_, i) => `h${base + i}.example.com`).join("\n"), truncated: false };
    });
    const all: BinaryName[] = ["subfinder", "amass", "theharvester", "spiderfoot"];
    const out = await collect(createLocalbinProvider(deps({ runner, present: all, launchArgs: async () => ["entry"] })).run(DOMAIN, makeCtx()));
    // plain host lists only parse for subfinder and amass: 2 x 150
    expect(out.entities).toHaveLength(2 * MAX_FINDINGS_PER_TOOL);
    expect(out.edges).toHaveLength(2 * MAX_FINDINGS_PER_TOOL);
    expect(out.entities.length).toBeLessThanOrEqual(500);
  });

  it("does not use ctx.http", async () => {
    const ctx = makeCtx();
    await collect(createLocalbinProvider(deps()).run(DOMAIN, ctx));
    expect(ctx.http.get).not.toHaveBeenCalled();
  });
});

describe("execFileRunner (real process, no shell)", () => {
  const signal = new AbortController().signal;
  const node = process.execPath;

  it("captures stdout and passes arguments verbatim without a shell", async () => {
    const hostile = "a; echo pwned && $(id) `id` | cat";
    const r = await execFileRunner(node, ["-e", "process.stdout.write(process.argv[1])", hostile], {
      timeoutMs: 10_000,
      maxBytes: 1024,
      signal,
    });
    expect(r).toEqual({ stdout: hostile, truncated: false });
  });

  it("kills a process that exceeds the timeout and keeps partial output", async () => {
    const script = "process.stdout.write('partial\\n'); setInterval(() => {}, 1000)";
    const r = await execFileRunner(node, ["-e", script], { timeoutMs: 3000, maxBytes: 1024, signal });
    expect(r.truncated).toBe(true);
    expect(r.stdout).toContain("partial");
  });

  it("caps stdout size and kills the process", async () => {
    const script = "const s = 'x'.repeat(1000) + '\\n'; setInterval(() => process.stdout.write(s), 1)";
    const r = await execFileRunner(node, ["-e", script], { timeoutMs: 10_000, maxBytes: 4096, signal });
    expect(r.truncated).toBe(true);
    expect(r.stdout.length).toBeLessThanOrEqual(4096);
  });

  it("keeps what a tool printed even when it then exits non-zero", async () => {
    const r = await execFileRunner(
      node,
      ["-e", "process.stdout.write('a.example.com\\nb.example.com\\n'); process.exit(3)"],
      { timeoutMs: 10_000, maxBytes: 1024, signal },
    );
    expect(r).toEqual({ stdout: "a.example.com\nb.example.com\n", truncated: false });
  });

  it("rejects with a generic typed error when a tool fails without output (no stderr leakage)", async () => {
    const err = await execFileRunner(node, ["-e", "console.error('secret-detail'); process.exit(3)"], {
      timeoutMs: 10_000,
      maxBytes: 1024,
      signal,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(LocalbinError);
    expect((err as Error).message).not.toContain("secret-detail");
  });

  it("rejects with AbortError when cancelled", async () => {
    const ac = new AbortController();
    const pending = execFileRunner(node, ["-e", "setInterval(() => {}, 1000)"], {
      timeoutMs: 10_000,
      maxBytes: 1024,
      signal: ac.signal,
    });
    setTimeout(() => ac.abort(), 100);
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });

  it("does not forward application secrets to the child", async () => {
    process.env.APODEAD_TEST_SECRET = "s3cret";
    try {
      const r = await execFileRunner(
        node,
        ["-e", "process.stdout.write(String(process.env.APODEAD_TEST_SECRET))"],
        { timeoutMs: 10_000, maxBytes: 1024, signal },
      );
      expect(r.stdout).toBe("undefined");
    } finally {
      delete process.env.APODEAD_TEST_SECRET;
    }
  });
});

describe("defaultResolveBinary", () => {
  it("resolves a binary that is certainly on PATH (node) to an absolute path", async () => {
    const found = await defaultResolveBinary("node");
    expect(found).not.toBeNull();
    expect(isAbsolute(found ?? "")).toBe(true);
    expect((found ?? "").toLowerCase()).toMatch(/node(\.exe)?$/);
  });

  it("returns null for a binary that does not exist", async () => {
    expect(await defaultResolveBinary("definitely-not-installed-binary-xyz")).toBeNull();
  });
});

// @fix U-11 | author: fixer-01
describe("localbinProvider runs the tools concurrently and reports each one", () => {
  const statusCalls = (ctx: ProviderContext) =>
    (ctx.log as ReturnType<typeof vi.fn>).mock.calls.filter((c) => c[0] === "tool-status").map((c) => c[1] as Record<string, unknown>);
  const lastState = (ctx: ProviderContext, id: string) => statusCalls(ctx).filter((s) => s.id === id).at(-1);

  it("starts every tool before any has finished, and keeps the others' results when one fails", async () => {
    let started = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    const runner = vi.fn<BinaryRunner>(async (file) => {
      started += 1;
      if (started === 2) release(); // both tools are running at the same time
      await gate;
      if (file.includes("subfinder")) throw new LocalbinError("boom");
      return { stdout: "www.example.com\ndev.example.com\n", truncated: false };
    });
    const ctx = makeCtx();
    const out = await collect(createLocalbinProvider(deps({ runner })).run(DOMAIN, ctx));
    expect(started).toBeGreaterThanOrEqual(2);
    expect(out.entities.map((e) => e.value).sort()).toEqual(["dev.example.com", "www.example.com"]);
    expect(lastState(ctx, "subfinder")).toMatchObject({ state: "failed" });
    expect(lastState(ctx, "amass")).toMatchObject({ state: "done", found: 2 });
  });

  it("reports waiting -> running -> done/failed/skipped per tool, with the reason for skipped ones", async () => {
    const runner = vi.fn<BinaryRunner>(async (file) =>
      file.includes("subfinder") ? { stdout: "a.example.com\n", truncated: true } : { stdout: "", truncated: true },
    );
    const ctx = makeCtx();
    await collect(createLocalbinProvider(deps({ runner, present: ["subfinder", "amass"] })).run(DOMAIN, ctx));
    const states = (id: string) => statusCalls(ctx).filter((s) => s.id === id).map((s) => s.state);
    expect(states("subfinder")).toEqual(["waiting", "running", "done"]);
    expect(lastState(ctx, "subfinder")).toMatchObject({ found: 1, reason: expect.stringContaining("stopped at its time limit") });
    // amass hit its limit before printing anything: failed, but the run is not failed because subfinder delivered
    expect(states("amass")).toEqual(["waiting", "running", "failed"]);
    expect(states("theharvester")).toEqual(["waiting", "skipped"]);
    expect(lastState(ctx, "theharvester")).toMatchObject({ reason: expect.stringMatching(/virtualenv|tools directory/) });
    expect(lastState(ctx, "spiderfoot")?.reason).toEqual(expect.stringContaining("ENABLE_SPIDERFOOT=1"));
    for (const s of statusCalls(ctx)) expect(typeof s.durationMs === "number" || s.durationMs === undefined).toBe(true);
  });

  it("throws only when every tool that ran failed", async () => {
    const runner = vi.fn<BinaryRunner>(async () => {
      throw new LocalbinError("boom");
    });
    await expect(collect(createLocalbinProvider(deps({ runner })).run(DOMAIN, makeCtx()))).rejects.toThrow(/all local binaries failed/);
  });

  it("asks the engine for a deadline longer than the slowest tool (timeout + engine start-up + read-back)", () => {
    expect(localbinProvider.lookupTimeoutMs).toBeGreaterThan(Math.max(...TOOL_MANIFESTS.map((m) => m.timeoutMs)) + 60_000);
  });
});

// @fix U-12 | author: fixer-01
describe("honest tool messages, opt-in tools, time budgets and the Amass poll loop", () => {
  const statusCalls = (ctx: ProviderContext) =>
    (ctx.log as ReturnType<typeof vi.fn>).mock.calls.filter((c) => c[0] === "tool-status").map((c) => c[1] as Record<string, unknown>);
  const lastState = (ctx: ProviderContext, id: string) => statusCalls(ctx).filter((s) => s.id === id).at(-1);
  const only = (id: BinaryName) => ({ present: [id] as BinaryName[] });

  it("tells apart: finished with nothing (done, found 0), time limit without output (failed), size cap, and partial output at a limit", async () => {
    const cases: [RunnerResult, string, Record<string, unknown>][] = [
      [{ stdout: "", truncated: false }, "done", { found: 0, reason: "finished: no hostnames found" }],
      [{ stdout: "", truncated: true, cause: "timeout" }, "failed", { reason: expect.stringMatching(/time limit \(\d+ s\) without printing any hostname.*LOCAL_TOOL_TIMEOUT_MS/) }],
      [{ stdout: "", truncated: true, cause: "size" }, "failed", { reason: expect.stringContaining("output size cap before a hostname could be read") }],
      [{ stdout: "a.example.com\n", truncated: true, cause: "size" }, "done", { found: 1, reason: expect.stringContaining("output size cap") }],
      [{ stdout: "a.example.com\n", truncated: true, cause: "timeout" }, "done", { found: 1, reason: expect.stringContaining("time limit") }],
    ];
    for (const [result, state, extra] of cases) {
      const ctx = makeCtx();
      // an unrelated tool keeps the run alive when the case under test is a failure
      const runner = vi.fn<BinaryRunner>(async (file) => (file.includes("subfinder") ? result : { stdout: "ok.example.com\n", truncated: false }));
      await collect(createLocalbinProvider(deps({ runner, present: ["subfinder", "amass"] })).run(DOMAIN, ctx)).catch(() => undefined);
      expect(lastState(ctx, "subfinder")).toMatchObject({ state, ...extra });
    }
  });

  it("keeps opt-in SpiderFoot off with an explanation unless its flag is set", async () => {
    const ctx = makeCtx();
    const runner = vi.fn<BinaryRunner>(async () => ({ stdout: "a.example.com\n", truncated: false }));
    const off = createLocalbinProvider(deps({ runner, present: ["subfinder", "spiderfoot"], launchArgs: async () => ["x"] }));
    await collect(off.run(DOMAIN, ctx));
    expect(lastState(ctx, "spiderfoot")).toMatchObject({ state: "skipped", reason: expect.stringContaining("ENABLE_SPIDERFOOT=1") });
    expect(runner.mock.calls.every((c) => !String(c[0]).includes("spiderfoot"))).toBe(true);

    const ctx2 = makeCtx();
    await collect(createLocalbinProvider(deps({ runner, present: ["spiderfoot"], launchArgs: async () => ["x"], optedIn: () => true })).run(DOMAIN, ctx2));
    expect(runner.mock.calls.some((c) => String(c[0]).includes("spiderfoot"))).toBe(true);
  });

  it("scales every tool's time budget with LOCAL_TOOL_TIMEOUT_MS and lengthens the lookup deadline accordingly", async () => {
    vi.stubEnv("LOCAL_TOOL_TIMEOUT_MS", "600000");
    try {
      const runner = vi.fn<BinaryRunner>(async () => ({ stdout: "a.example.com\n", truncated: false }));
      const provider = createLocalbinProvider(deps({ runner, ...only("subfinder") }));
      const ctx = makeCtx();
      await collect(provider.run(DOMAIN, ctx));
      expect((runner.mock.calls[0]?.[2] as { timeoutMs: number }).timeoutMs).toBe(600_000);
      expect(lastState(ctx, "subfinder")).toBeDefined();
      expect(statusCalls(ctx).find((s) => s.state === "running")).toMatchObject({ budgetMs: 600_000, startedAt: "2026-10-26T12:00:00.000Z" });
      expect(provider.lookupTimeoutMs).toBeGreaterThanOrEqual(720_000);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("Amass: polls the stored names, stops the enumeration once they stop changing, and does not wait for it to exit", async () => {
    let enumSignal: AbortSignal | undefined;
    let polls = 0;
    const runner = vi.fn<BinaryRunner>(async (_file, args, opts) => {
      if (args[0] === "enum") {
        enumSignal = opts.signal;
        // a busy enumeration that only ends when it is killed
        return new Promise<RunnerResult>((_resolve, reject) => opts.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
      }
      polls += 1;
      return { stdout: polls === 1 ? "a.example.com\n" : "a.example.com\nb.example.com\n", truncated: false };
    });
    const ctx = makeCtx();
    const out = await collect(createLocalbinProvider(deps({ runner, ...only("amass"), amassPollMs: 5, amassStableMs: 30 })).run(DOMAIN, ctx));
    expect(out.entities.map((e) => e.value)).toEqual(["a.example.com", "b.example.com"]);
    expect(enumSignal?.aborted).toBe(true); // the enumeration was stopped, not awaited
    expect(lastState(ctx, "amass")).toMatchObject({ state: "done", found: 2, reason: expect.stringContaining("finished early") });
  });

  it("Amass: an enumeration that fails outright with nothing stored is a failure, not an empty success", async () => {
    const runner = vi.fn<BinaryRunner>(async (_file, args) => {
      if (args[0] === "enum") throw new LocalbinError("engine did not respond");
      return { stdout: "", truncated: false };
    });
    await expect(collect(createLocalbinProvider(deps({ runner, ...only("amass"), amassPollMs: 5 })).run(DOMAIN, makeCtx()))).rejects.toThrow(/all local binaries failed/);
  });
});
