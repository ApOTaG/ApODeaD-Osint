// @part Q1 fixes | author: fixer-01
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { findInDir, isInsideGithubTools, resolveTool, toolsBinDir } from "./discover";
import { SPIDERFOOT_MODULES, THEHARVESTER_SOURCES, TOOL_MANIFESTS, ToolPolicyError, manifestFor, toolTimeoutMs, validateArgv } from "./manifest";
import { cleanFoundHost, parseAmass, parseSpiderfoot, parseSubfinder, parseTheHarvester } from "./parsers";

// @fix U-8 | author: fixer-01
// Recorded sample outputs in the formats the tools print (flags and formats verified against the tools' own source).
const SUBFINDER_JSONL = [
  '{"host":"www.example.com","input":"example.com","source":"crtsh"}',
  '{"host":"api.example.com","input":"example.com","source":"alienvault"}',
  '{"host":"API.example.com","input":"example.com","source":"hackertarget"}',
  '{"host":"evil.example.org","input":"example.com","source":"crtsh"}',
  '{"host":"*.wild.example.com","input":"example.com","source":"crtsh"}',
  "not json {",
  '{"host":"mail.example.com","input":"example.com","source":"bad source!"}',
  "",
].join("\n");

const AMASS_TEXT = [
  "dev.example.com (FQDN) --> a_record --> 192.0.2.20 (IPAddress)",
  "192.0.2.20 (IPAddress) --> managed_by --> EXAMPLE-NET (Netblock)",
  "staging.eu.example.com (FQDN) --> cname_record --> edge.example.net (FQDN)",
  "www.example.com",
].join("\n");

const HARVESTER_TEXT = [
  "*******************************************************************",
  "[*] Target: example.com",
  "",
  "[*] ASNS found: 1",
  "--------------------",
  "AS64500",
  "",
  "[*] Emails found: 2",
  "----------------------",
  "jane.doe@example.com",
  "hr@example.com",
  "",
  "[*] People found: 1",
  "jane doe",
  "",
  "[*] IPs found: 2",
  "-------------------",
  "192.0.2.10",
  "",
  "[*] Hosts found: 4",
  "---------------------",
  "shop.example.com:192.0.2.11",
  "blog.example.com",
  "other.example.org:192.0.2.99",
  "vpn.example.com:",
  "",
  "[*] URLs found: 1",
  "https://secret.example.com/profile/jane",
].join("\n");

const SPIDERFOOT_JSON = JSON.stringify([
  { type: "Internet Name", data: "mx.example.com", module: "sfp_robtex" },
  { type: "Internet Name", data: "old.example.com", module: "sfp_threatminer" },
  { type: "Internet Name", data: "elsewhere.example.net", module: "sfp_dnsgrep" },
  { type: "Email Address", data: "jane@example.com", module: "sfp_dnsgrep" },
  { type: "IP Address", data: "192.0.2.5", module: "sfp_robtex" },
]);

describe("parsers (recorded outputs)", () => {
  it("subfinder: JSONL hosts below the domain, de-duplicated, with the reporting source; junk lines dropped", () => {
    expect(parseSubfinder(SUBFINDER_JSONL, "example.com", false)).toEqual([
      { host: "www.example.com", via: "crtsh" },
      { host: "api.example.com", via: "alienvault" },
      { host: "mail.example.com" }, // a source name with spaces or punctuation is not trusted as provenance
    ]);
  });

  it("subfinder: plain host-per-line output still works, and a truncated capture loses its last line", () => {
    expect(parseSubfinder("a.example.com\nb.example.com\nc.exam", "example.com", true).map((f) => f.host)).toEqual(["a.example.com", "b.example.com"]);
  });

  it("amass: first token of each line; IP and netblock relation lines are ignored", () => {
    expect(parseAmass(AMASS_TEXT, "example.com", false).map((f) => f.host)).toEqual(["dev.example.com", "staging.eu.example.com", "www.example.com"]);
  });

  it("theHarvester: reads only the Hosts section; e-mail, people, IP and URL sections never reach the output", () => {
    const hosts = parseTheHarvester(HARVESTER_TEXT, "example.com", false);
    expect(hosts.map((f) => f.host)).toEqual(["shop.example.com", "blog.example.com", "vpn.example.com"]);
    expect(JSON.stringify(hosts)).not.toMatch(/jane|hr@|secret|192\.0\.2/);
  });

  it("SpiderFoot: only 'Internet Name' events below the domain, module as provenance; e-mail and IP events are discarded", () => {
    expect(parseSpiderfoot(`...banner...\n${SPIDERFOOT_JSON}\n`, "example.com", false)).toEqual([
      { host: "mx.example.com", via: "robtex" },
      { host: "old.example.com", via: "threatminer" },
    ]);
    expect(parseSpiderfoot(SPIDERFOOT_JSON, "example.com", true)).toEqual([]); // a cut JSON document is not trusted
    expect(parseSpiderfoot("[ not json", "example.com", false)).toEqual([]);
  });

  it("cleanFoundHost rejects wildcards, IPs and option-like strings", () => {
    for (const bad of ["*.example.com", "192.0.2.1", "-d.example.com", "a b.example.com", "example", "x.example.com/path"]) {
      expect(cleanFoundHost(bad), bad).toBeNull();
    }
    expect(cleanFoundHost("WWW.Example.com.")).toBe("www.example.com");
  });
});

describe("passive guarantee", () => {
  const ACTIVE_OR_INVASIVE = [
    "-active", "-nW", "-all", "-brute", "-alts", "-w", "-c", "--dns-brute", "-n", "--dns-lookup", "-r", "--dns-resolve", "--shodan", "-t",
    "--take-over", "-a", "--api-scan", "--screenshot", "--vhost", "-u", "-x", "-f", "-p", "--proxies", "-addr", "-asn", "-cidr", "-config",
  ];

  for (const manifest of TOOL_MANIFESTS) {
    it(`${manifest.id}: the argv template passes validation and contains no active, brute-force or probing flag`, () => {
      const argv = manifest.argv("example.com");
      expect(() => validateArgv(manifest, argv)).not.toThrow();
      const flagsUsed = argv.filter((t) => t.startsWith("-"));
      expect(flagsUsed.length).toBeGreaterThan(0);
      for (const flag of flagsUsed) {
        expect(manifest.allowedFlags.has(flag), flag).toBe(true);
        expect(manifest.forbiddenFlags, flag).not.toContain(flag);
      }
      for (const bad of ACTIVE_OR_INVASIVE) expect(argv, bad).not.toContain(bad);
      expect(manifest.seedTypes).toEqual(["domain"]);
      expect(argv.join(" ")).not.toMatch(/nmap|httpx|nuclei|masscan/);
    });
  }

  it("no manifest whitelists a flag it also forbids", () => {
    for (const manifest of TOOL_MANIFESTS) {
      for (const flag of manifest.forbiddenFlags) {
        // SpiderFoot's own -s is the target; the same letter is Shodan in theHarvester, so it is forbidden there only.
        if (manifest.id === "spiderfoot" && (flag === "-s" || flag === "-m")) continue;
        expect(manifest.allowedFlags.has(flag), `${manifest.id} ${flag}`).toBe(false);
      }
    }
  });

  it("validateArgv refuses non-whitelisted and forbidden flags, shell fragments and option-like values", () => {
    const amass = manifestFor("amass");
    expect(() => validateArgv(amass, ["enum", "-passive", "-d", "example.com", "-active"])).toThrow(/forbidden flag -active/);
    expect(() => validateArgv(amass, ["enum", "-brute"])).toThrow(ToolPolicyError);
    expect(() => validateArgv(amass, ["enum", "-passive", "-d", "example.com; id"])).toThrow(/unsafe/);
    expect(() => validateArgv(amass, ["enum", "-d", "example.com", "-unknown"])).toThrow(/not whitelisted/);
    expect(() => validateArgv(manifestFor("subfinder"), ["-d", "example.com", "-nW"])).toThrow(/forbidden flag -nW/);
    expect(() => validateArgv(manifestFor("theharvester"), ["-d", "example.com", "-c"])).toThrow(/forbidden/);
    expect(() => validateArgv(manifestFor("theharvester"), ["-d", "example.com", "--screenshot"])).toThrow(/forbidden/);
    expect(() => validateArgv(manifestFor("spiderfoot"), ["-s", "example.com", "-u", "all"])).toThrow(/forbidden flag -u/);
    expect(() => validateArgv(amass, ["enum", "-d", "$(whoami).example.com"])).toThrow(/unsafe/);
  });

  it("the fixed source and module lists stay passive and exclude e-mail or people sources", () => {
    expect(THEHARVESTER_SOURCES.split(",").sort()).toEqual(["arquivo", "commoncrawl", "hackertarget", "rapiddns", "subdomaincenter", "thc"]);
    // Sources the built-in providers already query would only add duplicates.
    for (const covered of ["crtsh", "certspotter", "otx", "urlscan", "waybackarchive"]) expect(THEHARVESTER_SOURCES).not.toContain(covered);
    for (const moduleName of SPIDERFOOT_MODULES.split(",")) expect(moduleName).toMatch(/^sfp_(threatminer|mnemonic)$/);
  });

  it("SpiderFoot is only ever run from an operator-supplied directory, never picked up from PATH", () => {
    expect(manifestFor("spiderfoot").explicitDirOnly).toBe(true);
    expect(manifestFor("spiderfoot").risk).toBe("medium");
    // Python tools run only through their operator-installed venv; subfinder and Amass may also come from PATH.
    for (const m of TOOL_MANIFESTS) expect(m.explicitDirOnly, m.id).toBe(m.launcher !== undefined);
  });
});

describe("discovery", () => {
  it("TOOLS_BIN_DIR defaults to ./tools_bin and can be configured", () => {
    expect(toolsBinDir(undefined).replace(/\\/g, "/")).toMatch(/\/tools_bin$/);
    expect(toolsBinDir("  ").replace(/\\/g, "/")).toMatch(/\/tools_bin$/);
    expect(toolsBinDir(join(tmpdir(), "custom-tools"))).toBe(join(tmpdir(), "custom-tools"));
  });

  it("flags any path with a github_tools component", () => {
    for (const p of ["/repo/github_tools/subfinder/subfinder", "C:\\repo\\GitHub_Tools\\amass\\amass.exe", "github_tools/x"]) expect(isInsideGithubTools(p), p).toBe(true);
    for (const p of ["/repo/tools_bin/subfinder", "/opt/github_tools_extra/x", "/usr/bin/amass"]) expect(isInsideGithubTools(p), p).toBe(false);
  });

  it("finds a tool in the bin dir first, falls back to PATH, and never runs anything from github_tools", async () => {
    const root = await mkdtemp(join(tmpdir(), "tools-"));
    try {
      const bin = join(root, "tools_bin");
      await mkdir(bin);
      const ext = process.platform === "win32" ? ".exe" : "";
      await writeFile(join(bin, `subfinder${ext}`), "#!/bin/sh\n");
      await writeFile(join(bin, `spiderfoot${ext}`), "x");
      const fromPath = async (name: string) =>
        name === "amass" ? join(root, "elsewhere", "amass") : name === "theHarvester" ? join(root, "github_tools", "theHarvester", "theHarvester") : null;

      expect(await findInDir(bin, manifestFor("subfinder"))).toBe(join(bin, `subfinder${ext}`));
      expect(await resolveTool(manifestFor("subfinder"), { binDir: bin, fromPath })).toBe(join(bin, `subfinder${ext}`));
      expect(await resolveTool(manifestFor("amass"), { binDir: bin, fromPath })).toBe(join(root, "elsewhere", "amass"));
      // a PATH hit inside github_tools is refused
      expect(await resolveTool(manifestFor("theharvester"), { binDir: bin, fromPath })).toBeNull();
      // a bin dir inside github_tools is refused as a whole
      const inside = join(root, "github_tools", "bin");
      await mkdir(inside, { recursive: true });
      await writeFile(join(inside, `subfinder${ext}`), "x");
      expect(await findInDir(inside, manifestFor("subfinder"))).toBeNull();
      // explicit-dir-only tools ignore PATH
      expect(await resolveTool(manifestFor("spiderfoot"), { binDir: join(root, "none"), fromPath: async () => "/usr/bin/spiderfoot" })).toBeNull();
      expect(await resolveTool(manifestFor("spiderfoot"), { binDir: bin, fromPath: async () => null })).toContain("spiderfoot");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

// @fix U-9 | author: fixer-01
describe("parsers on a real excerpt (theHarvester 5.0.0 on Windows, example.com)", () => {
  const REAL = [
    "[*] Activity: P0 passive collection",
    "[*] Target: example.com ",
    "[*] Searching Hackertarget. ",
    "WARNING theHarvester.discovery.commoncrawl: Common Crawl API error for index CC-MAIN-2026-43: Expecting value: line 1 column 1 (char 0)",
    "",
    "[*] IPs found: 500",
    "-------------------",
    "103.119.109.221",
    "103.136.70.104",
    "",
    "[*] No emails found.",
    "",
    "[*] No people found.",
    "",
    "[*] Hosts found: 1171",
    "---------------------",
    "0.0.227.example.com",
    "0.example.com",
    "03----may----rrdd.example.com",
    "www.example.com",
  ].join("\n");

  it("keeps the hosts below the domain and nothing from the IP section", () => {
    expect(parseTheHarvester(REAL, "example.com", false).map((f) => f.host)).toEqual([
      "0.0.227.example.com",
      "0.example.com",
      "03----may----rrdd.example.com",
      "www.example.com",
    ]);
  });

  it("parses a SpiderFoot run whose JSON is not a valid array (real 4.0.0 output shape)", () => {
    const real =
      '{"generated": 1793210880, "type": "Internet Name", "data": "example.com", "module": "SpiderFoot UI", "source": "example.com"},\n' +
      '{"generated": 1793210881, "type": "Internet Name", "data": "mail.example.com", "module": "sfp_robtex", "source": "example.com"},\n' +
      '{"generated": 1793210881, "type": "Domain Name", "data": "example.com", "module": "SpiderFoot UI", "source": "example.com"}[]';
    expect(parseSpiderfoot(real, "example.com", false)).toEqual([{ host: "mail.example.com", via: "robtex" }]);
  });
});

// @fix U-12 | author: fixer-01
describe("tool time budget (LOCAL_TOOL_TIMEOUT_MS)", () => {
  const m = { timeoutMs: 150_000 };
  it("keeps the manifest default unless a sane value is configured, and clamps it to 10 s .. 30 min", () => {
    expect(toolTimeoutMs(m, undefined)).toBe(150_000);
    expect(toolTimeoutMs(m, "")).toBe(150_000);
    expect(toolTimeoutMs(m, "abc")).toBe(150_000);
    expect(toolTimeoutMs(m, "500")).toBe(150_000); // below the 10 s floor: ignored
    expect(toolTimeoutMs(m, "600000")).toBe(600_000);
    expect(toolTimeoutMs(m, "99999999")).toBe(1_800_000);
  });

  it("SpiderFoot is opt-in and the other tools are not", () => {
    expect(manifestFor("spiderfoot").optIn?.env).toBe("ENABLE_SPIDERFOOT");
    for (const x of TOOL_MANIFESTS.filter((t) => t.id !== "spiderfoot")) expect(x.optIn, x.id).toBeUndefined();
  });
});
