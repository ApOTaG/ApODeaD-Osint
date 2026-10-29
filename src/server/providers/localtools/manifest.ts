// @part Q1 fixes | author: fixer-01
import { parseAmass, parseSpiderfoot, parseSubfinder, parseTheHarvester, type Finding } from "./parsers";

/**
 * @fix U-8 | author: fixer-01
 * Manifests of the local passive tools. A manifest is the ONLY way a tool is ever started: a fixed argv template, an
 * allowed-flag whitelist that is checked again right before spawning, a hard timeout and output cap, and a parser that
 * turns the tool's stdout into hostnames with provenance.
 *
 * Flags were verified against the tools' own source (github_tools checkouts, read for flag names only, never executed):
 *   subfinder v2.17.0   pkg/runner/options.go     -d -silent -oJ -nc -duc -timeout(s) -max-time(min); JSONL {host,input,source}
 *   amass v5.1.3        internal/enum/cli.go      enum -d -passive (deprecated no-op, passive is the default) -nocolor -timeout(min)
 *   theHarvester        theHarvester/__main__.py  -d -b -l; source activity classes in lib/source_catalog.py (P0 = passive)
 *   SpiderFoot 4.0.0    sf.py                     -s -m -o json -q; modules' `useCases` contain "Passive"
 */
export type ToolId = "subfinder" | "amass" | "theharvester" | "spiderfoot";

/**
 * @fix U-9 | author: fixer-01
 * Tools that are Python sources run through an operator-installed virtualenv interpreter: `interpreters` (relative to
 * TOOLS_BIN_DIR, first existing one wins) plus a fixed entry (a module, or a script inside TOOLS_BIN_DIR). The entry can never
 * come from user input and never points into github_tools: the setup script installs / copies the sources into the venv.
 */
export interface Launcher {
  interpreters: readonly string[];
  /** `console`: `interpreters` are the pip-generated console scripts themselves (theHarvester has no `python -m` entry). */
  entry: { kind: "module"; name: string } | { kind: "script"; path: string } | { kind: "console" };
}

export interface ToolManifest {
  id: ToolId;
  label: string;
  /** Executable names searched for (TOOLS_BIN_DIR first, then PATH unless `explicitDirOnly`). */
  binaries: readonly string[];
  /** Seed types the tool accepts. Domains only for now. */
  seedTypes: readonly "domain"[];
  /** Builds the full argv (without the executable). The domain is the only free value and is validated by the caller. */
  argv(domain: string): string[];
  /** Every `-flag` token of the argv must be in this set, or the run is refused. */
  allowedFlags: ReadonlySet<string>;
  /** Flags that would make the tool active, brute-forcing, probing or privacy-invasive. Never allowed, asserted by tests. */
  forbiddenFlags: readonly string[];
  timeoutMs: number;
  maxOutputBytes: number;
  /** low: public-index queries only. medium: a larger tool whose passivity depends on a fixed module/source list. */
  risk: "low" | "medium";
  /** Only run a binary that the operator placed in TOOLS_BIN_DIR (never one picked up from PATH). */
  explicitDirOnly: boolean;
  /** Run through a venv interpreter instead of a standalone executable (theHarvester, SpiderFoot). */
  launcher?: Launcher;
  /** Amass v5: `enum` is a client of a separate engine process that must be running (started and stopped by the provider). */
  needsEngine?: { binary: string };
  /** When set, this second command (same whitelist) prints the results; the main command's stdout is progress noise. */
  collectArgv?(domain: string): string[];
  /** The tool writes config/state to the user's home: run it with an isolated, throw-away home directory. */
  isolatedHome?: boolean;
  /** @fix U-12 | author: fixer-01 Off unless the named environment flag is set; `reason` is what the provider card shows. */
  optIn?: { env: string; reason: string };
  parse(stdout: string, domain: string, truncated: boolean): Finding[];
  /** One line for the provenance of everything this tool produces. */
  provenance: string;
  /** Why this tool is worth running next to the built-in HTTP providers (not a strict subset of them). */
  rationale: string;
}

const flags = (...names: string[]): ReadonlySet<string> => new Set(names);

/** Sources of theHarvester that no built-in provider already covers (crtsh, certspotter, otx, urlscan, wayback are excluded). */
export const THEHARVESTER_SOURCES = "hackertarget,rapiddns,subdomaincenter,thc,commoncrawl,arquivo";
/**
 * SpiderFoot modules: keyless, flagged "Passive" in their own metadata, none of them touches the target, and both take a
 * DOMAIN_NAME and produce INTERNET_NAME events. sfp_dnsgrep (dns.bufferover.run), sfp_crobat_api (sonar.omnisint.io) and
 * sfp_robtex (needs IP input, which no loaded module supplies) were dropped: the first two services no longer answer and
 * robtex cannot return hostnames for a domain seed. Live check: the remaining pair returned no hostnames either, which is why
 * SpiderFoot is opt-in (ENABLE_SPIDERFOOT=1).
 */
export const SPIDERFOOT_MODULES = "sfp_threatminer,sfp_mnemonic";

export const TOOL_MANIFESTS: readonly ToolManifest[] = [
  {
    id: "subfinder",
    label: "subfinder",
    binaries: ["subfinder"],
    seedTypes: ["domain"],
    argv: (d) => ["-d", d, "-silent", "-oJ", "-nc", "-duc", "-timeout", "30", "-max-time", "2"],
    allowedFlags: flags("-d", "-silent", "-oJ", "-nc", "-duc", "-timeout", "-max-time"),
    forbiddenFlags: ["-active", "-nW", "-all", "-recursive", "-r", "-rL", "-proxy", "-config", "-pc", "-o", "-oD", "-oI", "-ip", "-dL", "-s"],
    timeoutMs: 150_000,
    maxOutputBytes: 1024 * 1024,
    risk: "low",
    explicitDirOnly: false,
    parse: parseSubfinder,
    provenance: "ProjectDiscovery subfinder v2 (passive sources only, no DNS resolution)",
    rationale: "Aggregates dozens of public indexes in one run; overlap with crt.sh/Certspotter/OTX is expected and reported.",
  },
  {
    id: "amass",
    label: "OWASP Amass",
    binaries: ["amass"],
    seedTypes: ["domain"],
    // -silent suppresses the progress bar (hundreds of KB of "0 / 101 [____]"); `enum` stores results in the engine's database,
    // which collectArgv reads back. Results are never taken from enum's stdout.
    argv: (d) => ["enum", "-passive", "-d", d, "-silent", "-nocolor", "-timeout", "2"],
    collectArgv: (d) => ["subs", "-names", "-d", d, "-nocolor"],
    needsEngine: { binary: "amass_engine" },
    allowedFlags: flags("-passive", "-d", "-silent", "-nocolor", "-timeout", "-names"),
    forbiddenFlags: [
      "-active", "-brute", "-alts", "-w", "-aw", "-wm", "-awm", "-addr", "-asn", "-cidr", "-p", "-r", "-tr", "-config", "-dir",
      "-oA", "-df", "-nf", "-bl", "-blf", "-min-for-recursive", "-max-depth", "-iface", "-engine",
    ],
    timeoutMs: 240_000,
    maxOutputBytes: 1024 * 1024,
    risk: "low",
    explicitDirOnly: false,
    parse: parseAmass,
    provenance: "OWASP Amass enum, passive mode (no zone transfers, certificate grabs or brute forcing)",
    rationale: "Brings sources subfinder does not use (its own scraper and API integrations).",
  },
  {
    id: "theharvester",
    label: "theHarvester",
    binaries: ["theHarvester", "theharvester"],
    launcher: {
      interpreters: ["venvs/theharvester/Scripts/theHarvester.exe", "venvs/theharvester/bin/theHarvester"],
      entry: { kind: "console" },
    },
    isolatedHome: true,
    seedTypes: ["domain"],
    argv: (d) => ["-d", d, "-b", THEHARVESTER_SOURCES, "-l", "200"],
    allowedFlags: flags("-d", "-b", "-l"),
    forbiddenFlags: [
      "-c", "--dns-brute", "-n", "--dns-lookup", "-r", "--dns-resolve", "--dns-resolvers", "-s", "--shodan", "-t", "--take-over",
      "-a", "--api-scan", "--screenshot", "--vhost", "--vhost-endpoint", "--vhost-candidate", "-w", "--wordlist", "-p", "--proxies",
      "--routeviews", "-f", "--filename", "--dns-recursive-depth", "-S", "--start",
    ],
    timeoutMs: 240_000,
    maxOutputBytes: 2 * 1024 * 1024,
    risk: "low",
    explicitDirOnly: true,
    parse: parseTheHarvester,
    provenance: `theHarvester, fixed passive sources (${THEHARVESTER_SOURCES}); e-mail, people and URL results are discarded, never stored`,
    rationale: "Uses only sources the built-in providers do not query, so its output is not a subset of theirs.",
  },
  {
    id: "spiderfoot",
    label: "SpiderFoot",
    binaries: ["spiderfoot", "sf.py", "sf"],
    launcher: {
      interpreters: ["venvs/spiderfoot/Scripts/python.exe", "venvs/spiderfoot/bin/python"],
      entry: { kind: "script", path: "venvs/spiderfoot/src/sf.py" },
    },
    isolatedHome: true,
    seedTypes: ["domain"],
    argv: (d) => ["-s", d, "-m", SPIDERFOOT_MODULES, "-o", "json", "-q"], // -q: no log lines on stderr; events go to stdout
    allowedFlags: flags("-s", "-m", "-o", "-q"),
    forbiddenFlags: ["-u", "-t", "-T", "-M", "-l", "-x", "-f", "-F", "-C", "-max-threads", "-d", "-H", "-r", "-n"],
    timeoutMs: 240_000,
    maxOutputBytes: 1024 * 1024,
    risk: "medium",
    explicitDirOnly: true,
    optIn: {
      env: "ENABLE_SPIDERFOOT",
      reason:
        "SpiderFoot is off by default: its keyless passive modules found no hostnames in testing (threatminer is often unreachable, the dnsgrep and crobat services are gone). Set ENABLE_SPIDERFOOT=1 to run it anyway",
    },
    parse: parseSpiderfoot,
    provenance: `SpiderFoot with a fixed module list (${SPIDERFOOT_MODULES}); no use-case or type selection, so nothing else is loaded`,
    rationale: "Three keyless passive modules that no built-in provider covers. Medium risk: passivity depends on the module list, so only a binary dropped into TOOLS_BIN_DIR is ever run.",
  },
];

const MIN_TOOL_TIMEOUT_MS = 10_000;
const MAX_TOOL_TIMEOUT_MS = 30 * 60_000;

/**
 * @fix U-12 | author: fixer-01
 * Time budget of one tool run. LOCAL_TOOL_TIMEOUT_MS (optional, 10 s to 30 min) replaces the per-tool defaults when set,
 * so a slow machine or a huge domain can be given more time without a code change. Invalid values are ignored.
 */
export function toolTimeoutMs(manifest: Pick<ToolManifest, "timeoutMs">, configured: string | undefined = process.env.LOCAL_TOOL_TIMEOUT_MS): number {
  const value = Number(configured?.trim());
  if (!configured || !Number.isFinite(value) || value < MIN_TOOL_TIMEOUT_MS) return manifest.timeoutMs;
  return Math.min(Math.round(value), MAX_TOOL_TIMEOUT_MS);
}

export function manifestFor(id: ToolId): ToolManifest {
  const manifest = TOOL_MANIFESTS.find((m) => m.id === id);
  if (!manifest) throw new Error(`Unknown local tool ${id}`);
  return manifest;
}

/** Lower-case alphanumerics, commas, underscores and hyphens inside a value (module / source lists). */
const LIST_VALUE = /^[A-Za-z0-9_][A-Za-z0-9_,-]*$/;
const DOMAIN_LIKE = /^[a-z0-9][a-z0-9.-]*$/;

export class ToolPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ToolPolicyError";
  }
}

/**
 * Refuses an argv that contains a flag outside the manifest's whitelist, a forbidden flag, or a value that looks like
 * a flag, a shell fragment or a path. Called right before every spawn, so a future edit of an argv template cannot
 * silently introduce an active option.
 */
export function validateArgv(manifest: ToolManifest, argv: readonly string[]): void {
  for (const token of argv) {
    if (token.length === 0 || /[\s\0;&|`$<>\\]/.test(token)) throw new ToolPolicyError(`${manifest.id}: unsafe argument`);
    if (token.startsWith("-")) {
      if (manifest.forbiddenFlags.includes(token)) throw new ToolPolicyError(`${manifest.id}: forbidden flag ${token}`);
      if (!manifest.allowedFlags.has(token)) throw new ToolPolicyError(`${manifest.id}: flag ${token} is not whitelisted`);
    } else if (!LIST_VALUE.test(token) && !DOMAIN_LIKE.test(token)) {
      throw new ToolPolicyError(`${manifest.id}: unexpected value`);
    }
  }
}
