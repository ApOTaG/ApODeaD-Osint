// @part W03 Providers B: local binaries | author: writer-03 | integrated: I1
// eslint-disable-next-line no-restricted-imports -- passive local binary wrapper, argv only
import { execFile } from "node:child_process";
import { dirname, isAbsolute, resolve } from "node:path";
import { getEnv } from "../core/env";
import type { EntityRef, ProviderOutput } from "../core/types";
import type { Provider, ProviderContext } from "./types";
import { OutputBuilder } from "./shared";

/*
 * Local passive subdomain enumeration via the operator's own `subfinder` and `amass` binaries.
 *
 * This is the single provider that legitimately talks to the operating system instead of
 * ctx.http, so all process spawning is isolated behind the injectable `BinaryRunner` (default:
 * `execFileRunner`). Guarantees:
 *   - opt-in: active only when ENABLE_LOCAL_BINARIES is on (`getEnv().enableLocalBinaries`) AND the binary is on PATH;
 *   - argv arrays only (execFile, shell: false): no shell, no string interpolation of commands;
 *   - the domain is strictly validated before anything is spawned (it can never start with "-");
 *   - passive flags only: subfinder is passive by design; amass runs `enum -passive` and is never
 *     given -active, -brute, -alts or any DNS brute-force option. No httpx, no nmap, no probing;
 *   - the binary is executed by its resolved absolute path (no cwd/PATH re-lookup at spawn time);
 *   - hard timeout with kill, stdout size cap, minimal child environment (no app secrets forwarded);
 *   - output is parsed line by line; only hostnames strictly under the seed domain are kept.
 *
 * Caveats (documented, not enforced):
 *   - Passive here means no probing of the target and no brute force. amass still resolves names it
 *     finds through the operator's DNS resolvers; that is resolver traffic, not target probing.
 *   - The stdout format of amass (v4/v5 keep results in their asset DB) is NOT a stable contract. The
 *     first-token parser tolerates both bare names and "name (FQDN) --> ..." lines, and a tool that
 *     exits cleanly but yields zero parseable hostnames is logged as a warning rather than treated
 *     as an error. Flags were taken from the tools' documentation and not run against live binaries.
 */

const ID = "localbin";
const BINARIES = ["subfinder", "amass"] as const;
export type BinaryName = (typeof BINARIES)[number];

const MAX_ENTITIES = 500;
const BINARY_TIMEOUT_MS = 150_000;
const LOOKUP_TIMEOUT_MS = 5_000;
const MAX_STDOUT_BYTES = 1024 * 1024;

/** Passive argv per binary. The domain is the only variable part and is validated beforehand. */
const COMMANDS: Record<BinaryName, (domain: string) => string[]> = {
  // subfinder queries passive sources only; -max-time bounds the whole run (minutes).
  subfinder: (domain) => ["-d", domain, "-silent", "-timeout", "30", "-max-time", "2"],
  // `enum -passive`: no DNS resolution/brute force; -timeout is in minutes.
  amass: (domain) => ["enum", "-passive", "-d", domain, "-nocolor", "-timeout", "2"],
};

export class LocalbinError extends Error {
  readonly retryable = false;
  constructor(message: string) {
    super(message);
    this.name = "LocalbinError";
  }
}

// ---------------------------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------------------------

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** Lowercased registrable-looking hostname, or null. Strict LDH syntax; never starts with "-". */
export function normalizeDomain(input: string): string | null {
  const d = input.trim().toLowerCase().replace(/\.$/, "");
  if (d.length < 4 || d.length > 253) return null;
  const labels = d.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return null;
  return TLD.test(labels[labels.length - 1] ?? "") ? d : null;
}

/**
 * Extracts hostnames strictly below `domain` from tool output. Takes the first token of each line
 * (handles both bare names and amass "name (FQDN) --> ..." lines). A truncated capture drops its
 * (possibly incomplete) last line.
 */
export function parseHostnames(stdout: string, domain: string, truncated = false): string[] {
  const lines = stdout.split(/\r?\n/);
  if (truncated) lines.pop();
  const suffix = `.${domain}`;
  const out = new Set<string>();
  for (const line of lines) {
    const token = line.trim().split(/\s+/, 1)[0];
    const host = token ? normalizeDomain(token) : null;
    if (host?.endsWith(suffix)) out.add(host);
    if (out.size >= MAX_ENTITIES) break;
  }
  return [...out];
}

// ---------------------------------------------------------------------------------------------
// Process boundary (injectable)
// ---------------------------------------------------------------------------------------------

export interface RunnerOptions {
  timeoutMs: number;
  maxBytes: number;
  signal: AbortSignal;
}
export interface RunnerResult {
  stdout: string;
  /** True when the output was cut short (size cap or timeout kill). */
  truncated: boolean;
}
export type BinaryRunner = (
  file: string,
  args: readonly string[],
  opts: RunnerOptions,
) => Promise<RunnerResult>;

export interface LocalbinDeps {
  /** Whether ENABLE_LOCAL_BINARIES is on (default: the validated `getEnv()` flag, single source of truth). */
  getEnabled(): boolean;
  /** Absolute path of the binary on PATH, or null. */
  resolveBinary(name: BinaryName): Promise<string | null>;
  runner: BinaryRunner;
}

/** Environment passed to child tools: enough for config lookup and proxies, no application secrets. */
const CHILD_ENV_KEYS = [
  "PATH",
  "PATHEXT",
  "HOME",
  "USERPROFILE",
  "APPDATA",
  "LOCALAPPDATA",
  "SystemRoot",
  "TEMP",
  "TMP",
  "TMPDIR",
  "XDG_CONFIG_HOME",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
];

function childEnv(): NodeJS.ProcessEnv {
  const env: Record<string, string> = {};
  for (const key of CHILD_ENV_KEYS) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  // The framework's ProcessEnv typing requires NODE_ENV; a child tool neither needs nor receives it.
  return env as NodeJS.ProcessEnv;
}

/** Default runner: execFile with an argument array (no shell), timeout + kill, stdout cap. */
export const execFileRunner: BinaryRunner = (file, args, opts) =>
  new Promise<RunnerResult>((resolveRun, rejectRun) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        windowsHide: true,
        encoding: "utf8",
        timeout: opts.timeoutMs,
        killSignal: "SIGKILL",
        maxBuffer: opts.maxBytes,
        signal: opts.signal,
        env: childEnv(),
      },
      (error, stdout) => {
        if (!error) {
          resolveRun({ stdout, truncated: false });
          return;
        }
        if (error.name === "AbortError") {
          rejectRun(error);
          return;
        }
        // Whatever the tool printed is kept, even when it was killed (timeout/size cap) or exited non-zero.
        if (stdout.length > 0) {
          const cut =
            error.killed === true ||
            (error as NodeJS.ErrnoException).code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER";
          resolveRun({ stdout, truncated: cut });
          return;
        }
        rejectRun(new LocalbinError("local binary failed"));
      },
    );
  });

/** Default lookup: `where.exe` / `which`; ignores hits in the working directory and non-executables. */
export function defaultResolveBinary(name: string): Promise<string | null> {
  const win = process.platform === "win32";
  return new Promise<string | null>((resolveLookup) => {
    execFile(
      win ? "where.exe" : "which",
      [name],
      { shell: false, windowsHide: true, encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, env: childEnv() },
      (error, stdout) => {
        if (error) {
          resolveLookup(null);
          return;
        }
        const cwd = resolve(process.cwd()).toLowerCase();
        const hit = stdout
          .split(/\r?\n/)
          .map((l) => l.trim())
          .find(
            (l) => isAbsolute(l) && (!win || /\.exe$/i.test(l)) && resolve(dirname(l)).toLowerCase() !== cwd,
          );
        resolveLookup(hit ?? null);
      },
    );
  });
}

const defaultDeps: LocalbinDeps = {
  getEnabled: () => getEnv().enableLocalBinaries,
  resolveBinary: defaultResolveBinary,
  runner: execFileRunner,
};

// ---------------------------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------------------------

export type LocalbinProvider = Provider & { isAvailable(): Promise<boolean> };

export function createLocalbinProvider(overrides: Partial<LocalbinDeps> = {}): LocalbinProvider {
  const deps: LocalbinDeps = { ...defaultDeps, ...overrides };

  /**
   * getEnv() validates the whole environment and throws when any unrelated variable is invalid. That
   * must never surface as an untyped provider error: an unreadable configuration means "disabled".
   */
  function isEnabled(log?: ProviderContext["log"]): boolean {
    try {
      return deps.getEnabled();
    } catch {
      log?.("localbin disabled (environment configuration is invalid)");
      return false;
    }
  }

  async function isAvailable(): Promise<boolean> {
    if (!isEnabled()) return false;
    for (const name of BINARIES) {
      if ((await deps.resolveBinary(name)) !== null) return true;
    }
    return false;
  }

  return {
    id: ID,
    label: "Local binaries (subfinder, amass)",
    attribution: {
      name: "ProjectDiscovery subfinder / OWASP Amass",
      url: "https://github.com/projectdiscovery/subfinder",
    },
    allowedHosts: [],
    rateLimit: { requests: 1, perMs: 30_000 },
    ttlMs: 0, // No HTTP responses to cache.
    isAvailable,
    supports: (type) => type === "domain",
    async *run(entity: EntityRef, ctx): AsyncGenerator<ProviderOutput> {
      if (entity.type !== "domain") return;
      if (!isEnabled(ctx.log)) {
        ctx.log("localbin disabled (ENABLE_LOCAL_BINARIES is off)");
        return;
      }
      const domain = normalizeDomain(entity.value);
      if (!domain) {
        ctx.log("localbin skipped invalid domain");
        return;
      }

      const b = new OutputBuilder(ID, ctx.now().toISOString(), entity, MAX_ENTITIES);
      let attempted = 0;
      let failed = 0;
      for (const name of BINARIES) {
        if (b.full) break;
        ctx.signal.throwIfAborted();
        const file = await deps.resolveBinary(name);
        if (!file) continue;
        attempted += 1;
        let result: RunnerResult;
        try {
          result = await deps.runner(file, COMMANDS[name](domain), {
            timeoutMs: BINARY_TIMEOUT_MS,
            maxBytes: MAX_STDOUT_BYTES,
            signal: ctx.signal,
          });
        } catch (err) {
          if (ctx.signal.aborted) throw err;
          failed += 1;
          ctx.log("localbin binary failed", { binary: name });
          continue;
        }
        const hosts = parseHostnames(result.stdout, domain, result.truncated);
        if (hosts.length === 0) ctx.log("localbin tool produced no parseable hostnames", { binary: name });
        for (const host of hosts) {
          const ref: EntityRef = { type: "subdomain", value: host };
          const snippet = `${name} (passive): ${host}`;
          if (!b.entity(ref, { confidence: 0.6, snippet, attrs: { discoveredBy: name } })) break;
          b.edge("subdomain_of", ref, entity, { confidence: 0.6, snippet });
        }
        const out = b.flush();
        if (out) yield out;
      }
      if (attempted > 0 && failed === attempted) throw new LocalbinError("all local binaries failed");
    },
  };
}

export const localbinProvider: LocalbinProvider = createLocalbinProvider();
