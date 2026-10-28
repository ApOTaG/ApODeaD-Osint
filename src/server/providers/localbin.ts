// @part W03 Providers B: local binaries | author: writer-03 | integrated: I1
// eslint-disable-next-line no-restricted-imports -- passive local binary wrapper, argv only
import { execFile } from "node:child_process";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { getEnv } from "../core/env";
import { TOOL_STATUS_LOG, type EntityRef, type ProviderOutput, type ToolStatus } from "../core/types";
import type { Provider, ProviderContext } from "./types";
import { OutputBuilder } from "./shared";
import { isInsideGithubTools, resolveLauncher, resolveTool, toolsBinDir } from "./localtools/discover";
import { TOOL_MANIFESTS, manifestFor, validateArgv, type ToolId, type ToolManifest } from "./localtools/manifest";
import { parseAmass } from "./localtools/parsers";
import {
  LocalbinError,
  childEnv,
  execFileRunner,
  runWithAmassEngine,
  withIsolatedHome,
  type BinaryRunner,
  type EngineRunner,
  type RunnerOptions,
  type RunnerResult,
} from "./localtools/process";

export { LocalbinError, execFileRunner };
export type { BinaryRunner, RunnerOptions, RunnerResult };

/*
 * Local passive subdomain enumeration via the operator's own tools (subfinder, Amass, theHarvester, SpiderFoot).
 *
 * This is the single provider that legitimately talks to the operating system instead of
 * ctx.http, so all process spawning is isolated behind the injectable `BinaryRunner` (default:
 * `execFileRunner`, localtools/process.ts). Guarantees:
 *   - opt-in: active only when ENABLE_LOCAL_BINARIES is on (`getEnv().enableLocalBinaries`) AND a tool is found;
 *   - argv arrays only (spawn, shell: false): no shell, no string interpolation of commands;
 *   - the domain is strictly validated before anything is spawned (it can never start with "-");
 *   - every argv comes from a manifest and passes its flag whitelist right before the spawn (localtools/manifest.ts);
 *   - the tool is executed by its resolved absolute path from TOOLS_BIN_DIR / PATH, never from a github_tools checkout;
 *     Python tools run through their venv interpreter with a fixed module or script inside TOOLS_BIN_DIR;
 *   - hard timeout with process-TREE kill, stdout size cap, minimal child environment (no app secrets forwarded), and an
 *     isolated throw-away home directory for tools that write config or a database;
 *   - output is parsed per tool; only hostnames strictly under the seed domain are kept.
 *
 * Caveats (documented, not enforced):
 *   - Passive here means no probing of the target and no brute force. Amass (and theHarvester/SpiderFoot modules) still
 *     resolve or look up names through public resolvers and third-party APIs: that is resolver traffic, not target probing.
 *   - Amass v5 needs its engine process: it is started per run on its fixed port, serialized, and always stopped (see
 *     localtools/process.ts).
 */

const ID = "localbin";
/** @fix U-8 | author: fixer-01 The tools are described by manifests (localtools/manifest.ts): argv, whitelist, limits, parser. */
export type BinaryName = ToolId;

const MAX_ENTITIES = 500;
const LOOKUP_TIMEOUT_MS = 5_000;
const COLLECT_TIMEOUT_MS = 60_000;
/** @fix U-9 | author: fixer-01 A chatty tool (subfinder on a big domain returns 500+) must not starve the tools after it. */
export const MAX_FINDINGS_PER_TOOL = 150;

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
 * Extracts hostnames strictly below `domain` from line-per-host tool output (first token of each line, which covers bare names
 * and amass "name (FQDN) --> ..." lines). A truncated capture drops its possibly incomplete last line. Kept for the plain-text
 * case; the per-tool parsers live in localtools/parsers.ts.
 */
export function parseHostnames(stdout: string, domain: string, truncated = false): string[] {
  return parseAmass(stdout, domain, truncated).map((f) => f.host);
}

export interface LocalbinDeps {
  /** Whether ENABLE_LOCAL_BINARIES is on (default: the validated `getEnv()` flag, single source of truth). */
  getEnabled(): boolean;
  /** Absolute path of the executable (or, for Python tools, of the venv interpreter), or null. */
  resolveBinary(name: BinaryName): Promise<string | null>;
  runner: BinaryRunner;
  /** Fixed leading arguments for launcher tools (`-m theHarvester`, the SpiderFoot script path). Default: resolved from TOOLS_BIN_DIR. */
  launchArgs?(name: BinaryName): Promise<string[]>;
  /** Starts amass_engine around one unit of work. Default: the real lifecycle (fixed port, serialized, always stopped). */
  engine?: EngineRunner;
}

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
          .find((l) => isAbsolute(l) && (!win || /\.exe$/i.test(l)) && resolve(dirname(l)).toLowerCase() !== cwd);
        resolveLookup(hit ?? null);
      },
    );
  });
}

async function defaultResolve(name: BinaryName): Promise<string | null> {
  const manifest = manifestFor(name);
  const binDir = toolsBinDir();
  if (manifest.launcher) return (await resolveLauncher(manifest, binDir))?.interpreter ?? null;
  return resolveTool(manifest, { binDir, fromPath: (binary) => defaultResolveBinary(binary) });
}

const defaultDeps: LocalbinDeps = {
  getEnabled: () => getEnv().enableLocalBinaries,
  // @fix U-8, U-9 | author: fixer-01 TOOLS_BIN_DIR first, then PATH (not for explicit-dir-only tools); never a github_tools path.
  resolveBinary: defaultResolve,
  runner: execFileRunner,
  launchArgs: async (name) => {
    const manifest = manifestFor(name);
    return manifest.launcher ? ((await resolveLauncher(manifest, toolsBinDir()))?.prefixArgs ?? []) : [];
  },
  engine: runWithAmassEngine,
};

// ---------------------------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------------------------

/** @fix U-11 | author: fixer-01 Longest tool (240 s) plus Amass engine start-up and result read-back, with headroom. */
export const LOCAL_TOOLS_LOOKUP_TIMEOUT_MS = 360_000;

function notFoundReason(manifest: ToolManifest): string {
  return manifest.launcher
    ? `no virtualenv for ${manifest.label} in the tools directory (${toolsBinDir()}); run scripts/setup-local-tools.ps1`
    : manifest.explicitDirOnly
      ? `${manifest.label} was not found in the tools directory (${toolsBinDir()})`
      : `${manifest.label} was not found in the tools directory (${toolsBinDir()}) or on PATH`;
}

function failureReason(error: unknown): string {
  if (error instanceof LocalbinError) return error.message.slice(0, 200);
  if (error instanceof Error && error.name === "ToolPolicyError") return "blocked by the tool's argument policy";
  return "the tool exited with an error before printing any result";
}

export type LocalbinProvider = Provider & {
  isAvailable(): Promise<boolean>;
  /** @fix U-9 | author: fixer-01 Why the provider is skipped, in words the provider card can show. */
  explainUnavailable(): Promise<string>;
};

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
    for (const manifest of TOOL_MANIFESTS) {
      if ((await deps.resolveBinary(manifest.id)) !== null) return true;
    }
    return false;
  }

  async function explainUnavailable(): Promise<string> {
    if (!isEnabled()) return "Skipped: local tools are off (set ENABLE_LOCAL_BINARIES=1 to use subfinder, Amass, theHarvester or SpiderFoot)";
    return (
      `Skipped: no local tool was found in the tools directory (${toolsBinDir()}) or on PATH ` +
      "(looked for subfinder, amass, and the theHarvester / SpiderFoot virtualenvs under venvs/; see scripts/setup-local-tools.ps1)"
    );
  }

  /** Runs one manifest to completion and returns what to parse. Never throws for "nothing found". */
  async function runTool(manifest: ToolManifest, file: string, domain: string, ctx: ProviderContext): Promise<RunnerResult> {
    const prefix = (await deps.launchArgs?.(manifest.id)) ?? [];
    if (manifest.launcher && manifest.launcher.entry.kind !== "console" && prefix.length === 0) throw new LocalbinError("launcher entry not found");
    const argv = manifest.argv(domain);
    validateArgv(manifest, argv); // @fix U-8 | author: fixer-01 whitelist re-checked right before every spawn
    const base = { timeoutMs: manifest.timeoutMs, maxBytes: manifest.maxOutputBytes, signal: ctx.signal };

    if (manifest.needsEngine) {
      const collect = manifest.collectArgv?.(domain);
      if (!collect) throw new LocalbinError("engine tool without a result command");
      validateArgv(manifest, collect);
      const enginePath = join(dirname(file), process.platform === "win32" ? `${manifest.needsEngine.binary}.exe` : manifest.needsEngine.binary);
      const engine = deps.engine ?? runWithAmassEngine;
      return engine(
        enginePath,
        async (env) => {
          const main = await deps.runner(file, [...prefix, ...argv], { ...base, env });
          // Whatever the engine stored is read back even when the enumeration hit its time limit.
          const results = await deps.runner(file, [...prefix, ...collect], { ...base, timeoutMs: COLLECT_TIMEOUT_MS, env });
          return { stdout: results.stdout, truncated: main.truncated || results.truncated };
        },
        ctx.signal,
      );
    }
    const call = (env?: Readonly<Record<string, string>>): Promise<RunnerResult> =>
      deps.runner(file, [...prefix, ...argv], env ? { ...base, env } : base);
    return manifest.isolatedHome ? withIsolatedHome(call) : call();
  }

  return {
    id: ID,
    label: "Local tools (subfinder, amass, theHarvester, SpiderFoot)",
    attribution: {
      name: "subfinder / OWASP Amass / theHarvester / SpiderFoot",
      url: "https://github.com/projectdiscovery/subfinder",
    },
    allowedHosts: [],
    rateLimit: { requests: 1, perMs: 30_000 },
    ttlMs: 0, // No HTTP responses to cache.
    lookupTimeoutMs: LOCAL_TOOLS_LOOKUP_TIMEOUT_MS, // @fix U-11 | author: fixer-01 longer than the slowest tool timeout
    isAvailable,
    explainUnavailable,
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
      const report = (manifest: ToolManifest, status: Omit<ToolStatus, "id" | "label">): void =>
        ctx.log(TOOL_STATUS_LOG, { id: manifest.id, label: manifest.label, ...status });

      // @fix U-11 | author: fixer-01 Plan: every tool is listed (waiting / skipped with the reason) before anything starts.
      const planned: { manifest: ToolManifest; file: string }[] = [];
      for (const manifest of TOOL_MANIFESTS) {
        if (!manifest.seedTypes.includes(entity.type as "domain")) continue;
        report(manifest, { state: "waiting" });
      }
      for (const manifest of TOOL_MANIFESTS) {
        if (!manifest.seedTypes.includes(entity.type as "domain")) continue;
        ctx.signal.throwIfAborted();
        const file = await deps.resolveBinary(manifest.id);
        if (!file || isInsideGithubTools(file)) {
          ctx.log("localbin tool not found", { binary: manifest.id });
          report(manifest, { state: "skipped", reason: notFoundReason(manifest) });
          continue;
        }
        planned.push({ manifest, file });
      }

      // @fix U-11 | author: fixer-01 All tools run at the same time, each with its own timeout; a slow or failing tool never
      // blocks the others. (Amass additionally queues on the process-wide engine lock inside its lifecycle.)
      type Outcome = { manifest: ToolManifest; ms: number; result?: RunnerResult; error?: unknown };
      const pending = new Map<ToolId, Promise<Outcome>>();
      for (const { manifest, file } of planned) {
        report(manifest, { state: "running" });
        const started = Date.now();
        pending.set(
          manifest.id,
          runTool(manifest, file, domain, ctx).then(
            (result): Outcome => ({ manifest, ms: Date.now() - started, result }),
            (error: unknown): Outcome => ({ manifest, ms: Date.now() - started, error }),
          ),
        );
      }

      let failed = 0;
      while (pending.size > 0) {
        const outcome = await Promise.race(pending.values());
        pending.delete(outcome.manifest.id);
        const { manifest, ms } = outcome;
        if (ctx.signal.aborted) throw outcome.error ?? new DOMException("aborted", "AbortError");
        if (!outcome.result) {
          failed += 1;
          ctx.log("localbin binary failed", { binary: manifest.id });
          report(manifest, { state: "failed", durationMs: ms, reason: failureReason(outcome.error) });
          continue;
        }
        const result = outcome.result;
        const findings = manifest.parse(result.stdout, domain, result.truncated).slice(0, MAX_FINDINGS_PER_TOOL);
        if (findings.length === 0) ctx.log("localbin tool produced no parseable hostnames", { binary: manifest.id });
        for (const finding of findings) {
          if (b.full) break;
          const ref: EntityRef = { type: "subdomain", value: finding.host };
          const snippet = `${manifest.id} (passive${finding.via ? `, via ${finding.via}` : ""}): ${finding.host}`;
          const attrs = { discoveredBy: manifest.id, ...(finding.via ? { via: finding.via } : {}) };
          if (!b.entity(ref, { confidence: 0.6, snippet, attrs })) break;
          b.edge("subdomain_of", ref, entity, { confidence: 0.6, snippet });
        }
        const out = b.flush();
        if (out) yield out;
        // A tool that hit its time or size limit still delivers what it printed; with nothing printed it counts as failed.
        if (result.truncated && findings.length === 0) {
          failed += 1;
          report(manifest, { state: "failed", durationMs: ms, reason: "stopped at its time or size limit before printing any hostname" });
        } else {
          report(manifest, {
            state: "done",
            found: findings.length,
            durationMs: ms,
            ...(result.truncated ? { reason: "stopped at its time or size limit; partial results kept" } : {}),
          });
        }
      }
      if (planned.length > 0 && failed === planned.length) throw new LocalbinError("all local binaries failed");
    },
  };
}

export const localbinProvider: LocalbinProvider = createLocalbinProvider();
