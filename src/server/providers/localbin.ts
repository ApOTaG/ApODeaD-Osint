// @part W03 Providers B: local binaries | author: writer-03 | integrated: I1
// eslint-disable-next-line no-restricted-imports -- passive local binary wrapper, argv only
import { execFile } from "node:child_process";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { getEnv } from "../core/env";
import { TOOL_STATUS_LOG, type EntityRef, type ProviderOutput, type ToolStatus } from "../core/types";
import type { Provider, ProviderContext } from "./types";
import { OutputBuilder } from "./shared";
import { isInsideGithubTools, resolveLauncher, resolveTool, toolsBinDir } from "./localtools/discover";
import { TOOL_MANIFESTS, manifestFor, toolTimeoutMs, validateArgv, type ToolId, type ToolManifest } from "./localtools/manifest";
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
  /** @fix U-12 | author: fixer-01 Whether an opt-in tool (SpiderFoot) was switched on. Default: its ENABLE_* environment flag. */
  optedIn?(manifest: ToolManifest): boolean;
  /** @fix U-12 | author: fixer-01 Amass: how often the result database is polled and how long it may stay unchanged. */
  amassPollMs?: number;
  amassStableMs?: number;
}

const FLAG_VALUES: ReadonlySet<string> = new Set(["1", "true", "yes", "on"]);
const flagOn = (value: string | undefined): boolean => FLAG_VALUES.has((value ?? "").trim().toLowerCase());
const DEFAULT_AMASS_POLL_MS = 15_000;
/** Amass keeps working on DNS and enrichment long after the names stop changing (a probe on python.org: 58 names after 76 s, the enumeration still busy after 400 s). */
const DEFAULT_AMASS_STABLE_MS = 60_000;

/** Resolves true when `promise` settles within `ms`, false on the timer; the timer never outlives the call. */
function settledWithin(promise: Promise<unknown>, ms: number): Promise<boolean> {
  return new Promise<boolean>((resolveWait) => {
    const timer = setTimeout(() => resolveWait(false), ms);
    timer.unref?.();
    void promise.then(
      () => {
        clearTimeout(timer);
        resolveWait(true);
      },
      () => {
        clearTimeout(timer);
        resolveWait(true);
      },
    );
  });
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

/** @fix U-12 | author: fixer-01 The three ways a run is cut short, in words a non-expert can act on. */
export function limitReason(cause: RunnerResult["cause"], budgetMs: number, partial: boolean): string {
  const keep = partial ? "; the hostnames printed so far were kept" : "";
  if (cause === "size") {
    return partial
      ? "stopped at its output size cap; the hostnames printed so far were kept"
      : "stopped at its output size cap before a hostname could be read";
  }
  const seconds = Math.round(budgetMs / 1000);
  return partial
    ? `stopped at its time limit (${seconds} s)${keep}. Raise LOCAL_TOOL_TIMEOUT_MS for more time`
    : `reached its time limit (${seconds} s) without printing any hostname. Raise LOCAL_TOOL_TIMEOUT_MS to give it more time`;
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
    const budget = toolTimeoutMs(manifest);
    const base = { timeoutMs: budget, maxBytes: manifest.maxOutputBytes, signal: ctx.signal };

    if (manifest.needsEngine) {
      const collect = manifest.collectArgv?.(domain);
      if (!collect) throw new LocalbinError("engine tool without a result command");
      validateArgv(manifest, collect);
      const enginePath = join(dirname(file), process.platform === "win32" ? `${manifest.needsEngine.binary}.exe` : manifest.needsEngine.binary);
      const engine = deps.engine ?? runWithAmassEngine;
      const pollMs = deps.amassPollMs ?? DEFAULT_AMASS_POLL_MS;
      const stableMs = deps.amassStableMs ?? DEFAULT_AMASS_STABLE_MS;
      return engine(
        enginePath,
        async (env) => {
          // @fix U-12 | author: fixer-01
          // `amass enum` is only a client: the names are in the engine database long before it exits (it can stay busy for
          // many minutes after the names stop changing). So the results are polled with `subs`, and the enumeration is
          // stopped when it ended by itself, when the names have not changed for stableMs, or at the time budget.
          const mainAbort = new AbortController();
          const forwardAbort = (): void => mainAbort.abort();
          ctx.signal.addEventListener("abort", forwardAbort, { once: true });
          const started = Date.now();
          let mainError: unknown;
          const main = deps.runner(file, [...prefix, ...argv], { ...base, signal: mainAbort.signal, env }).catch((error: unknown) => {
            mainError = error;
            return undefined;
          });
          let snapshot: RunnerResult = { stdout: "", truncated: false };
          let lastCount = -1;
          let changedAt = started;
          let cause: RunnerResult["cause"];
          try {
            for (;;) {
              const ended = await settledWithin(main, pollMs);
              ctx.signal.throwIfAborted();
              snapshot = await deps.runner(file, [...prefix, ...collect], { ...base, timeoutMs: COLLECT_TIMEOUT_MS, env });
              const count = manifest.parse(snapshot.stdout, domain, false).length;
              const now = Date.now();
              if (count !== lastCount) {
                lastCount = count;
                changedAt = now;
              }
              if (ended) break;
              if (count > 0 && now - changedAt >= stableMs) {
                cause = "stable";
                break;
              }
              if (now - started >= budget) {
                cause = "timeout";
                break;
              }
            }
          } finally {
            ctx.signal.removeEventListener("abort", forwardAbort);
            mainAbort.abort(); // no-op when the enumeration already ended
            await main;
          }
          // The enumeration failed outright (engine unreachable, bad flags) and nothing was stored: that is a failure.
          if (mainError !== undefined && lastCount <= 0 && !(mainError instanceof Error && mainError.name === "AbortError")) throw mainError;
          return { stdout: snapshot.stdout, truncated: cause === "timeout" || snapshot.truncated, ...(cause ? { cause } : {}) };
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
    // @fix U-11, U-12 | author: fixer-01 longer than the slowest tool budget (plus Amass start-up and read-back), which
    // LOCAL_TOOL_TIMEOUT_MS can raise; read at lookup time so the setting needs no restart of the provider.
    get lookupTimeoutMs(): number {
      return Math.max(LOCAL_TOOLS_LOOKUP_TIMEOUT_MS, Math.max(...TOOL_MANIFESTS.map((m) => toolTimeoutMs(m))) + 120_000);
    },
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
        // @fix U-12 | author: fixer-01 Opt-in tools stay off (and say why) unless their flag is set.
        if (manifest.optIn && !(deps.optedIn ? deps.optedIn(manifest) : flagOn(process.env[manifest.optIn.env]))) {
          report(manifest, { state: "skipped", reason: manifest.optIn.reason });
          continue;
        }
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
        const started = Date.now();
        report(manifest, { state: "running", startedAt: ctx.now().toISOString(), budgetMs: toolTimeoutMs(manifest) });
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
        // @fix U-12 | author: fixer-01 Honest wording: a limit hit with output keeps the output; a limit hit without output is a
        // failure; a tool that finished and found nothing is "done" with found 0 (that is a result, not an error).
        const budgetMs = toolTimeoutMs(manifest);
        if (result.truncated && result.cause !== "stable" && findings.length === 0) {
          failed += 1;
          report(manifest, { state: "failed", durationMs: ms, reason: limitReason(result.cause, budgetMs, false) });
        } else {
          const reason =
            result.cause === "stable"
              ? "finished early: the result list had not changed for a while"
              : result.truncated
                ? limitReason(result.cause, budgetMs, true)
                : findings.length === 0
                  ? "finished: no hostnames found"
                  : undefined;
          report(manifest, { state: "done", found: findings.length, durationMs: ms, ...(reason ? { reason } : {}) });
        }
      }
      if (planned.length > 0 && failed === planned.length) throw new LocalbinError("all local binaries failed");
    },
  };
}

export const localbinProvider: LocalbinProvider = createLocalbinProvider();
