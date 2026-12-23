// @part Q1 fixes | author: fixer-01
// eslint-disable-next-line no-restricted-imports -- passive local tool wrapper: spawns fixed argv arrays, never a shell
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { stat } from "node:fs/promises";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
// eslint-disable-next-line no-restricted-imports -- readiness probe of the loopback-only Amass engine port
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * @fix U-9 | author: fixer-01
 * Process boundary of the local tool layer: the runner (spawn, no shell, timeout, output cap, whole process TREE killed on
 * Windows too), a minimal child environment, and the lifecycle of the Amass engine. Everything that starts a process lives here.
 */
export class LocalbinError extends Error {
  readonly retryable = false;
  constructor(message: string) {
    super(message);
    this.name = "LocalbinError";
  }
}

export interface RunnerOptions {
  timeoutMs: number;
  maxBytes: number;
  signal: AbortSignal;
  /** Extra environment for this run (isolated HOME / config directories). Merged over the minimal child environment. */
  env?: Readonly<Record<string, string>>;
}
export interface RunnerResult {
  stdout: string;
  /** True when the output was cut short (size cap or timeout kill). */
  truncated: boolean;
  /** @fix U-12 | author: fixer-01 Why: the time limit, the output size cap, or (Amass) results stopped changing. */
  cause?: "timeout" | "size" | "stable";
}
export type BinaryRunner = (file: string, args: readonly string[], opts: RunnerOptions) => Promise<RunnerResult>;

/** Environment passed to child tools: enough for config lookup and proxies, no application secrets. */
const CHILD_ENV_KEYS = [
  "PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SystemRoot", "TEMP", "TMP", "TMPDIR",
  "XDG_CONFIG_HOME", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
];

export function childEnv(extra: Readonly<Record<string, string>> = {}): NodeJS.ProcessEnv {
  const env: Record<string, string> = {};
  for (const key of CHILD_ENV_KEYS) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  // The framework's ProcessEnv typing requires NODE_ENV; a child tool neither needs nor receives it.
  return { ...env, ...extra } as NodeJS.ProcessEnv;
}

/** POSIX: the child leads its own process group, so the group can be killed as a whole. Windows uses taskkill /T instead. */
const OWN_GROUP = process.platform !== "win32";

/** Synchronous kill: the whole group on POSIX, only the process itself on Windows. */
function killNow(child: ChildProcess): void {
  if (child.pid === undefined) return;
  try {
    if (OWN_GROUP) process.kill(-child.pid, "SIGKILL");
    else child.kill();
  } catch {
    // already gone
  }
}

/** A child in its own group no longer gets the terminal's Ctrl-C, so running children are killed when this process exits. */
const running = new Set<ChildProcess>();
process.on("exit", () => running.forEach(killNow));

function track(child: ChildProcess): void {
  running.add(child);
  const forget = (): void => void running.delete(child);
  child.once("exit", forget);
  child.once("error", forget);
}

/** Kills the process and everything it started. On Windows a venv python.exe / launcher spawns the real interpreter as a child. */
export function killTree(child: ChildProcess): Promise<void> {
  return new Promise<void>((done) => {
    const pid = child.pid;
    if (pid === undefined || child.exitCode !== null) {
      done();
      return;
    }
    if (process.platform === "win32") {
      execFile("taskkill", ["/PID", String(pid), "/T", "/F"], { shell: false, windowsHide: true, timeout: 10_000 }, () => {
        killNow(child);
        done();
      });
      return;
    }
    killNow(child);
    done();
  });
}

/** Default runner: spawn with an argument array (no shell), timeout + tree kill, stdout cap, stderr discarded. */
export const execFileRunner: BinaryRunner = (file, args, opts) =>
  new Promise<RunnerResult>((resolveRun, rejectRun) => {
    if (opts.signal.aborted) {
      rejectRun(new DOMException("aborted", "AbortError"));
      return;
    }
    const child = spawn(file, [...args], {
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
      env: childEnv(opts.env),
      detached: OWN_GROUP,
    });
    track(child);
    const chunks: Buffer[] = [];
    let bytes = 0;
    let cut = false;
    let cause: "timeout" | "size" | undefined;
    let settled = false;
    const stop = (): void => void killTree(child);
    const timer = setTimeout(() => {
      cut = true;
      cause ??= "timeout";
      stop();
    }, opts.timeoutMs);
    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stop();
      rejectRun(new DOMException("aborted", "AbortError"));
    };
    opts.signal.addEventListener("abort", onAbort, { once: true });
    const end = (finish: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      opts.signal.removeEventListener("abort", onAbort);
      finish();
    };

    child.stdout?.on("data", (chunk: Buffer) => {
      if (cut) return;
      const room = opts.maxBytes - bytes;
      if (chunk.length >= room) {
        chunks.push(chunk.subarray(0, Math.max(0, room)));
        bytes = opts.maxBytes;
        cut = true;
        cause ??= "size";
        stop();
        return;
      }
      chunks.push(chunk);
      bytes += chunk.length;
    });
    child.on("error", () => end(() => rejectRun(new LocalbinError("local binary failed"))));
    child.on("close", (code) =>
      end(() => {
        const stdout = Buffer.concat(chunks).toString("utf8");
        // Whatever the tool printed is kept, even when it was killed (timeout / size cap) or exited non-zero.
        if (cut || code === 0 || stdout.length > 0) resolveRun({ stdout, truncated: cut, ...(cause ? { cause } : {}) });
        else rejectRun(new LocalbinError("local binary failed"));
      }),
    );
  });

// ---------------------------------------------------------------------------------------------
// Amass engine lifecycle
// ---------------------------------------------------------------------------------------------

/** Amass v5 `enum` is a client: it needs the collection engine, which listens on a fixed port (no bind/port option exists). */
export const AMASS_ENGINE_PORT = 4000;
const ENGINE_READY_TIMEOUT_MS = 20_000;
const ENGINE_EXIT_WAIT_MS = 5_000;

export type EngineRunner = <T>(enginePath: string, work: (env: Readonly<Record<string, string>>) => Promise<T>, signal: AbortSignal) => Promise<T>;

function portOpen(port: number): Promise<boolean> {
  return new Promise<boolean>((resolvePort) => {
    const socket = createConnection({ host: "127.0.0.1", port });
    const done = (open: boolean): void => {
      socket.destroy();
      resolvePort(open);
    };
    socket.setTimeout(750, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function waitReady(child: ChildProcess, signal: AbortSignal): Promise<void> {
  const deadline = Date.now() + ENGINE_READY_TIMEOUT_MS;
  while (Date.now() < deadline) {
    signal.throwIfAborted();
    if (child.exitCode !== null) throw new LocalbinError("the Amass engine exited during start-up");
    if (await portOpen(AMASS_ENGINE_PORT)) return;
    await sleep(250);
  }
  throw new LocalbinError("the Amass engine did not become ready in time");
}

function waitExit(child: ChildProcess, ms: number): Promise<void> {
  return new Promise<void>((done) => {
    if (child.exitCode !== null) {
      done();
      return;
    }
    const timer = setTimeout(done, ms);
    child.once("exit", () => {
      clearTimeout(timer);
      done();
    });
  });
}

/** Per-run isolated user directories, so the tool's config and database never touch (or read) the operator's own. */
export function isolatedEnv(dir: string): Record<string, string> {
  return { APPDATA: dir, LOCALAPPDATA: dir, HOME: dir, USERPROFILE: dir, XDG_CONFIG_HOME: dir };
}

let engineQueue: Promise<unknown> = Promise.resolve();

async function runEngineOnce<T>(enginePath: string, work: (env: Readonly<Record<string, string>>) => Promise<T>, signal: AbortSignal): Promise<T> {
  signal.throwIfAborted();
  try {
    if (!(await stat(enginePath)).isFile()) throw new Error("not a file");
  } catch {
    throw new LocalbinError("amass_engine was not found next to amass");
  }
  if (await portOpen(AMASS_ENGINE_PORT)) {
    // Never reuse or kill something this run did not start.
    throw new LocalbinError(`something already listens on 127.0.0.1:${AMASS_ENGINE_PORT}; the Amass engine was not started`);
  }
  const dir = await mkdtemp(join(tmpdir(), "apodead-amass-"));
  const env = isolatedEnv(dir);
  // -nocolor only; the engine's own log goes to its stdout (discarded). The Windows log-file option is broken upstream
  // (the file name contains colons), so no -log-dir is used.
  const child = spawn(enginePath, ["-nocolor"], { shell: false, windowsHide: true, stdio: "ignore", env: childEnv(env), detached: OWN_GROUP });
  track(child);
  try {
    await waitReady(child, signal);
    return await work(env);
  } finally {
    await killTree(child);
    await waitExit(child, ENGINE_EXIT_WAIT_MS);
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
  }
}

/**
 * Starts amass_engine for ONE unit of work and always stops it afterwards (also on timeout, abort and crash), with an isolated
 * config/database directory. Runs are serialized process-wide because the engine port is fixed.
 */
export const runWithAmassEngine: EngineRunner = (enginePath, work, signal) => {
  const turn = engineQueue.then(
    () => runEngineOnce(enginePath, work, signal),
    () => runEngineOnce(enginePath, work, signal),
  );
  engineQueue = turn.catch(() => undefined);
  return turn;
};

/** A throw-away directory for tools that only need an isolated HOME (theHarvester, SpiderFoot). */
export async function withIsolatedHome<T>(work: (env: Readonly<Record<string, string>>) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "apodead-tool-"));
  try {
    const sf = { SPIDERFOOT_DATA: join(dir, "sf-data"), SPIDERFOOT_CACHE: join(dir, "sf-cache"), SPIDERFOOT_LOGS: join(dir, "sf-logs") };
    for (const path of Object.values(sf)) await mkdir(path, { recursive: true });
    return await work({
      ...isolatedEnv(dir),
      ...sf,
      PYTHONDONTWRITEBYTECODE: "1",
      PYTHONUTF8: "1",
    });
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => undefined);
  }
}
