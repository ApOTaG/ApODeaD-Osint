// @part A1 Active-mode foundation | author: writer-A1
import { lstatSync } from "node:fs";
import { getActiveConfig } from "./config";

/**
 * Tells whether the kill file exists. Fail-closed: any error other than "not there" counts as present.
 * @fix RA-m8 | author: writer-A1 lstat, not stat: a dangling symlink at the path still counts as present.
 */
export function probeKillFile(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    return code !== "ENOENT" && code !== "ENOTDIR";
  }
}

export interface KillSwitch {
  readonly path: string;
  /** Cached answer (re-probed at most every `ttlMs`, default 1 s: a stop takes effect within about a second). */
  isTripped(): boolean;
  /** Probes the file system now. Used when a grant is minted. */
  refresh(): boolean;
  /** Polls in the background and reports transitions only. Returns the stop function. The timer never keeps the process alive. */
  poll(intervalMs: number, onChange: (tripped: boolean) => void): () => void;
}

export interface KillSwitchOptions {
  path: string;
  probe?: (path: string) => boolean;
  now?: () => number;
  ttlMs?: number;
}

const DEFAULT_TTL_MS = 1_000;

/**
 * File-existence kill switch: `touch <ACTIVE_KILL_FILE>` stops grants and running scans without a restart, deleting the
 * file re-enables them. A file is used (not a signal or an API) because it works while the app is wedged, from a shell,
 * from a cron job or from an orchestrator, and survives restarts.
 */
export function createKillSwitch(options: KillSwitchOptions): KillSwitch {
  const probe = options.probe ?? probeKillFile;
  const now = options.now ?? Date.now;
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  let tripped = false;
  let checkedAt = Number.NEGATIVE_INFINITY;

  const refresh = (): boolean => {
    tripped = probe(options.path);
    checkedAt = now();
    return tripped;
  };

  return {
    path: options.path,
    isTripped: () => (now() - checkedAt >= ttlMs || now() < checkedAt ? refresh() : tripped),
    refresh,
    poll(intervalMs, onChange) {
      let last = refresh();
      const timer = setInterval(() => {
        const current = refresh();
        if (current !== last) {
          last = current;
          onChange(current);
        }
      }, Math.max(50, intervalMs));
      timer.unref();
      return () => clearInterval(timer);
    },
  };
}

const GLOBAL_KEY = Symbol.for("apodead.osint.active.killswitch");
type GlobalWithSwitch = typeof globalThis & { [GLOBAL_KEY]?: KillSwitch };

/** Process-wide switch bound to ACTIVE_KILL_FILE (shared across hot reloads like the database handle). */
export function getKillSwitch(): KillSwitch {
  const g = globalThis as GlobalWithSwitch;
  g[GLOBAL_KEY] ??= createKillSwitch({ path: getActiveConfig().killFile });
  return g[GLOBAL_KEY];
}

export function resetKillSwitchForTests(): void {
  delete (globalThis as GlobalWithSwitch)[GLOBAL_KEY];
}
