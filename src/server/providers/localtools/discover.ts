// @part Q1 fixes | author: fixer-01
import { stat } from "node:fs/promises";
import { isAbsolute, join, resolve, sep } from "node:path";
import type { ToolManifest } from "./manifest";

/**
 * @fix U-8 | author: fixer-01
 * Where local tool binaries come from: the operator's TOOLS_BIN_DIR (default ./tools_bin, git- and docker-ignored, for
 * downloaded release binaries) and, for tools that allow it, PATH. Nothing is ever executed from a `github_tools`
 * checkout: those folders hold third-party source trees, not vetted binaries.
 */
export const DEFAULT_TOOLS_BIN_DIR = "./tools_bin";

export function toolsBinDir(configured: string | undefined = process.env.TOOLS_BIN_DIR): string {
  const value = configured?.trim();
  return resolve(value && value.length > 0 ? value : DEFAULT_TOOLS_BIN_DIR);
}

/** True for any path with a `github_tools` directory component (either slash style, any case). */
export function isInsideGithubTools(path: string): boolean {
  return path
    .split(/[\\/]+/)
    .some((part) => part.toLowerCase() === "github_tools");
}

async function isRegularFile(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isFile();
  } catch {
    return false;
  }
}

/** The first of `manifest.binaries` that exists as a regular file directly inside `dir` (adds `.exe` on Windows). */
export async function findInDir(dir: string, manifest: Pick<ToolManifest, "binaries">): Promise<string | null> {
  const root = resolve(dir);
  if (isInsideGithubTools(root)) return null;
  const suffixes = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const name of manifest.binaries) {
    for (const suffix of suffixes) {
      const candidate = join(root, `${name}${suffix}`);
      // Plain file names only: a manifest name can never climb out of the directory.
      if (candidate.startsWith(root + sep) && (await isRegularFile(candidate))) return candidate;
    }
  }
  return null;
}

export interface Lookup {
  /** Absolute path of `name` on PATH, or null. */
  fromPath(name: string): Promise<string | null>;
  /** TOOLS_BIN_DIR to use. */
  binDir: string;
}

/**
 * Resolves a manifest to an absolute executable path: TOOLS_BIN_DIR first, then PATH (skipped for `explicitDirOnly`
 * tools). A path inside a `github_tools` folder is refused wherever it came from.
 */
export async function resolveTool(manifest: ToolManifest, lookup: Lookup): Promise<string | null> {
  const fromDir = await findInDir(lookup.binDir, manifest);
  if (fromDir) return fromDir;
  if (manifest.explicitDirOnly) return null;
  for (const name of manifest.binaries) {
    const hit = await lookup.fromPath(name);
    if (hit && isAbsolute(hit) && !isInsideGithubTools(hit)) return hit;
  }
  return null;
}

/**
 * @fix U-9 | author: fixer-01
 * Resolves a launcher manifest (Python tools) to `{ interpreter, prefixArgs }`. Both the interpreter and (for script entries)
 * the script must be regular files inside `binDir` (a path with a `github_tools` component is refused); a module entry runs
 * `python -m <fixed name>`. The result is only ever used by the manifest that declared it.
 */
export async function resolveLauncher(
  manifest: Pick<ToolManifest, "launcher">,
  binDir: string,
): Promise<{ interpreter: string; prefixArgs: string[] } | null> {
  const launcher = manifest.launcher;
  if (!launcher) return null;
  const root = resolve(binDir);
  if (isInsideGithubTools(root)) return null;
  const inside = (path: string): boolean => path.startsWith(root + sep) && !isInsideGithubTools(path);
  let interpreter: string | null = null;
  for (const relative of launcher.interpreters) {
    const candidate = resolve(root, relative);
    if (inside(candidate) && (await isRegularFile(candidate))) {
      interpreter = candidate;
      break;
    }
  }
  if (!interpreter) return null;
  if (launcher.entry.kind === "console") return { interpreter, prefixArgs: [] };
  if (launcher.entry.kind === "module") return { interpreter, prefixArgs: ["-m", launcher.entry.name] };
  const script = resolve(root, launcher.entry.path);
  return inside(script) && (await isRegularFile(script)) ? { interpreter, prefixArgs: [script] } : null;
}
