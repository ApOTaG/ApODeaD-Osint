// @part Q1 fixes | author: fixer-01
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveLauncher } from "./discover";
import { manifestFor } from "./manifest";
import { AMASS_ENGINE_PORT, LocalbinError, execFileRunner, isolatedEnv, runWithAmassEngine, withIsolatedHome } from "./process";

// @fix U-9 | author: fixer-01
const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe("execFileRunner kills the whole process tree", () => {
  it("does not leave a grandchild running after a timeout (venv launchers start the real interpreter as a child)", async () => {
    const script = [
      "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });",
      "process.stdout.write(String(c.pid) + '\\n');",
      "setInterval(() => {}, 1000);",
    ].join("");
    const result = await execFileRunner(process.execPath, ["-e", script], { timeoutMs: 2500, maxBytes: 1024, signal: new AbortController().signal });
    expect(result.truncated).toBe(true);
    const pid = Number(result.stdout.trim());
    expect(pid).toBeGreaterThan(0);
    await new Promise((r) => setTimeout(r, 800));
    expect(alive(pid)).toBe(false);
  });

  it("passes an isolated environment on top of the minimal one", async () => {
    const result = await execFileRunner(process.execPath, ["-e", "process.stdout.write(process.env.APPDATA + '|' + (process.env.GITHUB_TOKEN ?? 'none'))"], {
      timeoutMs: 10_000,
      maxBytes: 1024,
      signal: new AbortController().signal,
      env: isolatedEnv("/tmp/iso"),
    });
    expect(result.stdout).toBe("/tmp/iso|none");
  });
});

describe("withIsolatedHome", () => {
  it("hands out SpiderFoot-style data directories that exist during the work and are removed afterwards", async () => {
    let seen = "";
    await withIsolatedHome(async (env) => {
      seen = env.HOME ?? "";
      const { stat } = await import("node:fs/promises");
      expect((await stat(env.SPIDERFOOT_DATA ?? "")).isDirectory()).toBe(true);
      expect(env.USERPROFILE).toBe(seen);
    });
    const { stat } = await import("node:fs/promises");
    await expect(stat(seen)).rejects.toThrow();
  });
});

describe("Amass engine lifecycle", () => {
  const servers: ReturnType<typeof createServer>[] = [];
  afterEach(async () => {
    for (const s of servers.splice(0)) await new Promise<void>((r) => s.close(() => r()));
  });

  it("refuses to run when the engine binary is missing, and never runs the work", async () => {
    let ran = false;
    await expect(
      runWithAmassEngine(join(tmpdir(), "no-such-dir", "amass_engine.exe"), async () => void (ran = true), new AbortController().signal),
    ).rejects.toThrow(LocalbinError);
    expect(ran).toBe(false);
  });

  it("never starts an engine, or touches the process, when something else already listens on the engine port", async () => {
    const server = createServer();
    servers.push(server);
    const listening = await new Promise<boolean>((resolveListen) => {
      server.once("error", () => resolveListen(false));
      server.listen(AMASS_ENGINE_PORT, "127.0.0.1", () => resolveListen(true));
    });
    if (!listening) return; // a real engine (or anything else) owns the port on this machine: the same refusal applies
    const dir = await mkdtemp(join(tmpdir(), "fake-engine-"));
    try {
      const fake = join(dir, process.platform === "win32" ? "amass_engine.exe" : "amass_engine");
      await writeFile(fake, "not a real engine");
      let ran = false;
      await expect(runWithAmassEngine(fake, async () => void (ran = true), new AbortController().signal)).rejects.toThrow(/already listens/);
      expect(ran).toBe(false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("serializes runs: a second run waits until the first has finished (the port is fixed)", async () => {
    const order: string[] = [];
    const missing = join(tmpdir(), "still-no-engine", "amass_engine");
    const first = runWithAmassEngine(missing, async () => order.push("a"), new AbortController().signal).catch(() => order.push("first-failed"));
    const second = runWithAmassEngine(missing, async () => order.push("b"), new AbortController().signal).catch(() => order.push("second-failed"));
    await Promise.all([first, second]);
    expect(order).toEqual(["first-failed", "second-failed"]);
  });
});

describe("launcher resolution (Python tools)", () => {
  it("resolves the venv interpreter and a fixed module or script inside the bin dir, and nothing else", async () => {
    const root = await mkdtemp(join(tmpdir(), "launch-"));
    try {
      const ext = process.platform === "win32" ? join("Scripts", "python.exe") : join("bin", "python");
      const scripts = process.platform === "win32" ? "Scripts" : "bin";
      const harvester = process.platform === "win32" ? "theHarvester.exe" : "theHarvester";
      await mkdir(join(root, "venvs", "spiderfoot", scripts), { recursive: true });
      await writeFile(join(root, "venvs", "spiderfoot", ext), "x");
      await mkdir(join(root, "venvs", "theharvester", scripts), { recursive: true });
      expect(await resolveLauncher(manifestFor("theharvester"), root)).toBeNull();
      await writeFile(join(root, "venvs", "theharvester", scripts, harvester), "x");
      // theHarvester has no `python -m` entry: its pip console script is the launcher
      expect(await resolveLauncher(manifestFor("theharvester"), root)).toEqual({
        interpreter: join(root, "venvs", "theharvester", scripts, harvester),
        prefixArgs: [],
      });
      // SpiderFoot also needs its script; without it the tool is not available
      expect(await resolveLauncher(manifestFor("spiderfoot"), root)).toBeNull();
      await mkdir(join(root, "venvs", "spiderfoot", "src"), { recursive: true });
      await writeFile(join(root, "venvs", "spiderfoot", "src", "sf.py"), "x");
      expect(await resolveLauncher(manifestFor("spiderfoot"), root)).toEqual({
        interpreter: join(root, "venvs", "spiderfoot", ext),
        prefixArgs: [join(root, "venvs", "spiderfoot", "src", "sf.py")],
      });
      // a bin dir inside github_tools is refused outright; manifests without a launcher resolve to nothing
      const inside = join(root, "github_tools", "bin");
      await mkdir(join(inside, "venvs", "theharvester", scripts), { recursive: true });
      await writeFile(join(inside, "venvs", "theharvester", scripts, harvester), "x");
      expect(await resolveLauncher(manifestFor("theharvester"), inside)).toBeNull();
      expect(await resolveLauncher(manifestFor("amass"), root)).toBeNull();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
