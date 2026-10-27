// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { BullMQQueue, type BullMQConnectOptions, type BullMQPort } from "./bullmq";
import { InProcessQueue } from "./inprocess";
import { isAbortError } from "./types";

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}
const tick = () => new Promise<void>((r) => setTimeout(r, 0));

describe("InProcessQueue", () => {
  it("runs jobs and returns handler results", async () => {
    const q = new InProcessQueue();
    q.process<number, number>("double", async (n) => n * 2);
    await expect(q.submit({ name: "double", group: "g", data: 21 })).resolves.toBe(42);
  });

  it("propagates handler errors, including synchronous throws", async () => {
    const q = new InProcessQueue();
    q.process("boom", () => {
      throw new Error("sync");
    });
    await expect(q.submit({ name: "boom", group: "g", data: null })).rejects.toThrow("sync");
  });

  it("rejects unknown job names", async () => {
    await expect(new InProcessQueue().submit({ name: "nope", group: "g", data: 1 })).rejects.toThrow(/No handler/);
  });

  it("enforces the per-group limit while other groups proceed", async () => {
    const q = new InProcessQueue({ globalConcurrency: 10 });
    q.setGroupLimit("slow", 2);
    let active = 0;
    let peak = 0;
    const gates: { resolve(): void }[] = [];
    q.process<number, void>("work", async () => {
      active += 1;
      peak = Math.max(peak, active);
      const gate = deferred();
      gates.push(gate);
      await gate.promise;
      active -= 1;
    });
    const slow = Array.from({ length: 5 }, () => q.submit({ name: "work", group: "slow", data: 0 }));
    await tick();
    expect(active).toBe(2);
    expect(q.pending).toBe(3);
    const other = q.submit({ name: "work", group: "other", data: 0 });
    await tick();
    expect(active).toBe(3);
    for (let guard = 0; guard < 50 && (gates.length > 0 || active > 0 || q.pending > 0); guard++) {
      gates.splice(0).forEach((g) => g.resolve());
      await tick();
    }
    await Promise.all([...slow, other]);
    expect(peak).toBe(3);
  });

  it("honours the global limit", async () => {
    const q = new InProcessQueue({ globalConcurrency: 2, defaultGroupLimit: 10 });
    let active = 0;
    let peak = 0;
    q.process<number, void>("work", async () => {
      active += 1;
      peak = Math.max(peak, active);
      await tick();
      active -= 1;
    });
    await Promise.all(Array.from({ length: 8 }, (_, i) => q.submit({ name: "work", group: `g${i}`, data: i })));
    expect(peak).toBe(2);
  });

  it("starts waiting jobs in FIFO order within a group", async () => {
    const q = new InProcessQueue({ defaultGroupLimit: 1 });
    const order: number[] = [];
    q.process<number, void>("work", async (n) => {
      order.push(n);
      await tick();
    });
    await Promise.all([1, 2, 3, 4].map((n) => q.submit({ name: "work", group: "g", data: n })));
    expect(order).toEqual([1, 2, 3, 4]);
  });

  it("rejects a waiting job whose signal aborts, without running it", async () => {
    const q = new InProcessQueue({ defaultGroupLimit: 1 });
    const gate = deferred();
    const ran: number[] = [];
    q.process<number, void>("work", async (n) => {
      ran.push(n);
      await gate.promise;
    });
    const ac = new AbortController();
    const first = q.submit({ name: "work", group: "g", data: 1 });
    const second = q.submit({ name: "work", group: "g", data: 2, signal: ac.signal });
    await tick();
    ac.abort();
    await expect(second).rejects.toSatisfy(isAbortError);
    gate.resolve();
    await first;
    expect(ran).toEqual([1]);
  });

  it("aborts the signal of a running job", async () => {
    const q = new InProcessQueue();
    q.process<null, string>(
      "work",
      (_, signal) => new Promise((resolve) => signal.addEventListener("abort", () => resolve("aborted"))),
    );
    const ac = new AbortController();
    const job = q.submit<null, string>({ name: "work", group: "g", data: null, signal: ac.signal });
    await tick();
    ac.abort();
    await expect(job).resolves.toBe("aborted");
  });

  it("rejects pre-aborted submissions and submissions after close", async () => {
    const q = new InProcessQueue();
    q.process("work", async () => 1);
    const ac = new AbortController();
    ac.abort();
    await expect(q.submit({ name: "work", group: "g", data: 1, signal: ac.signal })).rejects.toSatisfy(isAbortError);
    await q.close();
    await expect(q.submit({ name: "work", group: "g", data: 1 })).rejects.toSatisfy(isAbortError);
  });

  it("close() rejects waiting jobs and aborts running ones", async () => {
    const q = new InProcessQueue({ defaultGroupLimit: 1 });
    q.process<null, string>(
      "work",
      (_, signal) => new Promise((resolve) => signal.addEventListener("abort", () => resolve("stopped"))),
    );
    const running = q.submit<null, string>({ name: "work", group: "g", data: null });
    const waiting = q.submit({ name: "work", group: "g", data: null });
    await tick();
    await q.close();
    await expect(waiting).rejects.toSatisfy(isAbortError);
    await expect(running).resolves.toBe("stopped");
  });
});

describe("BullMQQueue", () => {
  /** Fake Redis: the "worker" runs each job asynchronously through the run() callback it was given. */
  function fakeLoader() {
    const state = { loads: 0, closed: false, removed: [] as string[], opts: null as BullMQConnectOptions | null };
    const loader = async (opts: BullMQConnectOptions): Promise<BullMQPort> => {
      state.loads += 1;
      state.opts = opts;
      return {
        async add(name, data, jobId) {
          const payload: unknown = JSON.parse(JSON.stringify(data));
          const result = tick().then(() => opts.run(name, payload, jobId));
          return {
            result: () => result,
            remove: async () => {
              state.removed.push(jobId);
            },
          };
        },
        async close() {
          state.closed = true;
        },
      };
    };
    return { state, loader };
  }

  it("does not connect until the first job and connects once", async () => {
    const { state, loader } = fakeLoader();
    const q = new BullMQQueue({ redisUrl: "redis://localhost:6379", loader });
    q.process<number, number>("inc", async (n) => n + 1);
    expect(state.loads).toBe(0);
    const results = await Promise.all([
      q.submit({ name: "inc", group: "g", data: 1 }),
      q.submit({ name: "inc", group: "g", data: 5 }),
    ]);
    expect(results).toEqual([2, 6]);
    expect(state.loads).toBe(1);
    expect(state.opts?.redisUrl).toBe("redis://localhost:6379");
  });

  it("limits per-group concurrency before touching Redis", async () => {
    const { loader } = fakeLoader();
    const q = new BullMQQueue({ redisUrl: "redis://x", loader, defaultGroupLimit: 1 });
    let active = 0;
    let peak = 0;
    q.process<number, void>("work", async () => {
      active += 1;
      peak = Math.max(peak, active);
      await tick();
      active -= 1;
    });
    await Promise.all([1, 2, 3].map((n) => q.submit({ name: "work", group: "g", data: n })));
    expect(peak).toBe(1);
  });

  it("aborts the worker-side signal and removes the job when the caller aborts", async () => {
    const { state, loader } = fakeLoader();
    const q = new BullMQQueue({ redisUrl: "redis://x", loader });
    const started = deferred();
    q.process<null, string>("work", (_, signal) => {
      started.resolve();
      return new Promise((resolve) => signal.addEventListener("abort", () => resolve("aborted")));
    });
    const ac = new AbortController();
    const job = q.submit({ name: "work", group: "g", data: null, signal: ac.signal });
    await started.promise;
    ac.abort();
    await expect(job).rejects.toSatisfy(isAbortError);
    expect(state.removed).toHaveLength(1);
  });

  it("propagates worker failures and closes the connection", async () => {
    const { state, loader } = fakeLoader();
    const q = new BullMQQueue({ redisUrl: "redis://x", loader });
    q.process("bad", async () => {
      throw new Error("worker exploded");
    });
    await expect(q.submit({ name: "bad", group: "g", data: null })).rejects.toThrow("worker exploded");
    await q.close();
    expect(state.closed).toBe(true);
    await expect(q.submit({ name: "bad", group: "g", data: null })).rejects.toSatisfy(isAbortError);
  });

  it("keeps bullmq and ioredis out of the in-process path", async () => {
    const source = await readFile(new URL("./inprocess.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/from ["'](bullmq|ioredis)["']/);
    const bull = await readFile(new URL("./bullmq.ts", import.meta.url), "utf8");
    expect(bull).not.toMatch(/^import .* from ["'](bullmq|ioredis)["']/m);
  });
});

describe("BullMQQueue with Redis unavailable", () => {
  const job = { name: "inc", group: "g", data: 1 };
  const working = (): BullMQPort => ({
    async add(name, data, jobId) {
      return { result: async () => ({ viaRedis: true, name, data, jobId }), remove: async () => {} };
    },
    async close() {},
  });

  it("falls back to in-process execution when the connection fails, warning once", async () => {
    const warnings: string[] = [];
    let loads = 0;
    const q = new BullMQQueue({
      redisUrl: "redis://down",
      loader: async () => {
        loads += 1;
        throw new Error("ECONNREFUSED");
      },
      onWarn: (m) => warnings.push(m),
    });
    q.process<number, number>("inc", async (n) => n + 1);
    const results = await Promise.all([1, 2, 3].map((n) => q.submit({ ...job, data: n })));
    expect(results).toEqual([2, 3, 4]);
    expect(warnings).toHaveLength(1);
    expect(loads).toBe(1); // no hammering of a dead server while degraded
  });

  it("does not cache the failure forever: retries after the cool-down and uses Redis once it is back", async () => {
    let now = 1_000;
    let up = false;
    let loads = 0;
    const warnings: string[] = [];
    const q = new BullMQQueue({
      redisUrl: "redis://flaky",
      retryConnectAfterMs: 5_000,
      now: () => now,
      onWarn: (m) => warnings.push(m),
      loader: async () => {
        loads += 1;
        if (!up) throw new Error("down");
        return working();
      },
    });
    q.process<number, unknown>("inc", async (n) => ({ local: n }));
    expect(await q.submit(job)).toEqual({ local: 1 });
    now += 1_000;
    expect(await q.submit(job)).toEqual({ local: 1 });
    expect(loads).toBe(1);
    up = true;
    now += 10_000;
    expect(await q.submit(job)).toMatchObject({ viaRedis: true, name: "inc" });
    expect(loads).toBe(2);
    expect(warnings).toHaveLength(1);
  });

  it("gives up on a connection that hangs and runs locally; a late connection is closed, not leaked", async () => {
    let closed = false;
    let finishLoad: (port: BullMQPort) => void = () => {};
    const q = new BullMQQueue({
      redisUrl: "redis://hang",
      connectTimeoutMs: 20,
      loader: () => new Promise<BullMQPort>((resolve) => (finishLoad = resolve)),
    });
    q.process<number, number>("inc", async (n) => n + 1);
    expect(await q.submit(job)).toBe(2);
    finishLoad({ ...working(), close: async () => void (closed = true) });
    await tick();
    expect(closed).toBe(true);
  });

  it("runs locally if Redis dies after connecting (enqueue fails)", async () => {
    let closed = false;
    const q = new BullMQQueue({
      redisUrl: "redis://dying",
      loader: async () => ({
        add: async () => {
          throw new Error("connection lost");
        },
        close: async () => void (closed = true),
      }),
    });
    q.process<number, number>("inc", async (n) => n * 10);
    expect(await q.submit({ ...job, data: 4 })).toBe(40);
    expect(closed).toBe(true);
  });

  it("times out a job that never completes in Redis and aborts the worker side", async () => {
    const q = new BullMQQueue({
      redisUrl: "redis://stuck",
      jobTimeoutMs: 30,
      loader: async () => ({
        add: async () => ({ result: () => new Promise<unknown>(() => {}), remove: async () => {} }),
        close: async () => {},
      }),
    });
    q.process("inc", async () => 1);
    await expect(q.submit(job)).rejects.toThrow(/timed out/);
  });
});
