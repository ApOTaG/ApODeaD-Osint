// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { InProcessQueue } from "./inprocess";
import { QueueAbortError, type JobHandler, type Queue, type QueueJob } from "./types";

/** The narrow slice of BullMQ this module needs; keeps the library out of the module graph until used. */
export interface BullJobPort {
  /** Resolves with the handler's return value once the worker finished the job. */
  result(): Promise<unknown>;
  /** Best-effort removal of a job that has not started yet. */
  remove(): Promise<void>;
}
export interface BullMQPort {
  add(name: string, data: unknown, jobId: string): Promise<BullJobPort>;
  close(): Promise<void>;
}
export interface BullMQConnectOptions {
  redisUrl: string;
  queueName: string;
  concurrency: number;
  connectTimeoutMs: number;
  /** Called by the worker for every job it picks up. */
  run(name: string, data: unknown, jobId: string): Promise<unknown>;
}
export type BullMQLoader = (opts: BullMQConnectOptions) => Promise<BullMQPort>;

export interface BullMQQueueOptions {
  redisUrl: string;
  queueName?: string;
  /** Worker concurrency (all groups together). */
  concurrency?: number;
  /** Per-group limit used until setGroupLimit is called. */
  defaultGroupLimit?: number;
  /** How long to wait for Redis before falling back to in-process execution. */
  connectTimeoutMs?: number;
  /** After a failed connection, run in-process for this long before trying Redis again. */
  retryConnectAfterMs?: number;
  /** Upper bound for one job (queue wait + execution) when it goes through Redis. */
  jobTimeoutMs?: number;
  now?: () => number;
  /** Receives one message per outage (not per job). */
  onWarn?: (message: string) => void;
  /** Test seam. By default `bullmq` is imported on first use. */
  loader?: BullMQLoader;
}

const RETAIN = { age: 60, count: 1000 } as const;
const BULL_JOB = "bull.dispatch";
const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_RETRY_CONNECT_MS = 30_000;
const DEFAULT_JOB_TIMEOUT_MS = 5 * 60_000;

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), ms);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

/**
 * Loads BullMQ lazily, so deployments without REDIS_URL never import bullmq/ioredis. Everything that was
 * opened is closed again if the connection cannot be established in time.
 */
export const defaultBullMQLoader: BullMQLoader = async (opts) => {
  const { Queue: BullQueue, QueueEvents, Worker } = await import("bullmq");
  const connection = { url: opts.redisUrl, maxRetriesPerRequest: null };
  const queue = new BullQueue(opts.queueName, { connection });
  const events = new QueueEvents(opts.queueName, { connection });
  const worker = new Worker(opts.queueName, (job) => opts.run(job.name, job.data, String(job.id)), {
    connection,
    concurrency: opts.concurrency,
  });
  const closeAll = async () => {
    await Promise.allSettled([worker.close(), events.close(), queue.close()]);
  };
  try {
    await withTimeout(events.waitUntilReady(), opts.connectTimeoutMs, "Redis did not become ready in time");
  } catch (error) {
    await closeAll();
    throw error;
  }
  return {
    async add(name, data, jobId) {
      const job = await queue.add(name, data, {
        jobId,
        attempts: 1,
        removeOnComplete: RETAIN,
        removeOnFail: RETAIN,
      });
      return {
        result: () => job.waitUntilFinished(events),
        remove: async () => {
          await job.remove();
        },
      };
    },
    close: closeAll,
  };
};

interface DispatchData {
  name: string;
  payload: unknown;
  jobId: string;
}

/**
 * Queue backed by Redis. Per-group concurrency is enforced locally (BullMQ OSS has no groups), then each
 * admitted job travels through Redis and is executed by this process's worker. Handlers and abort
 * controllers live in-process, so this is a SINGLE-PROCESS design: Redis only provides durability of the
 * job records, not horizontal scaling.
 *
 * If Redis cannot be reached (import failure, refused connection, timeout) jobs run in-process instead, one
 * warning is logged per outage, a failed attempt is never cached, and Redis is retried after a cool-down.
 */
export class BullMQQueue implements Queue {
  readonly kind = "bullmq" as const;
  private readonly handlers = new Map<string, JobHandler<unknown, unknown>>();
  private readonly aborts = new Map<string, AbortController>();
  private readonly limiter: InProcessQueue;
  private readonly load: BullMQLoader;
  private readonly now: () => number;
  private port: BullMQPort | null = null;
  private attempt: Promise<BullMQPort | null> | null = null;
  private retryAt = 0;
  private warned = false;
  private sequence = 0;
  private closed = false;

  constructor(private readonly opts: BullMQQueueOptions) {
    this.limiter = new InProcessQueue({ globalConcurrency: opts.concurrency, defaultGroupLimit: opts.defaultGroupLimit });
    this.load = opts.loader ?? defaultBullMQLoader;
    this.now = opts.now ?? Date.now;
    this.limiter.process<DispatchData, unknown>(BULL_JOB, (data, signal) => this.dispatch(data, signal));
  }

  process<D, R>(name: string, handler: JobHandler<D, R>): void {
    this.handlers.set(name, handler as JobHandler<unknown, unknown>);
  }

  setGroupLimit(group: string, limit: number): void {
    this.limiter.setGroupLimit(group, limit);
  }

  submit<D, R>(job: QueueJob<D>): Promise<R> {
    if (this.closed) return Promise.reject(new QueueAbortError("Queue closed"));
    this.sequence += 1;
    const jobId = `${process.pid}-${Date.now().toString(36)}-${this.sequence}`;
    return this.limiter.submit<DispatchData, R>({
      name: BULL_JOB,
      group: job.group,
      data: { name: job.name, payload: job.data, jobId },
      signal: job.signal,
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    await this.limiter.close();
    for (const controller of this.aborts.values()) controller.abort();
    const port = this.port;
    this.port = null;
    if (port) await port.close();
  }

  private connect(): Promise<BullMQPort | null> {
    if (this.port) return Promise.resolve(this.port);
    if (this.now() < this.retryAt) return Promise.resolve(null);
    this.attempt ??= this.tryConnect().finally(() => {
      this.attempt = null;
    });
    return this.attempt;
  }

  private async tryConnect(): Promise<BullMQPort | null> {
    const timeout = this.opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    const loading = this.load({
      redisUrl: this.opts.redisUrl,
      queueName: this.opts.queueName ?? "apodead-osint",
      concurrency: Math.max(1, this.opts.concurrency ?? 16),
      connectTimeoutMs: timeout,
      run: (name, data, jobId) => this.execute(name, data, jobId),
    });
    try {
      const port = await withTimeout(loading, timeout, "Redis connection timed out");
      if (this.closed) {
        await port.close();
        return null;
      }
      this.port = port;
      this.warned = false;
      return port;
    } catch {
      // A connection that completes after the timeout must not leak.
      loading.then((late) => late.close(), () => undefined);
      this.degrade();
      return null;
    }
  }

  /** Switch to in-process execution for a cool-down period; logs once per outage. */
  private degrade(): void {
    this.retryAt = this.now() + (this.opts.retryConnectAfterMs ?? DEFAULT_RETRY_CONNECT_MS);
    if (!this.warned) {
      this.warned = true;
      this.opts.onWarn?.("Redis queue unavailable; running lookups in-process until it recovers");
    }
  }

  /** Producer side: enqueue in Redis and wait for the worker, mirroring aborts to both sides. */
  private async dispatch(data: DispatchData, signal: AbortSignal): Promise<unknown> {
    const port = await this.connect();
    if (!port) return this.runLocally(data, signal);

    let job: BullJobPort;
    try {
      job = await port.add(data.name, data.payload, data.jobId);
    } catch {
      // Redis went away after connecting: drop the dead port and carry on locally.
      this.port = null;
      port.close().catch(() => undefined);
      this.degrade();
      return this.runLocally(data, signal);
    }

    let onAbort: () => void = () => {};
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => {
        this.aborts.get(data.jobId)?.abort();
        job.remove().catch(() => undefined);
        reject(new QueueAbortError());
      };
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    });
    const result = job.result();
    // A job removed after an abort never settles; keep its late rejection from surfacing as unhandled.
    result.catch(() => undefined);
    try {
      return await withTimeout(Promise.race([result, aborted]), this.opts.jobTimeoutMs ?? DEFAULT_JOB_TIMEOUT_MS, "Queue job timed out");
    } catch (error) {
      this.aborts.get(data.jobId)?.abort();
      throw error;
    } finally {
      signal.removeEventListener("abort", onAbort);
    }
  }

  private runLocally(data: DispatchData, signal: AbortSignal): Promise<unknown> {
    const handler = this.handlers.get(data.name);
    if (!handler) return Promise.reject(new Error(`No handler registered for job "${data.name}"`));
    return Promise.resolve().then(() => handler(data.payload, signal));
  }

  /** Worker side: runs the registered handler with an abort signal the producer can trigger. */
  private async execute(name: string, payload: unknown, jobId: string): Promise<unknown> {
    const handler = this.handlers.get(name);
    if (!handler) throw new Error(`No handler registered for job "${name}"`);
    const controller = new AbortController();
    this.aborts.set(jobId, controller);
    try {
      return await handler(payload, controller.signal);
    } finally {
      this.aborts.delete(jobId);
    }
  }
}
