// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { QueueAbortError, type JobHandler, type Queue, type QueueJob } from "./types";

export interface InProcessQueueOptions {
  /** Max jobs running at once across all groups. */
  globalConcurrency?: number;
  /** Per-group limit used until setGroupLimit is called. */
  defaultGroupLimit?: number;
}

interface Entry {
  job: QueueJob;
  controller: AbortController;
  resolve(value: unknown): void;
  reject(reason: unknown): void;
  detach(): void;
}

const DEFAULT_GLOBAL = 16;
const DEFAULT_GROUP = 4;

/** Concurrency-limited, FIFO, in-memory queue. Jobs of different groups never block each other. */
export class InProcessQueue implements Queue {
  readonly kind = "inprocess" as const;
  private readonly handlers = new Map<string, JobHandler<never, unknown>>();
  private readonly limits = new Map<string, number>();
  private readonly runningByGroup = new Map<string, number>();
  private readonly waiting: Entry[] = [];
  private readonly running = new Set<Entry>();
  private readonly globalLimit: number;
  private readonly defaultGroupLimit: number;
  private closed = false;

  constructor(opts: InProcessQueueOptions = {}) {
    this.globalLimit = Math.max(1, opts.globalConcurrency ?? DEFAULT_GLOBAL);
    this.defaultGroupLimit = Math.max(1, opts.defaultGroupLimit ?? DEFAULT_GROUP);
  }

  process<D, R>(name: string, handler: JobHandler<D, R>): void {
    this.handlers.set(name, handler as JobHandler<never, unknown>);
  }

  setGroupLimit(group: string, limit: number): void {
    this.limits.set(group, Math.max(1, Math.floor(limit)));
    this.pump();
  }

  submit<D, R>(job: QueueJob<D>): Promise<R> {
    if (this.closed) return Promise.reject(new QueueAbortError("Queue closed"));
    if (job.signal?.aborted) return Promise.reject(new QueueAbortError());
    if (!this.handlers.has(job.name)) return Promise.reject(new Error(`No handler registered for job "${job.name}"`));

    return new Promise<R>((resolve, reject) => {
      const controller = new AbortController();
      const onAbort = () => this.abortEntry(entry);
      const entry: Entry = {
        job,
        controller,
        resolve: resolve as (value: unknown) => void,
        reject,
        detach: () => job.signal?.removeEventListener("abort", onAbort),
      };
      job.signal?.addEventListener("abort", onAbort, { once: true });
      this.waiting.push(entry);
      this.pump();
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    for (const entry of [...this.waiting]) this.abortEntry(entry);
    for (const entry of this.running) entry.controller.abort();
  }

  /** Number of jobs currently waiting for a slot (diagnostics and tests). */
  get pending(): number {
    return this.waiting.length;
  }

  private groupLimit(group: string): number {
    return this.limits.get(group) ?? this.defaultGroupLimit;
  }

  private abortEntry(entry: Entry): void {
    const index = this.waiting.indexOf(entry);
    if (index >= 0) {
      this.waiting.splice(index, 1);
      entry.detach();
      entry.reject(new QueueAbortError());
      return;
    }
    // Already running: the handler observes the signal and settles on its own.
    entry.controller.abort();
  }

  private pump(): void {
    for (let i = 0; i < this.waiting.length && this.running.size < this.globalLimit; ) {
      const entry = this.waiting[i];
      if (!entry) break;
      const group = entry.job.group;
      if ((this.runningByGroup.get(group) ?? 0) >= this.groupLimit(group)) {
        i += 1;
        continue;
      }
      this.waiting.splice(i, 1);
      this.start(entry);
    }
  }

  private start(entry: Entry): void {
    const { job } = entry;
    const handler = this.handlers.get(job.name);
    this.running.add(entry);
    this.runningByGroup.set(job.group, (this.runningByGroup.get(job.group) ?? 0) + 1);
    const settle = () => {
      this.running.delete(entry);
      this.runningByGroup.set(job.group, (this.runningByGroup.get(job.group) ?? 1) - 1);
      entry.detach();
      this.pump();
    };
    // `Promise.resolve().then` also turns a synchronous handler throw into a rejection.
    Promise.resolve()
      .then(() => (handler as JobHandler<unknown, unknown>)(job.data, entry.controller.signal))
      .then(
        (value) => {
          settle();
          entry.resolve(value);
        },
        (error: unknown) => {
          settle();
          entry.reject(error);
        },
      );
  }
}
