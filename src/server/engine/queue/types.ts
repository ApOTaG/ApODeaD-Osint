// @part W06 Engine, queue, DB, API, SSE | author: writer-06

/** A unit of work. `data` must be JSON-serializable so the same job can travel through Redis. */
export interface QueueJob<D = unknown> {
  /** Selects the registered handler. */
  name: string;
  /** Concurrency group, normally the provider id. */
  group: string;
  data: D;
  /** Aborting rejects a waiting job and aborts the signal handed to a running one. */
  signal?: AbortSignal;
}

export type JobHandler<D, R> = (data: D, signal: AbortSignal) => Promise<R>;

export interface Queue {
  readonly kind: "inprocess" | "bullmq";
  /** Registers the worker for a job name. Registering again replaces the handler. */
  process<D, R>(name: string, handler: JobHandler<D, R>): void;
  /** Max simultaneously running jobs for a group (default applies otherwise). */
  setGroupLimit(group: string, limit: number): void;
  /** Resolves with the handler result, rejects with the handler error or a QueueAbortError. */
  submit<D, R>(job: QueueJob<D>): Promise<R>;
  /** Rejects waiting jobs, aborts running ones and releases resources. */
  close(): Promise<void>;
}

export class QueueAbortError extends Error {
  constructor(message = "Job aborted") {
    super(message);
    this.name = "AbortError";
  }
}

export function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}
