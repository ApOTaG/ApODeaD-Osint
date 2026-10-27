// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import {
  nodeKey,
  type EntityRef,
  type GraphEdge,
  type GraphNode,
  type GraphSnapshot,
  type InvestigationEvent,
} from "../core/types";

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
/** An event as produced by the engine; the log adds investigationId, seq and ts. */
export type EventBody = DistributiveOmit<InvestigationEvent, "investigationId" | "seq" | "ts">;

export interface EventSink {
  appendMany(investigationId: string, batch: readonly InvestigationEvent[]): void;
}

export interface EventLogOptions {
  investigationId: string;
  sink: EventSink;
  /** Highest seq already stored; the next event gets startSeq + 1. */
  startSeq?: number;
  now?: () => Date;
  /** Persist once this many events are buffered. */
  batchSize?: number;
  /** Persist a partial batch after this long. */
  flushDelayMs?: number;
  onPersistError?: (error: unknown) => void;
  /** Persistence keeps failing and this many events piled up in memory: called once, the run should stop. */
  maxBuffered?: number;
  onPersistFatal?: (error: unknown) => void;
}

const DEFAULT_BATCH = 64;
const DEFAULT_MAX_BUFFERED = 20_000;
const DEFAULT_FLUSH_MS = 200;

/**
 * Assigns the monotonic per-investigation sequence, fans events out to live listeners synchronously (so
 * listeners observe exact seq order) and persists them in batches inside one transaction each.
 *
 * Durability window: up to `batchSize` events or `flushDelayMs` of events may be lost if the process dies;
 * on restart the investigation is closed out from whatever reached the database.
 */
export class EventLog {
  readonly investigationId: string;
  private seq: number;
  private buffer: InvestigationEvent[] = [];
  private timer: ReturnType<typeof setTimeout> | null = null;
  private readonly listeners = new Set<(event: InvestigationEvent) => void>();
  private readonly sink: EventSink;
  private readonly now: () => Date;
  private readonly batchSize: number;
  private readonly flushDelayMs: number;
  private readonly onPersistError?: (error: unknown) => void;
  private readonly onPersistFatal?: (error: unknown) => void;
  private readonly maxBuffered: number;
  private fatalReported = false;

  constructor(opts: EventLogOptions) {
    this.investigationId = opts.investigationId;
    this.sink = opts.sink;
    this.seq = opts.startSeq ?? 0;
    this.now = opts.now ?? (() => new Date());
    this.batchSize = Math.max(1, opts.batchSize ?? DEFAULT_BATCH);
    this.flushDelayMs = opts.flushDelayMs ?? DEFAULT_FLUSH_MS;
    this.onPersistError = opts.onPersistError;
    this.onPersistFatal = opts.onPersistFatal;
    this.maxBuffered = Math.max(1, opts.maxBuffered ?? DEFAULT_MAX_BUFFERED);
  }

  get lastSeq(): number {
    return this.seq;
  }

  get listenerCount(): number {
    return this.listeners.size;
  }

  emit(body: EventBody): InvestigationEvent {
    this.seq += 1;
    // Spreading a discriminated union widens it; `body` is a valid member by construction.
    const event = { ...body, investigationId: this.investigationId, seq: this.seq, ts: this.now().toISOString() } as InvestigationEvent;
    this.buffer.push(event);
    for (const listener of [...this.listeners]) {
      try {
        listener(event);
      } catch {
        // A misbehaving subscriber must not break the investigation or other subscribers.
        this.listeners.delete(listener);
      }
    }
    if (this.buffer.length >= this.batchSize) this.flush();
    else this.scheduleFlush();
    return event;
  }

  /** Registers a live listener; returns the unsubscribe function. */
  subscribe(listener: (event: InvestigationEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Persists everything buffered. After this returns, stored events are complete up to lastSeq. */
  flush(): void {
    this.clearTimer();
    if (this.buffer.length === 0) return;
    const batch = this.buffer;
    this.buffer = [];
    try {
      this.sink.appendMany(this.investigationId, batch);
    } catch (error) {
      // Keep the events for the next attempt rather than losing the audit trail of the run.
      this.buffer = batch.concat(this.buffer);
      this.onPersistError?.(error);
      if (this.buffer.length > this.maxBuffered && !this.fatalReported) {
        this.fatalReported = true;
        this.onPersistFatal?.(error);
      }
    }
  }

  close(): void {
    this.flush();
    this.listeners.clear();
  }

  private scheduleFlush(): void {
    if (this.timer) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.flush();
    }, this.flushDelayMs);
    this.timer.unref?.();
  }

  private clearTimer(): void {
    if (!this.timer) return;
    clearTimeout(this.timer);
    this.timer = null;
  }
}

/** Identity of one provider lookup: provider x entity. */
export function lookupKey(providerId: string, entity: EntityRef): string {
  return `${providerId}|${nodeKey(entity)}`;
}

/** Rebuilds the node/edge part of a snapshot (no evidence) from an event stream. */
export function snapshotFromEvents(stream: Iterable<InvestigationEvent>): GraphSnapshot {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  for (const event of stream) {
    if (event.type === "node.added" || event.type === "node.updated") nodes.set(event.node.id, event.node);
    else if (event.type === "edge.added" || event.type === "edge.updated") edges.set(event.edge.id, event.edge);
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()], evidence: [] };
}

export interface FailedLookup {
  entity: EntityRef;
}

export interface LookupHistory {
  /** Lookup keys (see lookupKey) that finished successfully. */
  completed: Set<string>;
  /** Per provider: lookups whose latest outcome is a failure. */
  failed: Map<string, Map<string, FailedLookup>>;
  lastWave: number;
}

/** Derives what already ran (and what failed) from stored events, so work can resume after a restart. */
export function scanLookups(stream: Iterable<InvestigationEvent>): LookupHistory {
  const history: LookupHistory = { completed: new Set(), failed: new Map(), lastWave: 0 };
  for (const event of stream) {
    if (event.type === "wave.started") {
      history.lastWave = Math.max(history.lastWave, event.wave);
    } else if (event.type === "provider.finished") {
      history.completed.add(lookupKey(event.provider, event.entity));
      history.failed.get(event.provider)?.delete(nodeKey(event.entity));
    } else if (event.type === "provider.failed" && event.entity) {
      let perProvider = history.failed.get(event.provider);
      if (!perProvider) {
        perProvider = new Map();
        history.failed.set(event.provider, perProvider);
      }
      perProvider.set(nodeKey(event.entity), { entity: event.entity });
    }
  }
  return history;
}
