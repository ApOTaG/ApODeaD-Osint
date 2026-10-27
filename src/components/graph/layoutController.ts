// @part W08 Graph view | author: writer-08
import type { AppGraph } from "./builder";
import type { LayoutInMessage, LayoutMode, LayoutPositionsMessage } from "./layoutEngine";

/** The slice of the Worker interface the controller depends on (lets tests inject a fake). */
export interface LayoutWorkerLike {
  postMessage(message: LayoutInMessage, transfer?: Transferable[]): void;
  terminate(): void;
  onmessage: ((event: MessageEvent<LayoutPositionsMessage>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
}

export interface SyncPayload {
  ids: string[];
  positions: Float32Array;
  fixed: Uint8Array;
  edges: Uint32Array;
}

/** Flattens the graph into the typed arrays the worker consumes. Uses the layout targets (tx, ty). */
export function buildSyncPayload(graph: AppGraph, pinned: ReadonlySet<string>): SyncPayload {
  const ids = graph.nodes();
  const index = new Map<string, number>();
  const positions = new Float32Array(ids.length * 2);
  const fixed = new Uint8Array(ids.length);
  ids.forEach((id, i) => {
    index.set(id, i);
    const a = graph.getNodeAttributes(id);
    positions[i * 2] = a.tx;
    positions[i * 2 + 1] = a.ty;
    fixed[i] = pinned.has(id) ? 1 : 0;
  });
  const pairs: number[] = [];
  graph.forEachEdge((_edge, _attrs, source, target) => {
    const s = index.get(source);
    const t = index.get(target);
    if (s !== undefined && t !== undefined) pairs.push(s, t);
  });
  return { ids, positions, fixed, edges: Uint32Array.from(pairs) };
}

export interface LayoutControllerOptions {
  createWorker: () => LayoutWorkerLike;
  /** Called with node ids (in message order) and their new positions. */
  onPositions: (ids: readonly string[], positions: Float32Array, settled: boolean) => void;
  onError: (message: string) => void;
  reducedMotion: boolean;
  now?: () => number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

const LIVE_SYNC_INTERVAL_MS = 120;
const REDUCED_SYNC_INTERVAL_MS = 500;

/**
 * Owns the layout worker: coalesces graph changes into at most one sync per interval, tags each sync
 * with an epoch so results computed for an outdated node ordering are dropped, and tracks settled state.
 */
export class LayoutController {
  private worker: LayoutWorkerLike | null = null;
  private epoch = 0;
  private ids: string[] = [];
  private dirty = false;
  private timer: unknown = null;
  private lastSync = Number.NEGATIVE_INFINITY;
  private settledFlag = true;
  private disposed = false;
  private source: { graph: AppGraph; pinned: () => ReadonlySet<string> } | null = null;
  private readonly now: () => number;
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;

  constructor(private readonly opts: LayoutControllerOptions) {
    this.now = opts.now ?? (() => performance.now());
    this.setTimer = opts.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = opts.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>));
  }

  get settled(): boolean {
    return this.settledFlag;
  }

  get mode(): LayoutMode {
    return this.opts.reducedMotion ? "converge" : "live";
  }

  /** Marks the graph as changed (new nodes/edges, pin changes). The sync happens at most once per interval. */
  requestSync(graph: AppGraph, pinned: () => ReadonlySet<string>): void {
    if (this.disposed) return;
    this.source = { graph, pinned };
    this.dirty = true;
    this.settledFlag = false;
    if (this.timer !== null) return;
    const interval = this.opts.reducedMotion ? REDUCED_SYNC_INTERVAL_MS : LIVE_SYNC_INTERVAL_MS;
    const wait = Math.max(0, interval - (this.now() - this.lastSync));
    this.timer = this.setTimer(() => {
      this.timer = null;
      this.flush();
    }, wait);
  }

  private ensureWorker(): LayoutWorkerLike | null {
    if (this.worker) return this.worker;
    try {
      const w = this.opts.createWorker();
      w.onmessage = (event) => this.handleResult(event.data);
      w.onerror = (event) => {
        this.opts.onError(event.message || "Layout worker failed");
        this.settledFlag = true;
      };
      this.worker = w;
    } catch (err) {
      this.opts.onError(err instanceof Error ? err.message : "Layout worker unavailable");
      this.settledFlag = true;
    }
    return this.worker;
  }

  private flush(): void {
    if (!this.dirty || !this.source || this.disposed) return;
    const worker = this.ensureWorker();
    if (!worker) return;
    this.dirty = false;
    this.lastSync = this.now();
    const payload = buildSyncPayload(this.source.graph, this.source.pinned());
    this.epoch += 1;
    this.ids = payload.ids;
    worker.postMessage(
      {
        type: "sync",
        epoch: this.epoch,
        mode: this.mode,
        positions: payload.positions,
        fixed: payload.fixed,
        edges: payload.edges,
      },
      [payload.positions.buffer, payload.fixed.buffer, payload.edges.buffer],
    );
  }

  private handleResult(msg: LayoutPositionsMessage): void {
    if (this.disposed || msg.type !== "positions" || msg.epoch !== this.epoch) return;
    this.settledFlag = msg.settled && !this.dirty;
    this.opts.onPositions(this.ids, msg.positions, msg.settled);
  }

  dispose(): void {
    this.disposed = true;
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
    if (this.worker) {
      this.worker.onmessage = null;
      this.worker.onerror = null;
      this.worker.terminate();
    }
    this.worker = null;
    this.source = null;
  }
}
