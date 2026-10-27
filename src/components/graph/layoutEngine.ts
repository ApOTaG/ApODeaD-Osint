// @part W08 Graph view | author: writer-08
import iterate, { type ForceAtlas2IterateOptions } from "graphology-layout-forceatlas2/iterate";

/** Flat-matrix strides used by graphology-layout-forceatlas2 (see its iterate.js). */
const PPN = 10;
const PPE = 3;
const N_X = 0;
const N_Y = 1;
const N_MASS = 6;
const N_CONVERGENCE = 7;
const N_SIZE = 8;
const N_FIXED = 9;

export type LayoutMode = "live" | "converge";

export interface LayoutSyncMessage {
  type: "sync";
  /** Monotonic id of the node ordering this message describes; echoed back with every result. */
  epoch: number;
  mode: LayoutMode;
  /** x,y interleaved, one pair per node. */
  positions: Float32Array;
  /** 1 = pinned (never moved by the layout). */
  fixed: Uint8Array;
  /** source,target index pairs. */
  edges: Uint32Array;
}
export interface LayoutStopMessage {
  type: "stop";
}
export type LayoutInMessage = LayoutSyncMessage | LayoutStopMessage;

export interface LayoutPositionsMessage {
  type: "positions";
  epoch: number;
  positions: Float32Array;
  settled: boolean;
}

export const BARNES_HUT_THRESHOLD = 500;
/** Iterations after which a layout is declared finished even if it keeps drifting slightly. */
export const MAX_LIVE_ITERATIONS = 1800;
export const MAX_CONVERGE_ITERATIONS = 700;
const CALM_BATCHES_REQUIRED = 3;
/** Mean per-iteration displacement, relative to the layout diameter, under which a batch counts as calm. */
const CALM_RELATIVE_MOVE = 4e-5;

export function layoutSettings(order: number): ForceAtlas2IterateOptions {
  return {
    linLogMode: false,
    outboundAttractionDistribution: false,
    adjustSizes: false,
    edgeWeightInfluence: 1,
    scalingRatio: 10,
    strongGravityMode: true,
    gravity: 0.05,
    slowDown: 1 + Math.log(Math.max(1, order)),
    barnesHutOptimize: order > BARNES_HUT_THRESHOLD,
    barnesHutTheta: 0.5,
  };
}

/**
 * ForceAtlas2 over flat typed arrays. Free of DOM and worker globals so it runs in the worker, in the
 * main thread fallback and in unit tests alike.
 */
export class LayoutEngine {
  private nodes = new Float32Array(0);
  private edges = new Float32Array(0);
  private order = 0;
  private options: ForceAtlas2IterateOptions = layoutSettings(0);
  private iterations = 0;
  private calmBatches = 0;
  private maxIterations = MAX_LIVE_ITERATIONS;
  private settledFlag = true;

  get nodeCount(): number {
    return this.order;
  }
  get iterationCount(): number {
    return this.iterations;
  }
  get settled(): boolean {
    return this.settledFlag;
  }

  /** (Re)initialises the matrices from main-thread state. Counts as a wake-up. */
  load(msg: Pick<LayoutSyncMessage, "positions" | "fixed" | "edges" | "mode">): void {
    const order = msg.positions.length / 2;
    this.order = order;
    this.nodes = new Float32Array(order * PPN);
    const edgeCount = msg.edges.length / 2;
    this.edges = new Float32Array(edgeCount * PPE);
    for (let i = 0; i < order; i++) {
      const j = i * PPN;
      this.nodes[j + N_X] = msg.positions[i * 2] as number;
      this.nodes[j + N_Y] = msg.positions[i * 2 + 1] as number;
      this.nodes[j + N_MASS] = 1;
      this.nodes[j + N_CONVERGENCE] = 1;
      this.nodes[j + N_SIZE] = 1;
      this.nodes[j + N_FIXED] = msg.fixed[i] ? 1 : 0;
    }
    for (let e = 0; e < edgeCount; e++) {
      const s = msg.edges[e * 2] as number;
      const t = msg.edges[e * 2 + 1] as number;
      this.edges[e * PPE] = s * PPN;
      this.edges[e * PPE + 1] = t * PPN;
      this.edges[e * PPE + 2] = 1;
      this.nodes[s * PPN + N_MASS] = (this.nodes[s * PPN + N_MASS] as number) + 1;
      this.nodes[t * PPN + N_MASS] = (this.nodes[t * PPN + N_MASS] as number) + 1;
    }
    this.options = layoutSettings(order);
    this.iterations = 0;
    this.calmBatches = 0;
    this.maxIterations = msg.mode === "converge" ? MAX_CONVERGE_ITERATIONS : MAX_LIVE_ITERATIONS;
    this.settledFlag = order < 2;
  }

  /** Runs iterations until `budgetMs` elapsed or the layout settled. Returns true once settled. */
  run(budgetMs: number, now: () => number): boolean {
    if (this.settledFlag) return true;
    const start = now();
    do {
      const before = this.capture();
      const batch = this.order > 2000 ? 1 : 3;
      for (let i = 0; i < batch; i++) iterate(this.options, this.nodes, this.edges);
      this.iterations += batch;
      this.updateCalm(before, batch);
      if (this.settledFlag) break;
    } while (now() - start < budgetMs);
    return this.settledFlag;
  }

  /** Copy of the current positions (x,y interleaved) that can be transferred to the main thread. */
  positions(): Float32Array {
    const out = new Float32Array(this.order * 2);
    for (let i = 0; i < this.order; i++) {
      out[i * 2] = this.nodes[i * PPN + N_X] as number;
      out[i * 2 + 1] = this.nodes[i * PPN + N_Y] as number;
    }
    return out;
  }

  private capture(): Float32Array {
    return this.positions();
  }

  private updateCalm(before: Float32Array, batch: number): void {
    let moved = 0;
    let movers = 0;
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (let i = 0; i < this.order; i++) {
      const x = this.nodes[i * PPN + N_X] as number;
      const y = this.nodes[i * PPN + N_Y] as number;
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (y < minY) minY = y;
      if (y > maxY) maxY = y;
      if (this.nodes[i * PPN + N_FIXED]) continue;
      moved += Math.hypot(x - (before[i * 2] as number), y - (before[i * 2 + 1] as number));
      movers += 1;
    }
    const diameter = Math.max(1, Math.hypot(maxX - minX, maxY - minY));
    const meanPerIteration = movers > 0 ? moved / movers / batch : 0;
    this.calmBatches = meanPerIteration / diameter < CALM_RELATIVE_MOVE ? this.calmBatches + 1 : 0;
    if (this.calmBatches >= CALM_BATCHES_REQUIRED || this.iterations >= this.maxIterations || movers === 0) {
      this.settledFlag = true;
    }
  }
}
