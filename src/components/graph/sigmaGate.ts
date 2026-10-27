// @part W08 Graph view | author: writer-08
import type { Settings } from "sigma/settings";
import type { AppGraph } from "./builder";

/**
 * Everything that decides what a Sigma refresh has to touch lives here, free of DOM and WebGL, so the
 * cost of hover, selection and settings changes can be asserted with a counting fake.
 *
 * Sigma 4 facts this relies on (verified in node_modules/sigma/dist/sigma.esm.js, 4.0.3):
 * - refresh() without partialGraph re-indexes every node and edge (clears the indices, runs both reducers
 *   for all items, rebuilds the buffers);
 * - refresh({ partialGraph, skipIndexation: true }) only re-runs the reducers of the listed items and
 *   re-writes them into the existing buffers (valid while their positions did not change);
 * - setSetting()/setSettings() always schedule a FULL refresh, so they must be rare.
 */

export interface ViewFocus {
  hovered: string | null;
  selected: string | null;
  /** Hover neighbourhood or path nodes; null = nothing is dimmed. */
  focusNodes: ReadonlySet<string> | null;
  focusIsPath: boolean;
  pathEdges: ReadonlySet<string>;
  pinned: ReadonlySet<string>;
}

export interface RefreshPlan {
  nodes: ReadonlySet<string> | "all";
  edges: ReadonlySet<string> | "all";
}

/**
 * Collects the refresh plans requested within one frame so Sigma reducers run at most once per frame,
 * however many hover/selection events arrived in between.
 */
export class RefreshQueue {
  private plan: RefreshPlan | null = null;

  add(plan: RefreshPlan | null): void {
    this.plan = mergePlans(this.plan, plan);
  }

  /** Returns the merged plan and empties the queue. */
  take(): RefreshPlan | null {
    const plan = this.plan;
    this.plan = null;
    return plan;
  }

  clear(): void {
    this.plan = null;
  }
}

export interface RefreshOptions {
  partialGraph?: { nodes?: string[]; edges?: string[] };
  skipIndexation?: boolean;
  schedule?: boolean;
}

export interface RefreshTarget {
  refresh(opts?: RefreshOptions): unknown;
}

type PlanGraph = Pick<AppGraph, "nodes" | "edges" | "forEachEdge" | "hasNode">;

function symmetricDifference(a: ReadonlySet<string>, b: ReadonlySet<string>, into: Set<string>): void {
  for (const x of a) if (!b.has(x)) into.add(x);
  for (const x of b) if (!a.has(x)) into.add(x);
}

/**
 * Which nodes and edges change their reducer output between two view states. Returns null when nothing
 * visible changes. Entering or leaving a dimming state (focus null <-> set) affects every item; switching
 * between two focus sets only affects the symmetric difference plus the hovered/selected/pinned nodes and
 * the edges incident to them.
 */
export function planViewRefresh(prev: ViewFocus, next: ViewFocus, graph: PlanGraph): RefreshPlan | null {
  const focusToggled = (prev.focusNodes === null) !== (next.focusNodes === null);
  if (focusToggled || prev.focusIsPath !== next.focusIsPath) return { nodes: "all", edges: "all" };

  const nodes = new Set<string>();
  if (prev.focusNodes && next.focusNodes) symmetricDifference(prev.focusNodes, next.focusNodes, nodes);
  for (const [before, after] of [
    [prev.hovered, next.hovered],
    [prev.selected, next.selected],
  ] as const) {
    if (before === after) continue;
    if (before !== null) nodes.add(before);
    if (after !== null) nodes.add(after);
  }
  symmetricDifference(prev.pinned, next.pinned, nodes);

  const edges = new Set<string>();
  symmetricDifference(prev.pathEdges, next.pathEdges, edges);
  for (const id of nodes) {
    if (!graph.hasNode(id)) continue;
    graph.forEachEdge(id, (edge) => {
      edges.add(edge);
    });
  }
  // Path nodes dim/undim through focusNodes; their incident path edges are already in `edges`.
  if (nodes.size === 0 && edges.size === 0) return null;
  return { nodes, edges };
}

export function mergePlans(a: RefreshPlan | null, b: RefreshPlan | null): RefreshPlan | null {
  if (!a) return b;
  if (!b) return a;
  const union = (
    x: ReadonlySet<string> | "all",
    y: ReadonlySet<string> | "all",
  ): ReadonlySet<string> | "all" => {
    if (x === "all" || y === "all") return "all";
    return new Set([...x, ...y]);
  };
  return { nodes: union(a.nodes, b.nodes), edges: union(a.edges, b.edges) };
}

/**
 * Sends the plan to Sigma as ONE partial refresh without re-indexing. If Sigma rejects it (an item that has
 * not been indexed yet cannot be repainted in place), falls back to a single full refresh.
 */
export function applyRefreshPlan(
  target: RefreshTarget,
  graph: PlanGraph,
  plan: RefreshPlan,
): "partial" | "full" {
  const nodes = plan.nodes === "all" ? graph.nodes() : [...plan.nodes].filter((id) => graph.hasNode(id));
  const edges = plan.edges === "all" ? graph.edges() : [...plan.edges];
  try {
    target.refresh({ partialGraph: { nodes, edges }, skipIndexation: true, schedule: true });
    return "partial";
  } catch {
    target.refresh({ schedule: true });
    return "full";
  }
}

export interface SettingsTarget {
  setSetting<K extends keyof Settings>(key: K, value: Settings[K]): unknown;
}

export interface GateTimers {
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (handle: unknown) => void;
}

const defaultTimers: GateTimers = {
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

/**
 * Sigma settings writes are full refreshes. The gate only forwards a write when the value actually
 * changes, and can debounce rapidly changing values (camera-driven label threshold) to their final value.
 */
export class SettingsGate {
  private readonly applied = new Map<keyof Settings, unknown>();
  private readonly timers = new Map<keyof Settings, unknown>();

  constructor(
    private readonly target: SettingsTarget,
    private readonly clock: GateTimers = defaultTimers,
  ) {}

  /** Records a value that Sigma already has (constructor options) so an identical write is skipped. */
  prime<K extends keyof Settings>(key: K, value: Settings[K]): void {
    this.applied.set(key, value);
  }

  /** Writes now if the value differs from the last one written. Returns whether a write happened. */
  set<K extends keyof Settings>(key: K, value: Settings[K]): boolean {
    this.cancel(key);
    if (this.applied.has(key) && this.applied.get(key) === value) return false;
    this.applied.set(key, value);
    this.target.setSetting(key, value);
    return true;
  }

  /** Writes `value` after it has stayed unchanged for `ms`. Intermediate values are never written. */
  setDebounced<K extends keyof Settings>(key: K, value: Settings[K], ms: number): void {
    this.cancel(key);
    if (this.applied.has(key) && this.applied.get(key) === value) return;
    this.timers.set(
      key,
      this.clock.setTimer(() => {
        this.timers.delete(key);
        this.set(key, value);
      }, ms),
    );
  }

  private cancel(key: keyof Settings): void {
    const handle = this.timers.get(key);
    if (handle !== undefined) this.clock.clearTimer(handle);
    this.timers.delete(key);
  }

  dispose(): void {
    for (const handle of this.timers.values()) this.clock.clearTimer(handle);
    this.timers.clear();
  }
}
