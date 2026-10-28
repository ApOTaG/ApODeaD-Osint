// @part W08 Graph view | author: writer-08
import type Sigma from "sigma";
import type { NodeDisplayData, EdgeDisplayData } from "sigma/types";
import {
  NODE_TYPES,
  type GraphEdge,
  type GraphNode,
  type InvestigationEvent,
  type NodeType,
} from "@/server/core/types";
import { groupByAsn } from "@/shared/graph/snapshotUtils";
import { getEdgeSeq, getNodeSeq, getSnapshotSeq, useGraphStore } from "@/lib/stores/graph-store";
import type { GraphStoreState } from "@/lib/stores/graph-store.types";
import {
  createGraph,
  jitterAround,
  loadSnapshotIntoGraph,
  makeEdgeAttrs,
  makeNodeAttrs,
  nodeSize,
  type AppGraph,
  type EdgeAttrs,
  type NodeAttrs,
} from "./builder";
import { FIT_TARGET, clampNodeSize, computeFollowTarget, isInsideViewport, labelHiddenByDefault, labelThresholdForRatio, zoomToSizeRatio } from "./cameraMath";
import type { Point } from "./geometry";
import { computeHullGroups, drawHulls, type HullGroup } from "./hulls";
import { cycleNeighbor, keyToAction, orderedNeighbors, pickDirectional, topNodes } from "./keyboard";
import { LayoutController, type LayoutWorkerLike } from "./layoutController";
import { readPalette, withAlpha, type GraphPalette } from "./palette";
import { RefreshQueue, SettingsGate, applyRefreshPlan, planViewRefresh, type ViewFocus } from "./sigmaGate";
import { easeOutCubic, stepSpring, type Spring2D } from "./spring";
import { computeVisibility, isEdgeVisible, isNodeVisible, type VisibilityInputs } from "./visibility";

type NodeEvent = Extract<InvestigationEvent, { type: "node.added" | "node.updated" }>;
type EdgeEvent = Extract<InvestigationEvent, { type: "edge.added" | "edge.updated" }>;

export interface GraphStats {
  /** Visible nodes / connections (after filters, hides and replay). */
  nodes: number;
  edges: number;
  hiddenNodes: number;
  /** All nodes of the graph by type, regardless of filters (feeds the legend). */
  typeCounts: Record<NodeType, number>;
  layout: "running" | "settled" | "unavailable";
  /** Set when the WebGL renderer could not start. */
  error: string | null;
  /** Milestone text for the polite status region (wave/investigation finished, filter results). */
  announcement: string;
  /** Keyboard navigation text, kept in its own live region. */
  focusAnnouncement: string;
}

export interface MinimapData {
  /** Normalised 0..1 coordinates, interleaved, grouped by colour. Valid until the next call. */
  points: Float32Array;
  groups: { color: string; start: number; end: number }[];
  /** Viewport rectangle in the same normalised space. */
  viewport: { x1: number; y1: number; x2: number; y2: number };
  stroke: string;
  fill: string;
}

const NODE_FADE_MS = 450;
const EDGE_FADE_MS = 650;
const EDGE_FADE_DELAY_MS = 180;
const REDUCED_FADE_MS = 220;
const PULSE_MS = 900;
const MAX_SPRINGS = 400;
/** More genuinely new items than this in one batch are added with Sigma detached (one re-index). */
const BULK_NEW_ITEMS = 200;
/** Visibility changes touching more items than this use one batched attribute update. */
const BULK_ATTRIBUTE_CHANGES = 400;
const FOLLOW_DELAY_MS = 700;
const STATS_INTERVAL_MS = 400;
const FILTER_ANNOUNCE_MS = 800;
const LABEL_THRESHOLD_DEBOUNCE_MS = 250;
const HULL_INTERVAL_MS = 220;
const EDGE_BASE_OPACITY = 0.32;
const HIDE_EDGES_ON_MOVE_NODES = 3000;
const KEYBOARD_PAN_MARGIN_PX = 28;

interface ViewState extends ViewFocus {
  visibility: VisibilityInputs;
}

const EMPTY_SET: ReadonlySet<string> = new Set();

const emptyTypeCounts = (): Record<NodeType, number> =>
  Object.fromEntries(NODE_TYPES.map((t) => [t, 0])) as Record<NodeType, number>;

function sameStats(a: GraphStats, b: GraphStats): boolean {
  if (
    a.nodes !== b.nodes ||
    a.edges !== b.edges ||
    a.hiddenNodes !== b.hiddenNodes ||
    a.layout !== b.layout ||
    a.error !== b.error ||
    a.announcement !== b.announcement ||
    a.focusAnnouncement !== b.focusAnnouncement
  ) {
    return false;
  }
  return NODE_TYPES.every((t) => a.typeCounts[t] === b.typeCounts[t]);
}

function defaultWorker(): LayoutWorkerLike {
  return new Worker(new URL("./layout.worker.ts", import.meta.url), {
    type: "module",
  }) as unknown as LayoutWorkerLike;
}

/**
 * Owns the one long-lived graphology graph and everything that mutates it: incremental event
 * application, layout results, spawn/fade animation, visibility, hulls, camera. React components only
 * attach/detach it and read snapshots; the graph is never held in React state.
 */
export class GraphController {
  readonly graph: AppGraph = createGraph();

  private sigma: Sigma<NodeAttrs, EdgeAttrs> | null = null;
  private gate: SettingsGate | null = null;
  private container: HTMLElement | null = null;
  private overlay: HTMLCanvasElement | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private attachToken = 0;
  private unsubscribeStore: (() => void) | null = null;
  private teardown: (() => void)[] = [];

  private palette: GraphPalette = readPalette();
  private reducedMotion = false;
  private loadedId: string | null = null;
  private eventsRef: readonly InvestigationEvent[] = [];
  private appliedEvents = 0;
  private lastState: GraphStoreState | null = null;
  private view: ViewState = {
    hovered: null,
    selected: null,
    pinned: EMPTY_SET,
    focusNodes: null,
    focusIsPath: false,
    pathEdges: EMPTY_SET,
    visibility: { filters: useGraphStore.getState().filters, hiddenIds: EMPTY_SET, replayCursor: null },
  };

  private springs = new Map<string, Spring2D>();
  private fades = new Map<string, { t0: number; duration: number; edge: boolean }>();
  private pulses: { id: string; t0: number }[] = [];
  private recent: string[] = [];
  private keyboardFocus: string | null = null;

  private layout: LayoutController | null = null;
  private layoutUnavailable = false;
  private pendingLayout: { ids: readonly string[]; positions: Float32Array } | null = null;
  private layoutIndex: { ids: readonly string[]; map: Map<string, number> } | null = null;

  private rafId: number | null = null;
  private lastFrame = 0;
  private readonly refreshQueue = new RefreshQueue();
  private visibilityDirty = false;
  private followTimer: ReturnType<typeof setTimeout> | null = null;
  private statsTimer: ReturnType<typeof setTimeout> | null = null;
  private filterAnnounceTimer: ReturnType<typeof setTimeout> | null = null;

  private hullsEnabled = true;
  private hullGroups: Record<string, string[]> = {};
  private hullByNode = new Map<string, string>();
  private hullGroupsKey = "";
  private hulls: HullGroup[] = [];
  private hullsDirtyAt = 0;
  private lastHullAt = 0;

  private minimapBuffer = new Float32Array(0);

  private stats: GraphStats = {
    nodes: 0,
    edges: 0,
    hiddenNodes: 0,
    typeCounts: emptyTypeCounts(),
    layout: "settled",
    error: null,
    announcement: "",
    focusAnnouncement: "",
  };
  private statsListeners = new Set<() => void>();
  private renderListeners = new Set<() => void>();
  private renderQueued = false;

  // ---------------------------------------------------------------------------------------------
  // public API
  // ---------------------------------------------------------------------------------------------
  getStats = (): GraphStats => this.stats;

  subscribeStats = (fn: () => void): (() => void) => {
    this.statsListeners.add(fn);
    return () => this.statsListeners.delete(fn);
  };

  /** Notified (at most once per frame) after every Sigma render; used by the minimap. */
  subscribeRender = (fn: () => void): (() => void) => {
    this.renderListeners.add(fn);
    return () => this.renderListeners.delete(fn);
  };

  getPalette(): GraphPalette {
    return this.palette;
  }

  /** Current ASN hull polygons in graph coordinates (empty while hulls are switched off). */
  getHulls(): readonly HullGroup[] {
    return this.hullsEnabled ? this.hulls : [];
  }

  setHullsEnabled(on: boolean): void {
    this.hullsEnabled = on;
    if (on) this.hullsDirtyAt = performance.now();
    this.drawOverlay();
    this.requestFrame();
  }

  async attach(container: HTMLElement): Promise<void> {
    const token = ++this.attachToken;
    this.detachRenderer();
    this.container = container;
    this.palette = readPalette();
    this.reducedMotion =
      typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

    let SigmaCtor: typeof Sigma;
    let primitives: NonNullable<ConstructorParameters<typeof Sigma>[2]>["primitives"];
    try {
      const [core, rendering, defaults] = await Promise.all([
        import("sigma"),
        import("sigma/rendering"),
        import("sigma/primitives"),
      ]);
      SigmaCtor = core.default as unknown as typeof Sigma;
      // One circle plus three more shapes, so node type is not carried by colour alone.
      primitives = {
        ...defaults.DEFAULT_PRIMITIVES,
        nodes: {
          ...defaults.DEFAULT_PRIMITIVES.nodes,
          shapes: [
            rendering.sdfCircle(),
            rendering.sdfSquare(),
            rendering.sdfTriangle(),
            rendering.sdfDiamond(),
          ],
        },
      };
    } catch {
      this.setError("The graph renderer failed to load.");
      return;
    }
    if (token !== this.attachToken) return;

    const hideEdgesOnMove = this.graph.order > HIDE_EDGES_ON_MOVE_NODES;
    const labelThreshold = labelThresholdForRatio(1);
    let sigma: Sigma<NodeAttrs, EdgeAttrs>;
    try {
      sigma = new SigmaCtor<NodeAttrs, EdgeAttrs>(this.graph, container, {
        primitives,
        settings: {
          allowInvalidContainer: true,
          renderEdgeLabels: false,
          enableEdgeEvents: false,
          enableNodeDrag: false,
          hideEdgesOnMove,
          labelDensity: 0.5, // @fix U-2 | author: fixer-01 fewer overlapping labels
          labelGridCellSize: 130,
          labelRenderedSizeThreshold: labelThreshold,
          // @fix U-2 | author: fixer-01 Pixel sizes, with the zoom-in growth capped (see cameraMath.zoomToSizeRatio).
          itemSizesReference: "screen",
          zoomToSizeRatioFunction: zoomToSizeRatio,
          minCameraRatio: 0.05,
          maxCameraRatio: 8,
          stagePadding: 48,
        },
        nodeReducer: (key, data, attrs) => this.reduceNode(key, data, attrs),
        edgeReducer: (key, data, attrs, _state, _gs, graph) =>
          this.reduceEdge(key, data, attrs, graph as AppGraph),
      });
    } catch (err) {
      this.setError(
        err instanceof Error && /webgl/i.test(err.message)
          ? "WebGL 2 is not available in this browser, so the graph cannot be drawn. Enable hardware acceleration or try another browser."
          : "The graph renderer could not start.",
      );
      return;
    }
    this.sigma = sigma;
    this.gate = new SettingsGate(sigma);
    this.gate.prime("hideEdgesOnMove", hideEdgesOnMove);
    this.gate.prime("labelRenderedSizeThreshold", labelThreshold);
    this.setStats({ ...this.stats, error: null });

    this.overlay = sigma.createCanvas("overlay", {
      style: { inset: "0", width: "100%", height: "100%", pointerEvents: "none" },
      beforeLayer: "stage",
    });
    this.sizeOverlay();
    this.bindRenderer(sigma, container);

    this.startLayout();
    this.refreshQueue.clear(); // the constructor just indexed everything with the current view
    this.unsubscribeStore = useGraphStore.subscribe((state, prev) => this.onStore(state, prev));
    this.onStore(useGraphStore.getState(), null);
    if (this.graph.order > 0) this.layout?.requestSync(this.graph, () => this.view.pinned);
    this.requestFrame();
    this.scheduleStats();
  }

  detach(): void {
    this.attachToken += 1;
    this.detachRenderer();
    this.container = null;
  }

  /** Detaches and drops the graph and every cache. Call when the last investigation view goes away. */
  reset(): void {
    this.detach();
    this.graph.clear();
    this.springs.clear();
    this.fades.clear();
    this.pulses = [];
    this.recent = [];
    this.keyboardFocus = null;
    this.layoutIndex = null;
    this.pendingLayout = null;
    this.refreshQueue.clear();
    this.visibilityDirty = false;
    this.loadedId = null;
    this.eventsRef = [];
    this.appliedEvents = 0;
    this.hullGroups = {};
    this.hullByNode = new Map();
    this.hullGroupsKey = "";
    this.hulls = [];
    this.hullsDirtyAt = 0;
    this.minimapBuffer = new Float32Array(0);
    this.view = {
      ...this.view,
      hovered: null,
      selected: null,
      pinned: EMPTY_SET,
      focusNodes: null,
      pathEdges: EMPTY_SET,
    };
    this.setStats({
      nodes: 0,
      edges: 0,
      hiddenNodes: 0,
      typeCounts: emptyTypeCounts(),
      layout: "settled",
      error: null,
      announcement: "",
      focusAnnouncement: "",
    });
  }

  zoomBy(direction: 1 | -1): void {
    const camera = this.sigma?.getCamera();
    if (!camera) return;
    const opts = { duration: this.reducedMotion ? 0 : 200 };
    void (direction === 1 ? camera.zoomIn(opts) : camera.zoomOut(opts));
  }

  fit(): void {
    this.moveCamera(FIT_TARGET, 500);
  }

  /** Pan the camera so the given graph-space point is centred (used by the minimap). */
  panToGraphPoint(point: Point): void {
    if (!this.sigma) return;
    const framed = this.sigma.graphToFramedGraph(point);
    const cam = this.sigma.getCamera().getState();
    this.moveCamera({ x: framed.x, y: framed.y, ratio: cam.ratio }, 250);
  }

  /** Graph-space bounds of visible nodes (the normalisation the minimap draws with). */
  getBounds(): { minX: number; minY: number; width: number; height: number } | null {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    this.graph.forEachNode((_id, a) => {
      if (a.hidden) return;
      if (a.x < minX) minX = a.x;
      if (a.x > maxX) maxX = a.x;
      if (a.y < minY) minY = a.y;
      if (a.y > maxY) maxY = a.y;
    });
    if (!Number.isFinite(minX)) return null;
    return { minX, minY, width: Math.max(1e-6, maxX - minX), height: Math.max(1e-6, maxY - minY) };
  }

  /**
   * Minimap points grouped by colour (a counting sort into one reused buffer), so drawing needs one fill
   * style per colour instead of one per node.
   */
  getMinimapData(): MinimapData | null {
    const sigma = this.sigma;
    const bounds = this.getBounds();
    if (!sigma || !bounds) return null;
    const { minX, minY, width, height } = bounds;
    const counts = new Map<string, number>();
    this.graph.forEachNode((_id, a) => {
      if (!a.hidden) counts.set(a.color, (counts.get(a.color) ?? 0) + 1);
    });
    const groups: MinimapData["groups"] = [];
    const cursor = new Map<string, number>();
    let offset = 0;
    for (const [color, n] of counts) {
      groups.push({ color, start: offset, end: offset + n });
      cursor.set(color, offset);
      offset += n;
    }
    if (this.minimapBuffer.length < offset * 2)
      this.minimapBuffer = new Float32Array(Math.max(offset * 2, 1024));
    const buf = this.minimapBuffer;
    this.graph.forEachNode((_id, a) => {
      if (a.hidden) return;
      const at = cursor.get(a.color) as number;
      cursor.set(a.color, at + 1);
      buf[at * 2] = (a.x - minX) / width;
      buf[at * 2 + 1] = (a.y - minY) / height;
    });
    const dims = sigma.getDimensions();
    const tl = sigma.viewportToGraph({ x: 0, y: 0 });
    const br = sigma.viewportToGraph({ x: dims.width, y: dims.height });
    return {
      points: buf,
      groups,
      viewport: {
        x1: (tl.x - minX) / width,
        y1: (tl.y - minY) / height,
        x2: (br.x - minX) / width,
        y2: (br.y - minY) / height,
      },
      stroke: this.palette.primaryHover,
      fill: withAlpha(this.palette.primaryHover, 0.1),
    };
  }

  /** Composes the current frame (hull overlay + WebGL stage) on an opaque background. */
  renderToCanvas(): HTMLCanvasElement {
    const sigma = this.sigma;
    if (!sigma) throw new Error("The graph view is not mounted.");
    const stage = sigma.getStageCanvas();
    const out = document.createElement("canvas");
    out.width = stage.width;
    out.height = stage.height;
    const ctx = out.getContext("2d");
    if (!ctx) throw new Error("Canvas 2D is not available.");
    let drawn = false;
    const compose = () => {
      ctx.fillStyle = this.palette.bg;
      ctx.fillRect(0, 0, out.width, out.height);
      if (this.overlay) ctx.drawImage(this.overlay, 0, 0, out.width, out.height);
      ctx.drawImage(stage, 0, 0, out.width, out.height);
      drawn = true;
    };
    // The WebGL back buffer is only guaranteed valid during the render that produced it.
    sigma.once("afterRender", compose);
    sigma.refresh();
    if (!drawn) compose();
    return out;
  }

  handleKeyDown(event: KeyboardEvent): boolean {
    const action = keyToAction(event.key, { ctrl: event.ctrlKey, meta: event.metaKey, alt: event.altKey });
    if (!action) return false;
    const store = useGraphStore.getState();
    this.userInteracted();
    switch (action.type) {
      case "move": {
        const next = this.pickKeyboardTarget(store.selectedId, action.dx, action.dy);
        if (next === null) return true;
        this.keyboardFocus = next;
        this.ensureVisible(next);
        const a = this.graph.getNodeAttributes(next);
        this.announceFocus(
          `${a.label}, ${a.type}, ${this.graph.degree(next)} connections. Press Enter to select.`,
        );
        this.drawOverlay();
        return true;
      }
      case "activate": {
        const target = this.keyboardFocus ?? store.selectedId;
        if (target && this.graph.hasNode(target)) {
          store.select(target);
          store.requestFocus(target);
          this.keyboardFocus = null;
          this.announceFocus(
            `Selected ${this.graph.getNodeAttribute(target, "label")}. Details panel opened.`,
          );
        }
        return true;
      }
      case "clear":
        this.keyboardFocus = null;
        store.select(null);
        store.setPathHighlight(null);
        this.drawOverlay();
        return true;
      case "zoom":
        this.zoomBy(action.direction);
        return true;
      case "fit":
        this.fit();
        return true;
    }
  }

  /** Any direct manipulation by the user hands the camera back to them. */
  userInteracted(): void {
    const store = useGraphStore.getState();
    if (store.followCamera) store.setFollowCamera(false);
  }

  // ---------------------------------------------------------------------------------------------
  // keyboard navigation
  // ---------------------------------------------------------------------------------------------
  /** Spatial pick among the neighbours of the selection (or the top hubs); falls back to cycling. */
  private pickKeyboardTarget(selectedId: string | null, dx: number, dy: number): string | null {
    const sigma = this.sigma;
    const pool =
      selectedId && this.graph.hasNode(selectedId)
        ? orderedNeighbors(this.graph, selectedId)
        : topNodes(this.graph);
    if (pool.length === 0) return null;
    const originId = this.keyboardFocus ?? selectedId;
    if (!sigma || originId === null || !this.graph.hasNode(originId)) return pool[0] ?? null;
    const screen = (id: string): Point => {
      const a = this.graph.getNodeAttributes(id);
      return sigma.graphToViewport({ x: a.x, y: a.y });
    };
    const candidates = pool.filter((id) => id !== originId).map((id) => ({ id, ...screen(id) }));
    return (
      pickDirectional(screen(originId), candidates, dx, dy) ??
      cycleNeighbor(pool, this.keyboardFocus, dx + dy >= 0 ? 1 : -1)
    );
  }

  /** Pans the camera when the keyboard-focused node is (nearly) off screen. */
  private ensureVisible(id: string): void {
    const sigma = this.sigma;
    if (!sigma) return;
    const a = this.graph.getNodeAttributes(id);
    const dims = sigma.getDimensions();
    if (
      isInsideViewport(
        sigma.graphToViewport({ x: a.x, y: a.y }),
        dims.width,
        dims.height,
        KEYBOARD_PAN_MARGIN_PX,
      )
    )
      return;
    const framed = sigma.graphToFramedGraph({ x: a.x, y: a.y });
    this.moveCamera({ x: framed.x, y: framed.y, ratio: sigma.getCamera().ratio }, 300);
  }

  // ---------------------------------------------------------------------------------------------
  // renderer lifecycle
  // ---------------------------------------------------------------------------------------------
  private bindRenderer(sigma: Sigma<NodeAttrs, EdgeAttrs>, container: HTMLElement): void {
    const store = () => useGraphStore.getState();
    sigma.on("enterNode", ({ node }) => store().hover(node));
    sigma.on("leaveNode", () => store().hover(null));
    // Sigma emits leaveNode and leaveStage when the pointer exits its mouse layer. Clearing here as well keeps
    // the dim state from sticking after fast exits, touch (pointercancel) or focus moving away.
    const clearHover = () => store().hover(null);
    container.addEventListener("pointerleave", clearHover);
    container.addEventListener("pointercancel", clearHover);
    container.addEventListener("blur", clearHover);
    this.teardown.push(() => {
      container.removeEventListener("pointerleave", clearHover);
      container.removeEventListener("pointercancel", clearHover);
      container.removeEventListener("blur", clearHover);
    });
    sigma.on("clickNode", ({ node }) => {
      this.keyboardFocus = null;
      store().select(node);
    });
    sigma.on("clickStage", () => {
      this.keyboardFocus = null;
      store().select(null);
    });
    sigma.on("doubleClickNode", ({ node, preventSigmaDefault }) => {
      preventSigmaDefault();
      store().select(node);
      store().requestFocus(node);
    });
    sigma.on("afterRender", () => {
      this.drawOverlay();
      this.notifyRender();
    });
    sigma.on("resize", () => this.sizeOverlay());
    sigma.getCamera().on("updated", () => this.updateLabelThreshold());

    const interact = () => this.userInteracted();
    container.addEventListener("pointerdown", interact, { capture: true, passive: true });
    container.addEventListener("wheel", interact, { capture: true, passive: true });
    container.addEventListener("touchstart", interact, { capture: true, passive: true });
    this.teardown.push(() => {
      container.removeEventListener("pointerdown", interact, { capture: true });
      container.removeEventListener("wheel", interact, { capture: true });
      container.removeEventListener("touchstart", interact, { capture: true });
    });

    this.resizeObserver = new ResizeObserver(() => {
      sigma.resize();
      this.sizeOverlay();
    });
    this.resizeObserver.observe(container);

    if (typeof matchMedia === "function") {
      const mql = matchMedia("(prefers-reduced-motion: reduce)");
      const onChange = () => {
        this.reducedMotion = mql.matches;
        this.startLayout();
        if (this.graph.order > 0) this.layout?.requestSync(this.graph, () => this.view.pinned);
      };
      mql.addEventListener("change", onChange);
      this.teardown.push(() => mql.removeEventListener("change", onChange));
      this.watchDevicePixelRatio(sigma);
    }
  }

  /** Browser zoom or a move to another monitor changes devicePixelRatio without resizing the container. */
  private watchDevicePixelRatio(sigma: Sigma<NodeAttrs, EdgeAttrs>): void {
    let stop = () => {};
    const arm = () => {
      const query = matchMedia(`(resolution: ${devicePixelRatio}dppx)`);
      const onChange = () => {
        sigma.resize(true);
        this.sizeOverlay();
        arm();
      };
      query.addEventListener("change", onChange, { once: true });
      stop = () => query.removeEventListener("change", onChange);
    };
    arm();
    this.teardown.push(() => stop());
  }

  private detachRenderer(): void {
    this.unsubscribeStore?.();
    this.unsubscribeStore = null;
    for (const fn of this.teardown) fn();
    this.teardown = [];
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.layout?.dispose();
    this.layout = null;
    this.gate?.dispose();
    this.gate = null;
    if (this.rafId !== null) cancelAnimationFrame(this.rafId);
    this.rafId = null;
    for (const t of [this.followTimer, this.statsTimer, this.filterAnnounceTimer])
      if (t !== null) clearTimeout(t);
    this.followTimer = null;
    this.statsTimer = null;
    this.filterAnnounceTimer = null;
    this.refreshQueue.clear();
    this.lastFrame = 0;
    if (this.sigma) {
      try {
        if (this.overlay) this.sigma.killLayer("overlay");
      } catch {
        // layer already gone
      }
      this.sigma.kill();
    }
    this.sigma = null;
    this.overlay = null;
    this.lastState = null;
  }

  private setError(message: string): void {
    this.setStats({ ...this.stats, error: message });
  }

  private startLayout(): void {
    this.layout?.dispose();
    this.layoutUnavailable = typeof Worker === "undefined";
    if (this.layoutUnavailable) {
      this.layout = null;
      return;
    }
    this.layout = new LayoutController({
      createWorker: defaultWorker,
      reducedMotion: this.reducedMotion,
      onPositions: (ids, positions) => {
        this.pendingLayout = { ids, positions };
        this.requestFrame();
      },
      onError: () => {
        this.layoutUnavailable = true;
        this.scheduleStats();
      },
    });
  }

  // ---------------------------------------------------------------------------------------------
  // store -> graph
  // ---------------------------------------------------------------------------------------------
  private onStore(state: GraphStoreState, prev: GraphStoreState | null): void {
    this.lastState = state;
    const id = state.investigation?.id ?? null;
    if (id !== this.loadedId || state.events.length < this.appliedEvents) {
      this.rebuild(state, id);
    } else if (state.events !== this.eventsRef) {
      const fresh = state.events.slice(this.appliedEvents);
      this.appliedEvents = state.events.length;
      this.eventsRef = state.events;
      if (fresh.length > 0) this.consume(fresh, state);
    }

    if (!prev || this.interactionChanged(state, prev)) this.syncView(state, prev);
    if (!prev || state.focusRequest.nonce !== prev.focusRequest.nonce) this.handleFocusRequest(state);
    if (prev && state.fitNonce !== prev.fitNonce) this.fit();
    if (prev && state.followCamera && !prev.followCamera) this.scheduleFollow();
  }

  private interactionChanged(s: GraphStoreState, p: GraphStoreState): boolean {
    return (
      s.hoveredId !== p.hoveredId ||
      s.selectedId !== p.selectedId ||
      s.pathHighlight !== p.pathHighlight ||
      s.pinnedIds !== p.pinnedIds ||
      s.hiddenIds !== p.hiddenIds ||
      s.filters !== p.filters ||
      s.replayCursor !== p.replayCursor
    );
  }

  private rebuild(state: GraphStoreState, id: string | null): void {
    const run = () => {
      this.springs.clear();
      this.fades.clear();
      this.pulses = [];
      this.recent = [];
      this.keyboardFocus = null;
      this.layoutIndex = null;
      this.pendingLayout = null;
      if (id === null) {
        this.graph.clear();
      } else {
        loadSnapshotIntoGraph(
          this.graph,
          Object.values(state.nodes),
          Object.values(state.edges),
          this.palette,
        );
      }
    };
    this.bulk(run); // setGraph() back to the filled graph does the one full re-index
    this.refreshQueue.clear();
    this.loadedId = id;
    this.eventsRef = state.events;
    this.appliedEvents = state.events.length;
    this.hullGroupsKey = "";
    this.hullsDirtyAt = performance.now();
    this.applyVisibilityFrom(state);
    if (this.graph.order > 0) this.layout?.requestSync(this.graph, () => this.view.pinned);
    this.moveCamera(FIT_TARGET, 0);
    this.requestFrame();
    this.scheduleStats();
  }

  /** Runs fn with Sigma pointed at an empty graph so a large mutation costs one re-index, not one per node. */
  private bulk<T>(fn: () => T): T {
    const sigma = this.sigma;
    if (!sigma) return fn();
    sigma.setGraph(createGraph());
    try {
      return fn();
    } finally {
      sigma.setGraph(this.graph);
    }
  }

  private consume(events: readonly InvestigationEvent[], state: GraphStoreState): void {
    const nodeEvents: NodeEvent[] = [];
    const edgeEvents: EdgeEvent[] = [];
    let milestone: string | null = null;
    const snapshotSeq = getSnapshotSeq();
    for (const e of events) {
      if (e.type === "node.added" || e.type === "node.updated") nodeEvents.push(e);
      else if (e.type === "edge.added" || e.type === "edge.updated") edgeEvents.push(e);
      else if (e.seq > snapshotSeq && e.type === "wave.finished") {
        milestone = `Wave ${e.wave} finished. ${e.nodes} nodes and ${e.edges} connections so far.`;
      } else if (e.seq > snapshotSeq && e.type === "investigation.finished") {
        milestone = `Investigation ${e.status}. ${e.nodes} nodes and ${e.edges} connections.`;
      }
    }
    if (milestone !== null) this.announce(milestone);
    if (nodeEvents.length === 0 && edgeEvents.length === 0) return;

    // History replayed after a page load finds every item already present: that costs lookups, not renders.
    let newItems = 0;
    for (const e of nodeEvents) if (!this.graph.hasNode(e.node.id)) newItems += 1;
    for (const e of edgeEvents) if (!this.graph.hasEdge(e.edge.id)) newItems += 1;

    const now = performance.now();
    const apply = () => {
      for (const e of nodeEvents) this.applyNodeEvent(e, state, now);
      for (const e of edgeEvents) this.applyEdgeEvent(e, state, now);
    };
    if (newItems > BULK_NEW_ITEMS) this.bulk(apply);
    else apply();
    if (newItems > 0) {
      this.layout?.requestSync(this.graph, () => this.view.pinned);
      this.hullsDirtyAt = now;
      this.scheduleFollow();
      // A node that arrives next to the hovered one belongs to its neighbourhood: do not leave it dimmed.
      if (this.view.focusNodes && !this.view.focusIsPath) this.syncView(state, state);
    }
    this.requestFrame();
    this.scheduleStats();
  }

  private applyNodeEvent(e: NodeEvent, state: GraphStoreState, now: number): void {
    // The store holds the newest version of each node; a replayed older event must never win over it.
    const n: GraphNode = state.nodes[e.node.id] ?? e.node;
    const g = this.graph;
    const hidden = !isNodeVisible(n, getNodeSeq(n.id), this.view.visibility);
    if (g.hasNode(n.id)) {
      const a = g.getNodeAttributes(n.id);
      if (a.label !== n.label || a.type !== n.type || a.confidence !== n.confidence || a.hidden !== hidden) {
        g.mergeNodeAttributes(n.id, {
          label: n.label,
          type: n.type,
          shape: makeNodeAttrs(n, { x: 0, y: 0 }, this.palette, 0, 1).shape,
          confidence: n.confidence,
          color: this.palette.nodes[n.type],
          hidden,
        });
      }
      return;
    }
    const parentId = e.type === "node.added" ? e.parentId : null;
    const parent = parentId && g.hasNode(parentId) ? g.getNodeAttributes(parentId) : null;
    const seed = parent
      ? jitterAround({ x: parent.tx, y: parent.ty }, n.id)
      : jitterAround({ x: 0, y: 0 }, n.id, 90);
    const animated = this.sigma !== null;
    const spring = animated && !this.reducedMotion && parent !== null && this.springs.size < MAX_SPRINGS;
    const attrs = makeNodeAttrs(n, seed, this.palette, 0, animated ? 0 : 1);
    attrs.hidden = hidden;
    if (spring && parent) {
      attrs.x = parent.x;
      attrs.y = parent.y;
      this.springs.set(n.id, { x: parent.x, y: parent.y, vx: 0, vy: 0 });
      this.pulses.push({ id: n.id, t0: now });
    }
    if (animated)
      this.fades.set(n.id, {
        t0: now,
        duration: this.reducedMotion ? REDUCED_FADE_MS : NODE_FADE_MS,
        edge: false,
      });
    g.addNode(n.id, attrs);
    this.recent.push(n.id);
    if (this.recent.length > 300) this.recent.splice(0, this.recent.length - 300);
  }

  private applyEdgeEvent(e: EdgeEvent, state: GraphStoreState, now: number): void {
    const edge: GraphEdge = state.edges[e.edge.id] ?? e.edge;
    const g = this.graph;
    if (!g.hasNode(edge.source) || !g.hasNode(edge.target)) return;
    const sourceHidden = g.getNodeAttribute(edge.source, "hidden");
    const targetHidden = g.getNodeAttribute(edge.target, "hidden");
    const hidden = !isEdgeVisible(getEdgeSeq(edge.id), !sourceHidden, !targetHidden, this.view.visibility);
    if (g.hasEdge(edge.id)) {
      const a = g.getEdgeAttributes(edge.id);
      if (a.confidence !== edge.confidence || a.hidden !== hidden)
        g.mergeEdgeAttributes(edge.id, { confidence: edge.confidence, hidden });
      return;
    }
    const animated = this.sigma !== null;
    const attrs = makeEdgeAttrs(edge, this.palette, animated ? 0 : 1);
    attrs.hidden = hidden;
    if (animated) {
      this.fades.set(edge.id, {
        t0: now + (this.reducedMotion ? 0 : EDGE_FADE_DELAY_MS),
        duration: this.reducedMotion ? REDUCED_FADE_MS : EDGE_FADE_MS,
        edge: true,
      });
    }
    g.addEdgeWithKey(edge.id, edge.source, edge.target, attrs);
    for (const id of [edge.source, edge.target]) g.setNodeAttribute(id, "size", nodeSize(g.degree(id)));
  }

  // ---------------------------------------------------------------------------------------------
  // view state (hover, selection, filters, replay, pins)
  // ---------------------------------------------------------------------------------------------
  private syncView(state: GraphStoreState, prev: GraphStoreState | null): void {
    const pinned = new Set(state.pinnedIds);
    const hiddenIds = new Set(state.hiddenIds);
    const g = this.graph;

    let focusNodes: Set<string> | null = null;
    let focusIsPath = false;
    const pathEdges = new Set<string>();
    if (state.hoveredId && g.hasNode(state.hoveredId)) {
      focusNodes = new Set([state.hoveredId]);
      g.forEachNeighbor(state.hoveredId, (n) => focusNodes?.add(n));
    } else if (state.pathHighlight && state.pathHighlight.length > 0) {
      focusNodes = new Set(state.pathHighlight);
      focusIsPath = true;
      for (let i = 0; i + 1 < state.pathHighlight.length; i++) {
        const a = state.pathHighlight[i] as string;
        const b = state.pathHighlight[i + 1] as string;
        if (g.hasNode(a) && g.hasNode(b)) {
          for (const edge of g.edges(a, b)) pathEdges.add(edge);
          for (const edge of g.edges(b, a)) pathEdges.add(edge);
        }
      }
    }

    const next: ViewState = {
      hovered: state.hoveredId,
      selected: state.selectedId,
      pinned,
      focusNodes,
      focusIsPath,
      pathEdges,
      visibility: { filters: state.filters, hiddenIds, replayCursor: state.replayCursor },
    };
    // Only the items whose reducer output changes are refreshed, and without re-indexing (see sigmaGate).
    this.refreshQueue.add(planViewRefresh(this.view, next, g));
    this.view = next;

    if (
      !prev ||
      state.filters !== prev.filters ||
      state.hiddenIds !== prev.hiddenIds ||
      state.replayCursor !== prev.replayCursor
    ) {
      this.visibilityDirty = true; // applied once per frame, so scrubbing the timeline is coalesced
      this.hullsDirtyAt = performance.now();
    }
    if (prev && state.filters !== prev.filters) this.scheduleFilterAnnouncement();
    if (prev && state.pinnedIds !== prev.pinnedIds && g.order > 0)
      this.layout?.requestSync(g, () => this.view.pinned);
    this.requestFrame();
    this.scheduleStats();
  }

  /**
   * Recomputes which nodes/edges are hidden and writes only the differences into the graph, so a replay
   * scrub or filter tweak touches the delta instead of every item.
   */
  private applyVisibilityFrom(state: GraphStoreState): void {
    const v: VisibilityInputs = {
      filters: state.filters,
      hiddenIds: new Set(state.hiddenIds),
      replayCursor: state.replayCursor,
    };
    this.view = { ...this.view, visibility: v };
    if (this.graph.order === 0) return;
    const { hiddenNodes, hiddenEdges } = computeVisibility(
      state.nodes,
      state.edges,
      getNodeSeq,
      getEdgeSeq,
      v,
    );

    const nodeChanges: string[] = [];
    this.graph.forEachNode((id, a) => {
      if (a.hidden !== hiddenNodes.has(id)) nodeChanges.push(id);
    });
    const edgeChanges: string[] = [];
    this.graph.forEachEdge((id, a) => {
      if (a.hidden !== hiddenEdges.has(id)) edgeChanges.push(id);
    });

    if (nodeChanges.length > BULK_ATTRIBUTE_CHANGES) {
      this.graph.updateEachNodeAttributes(
        (id, a) => {
          a.hidden = hiddenNodes.has(id);
          return a;
        },
        { attributes: ["hidden"] },
      );
    } else {
      for (const id of nodeChanges) this.graph.setNodeAttribute(id, "hidden", hiddenNodes.has(id));
    }
    if (edgeChanges.length > BULK_ATTRIBUTE_CHANGES) {
      this.graph.updateEachEdgeAttributes(
        (id, a) => {
          a.hidden = hiddenEdges.has(id);
          return a;
        },
        { attributes: ["hidden"] },
      );
    } else {
      for (const id of edgeChanges) this.graph.setEdgeAttribute(id, "hidden", hiddenEdges.has(id));
    }
  }

  private handleFocusRequest(state: GraphStoreState): void {
    const id = state.focusRequest.id;
    const sigma = this.sigma;
    if (!id || !sigma || !this.graph.hasNode(id)) return;
    const display = sigma.getNodeDisplayData(id);
    if (!display) return;
    const ratio = Math.min(sigma.getCamera().ratio, 0.3);
    this.moveCamera({ x: display.x, y: display.y, ratio }, 600);
  }

  // ---------------------------------------------------------------------------------------------
  // reducers
  // ---------------------------------------------------------------------------------------------
  private reduceNode(key: string, data: NodeDisplayData, attrs: NodeAttrs): Partial<NodeDisplayData> {
    if (attrs.hidden) return { visibility: "hidden" };
    const v = this.view;
    const p = this.palette;
    let opacity = attrs.fade;
    let size = attrs.size * (0.45 + 0.55 * attrs.fade);
    let labelVisibility: NodeDisplayData["labelVisibility"] = "auto";
    let labelColor = p.fgMuted;
    let zIndex = 0;
    const dimmed = v.focusNodes !== null && !v.focusNodes.has(key);
    if (dimmed) {
      opacity *= 0.1;
      labelVisibility = "hidden";
    } else if (v.focusNodes) {
      labelVisibility = "visible";
      labelColor = p.fg;
      zIndex = 2;
    }
    // @fix U-2 | author: fixer-01 Certificate labels only appear for the selected, focused (hovered neighbourhood) or pinned node.
    if (labelHiddenByDefault(attrs.type) && labelVisibility === "auto") labelVisibility = "hidden";
    if (key === v.selected) {
      labelVisibility = "visible";
      labelColor = p.fg;
      size *= 1.35;
      zIndex = 4;
    } else if (v.pinned.has(key) && !dimmed) {
      labelVisibility = "visible";
      zIndex = Math.max(zIndex, 1);
    }
    return {
      visibility: "visible",
      opacity: Math.min(1, opacity * (data.opacity ?? 1)),
      size: clampNodeSize(size), // @fix U-2 | author: fixer-01
      color: attrs.color,
      shape: attrs.shape,
      labelVisibility,
      labelColor,
      zIndex,
      backdropVisibility: "hidden",
    };
  }

  private reduceEdge(
    key: string,
    _data: EdgeDisplayData,
    attrs: EdgeAttrs,
    graph: AppGraph,
  ): Partial<EdgeDisplayData> {
    if (attrs.hidden) return { visibility: "hidden" };
    const v = this.view;
    const p = this.palette;
    let opacity = EDGE_BASE_OPACITY * attrs.fade;
    let color = attrs.color;
    let size = attrs.size * (0.4 + 0.6 * attrs.fade);
    let zIndex = 0;
    if (v.pathEdges.has(key)) {
      opacity = attrs.fade;
      color = p.primaryHover;
      size = 2.8;
      zIndex = 3;
    } else if (v.focusNodes) {
      const [s, t] = graph.extremities(key);
      const incident = !v.focusIsPath && (s === v.hovered || t === v.hovered);
      if (incident) {
        opacity = 0.9 * attrs.fade;
        color = p.primary;
        size = Math.max(size, 1.6);
        zIndex = 2;
      } else if (v.focusNodes.has(s) && v.focusNodes.has(t)) {
        opacity = 0.45 * attrs.fade;
      } else {
        opacity = 0.025;
      }
    }
    return { visibility: "visible", opacity, color, size, zIndex };
  }

  // ---------------------------------------------------------------------------------------------
  // frame loop
  // ---------------------------------------------------------------------------------------------
  private requestFrame(): void {
    if (this.rafId !== null || !this.sigma) return;
    this.rafId = requestAnimationFrame((t) => this.frame(t));
  }

  private frame(now: number): void {
    this.rafId = null;
    const sigma = this.sigma;
    if (!sigma) return;
    const dt = this.lastFrame > 0 ? (now - this.lastFrame) / 1000 : 1 / 60;
    this.lastFrame = now;
    let active = false;
    const t = performance.now();

    if (this.visibilityDirty) {
      this.visibilityDirty = false;
      this.applyVisibilityFrom(this.lastState ?? useGraphStore.getState());
      this.scheduleStats();
    }
    if (this.pendingLayout) this.applyLayout(this.pendingLayout);
    if (this.stepSprings(dt)) active = true;
    if (this.stepFades(t)) active = true;

    const plan = this.refreshQueue.take(); // hover/selection bursts collapse into one reducer pass per frame
    if (plan) applyRefreshPlan(sigma, this.graph, plan);
    if (this.pulses.length > 0) {
      this.pulses = this.pulses.filter((p) => t - p.t0 < PULSE_MS);
      if (this.pulses.length > 0) active = true;
      this.drawOverlay();
    }
    this.maybeRecomputeHulls(t);

    if (active || (this.hullsEnabled && this.hullsDirtyAt !== 0)) this.requestFrame();
    else this.lastFrame = 0;
  }

  private applyLayout(result: { ids: readonly string[]; positions: Float32Array }): void {
    this.pendingLayout = null;
    if (!this.layoutIndex || this.layoutIndex.ids !== result.ids) {
      const map = new Map<string, number>();
      result.ids.forEach((id, i) => map.set(id, i));
      this.layoutIndex = { ids: result.ids, map };
    }
    const index = this.layoutIndex.map;
    const pinned = this.view.pinned;
    const springs = this.springs;
    const pos = result.positions;
    this.graph.updateEachNodeAttributes(
      (id, a) => {
        const i = index.get(id);
        if (i === undefined || pinned.has(id)) return a;
        const x = pos[i * 2] as number;
        const y = pos[i * 2 + 1] as number;
        if (!Number.isFinite(x) || !Number.isFinite(y)) return a;
        a.tx = x;
        a.ty = y;
        if (!springs.has(id)) {
          a.x = x;
          a.y = y;
        }
        return a;
      },
      { attributes: ["x", "y", "tx", "ty"] },
    );
    this.hullsDirtyAt = performance.now();
    this.scheduleStats();
  }

  private stepSprings(dt: number): boolean {
    if (this.springs.size === 0) return false;
    for (const [id, s] of this.springs) {
      if (!this.graph.hasNode(id)) {
        this.springs.delete(id);
        continue;
      }
      const a = this.graph.getNodeAttributes(id);
      const moving = stepSpring(s, a.tx, a.ty, dt);
      this.graph.mergeNodeAttributes(id, { x: s.x, y: s.y });
      if (!moving) this.springs.delete(id);
    }
    this.hullsDirtyAt = performance.now();
    return this.springs.size > 0;
  }

  private stepFades(now: number): boolean {
    if (this.fades.size === 0) return false;
    for (const [id, f] of this.fades) {
      const value = easeOutCubic(now - f.t0, f.duration);
      if (f.edge) {
        if (!this.graph.hasEdge(id)) {
          this.fades.delete(id);
          continue;
        }
        this.graph.setEdgeAttribute(id, "fade", value);
      } else {
        if (!this.graph.hasNode(id)) {
          this.fades.delete(id);
          continue;
        }
        this.graph.setNodeAttribute(id, "fade", value);
      }
      if (value >= 1) this.fades.delete(id);
    }
    return this.fades.size > 0;
  }

  // ---------------------------------------------------------------------------------------------
  // camera
  // ---------------------------------------------------------------------------------------------
  private moveCamera(target: { x: number; y: number; ratio: number }, duration: number): void {
    const camera = this.sigma?.getCamera();
    if (!camera) return;
    if (this.reducedMotion || duration === 0) {
      camera.setState(target);
      return;
    }
    void camera.animate(target, { duration });
  }

  private scheduleFollow(): void {
    if (this.followTimer !== null || !this.sigma) return;
    this.followTimer = setTimeout(() => {
      this.followTimer = null;
      this.followNow();
    }, FOLLOW_DELAY_MS);
  }

  private followNow(): void {
    const sigma = this.sigma;
    if (!sigma || !useGraphStore.getState().followCamera) {
      this.recent = [];
      return;
    }
    const framed: Point[] = [];
    for (const id of this.recent) {
      if (!this.graph.hasNode(id)) continue;
      const a = this.graph.getNodeAttributes(id);
      framed.push(sigma.graphToFramedGraph({ x: a.tx, y: a.ty }));
    }
    this.recent = [];
    this.moveCamera(computeFollowTarget(framed, this.graph.order), 900);
  }

  /** Setting the label threshold is a full Sigma refresh: apply it only once the zoom has settled. */
  private updateLabelThreshold(): void {
    const sigma = this.sigma;
    if (!sigma || !this.gate) return;
    this.gate.setDebounced(
      "labelRenderedSizeThreshold",
      labelThresholdForRatio(sigma.getCamera().ratio),
      LABEL_THRESHOLD_DEBOUNCE_MS,
    );
  }

  // ---------------------------------------------------------------------------------------------
  // overlay (hulls, pulse rings, selection / keyboard focus rings)
  // ---------------------------------------------------------------------------------------------
  private sizeOverlay(): void {
    const canvas = this.overlay;
    const container = this.container;
    if (!canvas || !container) return;
    const dpr = typeof devicePixelRatio === "number" ? devicePixelRatio : 1;
    const w = Math.max(1, Math.round(container.clientWidth * dpr));
    const h = Math.max(1, Math.round(container.clientHeight * dpr));
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
    this.drawOverlay();
  }

  private maybeRecomputeHulls(now: number): void {
    if (!this.hullsEnabled || this.hullsDirtyAt === 0 || now - this.lastHullAt < HULL_INTERVAL_MS) return;
    this.lastHullAt = now;
    this.hullsDirtyAt = 0;
    const state = this.lastState ?? useGraphStore.getState();
    const key = `${this.graph.order}:${this.graph.size}`;
    if (key !== this.hullGroupsKey) {
      this.hullGroupsKey = key;
      this.hullGroups = groupByAsn({ nodes: Object.values(state.nodes), edges: Object.values(state.edges) });
      this.hullByNode = new Map();
      for (const [asn, members] of Object.entries(this.hullGroups)) {
        this.hullByNode.set(asn, asn);
        for (const m of members) this.hullByNode.set(m, asn);
      }
    }
    const bounds = this.getBounds();
    const pad = bounds ? Math.max(6, 0.03 * Math.hypot(bounds.width, bounds.height)) : 10;
    this.hulls = computeHullGroups(
      this.hullGroups,
      (id) => {
        if (!this.graph.hasNode(id)) return undefined;
        const a = this.graph.getNodeAttributes(id);
        return a.hidden ? undefined : { x: a.x, y: a.y };
      },
      pad,
    );
    this.drawOverlay();
  }

  private drawOverlay(): void {
    const canvas = this.overlay;
    const sigma = this.sigma;
    if (!canvas || !sigma) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const dpr = typeof devicePixelRatio === "number" ? devicePixelRatio : 1;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.scale(dpr, dpr);
    const p = this.palette;
    const project = (pt: Point): Point => sigma.graphToViewport(pt);

    if (this.hullsEnabled && this.hulls.length > 0) {
      const anchor = this.view.selected ?? this.view.hovered;
      const highlight = anchor ? (this.hullByNode.get(anchor) ?? null) : null;
      drawHulls(ctx, this.hulls, project, p.primary, p.primaryHover, highlight);
    }

    const now = performance.now();
    for (const pulse of this.pulses) {
      if (!this.graph.hasNode(pulse.id)) continue;
      const a = this.graph.getNodeAttributes(pulse.id);
      const t = Math.min(1, (now - pulse.t0) / PULSE_MS);
      const c = project({ x: a.x, y: a.y });
      ctx.beginPath();
      ctx.arc(c.x, c.y, sigma.scaleSize(a.size) * (1.2 + 3.2 * t), 0, Math.PI * 2);
      ctx.strokeStyle = withAlpha(p.primaryHover, 0.7 * (1 - t));
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    const ring = (id: string | null, color: string, dash: number[], extra: number) => {
      if (!id || !this.graph.hasNode(id)) return;
      const a = this.graph.getNodeAttributes(id);
      if (a.hidden) return;
      const c = project({ x: a.x, y: a.y });
      ctx.beginPath();
      ctx.setLineDash(dash);
      ctx.arc(c.x, c.y, sigma.scaleSize(a.size) * 1.35 + extra, 0, Math.PI * 2);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.setLineDash([]);
    };
    for (const id of this.view.pinned) ring(id, withAlpha(p.fgMuted, 0.8), [2, 3], 3);
    ring(this.view.selected, p.fg, [], 4);
    ring(this.keyboardFocus, p.primaryHover, [5, 4], 8);
  }

  private notifyRender(): void {
    if (this.renderQueued || this.renderListeners.size === 0) return;
    this.renderQueued = true;
    requestAnimationFrame(() => {
      this.renderQueued = false;
      for (const fn of this.renderListeners) fn();
    });
  }

  // ---------------------------------------------------------------------------------------------
  // stats / announcements
  // ---------------------------------------------------------------------------------------------
  private scheduleStats(): void {
    if (this.statsTimer !== null) return;
    this.statsTimer = setTimeout(() => {
      this.statsTimer = null;
      this.computeStats();
    }, STATS_INTERVAL_MS);
  }

  private computeStats(): void {
    const typeCounts = emptyTypeCounts();
    let hiddenNodes = 0;
    this.graph.forEachNode((_id, a) => {
      typeCounts[a.type] += 1;
      if (a.hidden) hiddenNodes += 1;
    });
    let hiddenEdges = 0;
    this.graph.forEachEdge((_id, a) => {
      if (a.hidden) hiddenEdges += 1;
    });
    const layout: GraphStats["layout"] = this.layoutUnavailable
      ? "unavailable"
      : this.layout && !this.layout.settled
        ? "running"
        : "settled";
    this.setStats({
      ...this.stats,
      nodes: this.graph.order - hiddenNodes,
      edges: this.graph.size - hiddenEdges,
      hiddenNodes,
      typeCounts,
      layout,
    });
    // Sigma settings writes are full refreshes: the gate only forwards a real change (it flips once).
    this.gate?.set("hideEdgesOnMove", this.graph.order > HIDE_EDGES_ON_MOVE_NODES);
  }

  /** After the user stops changing filters, say once how many nodes match. */
  private scheduleFilterAnnouncement(): void {
    if (this.filterAnnounceTimer !== null) clearTimeout(this.filterAnnounceTimer);
    this.filterAnnounceTimer = setTimeout(() => {
      this.filterAnnounceTimer = null;
      this.computeStats();
      const { nodes } = this.stats;
      this.announce(
        nodes === 0 ? "No nodes match the current filters." : `${nodes} of ${this.graph.order} nodes shown.`,
      );
    }, FILTER_ANNOUNCE_MS);
  }

  private announce(message: string): void {
    this.setStats({ ...this.stats, announcement: message });
  }

  private announceFocus(message: string): void {
    this.setStats({ ...this.stats, focusAnnouncement: message });
  }

  /** Publishes new stats only when something changed, so subscribers do not re-render every tick. */
  private setStats(next: GraphStats): void {
    if (sameStats(this.stats, next)) return;
    this.stats = next;
    for (const fn of this.statsListeners) fn();
  }
}

export const graphController = new GraphController();
