// @part W08 Graph view | author: writer-08 | integrated: I2
import { create } from "zustand";
import {
  type EvidenceRecord,
  type GraphEdge,
  type GraphNode,
  type GraphSnapshot,
  type InvestigationEvent,
} from "@/server/core/types";
import {
  expandNode as apiExpandNode,
  getInvestigation,
  getNodeEvidence,
  retryProvider as apiRetryProvider,
  type InvestigationDetail,
} from "@/lib/api-client";
import { createSseClient, type SseClient, type SseClientOptions } from "@/lib/sse/client";
import type { ExpansionState, GraphFilters, GraphStoreState, ProviderUiState } from "./graph-store.types";

export const DEFAULT_FILTERS: GraphFilters = {
  types: null,
  sources: null,
  minConfidence: 0,
  hideShared: false,
};

// ---------------------------------------------------------------------------------------------
// Module-level session state (not part of the zustand state: it must not trigger renders).
// ---------------------------------------------------------------------------------------------
const nodeSeq = new Map<string, number>();
const edgeSeq = new Map<string, number>();
let pending: InvestigationEvent[] = [];
let flushHandle: { cancel: () => void } | null = null;
/** nodeId -> evidenceCount the node had when its evidence was last fetched (lazy per-node evidence, see ensureNodeEvidence). */
const evidenceFetched = new Map<string, number>();
const evidenceInflight = new Map<string, Promise<boolean>>();
let sse: SseClient | null = null;
let generation = 0;
let activeId: string | null = null;
let lastEventSeq = -1;
/** `lastSeq` of the snapshot that seeded the session: events at or below it are already reflected in it. */
let snapshotSeq = -1;
let lastFlushAt = 0;
let retireStream: (() => void) | null = null;
let derivedHandle: { cancel: () => void } | null = null;
/** Cached record sizes, so a flush does not walk 5k+ keys just to count them. */
const sizes = { nodesRef: null as object | null, nodes: 0, edgesRef: null as object | null, edges: 0 };

const FLUSH_INTERVAL_LARGE_MS = 100;
const LARGE_GRAPH_NODES = 1500;

const nowMs = (): number => (typeof performance !== "undefined" ? performance.now() : Date.now());

/** Seq of the event that created the node (0 for nodes known only from the snapshot). */
export const getNodeSeq = (id: string): number => nodeSeq.get(id) ?? 0;
/** Seq of the event that created the edge (0 for edges known only from the snapshot). */
export const getEdgeSeq = (id: string): number => edgeSeq.get(id) ?? 0;
/** `lastSeq` of the loaded snapshot; events above it are new activity. -1 when no snapshot was loaded. */
export const getSnapshotSeq = (): number => snapshotSeq;

/** Number of nodes in the record. O(1) for records the store itself produced (their size is cached), so it is a safe selector. */
export function nodeCountOf(nodes: object): number {
  return sizeOf(nodes, "nodes");
}

function sizeOf(record: object, kind: "nodes" | "edges"): number {
  if (kind === "nodes") {
    if (sizes.nodesRef !== record) {
      sizes.nodes = Object.keys(record).length;
      sizes.nodesRef = record;
    }
    return sizes.nodes;
  }
  if (sizes.edgesRef !== record) {
    sizes.edges = Object.keys(record).length;
    sizes.edgesRef = record;
  }
  return sizes.edges;
}

// ---------------------------------------------------------------------------------------------
// Pure helpers (exported for tests and for the graph controller)
// ---------------------------------------------------------------------------------------------
export function emptyProvider(id: string): ProviderUiState {
  return { id, status: "queued", done: 0, total: 0, found: 0 };
}

/** Folds one event into the provider table. Returns the same object when the event is irrelevant. */
export function reduceProviders(
  providers: Record<string, ProviderUiState>,
  e: InvestigationEvent,
): Record<string, ProviderUiState> {
  switch (e.type) {
    case "provider.started": {
      const prev = providers[e.provider] ?? emptyProvider(e.provider);
      return {
        ...providers,
        [e.provider]: { ...prev, status: "running", lastError: undefined, retryable: undefined },
      };
    }
    case "provider.progress": {
      const prev = providers[e.provider] ?? emptyProvider(e.provider);
      // The engine emits started -> finished -> progress, so the final "all lookups done" count arrives AFTER the last
      // provider.finished (which still sees done < total and keeps "running"). Settling here is what flips the card to Done.
      const complete = e.total > 0 && e.done >= e.total;
      const status =
        prev.status === "queued" || (prev.status === "done" && !complete)
          ? "running"
          : prev.status === "running" && complete
            ? "done"
            : prev.status;
      return {
        ...providers,
        [e.provider]: {
          ...prev,
          status,
          done: e.done,
          total: e.total,
          found: Math.max(prev.found, e.found),
          ...(e.tools ? { tools: e.tools } : {}), // @fix U-11 | author: fixer-01
        },
      };
    }
    case "provider.finished": {
      const prev = providers[e.provider] ?? emptyProvider(e.provider);
      const hasProgress = prev.total > 0;
      const stillWorking = hasProgress && prev.done < prev.total;
      return {
        ...providers,
        [e.provider]: {
          ...prev,
          status: stillWorking ? "running" : "done",
          found: hasProgress ? prev.found : prev.found + e.found,
        },
      };
    }
    case "provider.failed": {
      const prev = providers[e.provider] ?? emptyProvider(e.provider);
      return {
        ...providers,
        [e.provider]: { ...prev, status: e.status, lastError: e.error, retryable: e.retryable },
      };
    }
    default:
      return providers;
  }
}

/** Provider table and wave as they were at `cursor` (or at the end of the log when null). */
export function rebuildProviders(
  events: readonly InvestigationEvent[],
  cursor: number | null,
): { providers: Record<string, ProviderUiState>; wave: number } {
  let providers: Record<string, ProviderUiState> = {};
  let wave = 0;
  for (const e of events) {
    if (cursor !== null && e.seq > cursor) break;
    providers = reduceProviders(providers, e);
    if (e.type === "wave.started") wave = e.wave;
  }
  return { providers, wave };
}

/** Groups snapshot evidence by node id and edge id (evidence `about` holds node/edge keys). */
export function indexEvidence(snapshot: GraphSnapshot): Record<string, EvidenceRecord[]> {
  const idByKey = new Map<string, string>();
  for (const n of snapshot.nodes) idByKey.set(n.key, n.id);
  for (const e of snapshot.edges) idByKey.set(e.key, e.id);
  const out: Record<string, EvidenceRecord[]> = {};
  for (const ev of snapshot.evidence) {
    for (const key of ev.about) {
      const id = idByKey.get(key);
      if (id === undefined) continue;
      (out[id] ??= []).push(ev);
    }
  }
  return out;
}

function toggle(list: readonly string[], id: string): string[] {
  return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
}

// ---------------------------------------------------------------------------------------------
// Event application
// ---------------------------------------------------------------------------------------------
type DataSlice = Pick<
  GraphStoreState,
  "investigation" | "nodes" | "edges" | "providers" | "events" | "wave" | "replayCursor" | "expansion"
>;

/**
 * Applies a batch of (already validated, ordered) events. Copies each record at most once per batch.
 * Events at or below the snapshot lastSeq are history: they are logged (and indexed for replay) but
 * never overwrite the newer node/edge data of the snapshot; they only fill in items it lacks.
 */
export function reduceBatch(s: DataSlice, batch: readonly InvestigationEvent[]): Partial<DataSlice> | null {
  const fresh: InvestigationEvent[] = [];
  for (const e of batch) {
    if (e.seq <= lastEventSeq) continue; // duplicate or out-of-order frame
    lastEventSeq = e.seq;
    fresh.push(e);
  }
  if (fresh.length === 0) return null;

  let nodes = s.nodes;
  let edges = s.edges;
  let nodeCount = sizeOf(nodes, "nodes");
  let edgeCount = sizeOf(edges, "edges");
  let providers = s.providers;
  let wave = s.wave;
  let investigation = s.investigation;
  let expansion = s.expansion;
  let nodesCopied = false;
  let edgesCopied = false;
  const live = s.replayCursor === null;

  for (const e of fresh) {
    const history = e.seq <= snapshotSeq;
    switch (e.type) {
      case "node.added":
      case "node.updated": {
        const known = nodes[e.node.id] !== undefined;
        if (e.type === "node.added" && !nodeSeq.has(e.node.id)) nodeSeq.set(e.node.id, e.seq);
        if (history && known) break;
        if (!nodesCopied) {
          nodes = { ...nodes };
          nodesCopied = true;
        }
        if (!known) nodeCount += 1;
        nodes[e.node.id] = e.node;
        break;
      }
      case "edge.added":
      case "edge.updated": {
        const known = edges[e.edge.id] !== undefined;
        if (e.type === "edge.added" && !edgeSeq.has(e.edge.id)) edgeSeq.set(e.edge.id, e.seq);
        if (history && known) break;
        if (!edgesCopied) {
          edges = { ...edges };
          edgesCopied = true;
        }
        if (!known) edgeCount += 1;
        edges[e.edge.id] = e.edge;
        break;
      }
      case "wave.started":
        if (live) wave = e.wave;
        break;
      case "investigation.started":
        if (investigation && !history) investigation = { ...investigation, status: "running" };
        break;
      case "investigation.finished":
        if (expansion && expansion.status === "running" && e.seq > expansion.startSeq && live) {
          expansion = settleExpansion(expansion, e.status, nodeCount, edgeCount);
        }
        if (investigation && !history) {
          investigation = {
            ...investigation,
            status: e.status,
            finishedAt: e.ts,
            nodeCount: e.nodes,
            edgeCount: e.edges,
          };
        }
        break;
      default:
        if (live) providers = reduceProviders(providers, e);
        if (live && expansion && expansion.status === "running" && e.type === "provider.failed" && e.status === "failed" && e.seq > expansion.startSeq) {
          expansion = { ...expansion, failures: [...expansion.failures, `${e.provider}: ${e.error}`].slice(0, 5) };
        }
    }
  }

  if (nodesCopied) {
    sizes.nodesRef = nodes;
    sizes.nodes = nodeCount;
  }
  if (edgesCopied) {
    sizes.edgesRef = edges;
    sizes.edges = edgeCount;
  }
  const newest = fresh[fresh.length - 1];
  if (investigation && newest && newest.seq > snapshotSeq) {
    investigation = {
      ...investigation,
      lastSeq: Math.max(investigation.lastSeq, newest.seq),
      ...(nodesCopied ? { nodeCount } : {}),
      ...(edgesCopied ? { edgeCount } : {}),
    };
  }

  return { nodes, edges, providers, wave, investigation, expansion, events: s.events.concat(fresh) };
}

/**
 * @fix U-12 | author: fixer-01
 * Turns the end of an expand run into the sentence the drawer shows: what was added and from which providers, or an
 * explicit reason when nothing was.
 */
export function settleExpansion(x: ExpansionState, runStatus: string, nodeCount: number, edgeCount: number): ExpansionState {
  const addedNodes = Math.max(0, nodeCount - x.baseNodes);
  const addedEdges = Math.max(0, edgeCount - x.baseEdges);
  const via = x.providers.length > 0 ? ` from ${x.providers.join(", ")}` : "";
  if (runStatus === "cancelled") return { ...x, status: "nothing", addedNodes, addedEdges, message: `Expansion of ${x.label} was cancelled.` };
  if (addedNodes > 0 || addedEdges > 0) {
    const failed = x.failures.length > 0 ? ` (some providers failed: ${x.failures.join("; ")})` : "";
    return {
      ...x,
      status: "done",
      addedNodes,
      addedEdges,
      message: `Expanded ${x.label}: +${addedNodes} node${addedNodes === 1 ? "" : "s"}, +${addedEdges} link${addedEdges === 1 ? "" : "s"}${via}${failed}.`,
    };
  }
  if (x.failures.length > 0) {
    return { ...x, status: "failed", addedNodes, addedEdges, message: `Nothing was added to ${x.label}. Provider failed: ${x.failures.join("; ")}.` };
  }
  return { ...x, status: "nothing", addedNodes, addedEdges, message: `Expanded ${x.label}: no new nodes or links. The data sources${via} had nothing more to report.` };
}

// ---------------------------------------------------------------------------------------------
// rAF coalescing of live events
// ---------------------------------------------------------------------------------------------
/** Runs fn on the next animation frame, or after delayMs when throttled (timers in non-DOM runtimes). */
function afterFrame(fn: () => void, delayMs = 0): { cancel: () => void } {
  if (delayMs <= 0 && typeof requestAnimationFrame === "function") {
    const h = requestAnimationFrame(fn);
    return { cancel: () => cancelAnimationFrame(h) };
  }
  const h = setTimeout(fn, Math.max(delayMs, 16));
  return { cancel: () => clearTimeout(h) };
}

function scheduleFlush(): void {
  if (flushHandle) return;
  // Large graphs: copying the node/edge records on every frame costs more than it buys, so flush at 10 Hz.
  const interval = sizes.nodes > LARGE_GRAPH_NODES ? FLUSH_INTERVAL_LARGE_MS : 0;
  const delay = Math.max(0, lastFlushAt + interval - nowMs());
  flushHandle = afterFrame(() => {
    flushHandle = null;
    flushPendingEvents();
  }, delay);
}

/** Applies every queued live event in one store update. Safe to call at any time. */
export function flushPendingEvents(): void {
  if (flushHandle) {
    flushHandle.cancel();
    flushHandle = null;
  }
  if (pending.length === 0) return;
  const batch = pending;
  pending = [];
  lastFlushAt = nowMs();
  applyEventBatch(batch);
}

/** Provider table and wave for the replay cursor are derived from the whole log: recompute once per frame. */
function scheduleDerived(): void {
  if (derivedHandle) return;
  derivedHandle = afterFrame(() => {
    derivedHandle = null;
    flushReplayDerived();
  });
}

/** Recomputes providers and wave for the current replay cursor now (normally done once per frame). */
export function flushReplayDerived(): void {
  if (derivedHandle) {
    derivedHandle.cancel();
    derivedHandle = null;
  }
  const s = useGraphStore.getState();
  const { providers, wave } = rebuildProviders(s.events, s.replayCursor);
  useGraphStore.setState({ providers, wave });
}

/** True when the store holds fewer evidence records for the node than it reports and none were fetched for that count yet. */
export function needsNodeEvidence(nodeId: string): boolean {
  const state = useGraphStore.getState();
  const node = state.nodes[nodeId];
  if (activeId === null || !node || node.evidenceCount === 0) return false;
  return (state.evidence[nodeId]?.length ?? 0) < node.evidenceCount && evidenceFetched.get(nodeId) !== node.evidenceCount;
}

/**
 * Makes sure the evidence of one node is in `evidence`. Waves add evidence to nodes the store already holds,
 * but the event stream carries only the nodes, so the drawer asks for the evidence of the node it shows
 * (a few KB) instead of the store re-downloading the whole snapshot (several MB at 5k nodes) after every wave.
 * A node is fetched again only when its `evidenceCount` has grown since the last fetch. Resolves to true when
 * the evidence is up to date and false when the request failed (the caller may offer a retry).
 */
export function ensureNodeEvidence(nodeId: string): Promise<boolean> {
  const id = activeId;
  if (id === null || !needsNodeEvidence(nodeId)) return Promise.resolve(true);
  const want = useGraphStore.getState().nodes[nodeId]?.evidenceCount ?? 0;

  const key = `${nodeId}:${want}`;
  const running = evidenceInflight.get(key);
  if (running) return running;

  const gen = generation;
  const request = getNodeEvidence(id, nodeId)
    .then((items) => {
      if (gen !== generation) return true; // another investigation was loaded meanwhile
      evidenceFetched.set(nodeId, want);
      useGraphStore.setState((s) => ({ evidence: { ...s.evidence, [nodeId]: items } }));
      return true;
    })
    .catch(() => false)
    .finally(() => {
      evidenceInflight.delete(key);
    });
  evidenceInflight.set(key, request);
  return request;
}

function stopSession(): void {
  generation += 1;
  retireStream?.();
  retireStream = null;
  sse?.close();
  sse = null;
  if (derivedHandle) derivedHandle.cancel();
  derivedHandle = null;
  if (flushHandle) flushHandle.cancel();
  flushHandle = null;
  pending = [];
  evidenceFetched.clear();
  evidenceInflight.clear();
}

// ---------------------------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------------------------
type DataState = Omit<
  GraphStoreState,
  | "load"
  | "disconnect"
  | "applyEvent"
  | "select"
  | "hover"
  | "togglePin"
  | "toggleHide"
  | "setFilters"
  | "setPathHighlight"
  | "setReplayCursor"
  | "setFollowCamera"
  | "setPaletteOpen"
  | "expandNode"
  | "retryProvider"
  | "requestFocus"
  | "requestFit"
>;

const initialData = (): DataState => ({
  investigation: null,
  nodes: {},
  edges: {},
  evidence: {},
  providers: {},
  events: [],
  connection: "idle",
  wave: 0,
  selectedId: null,
  hoveredId: null,
  pinnedIds: [],
  hiddenIds: [],
  filters: DEFAULT_FILTERS,
  pathHighlight: null,
  followCamera: true,
  replayCursor: null,
  paletteOpen: false,
  expansion: null,
  focusRequest: { id: null, nonce: 0 },
  fitNonce: 0,
});

/** Test/support hook: SSE client options overrides (e.g. a fake EventSource). */
let sseOverrides: Partial<SseClientOptions> = {};
export function setSseOverridesForTests(o: Partial<SseClientOptions>): void {
  sseOverrides = o;
}

export const useGraphStore = create<GraphStoreState>()((set, get) => {
  /** Opens the SSE stream for the active session; events with seq <= after are not delivered. */
  const startStream = (investigationId: string, after: number, gen: number): void => {
    let retired = false;
    retireStream = () => {
      retired = true;
    };
    sse = createSseClient({
      url: `/api/investigations/${encodeURIComponent(investigationId)}/events`,
      after,
      terminalSeq: snapshotSeq,
      onEvent: (e) => {
        pending.push(e);
        scheduleFlush();
      },
      onStatus: (status) => {
        if (gen !== generation || retired) return;
        if (status === "closed") flushPendingEvents();
        const x = get().expansion;
        // A stream that gave up while an expansion was running must not leave the drawer waiting forever.
        if (status === "error" && x?.status === "running") {
          set({
            connection: status,
            expansion: { ...x, status: "failed", message: `Lost the connection before the expansion of ${x.label} finished. Reload the page to see the result.` },
          });
          return;
        }
        set({ connection: status });
      },
      ...sseOverrides,
    });
  };

  /**
   * The server closes the stream once the latest event is a finished one with no active run. Expanding a
   * node or retrying a provider starts new work, so always reopen the stream from the last delivered seq
   * (the old one may be about to be closed by the server; duplicates are dropped by seq).
   */
  const resumeStream = (): void => {
    if (activeId === null) return;
    const after = sse?.lastSeq() ?? lastEventSeq;
    retireStream?.();
    sse?.close();
    startStream(activeId, Math.max(after, lastEventSeq), generation);
  };

  return {
    ...initialData(),

    async load(investigationId) {
      stopSession();
      const gen = generation;
      nodeSeq.clear();
      edgeSeq.clear();
      lastEventSeq = -1;
      snapshotSeq = -1;
      lastFlushAt = 0;
      sizes.nodesRef = null;
      sizes.edgesRef = null;
      activeId = investigationId;
      set({ ...initialData(), connection: "connecting" });

      let res: InvestigationDetail;
      try {
        res = await getInvestigation(investigationId);
      } catch (err) {
        if (gen === generation) set({ connection: "error" });
        throw err instanceof Error ? err : new Error("Failed to load investigation");
      }
      if (gen !== generation) return; // superseded by another load()/disconnect()

      const nodes: Record<string, GraphNode> = {};
      for (const n of res.snapshot.nodes) nodes[n.id] = n;
      const edges: Record<string, GraphEdge> = {};
      for (const e of res.snapshot.edges) edges[e.id] = e;
      snapshotSeq = res.investigation.lastSeq;
      set({
        investigation: res.investigation,
        nodes,
        edges,
        evidence: indexEvidence(res.snapshot),
      });

      // The log is replayed from the start so `events` is complete for the timeline and for replay.
      // Events at or below the snapshot lastSeq are history only (see reduceBatch): they never rewrite
      // the snapshot nodes, so older versions cannot flicker over newer ones and nothing re-spawns.
      startStream(investigationId, 0, gen);
    },

    disconnect() {
      stopSession();
      activeId = null;
      set({ connection: "idle" });
    },

    applyEvent(e) {
      applyEventBatch([e]);
    },

    select: (id) => set({ selectedId: id }),
    hover: (id) => {
      if (get().hoveredId !== id) set({ hoveredId: id });
    },
    togglePin: (id) => set((s) => ({ pinnedIds: toggle(s.pinnedIds, id) })),
    toggleHide: (id) =>
      set((s) => ({
        hiddenIds: toggle(s.hiddenIds, id),
        selectedId: s.selectedId === id ? null : s.selectedId,
      })),
    setFilters: (patch) => set((s) => ({ filters: { ...s.filters, ...patch } })),
    setPathHighlight: (path) => set({ pathHighlight: path && path.length > 0 ? path : null }),
    setReplayCursor: (seq) => {
      set({ replayCursor: seq === null ? null : Math.max(0, Math.floor(seq)) });
      scheduleDerived();
    },
    setFollowCamera: (v) => set({ followCamera: v }),
    setPaletteOpen: (v) => set({ paletteOpen: v }),

    async expandNode(id) {
      if (activeId === null) throw new Error("No investigation loaded");
      const label = get().nodes[id]?.label ?? id;
      const result = await apiExpandNode(activeId, id);
      const base = {
        nodeId: id,
        label,
        providers: result.providers,
        baseNodes: sizeOf(get().nodes, "nodes"),
        baseEdges: sizeOf(get().edges, "edges"),
        startSeq: lastEventSeq,
        addedNodes: 0,
        addedEdges: 0,
        failures: [] as string[],
      };
      if (!result.started) {
        // Nothing runs, so the stream is left alone (reopening it would only churn the connection badge).
        set({ expansion: { ...base, status: "nothing", message: result.reason ?? `Nothing to expand for ${label}.` } });
        return result;
      }
      // The old stream may already be closed after the finished run: reopen it from the last delivered seq.
      set({ expansion: { ...base, status: "running", message: `Expanding ${label}${result.providers.length > 0 ? ` with ${result.providers.join(", ")}` : ""}...` } });
      resumeStream();
      return result;
    },

    async retryProvider(providerId) {
      if (activeId === null) throw new Error("No investigation loaded");
      await apiRetryProvider(activeId, providerId);
      resumeStream();
      set((s) => {
        const prev = s.providers[providerId];
        if (!prev) return {};
        return {
          providers: { ...s.providers, [providerId]: { ...prev, status: "queued", lastError: undefined } },
        };
      });
    },

    requestFocus: (id) =>
      set((s) => ({ focusRequest: { id, nonce: s.focusRequest.nonce + 1 }, followCamera: false })),
    requestFit: () => set((s) => ({ fitNonce: s.fitNonce + 1 })),
  };
});

/** Applies a batch of validated events in a single store update. */
export function applyEventBatch(batch: readonly InvestigationEvent[]): void {
  const patch = reduceBatch(useGraphStore.getState(), batch);
  if (patch) useGraphStore.setState(patch);
}

/** Clears all session state. Used by tests and when leaving the investigation route. */
export function resetGraphStore(): void {
  stopSession();
  activeId = null;
  nodeSeq.clear();
  edgeSeq.clear();
  lastEventSeq = -1;
  snapshotSeq = -1;
  lastFlushAt = 0;
  sizes.nodesRef = null;
  sizes.edgesRef = null;
  sseOverrides = {};
  useGraphStore.setState(initialData());
}
