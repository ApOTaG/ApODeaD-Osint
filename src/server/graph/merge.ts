// @part W05 Graph model, merge, algorithms, demo data | author: writer-05 | integrated: I1
import { stableStringify } from "@/shared/graph/snapshotUtils";
import {
  EntitySchema,
  EvidenceSchema,
  GraphSnapshotSchema,
  ProviderEdgeSchema,
  edgeKey,
  nodeKey,
  normalizeValue,
  type Entity,
  type EntityRef,
  type Evidence,
  type EvidenceRecord,
  type GraphEdge,
  type GraphNode,
  type GraphSnapshot,
  type ProviderEdge,
  type ProviderOutput,
} from "../core/types";
import { combineConfidence } from "./confidence";
import { evidenceId, stableId } from "./ids";

/** Confidence of a node that exists only because an edge pointed at it (never observed directly). */
export const STUB_CONFIDENCE = 0.3;
/** Evidence records kept per node / edge; later duplicates and overflow are dropped. */
export const MAX_EVIDENCE_PER_ITEM = 50;

export interface GraphStoreOptions {
  /** Injected clock (tests, replay). Defaults to the system clock. */
  now?: () => Date;
}

export interface IngestMeta {
  /** Provider id that produced the output; one confidence per distinct provider is counted. */
  provider: string;
  /** Entity whose expansion produced the output (informs the depth fallback). */
  parent: EntityRef | null;
  /** Depth assigned to everything this output observes. Falls back to parent depth + 1 (0 without parent) if not a non-negative integer. */
  depth: number;
}

export interface IngestResult {
  addedNodes: GraphNode[];
  updatedNodes: GraphNode[];
  addedEdges: GraphEdge[];
  updatedEdges: GraphEdge[];
}

interface NodeState {
  node: GraphNode;
  /** provider -> highest confidence it reported by observing the node directly. */
  obs: Map<string, number>;
  /** True while the node was only ever referenced as an edge endpoint. */
  stub: boolean;
  labelExplicit: boolean;
  evidence: string[];
}

interface EdgeState {
  edge: GraphEdge;
  obs: Map<string, number>;
  evidence: string[];
}

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

function cloneValue<T>(v: T): T | undefined {
  try {
    return structuredClone(v);
  } catch {
    return undefined;
  }
}

function cloneNode(n: GraphNode): GraphNode {
  return { ...n, sources: [...n.sources], tags: [...n.tags], attrs: structuredClone(n.attrs) };
}

function cloneEdge(e: GraphEdge): GraphEdge {
  return { ...e, sources: [...e.sources], attrs: structuredClone(e.attrs) };
}

/** Per-node limits so one hostile or noisy provider cannot grow a node without bound. */
export const MAX_ATTR_KEYS = 64;
export const MAX_ATTR_ARRAY_ITEMS = 200;
export const MAX_ATTR_VALUE_CHARS = 8192;

/** Serialized members of arrays held in node/edge attrs, so a union never re-serializes the existing array. */
const arrayMembers = new WeakMap<unknown[], Set<string>>();

function membersOf(arr: unknown[]): Set<string> {
  let set = arrayMembers.get(arr);
  if (!set) {
    set = new Set(arr.map((x) => stableStringify(x)));
    arrayMembers.set(arr, set);
  }
  return set;
}

/**
 * Merges provider attrs into `target`. New keys are added (at most MAX_ATTR_KEYS, each value at most
 * MAX_ATTR_VALUE_CHARS serialized), arrays are unioned up to MAX_ATTR_ARRAY_ITEMS, and a conflicting scalar keeps
 * the value seen first (deterministic, and a later provider cannot silently overwrite an earlier observation).
 */
function mergeAttrs(target: Record<string, unknown>, incoming: Record<string, unknown>): void {
  for (const [k, raw] of Object.entries(incoming)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    const v = cloneValue(raw);
    if (v === undefined) continue;
    if (!Object.hasOwn(target, k)) {
      if (Object.keys(target).length >= MAX_ATTR_KEYS) continue;
      if (stableStringify(v).length > MAX_ATTR_VALUE_CHARS) continue;
      if (Array.isArray(v) && v.length > MAX_ATTR_ARRAY_ITEMS) v.length = MAX_ATTR_ARRAY_ITEMS;
      target[k] = v;
      continue;
    }
    const current = target[k];
    if (Array.isArray(current) && Array.isArray(v)) {
      const have = membersOf(current);
      for (const item of v) {
        if (current.length >= MAX_ATTR_ARRAY_ITEMS) break;
        const s = stableStringify(item);
        if (!have.has(s)) {
          have.add(s);
          current.push(item);
        }
      }
    }
  }
}

function addSorted(list: string[], value: string): void {
  if (list.includes(value)) return;
  list.push(value);
  list.sort();
}

/** Fields whose change makes a node "updated". lastSeen is bookkeeping and deliberately excluded. */
const nodePrint = (s: NodeState): string =>
  stableStringify([s.node.label, s.node.sources, s.node.confidence, s.node.attrs, s.node.tags, s.node.depth, s.node.evidenceCount]);
const edgePrint = (s: EdgeState): string => stableStringify([s.edge.sources, s.edge.confidence, s.edge.attrs]);

/** Remembers which states an ingest touched and what they looked like before, to report added vs really-updated. */
class ChangeTracker<S> {
  private readonly created = new Set<S>();
  private readonly before = new Map<S, string>();
  private readonly order: S[] = [];
  private readonly print: (s: S) => string;

  constructor(print: (s: S) => string) {
    this.print = print;
  }

  touch(state: S, isNew: boolean): void {
    if (this.created.has(state) || this.before.has(state)) return;
    this.order.push(state);
    if (isNew) this.created.add(state);
    else this.before.set(state, this.print(state));
  }

  result(): { added: S[]; updated: S[] } {
    const added = this.order.filter((s) => this.created.has(s));
    const updated = this.order.filter((s) => !this.created.has(s) && this.before.get(s) !== this.print(s));
    return { added, updated };
  }
}

/** Reconstructs per-provider confidences whose noisy-OR equals a stored combined value (equal split). */
function splitConfidence(sources: readonly string[], combined: number): Map<string, number> {
  const obs = new Map<string, number>();
  if (sources.length === 0) return obs;
  const each = Math.round((1 - Math.pow(1 - combined, 1 / sources.length)) * 10_000) / 10_000;
  for (const s of sources) obs.set(s, each);
  return obs;
}

/**
 * In-memory merged graph. Providers' raw outputs go in through `ingest`; the store dedupes by node/edge key,
 * merges sources, evidence and attributes, and reports exactly what was added or changed. Inputs are never
 * mutated and every object handed out is a copy, so callers cannot corrupt the store.
 */
export class GraphStore {
  private readonly now: () => Date;
  private readonly nodesByKey = new Map<string, NodeState>();
  private readonly nodesById = new Map<string, NodeState>();
  private readonly edgesByKey = new Map<string, EdgeState>();
  private readonly edgesById = new Map<string, EdgeState>();
  private readonly adjacency = new Map<string, Set<string>>();
  private readonly evidenceById = new Map<string, EvidenceRecord>();

  constructor(opts: GraphStoreOptions = {}) {
    this.now = opts.now ?? (() => new Date());
  }

  ingest(output: ProviderOutput, meta: IngestMeta): IngestResult {
    const provider = meta.provider.trim();
    if (provider.length === 0) throw new Error("ingest: meta.provider must be a non-empty provider id");
    const t = this.now().toISOString();
    const depth = this.resolveDepth(meta);
    const nodes = new ChangeTracker<NodeState>(nodePrint);
    const edges = new ChangeTracker<EdgeState>(edgePrint);

    for (const raw of output.entities ?? []) {
      const parsed = EntitySchema.safeParse(raw);
      if (parsed.success && !this.rejectsRef(parsed.data)) this.observeNode(parsed.data, provider, depth, t, nodes, parsed.data);
    }
    for (const raw of output.edges ?? []) {
      const parsed = ProviderEdgeSchema.safeParse(raw);
      if (parsed.success) this.observeEdge(parsed.data, provider, depth, t, nodes, edges);
    }
    for (const raw of output.evidence ?? []) {
      const parsed = EvidenceSchema.safeParse(raw);
      if (parsed.success) this.attachEvidence(parsed.data, nodes, edges);
    }

    const n = nodes.result();
    const e = edges.result();
    return {
      addedNodes: n.added.map((s) => cloneNode(s.node)),
      updatedNodes: n.updated.map((s) => cloneNode(s.node)),
      addedEdges: e.added.map((s) => cloneEdge(s.edge)),
      updatedEdges: e.updated.map((s) => cloneEdge(s.edge)),
    };
  }

  getNode(id: string): GraphNode | undefined {
    const st = this.nodesById.get(id);
    return st ? cloneNode(st.node) : undefined;
  }

  getEdge(id: string): GraphEdge | undefined {
    const st = this.edgesById.get(id);
    return st ? cloneEdge(st.edge) : undefined;
  }

  getNodeByKey(key: string): GraphNode | undefined {
    const st = this.nodesByKey.get(key);
    return st ? cloneNode(st.node) : undefined;
  }

  /** Adds a tag (trimmed, 1-64 chars) to a node; idempotent. Returns the node, or undefined for an unknown id. */
  addTag(id: string, tag: string): GraphNode | undefined {
    const st = this.nodesById.get(id);
    if (!st) return undefined;
    const clean = tag.trim();
    if (clean.length > 0 && clean.length <= 64) addSorted(st.node.tags, clean);
    return cloneNode(st.node);
  }

  nodes(): GraphNode[] {
    return [...this.nodesByKey.values()].map((s) => cloneNode(s.node));
  }

  edges(): GraphEdge[] {
    return [...this.edgesByKey.values()].map((s) => cloneEdge(s.edge));
  }

  nodeCount(): number {
    return this.nodesByKey.size;
  }

  edgeCount(): number {
    return this.edgesByKey.size;
  }

  /** Evidence attached to a node id or edge id, in the order it was first recorded. */
  evidenceFor(nodeOrEdgeId: string): EvidenceRecord[] {
    const st = this.nodesById.get(nodeOrEdgeId) ?? this.edgesById.get(nodeOrEdgeId);
    if (!st) return [];
    const out: EvidenceRecord[] = [];
    for (const id of st.evidence) {
      const rec = this.evidenceById.get(id);
      if (rec) out.push({ ...rec, about: [...rec.about] });
    }
    return out;
  }

  /** Ids of nodes joined to `id` by any edge, either direction, without duplicates. */
  neighbors(id: string): string[] {
    return [...(this.adjacency.get(id) ?? [])];
  }

  snapshot(): GraphSnapshot {
    return {
      nodes: this.nodes(),
      edges: this.edges(),
      evidence: [...this.evidenceById.values()].map((r) => ({ ...r, about: [...r.about] })),
    };
  }

  /**
   * Rebuilds a store from a snapshot (validated). Per-provider confidences are not stored in snapshots, so they are
   * reconstructed as an equal split whose noisy-OR reproduces the stored value.
   *
   * KNOWN LIMITATION: snapshots carry no stub marker, so a stub is recognised by its shape: confidence exactly 0.3,
   * no evidence, no attrs, default label and at least one source. A real observation with those exact properties is
   * indistinguishable and is treated as a stub (its confidence is replaced, not combined, by the next observation).
   */
  static fromSnapshot(s: GraphSnapshot, opts: GraphStoreOptions = {}): GraphStore {
    const parsed = GraphSnapshotSchema.parse(s);
    const store = new GraphStore(opts);
    for (const n of parsed.nodes) {
      const stub =
        n.confidence === STUB_CONFIDENCE &&
        n.evidenceCount === 0 &&
        n.sources.length > 0 &&
        n.label === n.value &&
        Object.keys(n.attrs).length === 0;
      const st: NodeState = {
        node: cloneNode(n),
        obs: stub ? new Map() : splitConfidence(n.sources, n.confidence),
        stub,
        labelExplicit: n.label !== n.value,
        evidence: [],
      };
      store.nodesByKey.set(n.key, st);
      store.nodesById.set(n.id, st);
    }
    for (const e of parsed.edges) {
      if (!store.nodesById.has(e.source) || !store.nodesById.has(e.target)) continue;
      const st: EdgeState = { edge: cloneEdge(e), obs: splitConfidence(e.sources, e.confidence), evidence: [] };
      store.edgesByKey.set(e.key, st);
      store.edgesById.set(e.id, st);
      store.link(e.source, e.target);
    }
    for (const ev of parsed.evidence) {
      let attached = false;
      for (const about of ev.about) {
        const target = store.nodesByKey.get(about) ?? store.edgesByKey.get(about);
        if (!target) continue;
        attached = true;
        if (!target.evidence.includes(ev.id) && target.evidence.length < MAX_EVIDENCE_PER_ITEM) target.evidence.push(ev.id);
      }
      if (attached) store.evidenceById.set(ev.id, { ...ev, about: [...ev.about] });
    }
    for (const st of store.nodesByKey.values()) st.node.evidenceCount = st.evidence.length;
    return store;
  }

  // ---- internals ----

  private resolveDepth(meta: IngestMeta): number {
    if (Number.isInteger(meta.depth) && meta.depth >= 0) return meta.depth;
    if (meta.parent) {
      const parent = this.nodesByKey.get(nodeKey(meta.parent));
      if (parent) return parent.node.depth + 1;
    }
    return 0;
  }

  private link(a: string, b: string): void {
    for (const [x, y] of [[a, b], [b, a]] as const) {
      const set = this.adjacency.get(x);
      if (set) set.add(y);
      else this.adjacency.set(x, new Set([y]));
    }
  }

  /**
   * True for references the store must skip: a value with nothing meaningful left after normalization (".", "*.", whitespace), or an id
   * that is already taken by a different node key (hash collision).
   */
  private rejectsRef(ref: EntityRef): boolean {
    if (!/[a-z0-9]/i.test(normalizeValue(ref.type, ref.value))) return true;
    const key = nodeKey(ref);
    const holder = this.nodesById.get(stableId(key));
    return holder !== undefined && holder.node.key !== key;
  }

  /** Records one observation of a node. `real` is the provider's entity; absent means "referenced by an edge". */
  private observeNode(
    ref: EntityRef,
    provider: string,
    depth: number,
    t: string,
    tracker: ChangeTracker<NodeState>,
    real?: Entity,
  ): NodeState {
    const key = nodeKey(ref);
    let st = this.nodesByKey.get(key);
    if (st) {
      tracker.touch(st, false);
    } else {
      const value = normalizeValue(ref.type, ref.value);
      st = {
        node: {
          id: stableId(key),
          key,
          type: ref.type,
          value,
          label: value,
          firstSeen: t,
          lastSeen: t,
          sources: [],
          confidence: STUB_CONFIDENCE,
          attrs: {},
          tags: [],
          depth,
          evidenceCount: 0,
        },
        obs: new Map(),
        stub: true,
        labelExplicit: false,
        evidence: [],
      };
      this.nodesByKey.set(key, st);
      this.nodesById.set(st.node.id, st);
      tracker.touch(st, true);
    }
    const n = st.node;
    if (t > n.lastSeen) n.lastSeen = t;
    if (depth < n.depth) n.depth = depth;
    addSorted(n.sources, provider);
    if (real) {
      st.stub = false;
      st.obs.set(provider, Math.max(st.obs.get(provider) ?? 0, real.confidence));
      const label = real.label?.trim();
      if (label && !st.labelExplicit) {
        n.label = label;
        st.labelExplicit = true;
      }
      mergeAttrs(n.attrs, real.attrs);
    }
    n.confidence = st.stub ? STUB_CONFIDENCE : combineConfidence([...st.obs.values()]);
    return st;
  }

  private observeEdge(
    raw: ProviderEdge,
    provider: string,
    depth: number,
    t: string,
    nodes: ChangeTracker<NodeState>,
    edges: ChangeTracker<EdgeState>,
  ): void {
    if (this.rejectsRef(raw.from) || this.rejectsRef(raw.to)) return;
    const fromKey = nodeKey(raw.from);
    const toKey = nodeKey(raw.to);
    if (fromKey === toKey) return;
    const key = edgeKey(raw.type, raw.from, raw.to);
    // The frozen key format joins parts with an unescaped "|", so two different endpoint pairs can produce the same
    // key; a 64-bit id can in theory collide too. Never let such an edge overwrite or merge into another one.
    const existing = this.edgesByKey.get(key);
    if (existing && (existing.edge.source !== stableId(fromKey) || existing.edge.target !== stableId(toKey))) return;
    const holder = this.edgesById.get(stableId(key));
    if (holder && holder.edge.key !== key) return;
    const from = this.observeNode(raw.from, provider, depth, t, nodes);
    const to = this.observeNode(raw.to, provider, depth, t, nodes);
    let st = this.edgesByKey.get(key);
    if (st) {
      edges.touch(st, false);
    } else {
      st = {
        edge: {
          id: stableId(key),
          key,
          type: raw.type,
          source: from.node.id,
          target: to.node.id,
          firstSeen: t,
          lastSeen: t,
          sources: [],
          confidence: 0,
          attrs: {},
        },
        obs: new Map(),
        evidence: [],
      };
      this.edgesByKey.set(key, st);
      this.edgesById.set(st.edge.id, st);
      this.link(from.node.id, to.node.id);
      edges.touch(st, true);
    }
    if (t > st.edge.lastSeen) st.edge.lastSeen = t;
    addSorted(st.edge.sources, provider);
    st.obs.set(provider, Math.max(st.obs.get(provider) ?? 0, raw.confidence));
    st.edge.confidence = combineConfidence([...st.obs.values()]);
    mergeAttrs(st.edge.attrs, raw.attrs);
  }

  private attachEvidence(
    ev: Evidence,
    nodes: ChangeTracker<NodeState>,
    edges: ChangeTracker<EdgeState>,
  ): void {
    const id = evidenceId(ev.about, ev.source, ev.snippet);
    let attached = false;
    for (const about of new Set(ev.about)) {
      const node = this.nodesByKey.get(about);
      const target = node ?? this.edgesByKey.get(about);
      if (!target) continue;
      if (target.evidence.includes(id)) {
        attached = true;
        continue;
      }
      if (target.evidence.length >= MAX_EVIDENCE_PER_ITEM) continue;
      if (node) {
        nodes.touch(node, false);
        node.evidence.push(id);
        node.node.evidenceCount = node.evidence.length;
      } else {
        const edge = target as EdgeState;
        edges.touch(edge, false);
        edge.evidence.push(id);
      }
      attached = true;
    }
    if (attached && !this.evidenceById.has(id)) {
      this.evidenceById.set(id, { ...ev, about: [...ev.about], id });
    }
  }
}
