// @part I2 frontend integration | author: integrator-02
import type {
  EvidenceRecord,
  GraphEdge,
  GraphNode,
  InvestigationEvent,
  InvestigationRecord,
  NodeType,
} from "@/server/core/types";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import type { GraphStoreState, ProviderUiState } from "@/lib/stores/graph-store.types";

export const TS = "2026-01-01T00:00:00.000Z";

export function makeNode(id: string, type: NodeType = "domain", extra: Partial<GraphNode> = {}): GraphNode {
  return {
    id,
    key: `${type}:${id}`,
    type,
    value: `${id}.example`,
    label: `${id}.example`,
    firstSeen: TS,
    lastSeen: TS,
    sources: ["doh"],
    confidence: 0.8,
    attrs: {},
    tags: [],
    depth: 0,
    evidenceCount: 0,
    ...extra,
  };
}

export function makeEdge(id: string, source: string, target: string, extra: Partial<GraphEdge> = {}): GraphEdge {
  return {
    id,
    key: `resolves_to:${source}>${target}`,
    type: "resolves_to",
    source,
    target,
    firstSeen: TS,
    lastSeen: TS,
    sources: ["doh"],
    confidence: 0.8,
    attrs: {},
    ...extra,
  };
}

export function makeEvidence(id: string, nodeKey: string, snippet = `snippet ${id}`): EvidenceRecord {
  return { id, about: [nodeKey], source: "doh", observedAt: TS, snippet };
}

export function makeRecord(extra: Partial<InvestigationRecord> = {}): InvestigationRecord {
  return {
    id: "inv_1",
    seed: "acme.example",
    seedType: "domain",
    status: "running",
    config: { maxDepth: 3, maxNodes: 1500, perWaveBudget: 200, demo: false },
    createdAt: TS,
    finishedAt: null,
    nodeCount: 0,
    edgeCount: 0,
    lastSeq: 0,
    ...extra,
  };
}

export function provider(id: string, extra: Partial<ProviderUiState> = {}): ProviderUiState {
  return { id, status: "queued", done: 0, total: 0, found: 0, ...extra };
}

/** The store exactly as it was created (real actions included), so tests that stub an action never leak it. */
const PRISTINE = useGraphStore.getState();

let seq = 0;
export function nodeAdded(node: GraphNode): InvestigationEvent {
  seq += 1;
  return { investigationId: "inv_1", seq, ts: TS, type: "node.added", node, parentId: null };
}

export interface SeedOptions {
  nodes?: GraphNode[];
  edges?: GraphEdge[];
  evidence?: Record<string, EvidenceRecord[]>;
  providers?: ProviderUiState[];
  events?: InvestigationEvent[];
  state?: Partial<GraphStoreState>;
}

/** Resets the real store and fills it directly (no network, no SSE): the shape load() would leave behind. */
export function seedStore(options: SeedOptions = {}): void {
  resetGraphStore();
  useGraphStore.setState(PRISTINE, true);
  seq = 0;
  const nodes = Object.fromEntries((options.nodes ?? []).map((n) => [n.id, n]));
  const edges = Object.fromEntries((options.edges ?? []).map((e) => [e.id, e]));
  const providers = Object.fromEntries((options.providers ?? []).map((p) => [p.id, p]));
  useGraphStore.setState({
    investigation: makeRecord({ nodeCount: Object.keys(nodes).length, edgeCount: Object.keys(edges).length }),
    nodes,
    edges,
    evidence: options.evidence ?? {},
    providers,
    events: options.events ?? [],
    connection: "live",
    ...options.state,
  });
}
