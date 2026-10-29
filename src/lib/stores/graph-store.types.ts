// @part F0 - FOUNDATION CONTRACT (frozen). Implemented by W08 as `useGraphStore` in ./graph-store.ts.
// Read by W09 (rail/drawer/timeline/palette) and W10 (export menu). Do not add fields without a contract request.
import type {
  EvidenceRecord,
  GraphEdge,
  GraphNode,
  InvestigationEvent,
  InvestigationRecord,
  NodeType,
  ProviderStatus,
  ToolStatus,
} from "@/server/core/types";

export interface ProviderUiState {
  id: string;
  status: ProviderStatus;
  done: number;
  total: number;
  found: number;
  lastError?: string;
  retryable?: boolean;
  /** @fix U-11 | author: fixer-01 Per-tool states for providers that wrap several tools (local tools). */
  tools?: ToolStatus[];
}

/**
 * @fix U-12 | author: fixer-01 (additive)
 * What the last "Expand further" did, for the drawer and the top bar. `running` until the run's investigation.finished
 * event arrives; `nothing` also covers "the server started nothing" (message holds the reason).
 */
export interface ExpansionState {
  nodeId: string;
  label: string;
  status: "running" | "done" | "nothing" | "failed";
  providers: string[];
  message: string;
  /** Counts when the click happened and the sequence number to measure the run from. */
  baseNodes: number;
  baseEdges: number;
  startSeq: number;
  addedNodes: number;
  addedEdges: number;
  failures: string[];
}

export interface GraphFilters {
  types: NodeType[] | null; // null = all
  sources: string[] | null; // null = all
  minConfidence: number; // 0..1
  hideShared: boolean;
}

export interface GraphStoreState {
  // data (mirrors server snapshot, built from events)
  investigation: InvestigationRecord | null;
  nodes: Record<string, GraphNode>;
  edges: Record<string, GraphEdge>;
  evidence: Record<string, EvidenceRecord[]>; // by node id (edge evidence keyed by edge id too)
  providers: Record<string, ProviderUiState>;
  events: InvestigationEvent[]; // full ordered log for replay
  connection: "idle" | "connecting" | "live" | "closed" | "error";
  wave: number;
  // interaction
  selectedId: string | null;
  hoveredId: string | null;
  pinnedIds: string[];
  hiddenIds: string[];
  filters: GraphFilters;
  pathHighlight: string[] | null; // node ids along shortest path
  followCamera: boolean; // auto-follow until user interacts
  replayCursor: number | null; // event seq; null = live/latest
  paletteOpen: boolean;
  /** @fix U-12 | author: fixer-01 */
  expansion: ExpansionState | null;
  // actions
  load(investigationId: string): Promise<void>; // fetch snapshot + subscribe SSE
  disconnect(): void;
  applyEvent(e: InvestigationEvent): void;
  select(id: string | null): void;
  hover(id: string | null): void;
  togglePin(id: string): void;
  toggleHide(id: string): void;
  setFilters(patch: Partial<GraphFilters>): void;
  setPathHighlight(path: string[] | null): void;
  setReplayCursor(seq: number | null): void;
  setFollowCamera(v: boolean): void;
  setPaletteOpen(v: boolean): void;
  expandNode(id: string): Promise<{ started: boolean; providers: string[]; reason?: string }>; // POST /expand
  retryProvider(providerId: string): Promise<void>;
  requestFocus(id: string): void; // camera animates to node (consumed by SigmaCanvas)
  requestFit(): void;
  focusRequest: { id: string | null; nonce: number };
  fitNonce: number;
}
