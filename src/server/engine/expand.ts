// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import { setMaxListeners } from "node:events";
import { HttpError } from "../core/http";
import {
  edgeKey,
  nodeKey,
  normalizeValue,
  ProviderOutputSchema,
  type EntityRef,
  type EvidenceRecord,
  type GraphEdge,
  type GraphNode,
  type GraphSnapshot,
  type InvestigationConfig,
  type InvestigationStatus,
  type NodeType,
  type ProviderOutput,
  type ProviderStatus,
  type SeedType,
  type ToolStatus,
  ToolStatusSchema,
  TOOL_STATUS_LOG,
} from "../core/types";
import { isPlatformHost, isPublicSuffix, registrableDomain } from "../providers/shared";
import type { Provider, ProviderContext } from "../providers/types";
import { lookupKey, type EventLog } from "./events";
import { isAbortError, type Queue } from "./queue/types";

export const LOOKUP_JOB = "provider.lookup";
export const SHARED_INFRA_TAG = "shared-infra";
export const WILDCARD_TAG = "wildcard";
/** @fix F1-7 | author: fixer-01 A looked-up IP no provider could attribute to an ASN: "unknown", not "shared". */
export const ASN_UNKNOWN_TAG = "asn-unknown";
/** Found only through nodes that turned out to be shared infrastructure (e.g. other tenants of a CDN IP). */
export const VIA_SHARED_TAG = "via-shared";
/** A `via-shared` node that a lookup from a non-shared node confirmed later: it may be expanded again. */
export const VIA_SHARED_CONFIRMED_TAG = "via-shared-confirmed";
/** Nodes carrying one of these tags are never expanded automatically. */
const NO_EXPAND_TAGS: readonly string[] = [SHARED_INFRA_TAG, WILDCARD_TAG, ASN_UNKNOWN_TAG];
/** @fix F1-7 | author: fixer-01 Only hosts can be "tenants" of a shared address; technologies, ASNs and the like describe the address. */
const TENANT_TYPES: ReadonlySet<NodeType> = new Set<NodeType>(["domain", "subdomain", "nameserver", "mailserver"]);
export const DEFAULT_LOOKUP_TIMEOUT_MS = 120_000;
/** @fix U-8 | author: fixer-01 Provider id of the local-tool layer (kept as a literal: the engine must not import child_process code). */
const LOCAL_TOOLS_PROVIDER_ID = "localbin";
/** @fix U-8 | author: fixer-01 Share of already-known hostnames at which a local tool is called mostly redundant. */
export const REDUNDANT_TOOL_RATIO = 0.9;
const MIN_WILDCARD_GROUP = 3;
const MAX_ERROR_LENGTH = 500;

// ---- ports (satisfied by W01/W05 modules, replaceable in tests) ----

export interface IngestResult {
  addedNodes: GraphNode[];
  updatedNodes: GraphNode[];
  addedEdges: GraphEdge[];
  updatedEdges: GraphEdge[];
}

/** The slice of graph/merge.ts GraphStore that the engine uses. */
export interface GraphPort {
  ingest(output: ProviderOutput, meta: { provider: string; parent: EntityRef | null; depth: number }): IngestResult;
  getNode(id: string): GraphNode | undefined;
  getEdge(id: string): GraphEdge | undefined;
  /** Evidence attached to a node id or edge id (empty for unknown ids). */
  evidenceFor(nodeOrEdgeId: string): EvidenceRecord[];
  getNodeByKey(key: string): GraphNode | undefined;
  addTag(id: string, tag: string): GraphNode | undefined;
  nodes(): GraphNode[];
  edges(): GraphEdge[];
  nodeCount(): number;
  edgeCount(): number;
  snapshot(): GraphSnapshot;
}

export interface SharedInfraVerdict {
  shared: boolean;
  kind?: string;
  provider?: string;
  reason?: string;
}

export interface EngineDeps {
  graph: GraphPort;
  log: EventLog;
  queue: Queue;
  /** Providers that may run (already filtered; in demo mode these are fixture-backed). */
  providers: readonly Provider[];
  /** Selected providers that cannot run, with the reason shown to the user. */
  unavailable: ReadonlyArray<{ provider: Provider; reason: string }>;
  /** Builds what the provider may use for one lookup (allowlisted HTTP, signal, optional key). */
  createContext(provider: Provider, signal: AbortSignal, log: (message: string, meta?: Record<string, unknown>) => void): ProviderContext;
  classifySharedInfra(node: GraphNode): SharedInfraVerdict;
  detectWildcard(subdomains: { name: string; ips: string[] }[]): { wildcard: boolean; ip?: string };
  redact(input: unknown): string;
  now(): Date;
  /** A single provider lookup is abandoned after this long, even if the provider ignores its signal. */
  lookupTimeoutMs?: number;
  /** Called after each wave so the caller can persist progress. */
  onCheckpoint?(wave: number, counts: { nodes: number; edges: number }): void;
  logger?(message: string, meta?: Record<string, unknown>): void;
}

export interface EngineState {
  /** Lookups (see lookupKey) that already succeeded; they are not repeated. */
  completed?: Set<string>;
  /** Highest wave number already used. */
  lastWave?: number;
}

export interface LookupJobData {
  investigationId: string;
  providerId: string;
  entity: EntityRef;
  wave: number;
}
export type LookupOutcome = "ok" | "failed" | "aborted";
export interface LookupResult {
  outcome: LookupOutcome;
  found: number;
}

export interface RunSummary {
  status: Extract<InvestigationStatus, "finished" | "failed" | "cancelled">;
  reason?: string;
  nodes: number;
  edges: number;
  /** @fix F1-11 | author: fixer-01 Lookups were attempted and none succeeded (the run itself may still be "finished"). */
  allLookupsFailed?: boolean;
}

export interface RunSeed {
  input: string;
  seedType: SeedType;
  entity: EntityRef;
}

// ---- failure mapping ----

export interface FailureInfo {
  message: string;
  retryable: boolean;
  status: Extract<ProviderStatus, "failed" | "rate_limited">;
}

export function describeFailure(error: unknown, redact: (input: unknown) => string): FailureInfo {
  const raw = error instanceof Error ? error.message : "Provider lookup failed";
  const message = (redact(raw) || "Provider lookup failed").slice(0, MAX_ERROR_LENGTH);
  if (error instanceof HttpError) {
    if (error.kind === "rate_limited" || error.status === 429) return { message, retryable: true, status: "rate_limited" };
    const transient = error.kind === "timeout" || error.kind === "network" || error.kind === "circuit_open";
    const serverSide = error.status !== undefined && error.status >= 500;
    return { message, retryable: error.retryable || transient || serverSide, status: "failed" };
  }
  return { message, retryable: false, status: "failed" };
}

/** @fix Q1-1 | author: fixer-01 True when a node carries an `asn` attribute that looks like an AS number. */
function hasAsnAttr(node: GraphNode | undefined): boolean {
  const asn = node?.attrs["asn"];
  return (typeof asn === "number" && asn > 0) || (typeof asn === "string" && /^(?:as)?\d{1,10}$/i.test(asn.trim()));
}

interface Planned {
  provider: Provider;
  entity: EntityRef;
}

interface Counter {
  done: number;
  total: number;
  found: number;
}

type StopReason = "max_nodes" | null;

/**
 * Breadth-first expansion of an investigation. One instance serves one investigation: it owns the graph
 * port, the event log and the bookkeeping that keeps lookups from repeating.
 */
export class ExpansionEngine {
  private readonly providersById = new Map<string, Provider>();
  private readonly completed: Set<string>;
  private readonly counters = new Map<string, Counter>();
  /** @fix U-11 | author: fixer-01 provider id -> tool id -> latest state (local tools). */
  private readonly toolStates = new Map<string, Map<string, ToolStatus>>();
  private waveCounter: number;
  private nodeCount = 0;
  private edgeCount = 0;
  private runAbort: AbortController | null = null;
  private detach: (() => void) | null = null;
  private externalSignal: AbortSignal | null = null;
  private stopReason: StopReason = null;
  private attempts = 0;
  private successes = 0;
  private skippedByBudget = 0;
  /** child node id -> ids of the nodes whose lookups produced it (to find tenants of shared infrastructure). */
  private readonly discoverers = new Map<string, Set<string>>();
  /** Nodes the user chose to investigate (seed, explicit expand): their results are never treated as via-shared. */
  private readonly explicitRoots = new Set<string>();
  /** Host names of explicit roots; hosts under them belong to the investigated organization by definition. */
  private readonly explicitRootHosts = new Set<string>();
  /** Normalised host name -> the node type it already has ("domain" or "subdomain"); filled lazily. */
  private hostTypes: Map<string, NodeType> | null = null;
  /** @fix Q1-1 | author: fixer-01 Registrable domains of the explicit root hosts: the "own domain tree" of this run. */
  private readonly explicitRootDomains = new Set<string>();
  /** @fix F1-1 | author: fixer-01 Explicit root hosts that are real names (not public suffixes): their own subtree. */
  private readonly ownRootHosts = new Set<string>();
  /** @fix Q1-1 | author: fixer-01 Reverse-lookup hostnames dropped because they lie outside the target's domain tree. */
  private droppedOutOfScope = 0;
  /** @fix Q1-1 | author: fixer-01 IP node keys that were a lookup target in a finished wave (ASN attribution was attempted). */
  private readonly probedIps = new Set<string>();

  constructor(
    private readonly deps: EngineDeps,
    private readonly config: InvestigationConfig,
    state: EngineState = {},
  ) {
    for (const provider of deps.providers) this.providersById.set(provider.id, provider);
    this.completed = state.completed ?? new Set();
    this.waveCounter = state.lastWave ?? 0;
  }

  /** Full investigation: seed, then BFS waves up to maxDepth. */
  async run(seed: RunSeed, signal: AbortSignal): Promise<RunSummary> {
    this.begin(signal);
    try {
      const { log, graph } = this.deps;
      log.emit({ type: "investigation.started", seed: seed.input, seedType: seed.seedType, config: this.config });
      this.reportUnavailable();

      const seeded = graph.ingest(
        { entities: [{ type: seed.entity.type, value: seed.entity.value, confidence: 1, attrs: {} }], edges: [], evidence: [] },
        { provider: "seed", parent: null, depth: 0 },
      );
      this.nodeCount += seeded.addedNodes.length;
      this.publish(seeded, null, new Set());
      const seedNode = graph.getNodeByKey(nodeKey(seed.entity));
      if (!seedNode) throw new Error("Seed node was not created");
      this.explicitRoots.add(seedNode.id);
      this.explicitRootHosts.add(seedNode.value);
      this.noteRootDomain(seedNode); // @fix Q1-1 | author: fixer-01

      let depth = 1;
      for (; depth <= this.config.maxDepth && !this.shouldStop(); depth++) {
        const frontier = depth === 1 ? [seedNode] : this.frontierAtDepth(depth - 1);
        if (frontier.length === 0) break;
        await this.runWave(frontier.length, this.plan(frontier));
      }
      const depthLimited =
        !this.shouldStop() && depth > this.config.maxDepth && this.frontierAtDepth(this.config.maxDepth).length > 0;
      return this.summarize("run", depthLimited ? `Reached the depth limit (${this.config.maxDepth})` : undefined);
    } finally {
      this.end();
    }
  }

  /** One extra wave rooted at `nodeId`, even if the node is tagged shared-infra (explicit user choice). */
  async expandNode(nodeId: string, signal: AbortSignal): Promise<RunSummary> {
    this.begin(signal);
    try {
      const node = this.deps.graph.getNode(nodeId);
      if (!node) throw new Error(`Unknown node ${nodeId}`);
      this.explicitRoots.add(node.id);
      this.explicitRootHosts.add(node.value);
      this.noteRootDomain(node); // @fix Q1-1 | author: fixer-01
      if (this.nodeCount < this.config.maxNodes) await this.runWave(1, this.plan([node]));
      return this.summarize("extra");
    } finally {
      this.end();
    }
  }

  /**
   * @fix U-12 | author: fixer-01
   * What an explicit expand of `nodeId` would do right now: which providers support the node type, and which of them have
   * not already completed a lookup for it (completed lookups are never repeated, so an automatically expanded node has
   * nothing left to do until a lookup fails). Lets the API say WHY an expand starts nothing.
   */
  previewExpand(nodeId: string): { type: NodeType; value: string; supported: string[]; planned: string[] } | null {
    const node = this.deps.graph.getNode(nodeId);
    if (!node) return null;
    const entity: EntityRef = { type: node.type, value: node.value };
    const supported = this.deps.providers.filter((p) => p.supports(node.type));
    const planned = supported.filter((p) => !this.completed.has(lookupKey(p.id, entity)));
    return { type: node.type, value: node.value, supported: supported.map((p) => p.id), planned: planned.map((p) => p.id) };
  }

  /** Reruns one provider on entities whose last lookup failed. */
  async retryLookups(providerId: string, entities: readonly EntityRef[], signal: AbortSignal): Promise<RunSummary> {
    this.begin(signal);
    try {
      const provider = this.providersById.get(providerId);
      if (!provider) throw new Error(`Provider ${providerId} is not active for this investigation`);
      const planned = entities
        .filter((entity) => this.deps.graph.getNodeByKey(nodeKey(entity)))
        .map((entity) => ({ provider, entity }));
      if (planned.length > 0 && this.nodeCount < this.config.maxNodes) await this.runWave(planned.length, planned);
      return this.summarize("extra");
    } finally {
      this.end();
    }
  }

  /** Queue handler: performs one provider x entity lookup and publishes what it finds. */
  async lookup(data: LookupJobData, signal: AbortSignal): Promise<LookupResult> {
    const provider = this.providersById.get(data.providerId);
    if (!provider) return { outcome: "failed", found: 0 };
    const { entity } = data;
    const { log, graph } = this.deps;
    const found = new Set<string>();
    // @fix U-8 | author: fixer-01 tool -> hostnames returned / already known to the graph (local tools only)
    const overlap = new Map<string, { total: number; known: number }>();

    // `guard` fires on cancellation, node-limit stops and the per-lookup deadline.
    const guard = new AbortController();
    let timedOut = false;
    const forward = () => guard.abort();
    signal.addEventListener("abort", forward, { once: true });
    if (signal.aborted) guard.abort();
    const timer = setTimeout(() => {
      timedOut = true;
      guard.abort();
    }, this.lookupTimeoutMs(provider));
    timer.unref?.();
    // Racing against this promise lets a provider that ignores its signal be abandoned.
    const stopped = new Promise<never>((_, reject) => {
      const stop = () => reject(new Error("lookup stopped"));
      if (guard.signal.aborted) stop();
      else guard.signal.addEventListener("abort", stop, { once: true });
    });
    stopped.catch(() => undefined);

    const skip = (error: string): LookupResult => {
      log.emit({ type: "provider.failed", provider: provider.id, entity, error, retryable: true, status: "skipped" });
      return { outcome: "aborted", found: found.size };
    };
    const finish = (): LookupResult => {
      this.recordToolOverlap(provider, entity, overlap);
      this.completed.add(lookupKey(provider.id, entity));
      log.emit({ type: "provider.finished", provider: provider.id, entity, found: found.size, fromCache: false });
      return { outcome: "ok", found: found.size };
    };
    const timeout = () => this.failLookup(provider, entity, new Error(`Lookup timed out after ${this.lookupTimeoutSeconds(provider)}s`), true);
    // A stop caused by the node limit still counts as a (partial) success when the lookup delivered data.
    const stoppedByLimit = () => this.stopReason === "max_nodes" && found.size > 0;
    const cancelled = () => skip(this.stopReason === "max_nodes" ? "Stopped: node limit reached" : "Cancelled");

    let iterator: AsyncIterator<ProviderOutput> | null = null;
    try {
      if (signal.aborted) return { outcome: "aborted", found: 0 };
      log.emit({ type: "provider.started", provider: provider.id, wave: data.wave, entity });
      const ctx = this.deps.createContext(provider, guard.signal, (message, meta) => {
        // @fix U-11 | author: fixer-01 A provider reports per-tool state through a structured log line; it becomes provider.progress.tools.
        if (message === TOOL_STATUS_LOG) this.noteToolStatus(provider, meta);
        else this.deps.logger?.(`[${provider.id}] ${message}`, meta);
      });
      const parentDepth = graph.getNodeByKey(nodeKey(entity))?.depth ?? 0;
      iterator = provider.run(entity, ctx)[Symbol.asyncIterator]();
      for (;;) {
        const next = await Promise.race([iterator.next(), stopped]);
        if (next.done) break;
        this.ingestChunk(next.value, provider, entity, parentDepth + 1, found, overlap);
        if (guard.signal.aborted) break;
      }
      if (signal.aborted && !stoppedByLimit()) return cancelled();
      if (timedOut && !signal.aborted) return timeout();
      return finish();
    } catch (error) {
      if (timedOut && !signal.aborted) return timeout();
      if (signal.aborted) return stoppedByLimit() ? finish() : cancelled();
      return this.failLookup(provider, entity, error, false);
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", forward);
      // Give the provider a chance to release resources; never wait for a misbehaving one.
      void Promise.resolve(iterator?.return?.()).catch(() => undefined);
      const counter = this.counter(provider.id);
      counter.done += 1;
      counter.found += found.size;
      this.emitProgress(provider.id);
    }
  }

  /** @fix U-11 | author: fixer-01 A provider that runs slow tools may ask for a longer deadline; it never gets a shorter one. */
  private lookupTimeoutMs(provider: Provider): number {
    const base = this.deps.lookupTimeoutMs ?? DEFAULT_LOOKUP_TIMEOUT_MS;
    return provider.lookupTimeoutMs ? Math.max(base, provider.lookupTimeoutMs) : base;
  }

  private lookupTimeoutSeconds(provider: Provider): number {
    return Math.round(this.lookupTimeoutMs(provider) / 1000);
  }

  private failLookup(provider: Provider, entity: EntityRef, error: unknown, forceRetryable: boolean): LookupResult {
    const failure = describeFailure(error, this.deps.redact);
    this.deps.logger?.(`${provider.id} lookup failed`, { entity, status: failure.status });
    this.deps.log.emit({
      type: "provider.failed",
      provider: provider.id,
      entity,
      error: failure.message,
      retryable: forceRetryable || failure.retryable,
      status: failure.status,
    });
    return { outcome: "failed", found: 0 };
  }

  // ---- internals ----

  private begin(signal: AbortSignal): void {
    const abort = new AbortController();
    // Thousands of queued lookups listen to this one signal.
    setMaxListeners(0, abort.signal);
    const forward = () => abort.abort();
    if (signal.aborted) abort.abort();
    else signal.addEventListener("abort", forward, { once: true });
    this.runAbort = abort;
    this.detach = () => signal.removeEventListener("abort", forward);
    this.stopReason = null;
    this.hostTypes = null;
    this.attempts = 0;
    this.successes = 0;
    this.skippedByBudget = 0;
    this.droppedOutOfScope = 0; // @fix Q1-1 | author: fixer-01
    this.externalSignal = signal;
    this.nodeCount = this.deps.graph.nodeCount();
    this.edgeCount = this.deps.graph.edgeCount();
  }

  private end(): void {
    this.detach?.();
    this.detach = null;
    this.runAbort = null;
    this.externalSignal = null;
  }

  private shouldStop(): boolean {
    return this.stopReason !== null || (this.externalSignal?.aborted ?? false);
  }

  private requestStop(reason: Exclude<StopReason, null>): void {
    this.stopReason ??= reason;
    this.runAbort?.abort();
  }

  private counter(providerId: string): Counter {
    let counter = this.counters.get(providerId);
    if (!counter) {
      counter = { done: 0, total: 0, found: 0 };
      this.counters.set(providerId, counter);
    }
    return counter;
  }

  private emitProgress(providerId: string): void {
    const { done, total, found } = this.counter(providerId);
    const tools = this.toolStates.get(providerId);
    this.deps.log.emit({
      type: "provider.progress",
      provider: providerId,
      done,
      total,
      found,
      ...(tools && tools.size > 0 ? { tools: [...tools.values()] } : {}),
    });
  }

  /** @fix U-11 | author: fixer-01 Validates and stores one tool state, then announces the provider's current list. */
  private noteToolStatus(provider: Provider, meta: Record<string, unknown> | undefined): void {
    const parsed = ToolStatusSchema.safeParse(meta);
    if (!parsed.success) return;
    const status = { ...parsed.data, ...(parsed.data.reason ? { reason: this.deps.redact(parsed.data.reason).slice(0, 300) } : {}) };
    const tools = this.toolStates.get(provider.id) ?? new Map<string, ToolStatus>();
    tools.set(status.id, { ...tools.get(status.id), ...status });
    this.toolStates.set(provider.id, tools);
    this.emitProgress(provider.id);
  }

  private reportUnavailable(): void {
    for (const { provider, reason } of this.deps.unavailable) {
      this.deps.log.emit({ type: "provider.failed", provider: provider.id, error: reason, retryable: false, status: "skipped" });
    }
  }

  private eligible(node: GraphNode): boolean {
    return !this.expansionBlocked(node) && this.deps.providers.some((p) => p.supports(node.type));
  }

  private expansionBlocked(node: GraphNode): boolean {
    if (node.tags.some((tag) => NO_EXPAND_TAGS.includes(tag))) return true;
    return node.tags.includes(VIA_SHARED_TAG) && !node.tags.includes(VIA_SHARED_CONFIRMED_TAG);
  }

  /** A host equal to, or below, a host the user explicitly investigated. */
  private underExplicitRoot(node: GraphNode): boolean {
    if (node.type !== "domain" && node.type !== "subdomain") return false;
    for (const root of this.explicitRootHosts) if (node.value === root || node.value.endsWith(`.${root}`)) return true;
    return false;
  }

  /** Nodes first reached at `depth` that may be expanded, most confident first (ties by key for determinism). */
  private frontierAtDepth(depth: number): GraphNode[] {
    return this.deps.graph
      .nodes()
      .filter((node) => node.depth === depth && this.eligible(node))
      .sort((a, b) => b.confidence - a.confidence || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  }

  private plan(frontier: readonly GraphNode[]): Planned[] {
    const planned: Planned[] = [];
    for (const node of frontier) {
      const entity: EntityRef = { type: node.type, value: node.value };
      for (const provider of this.deps.providers) {
        if (provider.supports(node.type) && !this.completed.has(lookupKey(provider.id, entity))) planned.push({ provider, entity });
      }
    }
    return planned;
  }

  private async runWave(frontierSize: number, planned: Planned[]): Promise<void> {
    const { log } = this.deps;
    const wave = ++this.waveCounter;
    log.emit({ type: "wave.started", wave, frontier: frontierSize });

    const batch = planned.slice(0, this.config.perWaveBudget);
    this.skippedByBudget += planned.length - batch.length;
    const touched = new Set<string>();
    for (const { provider } of batch) {
      this.counter(provider.id).total += 1;
      touched.add(provider.id);
    }
    for (const providerId of touched) this.emitProgress(providerId);

    const results = await Promise.all(batch.map((item) => this.submit(item, wave)));
    for (const { entity } of batch) if (entity.type === "ip") this.probedIps.add(nodeKey(entity)); // @fix Q1-1 | author: fixer-01
    for (const result of results) {
      if (result.outcome === "aborted") continue;
      this.attempts += 1;
      if (result.outcome === "ok") this.successes += 1;
    }

    this.postWave();
    log.emit({ type: "wave.finished", wave, nodes: this.nodeCount, edges: this.edgeCount });
    this.deps.onCheckpoint?.(wave, { nodes: this.nodeCount, edges: this.edgeCount });
  }

  private async submit(item: Planned, wave: number): Promise<LookupResult> {
    const signal = this.runAbort?.signal;
    try {
      return await this.deps.queue.submit<LookupJobData, LookupResult>({
        name: LOOKUP_JOB,
        group: item.provider.id,
        data: { investigationId: this.deps.log.investigationId, providerId: item.provider.id, entity: item.entity, wave },
        signal,
      });
    } catch (error) {
      // Aborted while still waiting for a slot: the handler never ran, so settle the bookkeeping here.
      const aborted = isAbortError(error) || (signal?.aborted ?? false);
      this.counter(item.provider.id).done += 1;
      this.emitProgress(item.provider.id);
      if (aborted) return { outcome: "aborted", found: 0 };
      this.deps.log.emit({
        type: "provider.failed",
        provider: item.provider.id,
        entity: item.entity,
        error: describeFailure(error, this.deps.redact).message,
        retryable: true,
        status: "failed",
      });
      return { outcome: "failed", found: 0 };
    }
  }

  private ingestChunk(
    chunk: ProviderOutput,
    provider: Provider,
    parent: EntityRef,
    depth: number,
    found: Set<string>,
    overlap?: Map<string, { total: number; known: number }>,
  ): void {
    const parsed = ProviderOutputSchema.safeParse(chunk);
    if (!parsed.success) {
      this.deps.logger?.(`${provider.id} produced a malformed chunk; dropped`);
      return;
    }
    // @fix Q1-1, Q1-9 | author: fixer-01
    const scoped = this.dropOutOfScopeReverse(this.redactOutput(this.canonicalizeHosts(parsed.data)), provider);
    const output = scoped && this.limitToCapacity(scoped);
    if (!output) return;
    if (overlap && provider.id === LOCAL_TOOLS_PROVIDER_ID) this.countToolOverlap(output, overlap);
    const result = this.deps.graph.ingest(output, { provider: provider.id, parent, depth });
    this.nodeCount += result.addedNodes.length;
    this.edgeCount += result.addedEdges.length;
    this.publish(result, parent, found);
    if (this.nodeCount >= this.config.maxNodes) this.requestStop("max_nodes");
  }

  /**
   * The same host can be typed "domain" by the seed classifier and "subdomain" by a provider (or the reverse).
   * Keep the type the graph already has, so one host never becomes two nodes; evidence keys follow the rename.
   */
  private canonicalizeHosts(output: ProviderOutput): ProviderOutput {
    this.hostTypes ??= new Map(
      this.deps.graph
        .nodes()
        .filter((n) => n.type === "domain" || n.type === "subdomain")
        .map((n) => [n.value, n.type] as const),
    );
    const known = this.hostTypes;
    const renames = new Map<string, string>();
    const fix = <T extends EntityRef>(ref: T): T => {
      if (ref.type !== "domain" && ref.type !== "subdomain") return ref;
      const value = normalizeValue(ref.type, ref.value);
      const existing = known.get(value);
      if (!existing) {
        known.set(value, ref.type);
        return ref;
      }
      if (existing === ref.type) return ref;
      renames.set(nodeKey(ref), `${existing}:${value}`);
      return { ...ref, type: existing };
    };
    const entities = (output.entities ?? []).map((entity) => fix(entity));
    const edges = (output.edges ?? []).map((edge) => ({ ...edge, from: fix(edge.from), to: fix(edge.to) }));
    if (renames.size === 0) return output;
    const rename = (key: string) =>
      key
        .split("|")
        .map((part) => renames.get(part) ?? part)
        .join("|");
    const evidence = (output.evidence ?? []).map((item) => ({ ...item, about: item.about.map(rename) }));
    return { entities, edges, evidence };
  }

  /** @fix U-8 | author: fixer-01 Counts, per local tool, how many returned hostnames the graph already knew (before ingest). */
  private countToolOverlap(output: ProviderOutput, overlap: Map<string, { total: number; known: number }>): void {
    for (const entity of output.entities ?? []) {
      const tool = entity.attrs?.["discoveredBy"];
      if (typeof tool !== "string") continue;
      const stat = overlap.get(tool) ?? { total: 0, known: 0 };
      stat.total += 1;
      if (this.deps.graph.getNodeByKey(nodeKey(entity)) !== undefined) stat.known += 1;
      overlap.set(tool, stat);
    }
  }

  /**
   * @fix U-8 | author: fixer-01
   * After a local-tool lookup: one evidence record per tool on the investigated node, "N returned, M already known
   * (duplicateRatio r)", so a redundant tool is visible in the drawer. It is a note, not new data.
   */
  private recordToolOverlap(provider: Provider, parent: EntityRef, overlap: Map<string, { total: number; known: number }>): void {
    if (provider.id !== LOCAL_TOOLS_PROVIDER_ID || overlap.size === 0) return;
    const evidence = [...overlap.entries()].map(([tool, { total, known }]) => {
      const ratio = total === 0 ? 0 : known / total;
      const redundant = total >= 5 && ratio >= REDUNDANT_TOOL_RATIO;
      // @fix U-11 | author: fixer-01 The expandable provider card shows the same numbers (announced by the progress event that follows).
      const tools = this.toolStates.get(provider.id);
      const current = tools?.get(tool);
      if (tools && current) tools.set(tool, { ...current, duplicateRatio: Math.round(ratio * 100) / 100, ...(redundant ? { redundant: true } : {}) });
      return {
        about: [nodeKey(parent)],
        source: provider.id,
        observedAt: this.deps.now().toISOString(),
        snippet:
          `${tool} (local) returned ${total} hostname(s), ${known} already known (duplicateRatio ${ratio.toFixed(2)})` +
          (redundant ? " - mostly redundant with other sources" : ""),
      };
    });
    const result = this.deps.graph.ingest({ entities: [], edges: [], evidence }, { provider: provider.id, parent: null, depth: 0 });
    this.publish(result, null, new Set());
  }

  /**
   * @fix Q1-9 | author: fixer-01
   * Defence in depth: whatever a provider (or a fixture) puts into evidence snippets, API URLs or labels is passed
   * through redact() before it is emitted over SSE, exported or persisted. Node identity (type/value) is untouched.
   */
  private redactOutput(output: ProviderOutput): ProviderOutput {
    const { redact } = this.deps;
    const clean = (text: string): string => redact(text);
    const evidence = (output.evidence ?? []).map((item) => {
      const snippet = clean(item.snippet);
      const apiUrl = item.apiUrl === undefined ? undefined : clean(item.apiUrl);
      return snippet === item.snippet && apiUrl === item.apiUrl ? item : { ...item, snippet, ...(apiUrl === undefined ? {} : { apiUrl }) };
    });
    const entities = (output.entities ?? []).map((entity) => {
      const label = entity.label === undefined ? undefined : clean(entity.label);
      return label === entity.label ? entity : { ...entity, label };
    });
    return { ...output, entities, evidence };
  }

  /**
   * @fix Q1-1, F1-1 | author: fixer-01
   * Remembers what an explicitly chosen host node owns: always its own host (and everything below it), and its whole
   * registrable domain only when that is a real registrable domain, i.e. neither a public suffix ("com.pl") nor a name
   * on a multi-tenant platform suffix ("acme.github.io", "x.vercel.app", "b.s3.amazonaws.com").
   */
  private noteRootDomain(node: GraphNode): void {
    if (node.type !== "domain" && node.type !== "subdomain") return;
    if (isPublicSuffix(node.value)) return;
    this.ownRootHosts.add(node.value);
    if (!isPlatformHost(node.value)) this.explicitRootDomains.add(registrableDomain(node.value));
  }

  /** @fix F1-1 | author: fixer-01 At or below an owned root host, or inside an owned registrable domain. */
  private inOwnTree(host: string): boolean {
    for (const root of this.ownRootHosts) if (host === root || host.endsWith(`.${root}`)) return true;
    return this.explicitRootDomains.has(registrableDomain(host)) && !isPublicSuffix(host);
  }

  /**
   * @fix Q1-1 | author: fixer-01
   * Reverse-lookup answers ("domains seen on this IP", flagged `viaReverse` by the providers) describe the other
   * tenants of an address, not the investigated organization. They are admitted only when the host lies inside the
   * registrable-domain tree of an explicitly chosen host, or the graph already holds it (forward evidence such as DNS
   * or a certificate put it there). Everything else is dropped here - no node, edge or evidence is ever created, so
   * nothing about an unrelated third party is stored, expanded, exported or counted as an asset of the target.
   */
  private dropOutOfScopeReverse(output: ProviderOutput, provider: Provider): ProviderOutput | null {
    const entities = output.entities ?? [];
    const isReverseHost = (e: { type: NodeType; attrs?: Record<string, unknown> }): boolean =>
      (e.type === "domain" || e.type === "subdomain") && e.attrs?.["viaReverse"] === true;
    if (!entities.some(isReverseHost)) return output;
    const { graph } = this.deps;
    const dropped = new Set<string>();
    const keptEntities = entities.filter((entity) => {
      if (!isReverseHost(entity)) return true;
      const host = normalizeValue(entity.type, entity.value);
      const confirmed = graph.getNodeByKey(`domain:${host}`) !== undefined || graph.getNodeByKey(`subdomain:${host}`) !== undefined;
      if (confirmed || this.inOwnTree(host)) return true;
      dropped.add(nodeKey(entity));
      return false;
    });
    if (dropped.size === 0) return output;
    this.droppedOutOfScope += dropped.size;
    this.deps.logger?.(`${provider.id}: dropped ${dropped.size} reverse-lookup host(s) outside the target's domain tree`);
    const droppedKeys = new Set(dropped);
    const keptEdges = (output.edges ?? []).filter((edge) => {
      const keep = !dropped.has(nodeKey(edge.from)) && !dropped.has(nodeKey(edge.to));
      if (!keep) droppedKeys.add(edgeKey(edge.type, edge.from, edge.to));
      return keep;
    });
    const keptEvidence = (output.evidence ?? []).filter((item) => !item.about.every((key) => droppedKeys.has(key)));
    if (keptEntities.length === 0 && keptEdges.length === 0) return null;
    return { entities: keptEntities, edges: keptEdges, evidence: keptEvidence };
  }

  /** Trims an output so the graph never exceeds maxNodes; returns null if nothing is left to ingest. */
  private limitToCapacity(output: ProviderOutput): ProviderOutput | null {
    const { graph } = this.deps;
    const capacity = Math.max(0, this.config.maxNodes - this.nodeCount);
    const entities = output.entities ?? [];
    const edges = output.edges ?? [];
    const evidence = output.evidence ?? [];

    const fresh: string[] = [];
    const seen = new Set<string>();
    const consider = (ref: EntityRef) => {
      const key = nodeKey(ref);
      if (seen.has(key)) return;
      seen.add(key);
      if (!graph.getNodeByKey(key)) fresh.push(key);
    };
    for (const entity of entities) consider(entity);
    for (const edge of edges) {
      consider(edge.from);
      consider(edge.to);
    }
    if (fresh.length <= capacity) return output;

    const admitted = new Set(fresh.slice(0, capacity));
    const allowed = (ref: EntityRef) => {
      const key = nodeKey(ref);
      return admitted.has(key) || graph.getNodeByKey(key) !== undefined;
    };
    const keptEntities = entities.filter(allowed);
    const keptEdges = edges.filter((edge) => allowed(edge.from) && allowed(edge.to));
    const keptKeys = new Set<string>([
      ...keptEntities.map(nodeKey),
      ...keptEdges.flatMap((edge) => [nodeKey(edge.from), nodeKey(edge.to), edgeKey(edge.type, edge.from, edge.to)]),
    ]);
    const keptEvidence = evidence.filter((item) => item.about.some((key) => keptKeys.has(key)));
    if (keptEntities.length === 0 && keptEdges.length === 0) return null;
    return { entities: keptEntities, edges: keptEdges, evidence: keptEvidence };
  }

  /** Tags shared infrastructure on freshly ingested nodes (no event: the caller publishes the final node). */
  private applySharedTag(node: GraphNode): GraphNode {
    if (node.tags.includes(SHARED_INFRA_TAG)) return node;
    const verdict = this.deps.classifySharedInfra(node);
    if (!verdict.shared) return node;
    let tagged = this.deps.graph.addTag(node.id, SHARED_INFRA_TAG) ?? node;
    if (verdict.kind) tagged = this.deps.graph.addTag(node.id, verdict.kind) ?? tagged;
    return tagged;
  }

  private publish(result: IngestResult, parent: EntityRef | null, found: Set<string>): void {
    const { log, graph } = this.deps;
    const parentId = parent ? (graph.getNodeByKey(nodeKey(parent))?.id ?? null) : null;
    for (const added of result.addedNodes) {
      const node = this.applySharedTag(added);
      found.add(node.id);
      this.noteDiscoverer(node.id, parentId);
      log.emit({ type: "node.added", node, parentId: node.id === parentId ? null : parentId });
    }
    for (const updated of result.updatedNodes) {
      const node = this.applySharedTag(updated);
      found.add(node.id);
      this.noteDiscoverer(node.id, parentId);
      log.emit({ type: "node.updated", node });
    }
    for (const edge of result.addedEdges) log.emit({ type: "edge.added", edge });
    for (const edge of result.updatedEdges) log.emit({ type: "edge.updated", edge });
    if (parentId) found.delete(parentId);
  }

  private noteDiscoverer(nodeId: string, parentId: string | null): void {
    if (!parentId || parentId === nodeId) return;
    const set = this.discoverers.get(nodeId);
    if (set) set.add(parentId);
    else this.discoverers.set(nodeId, new Set([parentId]));
  }

  /** Tags a node and announces the change. Returns false if it was already tagged. */
  private tagAndAnnounce(id: string, tags: readonly string[]): boolean {
    const { graph, log } = this.deps;
    const before = graph.getNode(id);
    if (!before || tags.every((tag) => before.tags.includes(tag))) return false;
    let node: GraphNode = before;
    for (const tag of tags) node = graph.addTag(id, tag) ?? node;
    log.emit({ type: "node.updated", node });
    return true;
  }

  /** Housekeeping after a wave. Reads the graph once; the guards below share that view. */
  private postWave(): void {
    const { graph } = this.deps;
    const nodes = graph.nodes();
    const edges = graph.edges();
    this.sweepSharedInfra(nodes, edges);
    this.guardWildcards(nodes, edges);
  }

  /**
   * Classifies every untagged node, spreads "shared" from an ASN through its announced netblocks to the IPs
   * inside them, and finally marks everything that was discovered ONLY through shared nodes (other tenants of
   * a CDN address found by reverse lookups) as `via-shared` so it is not expanded either.
   */
  private sweepSharedInfra(nodes: readonly GraphNode[], edges: readonly GraphEdge[]): void {
    const shared = new Set<string>();
    for (const node of nodes) {
      if (node.tags.includes(SHARED_INFRA_TAG)) {
        shared.add(node.id);
        continue;
      }
      const verdict = this.deps.classifySharedInfra(node);
      if (!verdict.shared) continue;
      this.tagAndAnnounce(node.id, verdict.kind ? [SHARED_INFRA_TAG, verdict.kind] : [SHARED_INFRA_TAG]);
      shared.add(node.id);
    }

    const sharedAsns = new Set(nodes.filter((n) => n.type === "asn" && shared.has(n.id)).map((n) => n.id));
    if (sharedAsns.size > 0) {
      const netblocks = new Set(edges.filter((e) => e.type === "announced_by" && sharedAsns.has(e.target)).map((e) => e.source));
      const spread = new Set<string>(netblocks);
      for (const edge of edges) if (edge.type === "within_netblock" && netblocks.has(edge.target)) spread.add(edge.source);
      for (const id of spread) {
        this.tagAndAnnounce(id, [SHARED_INFRA_TAG]);
        shared.add(id);
      }
    }

    // @fix Q1-1 | author: fixer-01
    // Fail closed: an IP that was looked up but still has no ASN attribution (ASN providers failed or timed out)
    // cannot be shown to be the organization's own address, so it is treated as shared.
    // @fix F1-7 | author: fixer-01 Labelled "asn-unknown" (could not be attributed), not as a known shared network.
    for (const id of this.unattributedProbedIps(nodes, edges)) {
      if (shared.has(id)) continue;
      this.tagAndAnnounce(id, [ASN_UNKNOWN_TAG]);
      shared.add(id);
    }

    // Tenants: nodes whose every discoverer is shared (or itself a tenant). Exempt: explicit roots, hosts under
    // an explicit root's name, and nodes already confirmed by a lookup from a non-shared node.
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const exempt = (id: string): boolean => {
      const node = byId.get(id);
      return this.explicitRoots.has(id) || (node !== undefined && (this.underExplicitRoot(node) || node.tags.includes(VIA_SHARED_CONFIRMED_TAG)));
    };
    const tainted = new Set([...shared].filter((id) => !this.explicitRoots.has(id)));
    for (let grew = tainted.size > 0; grew; ) {
      grew = false;
      for (const [child, parents] of this.discoverers) {
        if (tainted.has(child) || exempt(child)) continue;
        if (!TENANT_TYPES.has(byId.get(child)?.type ?? "url")) continue; // @fix F1-7 | author: fixer-01
        if ([...parents].every((parent) => tainted.has(parent))) {
          tainted.add(child);
          grew = true;
        }
      }
    }
    for (const id of tainted) if (!shared.has(id)) this.tagAndAnnounce(id, [VIA_SHARED_TAG]);

    // Lift: a host tagged earlier that now has a discoverer outside the tainted set (or sits under the
    // investigated domain) was confirmed independently of the shared address.
    for (const node of nodes) {
      if (!node.tags.includes(VIA_SHARED_TAG) || node.tags.includes(VIA_SHARED_CONFIRMED_TAG) || tainted.has(node.id)) continue;
      this.tagAndAnnounce(node.id, [VIA_SHARED_CONFIRMED_TAG]);
    }
  }

  /** @fix Q1-1 | author: fixer-01 Ids of probed IP nodes with no ASN (own attrs, or netblock -> announced_by -> asn). */
  private unattributedProbedIps(nodes: readonly GraphNode[], edges: readonly GraphEdge[]): string[] {
    const probed = nodes.filter((n) => n.type === "ip" && this.probedIps.has(n.key));
    if (probed.length === 0) return [];
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const asnOfNetblock = new Set<string>();
    for (const edge of edges) {
      if (edge.type === "announced_by" && byId.get(edge.target)?.type === "asn") asnOfNetblock.add(edge.source);
    }
    const attributed = new Set<string>();
    for (const edge of edges) {
      if (edge.type === "within_netblock" && (asnOfNetblock.has(edge.target) || hasAsnAttr(byId.get(edge.target)))) attributed.add(edge.source);
      else if (byId.get(edge.target)?.type === "asn" && byId.has(edge.source)) attributed.add(edge.source);
    }
    return probed.filter((n) => !hasAsnAttr(n) && !attributed.has(n.id)).map((n) => n.id);
  }

  /** Marks subdomains that all resolve to the single address of a wildcard record so they are not expanded. */
  private guardWildcards(nodes: readonly GraphNode[], edges: readonly GraphEdge[]): void {
    const subdomains = nodes.filter((n) => n.type === "subdomain" && !n.tags.includes(WILDCARD_TAG));
    if (subdomains.length < MIN_WILDCARD_GROUP) return;
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const subIds = new Set(subdomains.map((n) => n.id));
    const parentOf = new Map<string, string>();
    const ipsOf = new Map<string, Set<string>>();
    for (const edge of edges) {
      if (edge.type === "subdomain_of" && subIds.has(edge.source)) parentOf.set(edge.source, edge.target);
      else if (edge.type === "resolves_to" && subIds.has(edge.source)) {
        const target = byId.get(edge.target);
        if (target?.type !== "ip") continue;
        const set = ipsOf.get(edge.source) ?? new Set<string>();
        set.add(target.value);
        ipsOf.set(edge.source, set);
      }
    }
    const groups = new Map<string, GraphNode[]>();
    for (const sub of subdomains) {
      const parent = parentOf.get(sub.id);
      if (!parent || !ipsOf.has(sub.id)) continue;
      const group = groups.get(parent);
      if (group) group.push(sub);
      else groups.set(parent, [sub]);
    }
    for (const members of groups.values()) {
      if (members.length < MIN_WILDCARD_GROUP) continue;
      const verdict = this.deps.detectWildcard(members.map((m) => ({ name: m.value, ips: [...(ipsOf.get(m.id) ?? [])] })));
      if (!verdict.wildcard || !verdict.ip) continue;
      for (const member of members) {
        const ips = ipsOf.get(member.id);
        if (ips && ips.size === 1 && ips.has(verdict.ip)) this.tagAndAnnounce(member.id, [WILDCARD_TAG]);
      }
    }
  }

  private summarize(kind: "run" | "extra", note?: string): RunSummary {
    const summary = this.summarizeCore(kind, note);
    return this.attempts > 0 && this.successes === 0 ? { ...summary, allLookupsFailed: true } : summary;
  }

  private summarizeCore(kind: "run" | "extra", note?: string): RunSummary {
    const base = { nodes: this.nodeCount, edges: this.edgeCount };
    if (this.externalSignal?.aborted) return { ...base, status: "cancelled", reason: "Cancelled by the user" };
    if (kind === "run" && this.attempts > 0 && this.successes === 0) {
      return { ...base, status: "failed", reason: "Every provider lookup failed" };
    }
    if (this.stopReason === "max_nodes" || this.nodeCount >= this.config.maxNodes) {
      return { ...base, status: "finished", reason: `Stopped at the node limit (${this.config.maxNodes})` };
    }
    if (this.skippedByBudget > 0) {
      return { ...base, status: "finished", reason: `Per-wave budget skipped ${this.skippedByBudget} lookups` };
    }
    // @fix Q1-1 | author: fixer-01 Tell the user that reverse-lookup tenants were not imported.
    const dropNote =
      this.droppedOutOfScope > 0 ? `Ignored ${this.droppedOutOfScope} reverse-lookup host(s) outside the target's domain tree` : undefined;
    const reason = note ?? dropNote;
    return { ...base, status: "finished", ...(reason ? { reason } : {}) };
  }
}
