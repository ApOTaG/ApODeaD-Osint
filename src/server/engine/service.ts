// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import type { HttpClient } from "../core/http";
import { AppError } from "../core/errors";
import type { SeedClassification } from "../core/seed";
import {
  CreateInvestigationSchema,
  GraphSnapshotSchema,
  InvestigationConfigSchema,
  InvestigationStatusSchema,
  SeedTypeSchema,
  type CreateInvestigationInput,
  type EvidenceRecord,
  type GraphNode,
  type GraphSnapshot,
  type InvestigationConfig,
  type InvestigationEvent,
  type InvestigationRecord,
} from "../core/types";
import { RejectionThrottle, type AuditEntry, type AuditLog, type RejectionThrottleOptions } from "../db/audit";
import { forEachEventAfter, type InvestigationSummaryRow, type Repos } from "../db/repos";
import type { FixtureStore, Provider } from "../providers/types";
import type { ProviderRegistry, StatusContext } from "../providers/registry";
import {
  ExpansionEngine,
  LOOKUP_JOB,
  type EngineState,
  type GraphPort,
  type LookupJobData,
  type LookupResult,
  type RunSummary,
  type SharedInfraVerdict,
} from "./expand";
import { EventLog, scanLookups, snapshotFromEvents, type LookupHistory } from "./events";
import { abortableSleep, createFixtureProvider, offlineHttp } from "./fixtures";
import type { Queue } from "./queue/types";
import { createDefaultServiceDeps, createProviderContext } from "./providerContext";

export interface ClientIdentity {
  id: string;
  ip: string;
  /** @fix U-1 | author: fixer-01 Digest of the verified session cookie id; the investigations it creates belong to it. */
  owner?: string | null;
}

export interface InvestigationService {
  /**
   * Validates, enforces the scope gate, audits, then starts the investigation in the background. Untyped
   * objects are accepted on purpose: the service re-validates and audits rejected requests itself.
   */
  create(input: CreateInvestigationInput | Readonly<Record<string, unknown>>, client: ClientIdentity): Promise<InvestigationRecord>;
  get(id: string): Promise<{ investigation: InvestigationRecord; snapshot: GraphSnapshot } | null>;
  getRecord(id: string): Promise<InvestigationRecord | null>;
  /**
   * Evidence attached to one node id or edge id of an investigation, without shipping the whole snapshot.
   * Throws AppError 404 when the investigation or the node/edge is unknown.
   */
  evidenceFor(id: string, nodeOrEdgeId: string): Promise<EvidenceRecord[]>;
  /**
   * @fix U-1 | author: fixer-01 `owner` undefined lists everything (PUBLIC_HISTORY), a digest lists that owner's
   * investigations, null (an unverified client) lists nothing.
   */
  list(limit?: number, owner?: string | null): Promise<InvestigationRecord[]>;
  /** @fix U-1 | author: fixer-01 Owner digest; null when unowned, undefined when the investigation does not exist. */
  ownerOf(id: string): Promise<string | null | undefined>;
  /**
   * Replays the stored events after `afterSeq` (all of them, across every run of the investigation), then
   * streams live ones. `onEvent` may return a promise: replay waits for it, which is how consumers apply
   * backpressure. Resolves when the stream is complete (the latest event is a finished run and nothing is
   * running), when `signal` aborts, when `onEvent` throws, or when a live consumer falls too far behind (it
   * is dropped and can resume from its last seq).
   */
  subscribe(
    id: string,
    afterSeq: number,
    onEvent: (event: InvestigationEvent) => void | Promise<void>,
    signal: AbortSignal,
  ): Promise<void>;
  /** @fix U-12 | author: fixer-01 Says whether a run started and, if not, why. Errors (limit, unknown node) still throw. */
  expand(id: string, nodeId: string, client: ClientIdentity): Promise<ExpandOutcome>;
  /** If the investigation is still running, the retry is queued and starts when the run ends. */
  retryProvider(id: string, providerId: string, client: ClientIdentity): Promise<void>;
  cancel(id: string, client: ClientIdentity): Promise<void>;
  events(id: string): Promise<InvestigationEvent[]>;
  /** Writes an audit row for a request that was refused before it reached the service (bad body, ...). */
  recordRejection(client: ClientIdentity, detail: string): void;
}

/** @fix U-12 | author: fixer-01 Result of POST .../expand. */
export interface ExpandOutcome {
  /** A run was started; its events follow on the event stream. */
  started: boolean;
  /** Providers that will run (started) or that support the node type (not started). */
  providers: string[];
  /** Plain-language reason when nothing was started. */
  reason?: string;
}

export interface ServiceDeps {
  repos: Repos;
  audit: AuditLog;
  queue: Queue;
  registry: ProviderRegistry;
  statusContext?: StatusContext;
  fixtures: FixtureStore;
  classifySeed(input: string, opts?: { allowDocumentation?: boolean }): SeedClassification;
  createGraph(): GraphPort;
  graphFromSnapshot(snapshot: GraphSnapshot): GraphPort;
  createHttp(provider: Provider): HttpClient;
  getApiKey(envName: string): string | undefined;
  classifySharedInfra(node: GraphNode): SharedInfraVerdict;
  detectWildcard(subdomains: { name: string; ips: string[] }[]): { wildcard: boolean; ip?: string };
  redact(input: unknown): string;
  /** True when the server itself runs in demo mode (DEMO_MODE=1). */
  demoMode(): boolean;
  now(): Date;
  newId(): string;
  /** Pause used by demo fixtures; defaults to a real timer. */
  sleep?(ms: number, signal: AbortSignal): Promise<void>;
  /** Concurrent investigations allowed per process (running + reopened + being created). */
  maxActive?: number;
  /** Live events a subscriber may fall behind before it is dropped. */
  subscribeQueueLimit?: number;
  /** Per provider lookup deadline. */
  lookupTimeoutMs?: number;
  /** Limits for audit rows of invalid requests (accepted and refused-seed requests are always recorded). */
  rejectionAudit?: RejectionThrottleOptions;
  logger?(message: string, meta?: Record<string, unknown>): void;
}

export const DEFAULT_MAX_ACTIVE = 5;
export const DEFAULT_SUBSCRIBE_QUEUE_LIMIT = 5_000;
/** Never hit one provider with more simultaneous requests than this, whatever its rate limit says. */
export const MAX_PROVIDER_CONCURRENCY = 4;
const REPLAY_PAGE = 500;
/** Rebuilt graphs of finished investigations kept for evidence reads (keyed by id + last event seq). */
const EVIDENCE_CACHE_ENTRIES = 3;
const MAX_DEFERRED_RETRIES = 12;
/** @fix Q1-16 | author: fixer-01 Expansions allowed per investigation over its lifetime (each is audited and logged). */
export const MAX_EXPANDS_PER_INVESTIGATION = 50;
/** @fix Q1-16 | author: fixer-01 A repeated expand of the same node inside this window is coalesced into the first. */
export const EXPAND_COALESCE_MS = 30_000;
const MAX_TRACKED_EXPANDS = 1_000;
const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;
const MAX_SEED_AUDIT_LENGTH = 253;
const MIN_STATEMENT_LENGTH = 10;
/** @fix Q1-7 | author: fixer-01 The statement must contain real words, not just 10 characters of anything. */
const MIN_STATEMENT_ALNUM = 5;

/**
 * @fix Q1-7 | author: fixer-01
 * Canonical form of the scope statement used for the length/content check and stored in the audit log: NFC,
 * invisible and format characters (zero-width, bidi, soft hyphen, BOM: \p{Cf}) and control characters removed, every
 * Unicode space (\p{Z}, including NBSP) and whitespace run folded to one ASCII space.
 */
export function normalizeScopeStatement(raw: string): string {
  return raw
    .normalize("NFC")
    .replace(/[\t\n\r\u0085\u2028\u2029]/gu, " ")
    .replace(/[\p{Cf}\p{Cc}]/gu, "")
    .replace(/[\p{Z}\s]+/gu, " ")
    .trim();
}

/** True when a normalized statement is long enough and contains at least five letters or digits. */
export function isMeaningfulStatement(statement: string): boolean {
  return statement.length >= MIN_STATEMENT_LENGTH && (statement.match(/[\p{L}\p{N}]/gu)?.length ?? 0) >= MIN_STATEMENT_ALNUM;
}

interface Runtime {
  id: string;
  config: InvestigationConfig;
  graph: GraphPort;
  log: EventLog;
  engine: ExpansionEngine;
  abort: AbortController;
  history: LookupHistory;
  /** Set when events can no longer be persisted; the run is stopped and reported as failed. */
  flags: { persistFailed: boolean };
}

/** A validated command: `launch` starts it, `discard` undoes the preparation if it will not run. */
interface PreparedCommand {
  launch(): void;
  discard(): void;
  /** @fix Q1-16 | author: fixer-01 Nothing will run (coalesced duplicate): no audit row is written either. */
  silent?: boolean;
  /** @fix U-12 | author: fixer-01 What the caller of an expand is told. */
  outcome?: ExpandOutcome;
}

/** @fix U-9 | author: fixer-01 Optional capability of a provider that can explain why it is unavailable (duck-typed, like isAvailable). */
async function explainSkip(provider: Provider, logger: ServiceDeps["logger"]): Promise<string | undefined> {
  const candidate = provider as Provider & { explainUnavailable?: () => Promise<string> };
  if (typeof candidate.explainUnavailable !== "function") return undefined;
  try {
    return (await candidate.explainUnavailable()).slice(0, 400);
  } catch (error) {
    logger?.("provider skip explanation failed", { provider: provider.id, error: String(error) });
    return undefined;
  }
}

interface Resolved {
  active: Provider[];
  unavailable: { provider: Provider; reason: string }[];
}

const notFound = () => new AppError("not_found", "Investigation not found.", 404);
const targetNotFound = () => new AppError("not_found", "Node or edge not found.", 404);
const busy = () => new AppError("busy", "The investigation is still running.", 409);

function describeIssues(error: { issues: readonly { path: PropertyKey[]; message: string }[] }): string {
  const parts = error.issues.slice(0, 3).map((issue) => {
    const path = issue.path.map(String).join(".");
    return path ? `${path}: ${issue.message}` : issue.message;
  });
  return `Invalid request: ${parts.join("; ")}`;
}

export function providerConcurrency(provider: Provider): number {
  const burst = provider.rateLimit.burst ?? provider.rateLimit.requests;
  return Math.max(1, Math.min(MAX_PROVIDER_CONCURRENCY, Math.ceil(burst)));
}

export function createInvestigationService(deps: ServiceDeps): InvestigationService {
  return new DefaultInvestigationService(deps);
}

class DefaultInvestigationService implements InvestigationService {
  private readonly runtimes = new Map<string, Runtime>();
  /** Slots claimed by create/reopen calls that have not registered their runtime yet. */
  private reserved = 0;
  /** Retries requested while a run was active: investigation id -> provider id -> requesting client. */
  private readonly deferredRetries = new Map<string, Map<string, ClientIdentity>>();
  /** @fix Q1-16 | author: fixer-01 `<investigation>:<node>` -> time of the last accepted expand (insertion ordered, bounded). */
  private readonly recentExpands = new Map<string, number>();
  private readonly maxActive: number;
  private readonly rejections: RejectionThrottle;
  private readonly evidenceGraphs = new Map<string, GraphPort>();

  constructor(private readonly deps: ServiceDeps) {
    this.maxActive = deps.maxActive ?? DEFAULT_MAX_ACTIVE;
    this.rejections = new RejectionThrottle(deps.rejectionAudit);
    deps.queue.process<LookupJobData, LookupResult>(LOOKUP_JOB, async (data, signal) => {
      const runtime = this.runtimes.get(data.investigationId);
      return runtime ? runtime.engine.lookup(data, signal) : { outcome: "aborted", found: 0 };
    });
    for (const provider of deps.registry.all()) deps.queue.setGroupLimit(provider.id, providerConcurrency(provider));
    this.recoverInterrupted();
  }

  // ---- commands ----

  async create(input: CreateInvestigationInput | Readonly<Record<string, unknown>>, client: ClientIdentity): Promise<InvestigationRecord> {
    const parsed = CreateInvestigationSchema.safeParse(input);
    if (!parsed.success) {
      const scopeProblem = parsed.error.issues.some((issue) => issue.path[0] === "scope");
      this.auditRejected({
        client,
        seed: rawSeedOf(input),
        detail: scopeProblem ? "scope confirmation missing or invalid" : "invalid request",
      });
      throw scopeProblem
        ? new AppError("scope_required", "A valid scope confirmation (basis, statement and explicit authorization) is required.", 400)
        : new AppError("invalid_request", describeIssues(parsed.error), 400);
    }
    const { seed, scope: rawScope, config: requested } = parsed.data;
    // @fix Q1-7 | author: fixer-01 Invisible characters never count toward the length and never reach the audit log.
    const scope = { ...rawScope, statement: normalizeScopeStatement(rawScope.statement) };
    const scopeAudit = { scopeBasis: scope.basis, scopeStatement: scope.statement };

    if (!isMeaningfulStatement(scope.statement)) {
      this.auditRejected({ client, seed, detail: "scope statement too short", ...scopeAudit });
      throw new AppError(
        "scope_required",
        "Describe the authorization in the scope statement (at least 10 characters, including at least 5 letters or digits).",
        400,
      );
    }

    const config = InvestigationConfigSchema.parse({
      ...requested,
      ...(requested?.providers ? { providers: [...new Set(requested.providers)] } : {}),
      demo: Boolean(requested?.demo) || this.deps.demoMode(),
    });
    // Documentation ranges are only seedable in demo mode (fixtures, no network); live stays strict.
    const classified = this.deps.classifySeed(seed, { allowDocumentation: config.demo });
    if (!classified.ok) {
      this.audit({ action: "refused", client, seed, detail: classified.code, ...scopeAudit });
      throw new AppError(classified.code, classified.message, 422);
    }

    const unknown = (config.providers ?? []).filter((id) => !this.deps.registry.get(id));
    if (unknown.length > 0) {
      this.auditRejected({ client, seed, normalizedSeed: classified.normalized, detail: "unknown provider", ...scopeAudit });
      throw new AppError("unknown_provider", `Unknown provider: ${unknown.slice(0, 3).join(", ")}`, 400);
    }

    // Check and reserve in one synchronous step: concurrent calls cannot all pass the check.
    let release: () => void;
    try {
      release = this.reserveSlot();
    } catch (error) {
      // @fix Q1-16 | author: fixer-01 Throttled like every other rejection: a flood of refused creates cannot grow the table.
      this.auditRejected({ client, seed, normalizedSeed: classified.normalized, detail: "too many active investigations", ...scopeAudit });
      throw error;
    }

    const id = this.deps.newId();
    try {
      const resolved = await this.resolveProviders(config);
      // The audit row is committed (synchronously) before the investigation exists or any work starts.
      this.audit({
        action: "created",
        client,
        seed,
        normalizedSeed: classified.normalized,
        seedType: classified.seedType,
        investigationId: id,
        ...scopeAudit,
      });
      let runtime: Runtime;
      try {
        this.deps.repos.investigations.insert({
          id,
          seed: classified.normalized,
          seedType: classified.seedType,
          status: "pending",
          configJson: JSON.stringify(config),
          createdAt: this.deps.now().toISOString(),
          ownerId: client.owner ?? null,
        });
        runtime = this.register(id, config, this.deps.createGraph(), emptyHistory(), 0, resolved);
      } catch (error) {
        this.auditQuietly({ action: "rejected", client, seed, investigationId: id, detail: "startup failed after creation was recorded" });
        throw error;
      }
      this.start(runtime, () =>
        runtime.engine.run({ input: classified.normalized, seedType: classified.seedType, entity: classified.entity }, runtime.abort.signal),
      );
    } finally {
      release();
    }
    return this.requireRecord(id);
  }

  recordRejection(client: ClientIdentity, detail: string): void {
    this.auditRejected({ client, seed: "", detail });
  }

  async expand(id: string, nodeId: string, client: ClientIdentity): Promise<ExpandOutcome> {
    const prepared = await this.guarded("expand", id, client, nodeId, async () => {
      // @fix Q1-16 | author: fixer-01 Per-investigation cap, and duplicates of a recent expand are coalesced.
      if (this.seedKnown(id) && this.expandCount(id) >= MAX_EXPANDS_PER_INVESTIGATION) {
        throw new AppError(
          "expand_limit",
          `This investigation reached its limit of ${MAX_EXPANDS_PER_INVESTIGATION} expansions. Start a new investigation instead.`,
          429,
        );
      }
      const expandKey = `${id}:${nodeId}`;
      const previous = this.recentExpands.get(expandKey);
      if (previous !== undefined && this.deps.now().getTime() - previous < EXPAND_COALESCE_MS) {
        // @fix U-12 | author: fixer-01 Said out loud instead of a silent 202.
        return {
          launch: () => {},
          discard: () => {},
          silent: true,
          outcome: { started: false, providers: [], reason: `This node was expanded a moment ago (within ${EXPAND_COALESCE_MS / 1000} seconds). Wait for that run to finish or try again shortly.` },
        };
      }
      const runtime = await this.reopen(id);
      if (!runtime.graph.getNode(nodeId)) {
        this.runtimes.delete(id);
        throw new AppError("node_not_found", "Node not found in this investigation.", 404);
      }
      // @fix U-12 | author: fixer-01 Do not start a run that cannot do anything, and say why.
      const preview = runtime.engine.previewExpand(nodeId);
      if (preview && (preview.supported.length === 0 || preview.planned.length === 0)) {
        this.runtimes.delete(id);
        const reason =
          preview.supported.length === 0
            ? `No data source supports ${preview.type} nodes, so there is nothing to expand for ${preview.value}.`
            : `Every data source that supports ${preview.type} nodes (${preview.supported.join(", ")}) has already looked this up, so there is nothing new to fetch. If one of them failed, retry it from the provider panel.`;
        return { launch: () => {}, discard: () => {}, silent: true, outcome: { started: false, providers: preview.supported, reason } };
      }
      this.noteExpand(expandKey);
      return {
        outcome: { started: true, providers: preview?.planned ?? [] },
        // @fix F1-11 | author: fixer-01 Only a run that is still going or that delivered something keeps the coalescing
        // entry; a failed, cancelled or errored attempt must not turn the user's retry into a silent no-op.
        launch: () =>
          this.start(runtime, async () => {
            try {
              const summary = await runtime.engine.expandNode(nodeId, runtime.abort.signal);
              if (summary.status !== "finished" || summary.allLookupsFailed) this.recentExpands.delete(expandKey);
              return summary;
            } catch (error) {
              this.recentExpands.delete(expandKey);
              throw error;
            }
          }),
        discard: () => {
          this.recentExpands.delete(expandKey);
          this.runtimes.delete(id);
        },
      };
    });
    prepared.launch();
    return prepared.outcome ?? { started: true, providers: [] };
  }

  /** @fix Q1-16 | author: fixer-01 Audited expansions of one investigation (survives restarts, bounded by the cap). */
  private expandCount(id: string): number {
    return this.deps.audit.forInvestigation(id).filter((row) => row.action === "expand").length;
  }

  private noteExpand(key: string): void {
    this.recentExpands.delete(key);
    this.recentExpands.set(key, this.deps.now().getTime());
    for (const oldest of this.recentExpands.keys()) {
      if (this.recentExpands.size <= MAX_TRACKED_EXPANDS) break;
      this.recentExpands.delete(oldest);
    }
  }

  async retryProvider(id: string, providerId: string, client: ClientIdentity): Promise<void> {
    const prepared = await this.guarded("retry", id, client, providerId, async () => {
      if (!this.deps.repos.investigations.get(id)) throw notFound();
      if (this.runtimes.has(id)) return this.deferRetry(id, providerId, client);
      return this.prepareRetry(id, providerId);
    });
    prepared.launch();
  }

  async cancel(id: string, client: ClientIdentity): Promise<void> {
    const prepared = await this.guarded("cancel", id, client, "", async () => {
      if (!this.deps.repos.investigations.get(id)) throw notFound();
      return {
        launch: () => {
          this.deferredRetries.delete(id);
          this.runtimes.get(id)?.abort.abort();
        },
        discard: () => {},
      };
    });
    prepared.launch();
  }

  // ---- queries ----

  async get(id: string): Promise<{ investigation: InvestigationRecord; snapshot: GraphSnapshot } | null> {
    const row = this.deps.repos.investigations.get(id);
    if (!row) return null;
    const runtime = this.runtimes.get(id);
    return {
      investigation: this.toRecord(row, runtime),
      snapshot: runtime ? runtime.graph.snapshot() : this.loadSnapshot(id),
    };
  }

  async evidenceFor(id: string, nodeOrEdgeId: string): Promise<EvidenceRecord[]> {
    const row = this.deps.repos.investigations.get(id);
    if (!row) throw notFound();
    const runtime = this.runtimes.get(id);
    const graph = runtime ? runtime.graph : this.evidenceGraph(id, row.lastSeq);
    if (!graph.getNode(nodeOrEdgeId) && !graph.getEdge(nodeOrEdgeId)) throw targetNotFound();
    return graph.evidenceFor(nodeOrEdgeId);
  }

  async getRecord(id: string): Promise<InvestigationRecord | null> {
    const row = this.deps.repos.investigations.get(id);
    return row ? this.toRecord(row, this.runtimes.get(id)) : null;
  }

  async list(limit = DEFAULT_LIST_LIMIT, owner?: string | null): Promise<InvestigationRecord[]> {
    const bounded = Math.min(MAX_LIST_LIMIT, Math.max(1, Math.floor(limit)));
    if (owner === null) return [];
    const { investigations } = this.deps.repos;
    const rows = owner === undefined ? investigations.list(bounded) : investigations.listByOwner(owner, bounded);
    return rows.map((row) => this.toRecord(row, this.runtimes.get(row.id)));
  }

  async ownerOf(id: string): Promise<string | null | undefined> {
    return this.deps.repos.investigations.getOwner(id);
  }

  async events(id: string): Promise<InvestigationEvent[]> {
    if (!this.deps.repos.investigations.get(id)) throw notFound();
    this.runtimes.get(id)?.log.flush();
    return this.readEvents(id);
  }

  subscribe(
    id: string,
    afterSeq: number,
    onEvent: (event: InvestigationEvent) => void | Promise<void>,
    signal: AbortSignal,
  ): Promise<void> {
    const { repos } = this.deps;
    if (!repos.investigations.get(id)) return Promise.reject(notFound());
    if (signal.aborted) return Promise.resolve();

    const runtime = this.runtimes.get(id);
    runtime?.log.flush();
    // Stored events up to `upTo` are replayed from the database; everything newer arrives through the listener,
    // registered in the same synchronous step, so nothing can fall between the two.
    const upTo = runtime ? runtime.log.lastSeq : repos.events.maxSeq(id);
    const queueLimit = this.deps.subscribeQueueLimit ?? DEFAULT_SUBSCRIBE_QUEUE_LIMIT;

    let last = Math.max(0, Math.floor(afterSeq));
    let stop = false;
    let wake: (() => void) | null = null;
    // Ends the stream even while the consumer is stuck inside its own callback.
    let haltNow: () => void = () => {};
    const halted = new Promise<void>((resolve) => {
      haltNow = resolve;
    });
    const halt = () => {
      stop = true;
      haltNow();
      wake?.();
    };
    const live: InvestigationEvent[] = [];
    const unsubscribe = runtime
      ? runtime.log.subscribe((event) => {
          if (event.seq <= upTo) return;
          live.push(event);
          if (live.length > queueLimit) halt(); // consumer too slow: drop it, it can resume from its last seq
          wake?.();
        })
      : () => {};
    const onAbort = halt;
    signal.addEventListener("abort", onAbort, { once: true });

    const deliver = async (event: InvestigationEvent) => {
      if (event.seq <= last) return;
      last = event.seq;
      const delivery = Promise.resolve(onEvent(event));
      delivery.catch(() => undefined); // a callback abandoned by halt() must not surface as unhandled
      await Promise.race([delivery, halted]);
    };

    return (async () => {
      try {
        let cursor = last;
        while (!stop && cursor < upTo) {
          const page = repos.events.after(id, cursor, REPLAY_PAGE);
          const tail = page[page.length - 1];
          if (!tail) break;
          for (const event of page) {
            if (stop || event.seq > upTo) break;
            await deliver(event);
          }
          cursor = tail.seq;
        }
        if (!runtime) return; // nothing is running: the stored history is the whole story
        while (!stop) {
          const event = live.shift();
          if (!event) {
            await new Promise<void>((resolve) => {
              wake = resolve;
              if (stop || live.length > 0) resolve();
            });
            wake = null;
            continue;
          }
          await deliver(event);
          if (event.type === "investigation.finished") return;
        }
      } catch (error) {
        // The consumer is gone (its callback threw) or the replay could not be read.
        this.deps.logger?.("event stream ended early", { id, error: this.deps.redact(error) });
      } finally {
        unsubscribe();
        signal.removeEventListener("abort", onAbort);
      }
    })();
  }

  // ---- runtime management ----

  private audit(entry: Omit<AuditEntry, "clientId" | "clientIp"> & { client: ClientIdentity }): void {
    const { client, ...rest } = entry;
    this.deps.audit.record({ ...rest, clientId: client.id, clientIp: client.ip, seed: rest.seed.slice(0, MAX_SEED_AUDIT_LENGTH) }, this.deps.now());
  }

  /** For follow-up records on an already failing path: never mask the original error. */
  private auditQuietly(entry: Omit<AuditEntry, "clientId" | "clientIp"> & { client: ClientIdentity }): void {
    try {
      this.audit(entry);
    } catch (error) {
      this.deps.logger?.("audit write failed", { error: this.deps.redact(error) });
    }
  }

  /**
   * Audit row for a request that never got through validation. Throttled per client and globally because the
   * table is append-only; notices summarise what was dropped.
   */
  private auditRejected(entry: Omit<AuditEntry, "clientId" | "clientIp" | "action"> & { client: ClientIdentity }): void {
    const decision = this.rejections.decide(entry.client.id, this.deps.now().getTime());
    for (const notice of decision.notices) this.auditQuietly({ action: "rejected", client: entry.client, seed: "", detail: notice });
    if (decision.write) this.auditQuietly({ ...entry, action: "rejected" });
  }

  /**
   * Validates a command, writes its audit row (before anything starts), and returns the prepared command.
   * Failed validations are audited as "rejected"; if the audit write itself fails the command is discarded.
   */
  private async guarded(
    action: "expand" | "retry" | "cancel",
    id: string,
    client: ClientIdentity,
    detail: string,
    prepare: () => Promise<PreparedCommand>,
  ): Promise<PreparedCommand> {
    const seed = () => this.seedOf(id);
    let prepared: PreparedCommand;
    try {
      prepared = await prepare();
    } catch (error) {
      if (error instanceof AppError) {
        this.auditRejected({ client, seed: seed(), ...(this.seedKnown(id) ? { investigationId: id } : {}), detail: `${action}: ${error.code}` });
      }
      throw error;
    }
    if (prepared.silent) return prepared;
    try {
      this.audit({ action, client, seed: seed(), investigationId: id, detail: detail.slice(0, 64) });
    } catch (error) {
      prepared.discard();
      throw error;
    }
    return prepared;
  }

  private seedKnown(id: string): boolean {
    return this.deps.repos.investigations.get(id) !== undefined;
  }

  private seedOf(id: string): string {
    return this.deps.repos.investigations.get(id)?.seed ?? "";
  }

  /** Claims one of the `maxActive` slots synchronously. The returned function gives it back. */
  private reserveSlot(): () => void {
    if (this.runtimes.size + this.reserved >= this.maxActive) {
      throw new AppError("too_many_active", "Too many investigations are running. Wait for one to finish.", 429);
    }
    this.reserved += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.reserved -= 1;
    };
  }

  private async resolveProviders(config: InvestigationConfig): Promise<Resolved> {
    const { registry } = this.deps;
    const selected = (config.providers ?? registry.all().map((p) => p.id))
      .map((id) => registry.get(id))
      .filter((p): p is Provider => p !== undefined);

    if (config.demo) {
      const store = this.deps.fixtures;
      const sleep = this.deps.sleep ?? abortableSleep;
      return { active: selected.map((p) => createFixtureProvider(p, { store, sleep })), unavailable: [] };
    }
    const resolved: Resolved = { active: [], unavailable: [] };
    for (const provider of selected) {
      let status: Awaited<ReturnType<ProviderRegistry["status"]>>;
      try {
        status = await registry.status(provider, this.deps.statusContext);
      } catch (error) {
        // A broken availability probe must not take the whole investigation down: skip just that provider.
        this.deps.logger?.("provider availability check failed", { provider: provider.id, error: this.deps.redact(error) });
        resolved.unavailable.push({ provider, reason: "Skipped: availability check failed" });
        continue;
      }
      if (status === "available") resolved.active.push(provider);
      else {
        // @fix U-9 | author: fixer-01 A provider that knows why it is off (local tools: flag off / no tool found) says so; the
        // text travels in the existing provider.failed error field, which the provider card already shows.
        const own = status === "disabled" ? await explainSkip(provider, this.deps.logger) : undefined;
        const reason =
          status === "needs_key"
            ? `Skipped: requires an API key (${provider.keyEnv ?? "not configured"})`
            : (own ?? "Skipped: not enabled on this server");
        resolved.unavailable.push({ provider, reason });
      }
    }
    return resolved;
  }

  private register(
    id: string,
    config: InvestigationConfig,
    graph: GraphPort,
    history: LookupHistory,
    startSeq: number,
    resolved: Resolved,
  ): Runtime {
    const abort = new AbortController();
    const flags = { persistFailed: false };
    const log = new EventLog({
      investigationId: id,
      sink: this.deps.repos.events,
      startSeq,
      now: () => this.deps.now(),
      onPersistError: (error) => this.deps.logger?.("event persistence failed", { id, error: this.deps.redact(error) }),
      onPersistFatal: () => {
        flags.persistFailed = true;
        abort.abort();
      },
    });
    const engine = new ExpansionEngine(
      {
        graph,
        log,
        queue: this.deps.queue,
        providers: resolved.active,
        unavailable: resolved.unavailable,
        createContext: (provider, signal, logger) =>
          createProviderContext({
            // Demo investigations are fixture-only: the real HTTP factory is never reachable from them.
            http: config.demo ? offlineHttp : this.deps.createHttp(provider),
            signal,
            apiKey: !config.demo && provider.keyEnv ? this.deps.getApiKey(provider.keyEnv) : undefined,
            now: () => this.deps.now(),
            log: logger,
          }),
        classifySharedInfra: this.deps.classifySharedInfra,
        detectWildcard: this.deps.detectWildcard,
        redact: this.deps.redact,
        now: () => this.deps.now(),
        lookupTimeoutMs: this.deps.lookupTimeoutMs,
        onCheckpoint: (_wave, counts) => this.checkpoint(id, log, graph, counts),
        logger: this.deps.logger,
      },
      config,
      { completed: history.completed, lastWave: history.lastWave } satisfies EngineState,
    );
    const runtime: Runtime = { id, config, graph, log, engine, abort, history, flags };
    this.runtimes.set(id, runtime);
    return runtime;
  }

  /** Loads a finished investigation back into memory so it can be extended. Counts against the active cap. */
  private async reopen(id: string): Promise<Runtime> {
    const row = this.deps.repos.investigations.get(id);
    if (!row) throw notFound();
    if (this.runtimes.has(id)) throw busy();
    const release = this.reserveSlot();
    try {
      const config = InvestigationConfigSchema.parse(JSON.parse(row.configJson));
      const resolved = await this.resolveProviders(config);
      if (this.runtimes.has(id)) throw busy();
      return this.register(
        id,
        config,
        this.deps.graphFromSnapshot(this.loadSnapshot(id)),
        scanLookups(this.readEvents(id)),
        this.deps.repos.events.maxSeq(id),
        resolved,
      );
    } finally {
      release();
    }
  }

  private async prepareRetry(id: string, providerId: string): Promise<PreparedCommand> {
    const runtime = await this.reopen(id);
    const failed = [...(runtime.history.failed.get(providerId)?.values() ?? [])];
    if (failed.length === 0) {
      this.runtimes.delete(id);
      throw new AppError("nothing_to_retry", "That provider has no failed lookups to retry.", 409);
    }
    return {
      launch: () =>
        this.start(runtime, () =>
          runtime.engine.retryLookups(providerId, failed.map((f) => f.entity), runtime.abort.signal),
        ),
      discard: () => void this.runtimes.delete(id),
    };
  }

  /** The investigation is running: remember the retry and start it when the run has ended. */
  private deferRetry(id: string, providerId: string, client: ClientIdentity): PreparedCommand {
    const runtime = this.runtimes.get(id);
    runtime?.log.flush();
    const failed = scanLookups(this.readEvents(id)).failed.get(providerId);
    if (!failed || failed.size === 0) {
      throw new AppError("nothing_to_retry", "That provider has no failed lookups to retry.", 409);
    }
    const queued = this.deferredRetries.get(id) ?? new Map<string, ClientIdentity>();
    if (!queued.has(providerId) && queued.size >= MAX_DEFERRED_RETRIES) {
      throw new AppError("too_many_retries", "Too many retries are already queued.", 429);
    }
    queued.set(providerId, client);
    this.deferredRetries.set(id, queued);
    return { launch: () => {}, discard: () => void queued.delete(providerId) };
  }

  private runDeferredRetries(id: string): void {
    const queued = this.deferredRetries.get(id);
    const next = queued?.entries().next();
    if (!queued || !next || next.done) {
      this.deferredRetries.delete(id);
      return;
    }
    const [providerId] = next.value;
    queued.delete(providerId);
    if (queued.size === 0) this.deferredRetries.delete(id);
    // Already audited when requested; start without a second audit row.
    this.prepareRetry(id, providerId).then(
      (prepared) => prepared.launch(),
      (error: unknown) => this.deps.logger?.("deferred retry skipped", { id, providerId, error: this.deps.redact(error) }),
    );
  }

  private readEvents(id: string): InvestigationEvent[] {
    const all: InvestigationEvent[] = [];
    forEachEventAfter(this.deps.repos.events, id, 0, (event) => all.push(event));
    return all;
  }

  /** Runs `task` in the background; persists the outcome and emits `investigation.finished`. */
  private start(runtime: Runtime, task: () => Promise<RunSummary>): void {
    const { repos } = this.deps;
    const { id } = runtime;
    void (async () => {
      let summary: RunSummary;
      try {
        repos.investigations.update(id, { status: "running", finishedAt: null, reason: null });
        summary = await task();
        if (runtime.flags.persistFailed) summary = { ...summary, status: "failed", reason: "Event log could not be persisted" };
      } catch (error) {
        this.deps.logger?.("investigation crashed", { id, error: this.deps.redact(error) });
        summary = { status: "failed", reason: "Internal error", nodes: 0, edges: 0 };
      }
      try {
        this.finish(runtime, summary);
      } catch (error) {
        this.deps.logger?.("could not persist the investigation result", { id, error: this.deps.redact(error) });
        this.forceFail(runtime);
      }
      this.runDeferredRetries(id);
    })();
  }

  private checkpoint(id: string, log: EventLog, graph: GraphPort, counts: { nodes: number; edges: number }): void {
    const { repos } = this.deps;
    log.flush();
    repos.investigations.setSnapshotJson(id, JSON.stringify(graph.snapshot()));
    repos.investigations.update(id, { nodeCount: counts.nodes, edgeCount: counts.edges, lastSeq: log.lastSeq });
  }

  private finish(runtime: Runtime, summary: RunSummary): void {
    const { repos } = this.deps;
    const { id, log } = runtime;
    const snapshot = runtime.graph.snapshot();
    const nodes = snapshot.nodes.length;
    const edges = snapshot.edges.length;
    // Persist first so anyone who sees the finished event reads the final state.
    repos.investigations.setSnapshotJson(id, JSON.stringify(snapshot));
    repos.investigations.update(id, {
      status: summary.status,
      finishedAt: this.deps.now().toISOString(),
      nodeCount: nodes,
      edgeCount: edges,
      lastSeq: log.lastSeq + 1,
      reason: summary.reason ?? null,
    });
    log.emit({ type: "investigation.finished", status: summary.status, nodes, edges, ...(summary.reason ? { reason: summary.reason } : {}) });
    log.close();
    this.runtimes.delete(id);
  }

  /** Last resort when the result cannot be stored: still tell subscribers the run is over. */
  private forceFail(runtime: Runtime): void {
    const { id, log } = runtime;
    const reason = "Internal error while saving the result";
    try {
      this.deps.repos.investigations.update(id, { status: "failed", finishedAt: this.deps.now().toISOString(), reason, lastSeq: log.lastSeq + 1 });
    } catch {
      // The database is unusable; subscribers are still notified below.
    }
    try {
      log.emit({ type: "investigation.finished", status: "failed", nodes: 0, edges: 0, reason });
      log.close();
    } catch (error) {
      this.deps.logger?.("could not emit the final event", { id, error: this.deps.redact(error) });
    }
    this.runtimes.delete(id);
  }

  /** Investigations left running by a previous process cannot continue: close them out. */
  private recoverInterrupted(): void {
    const { repos } = this.deps;
    for (const row of repos.investigations.listUnfinished()) {
      if (this.runtimes.has(row.id)) continue;
      const log = new EventLog({
        investigationId: row.id,
        sink: repos.events,
        startSeq: repos.events.maxSeq(row.id),
        now: () => this.deps.now(),
      });
      const snapshot = this.loadSnapshot(row.id);
      repos.investigations.update(row.id, {
        status: "failed",
        finishedAt: this.deps.now().toISOString(),
        nodeCount: snapshot.nodes.length,
        edgeCount: snapshot.edges.length,
        lastSeq: log.lastSeq + 1,
        reason: "Interrupted by a server restart",
      });
      log.emit({
        type: "investigation.finished",
        status: "failed",
        nodes: snapshot.nodes.length,
        edges: snapshot.edges.length,
        reason: "Interrupted by a server restart",
      });
      log.close();
    }
  }

  /** Graph of a finished investigation, rebuilt from its stored snapshot and kept briefly (most recently used first). */
  private evidenceGraph(id: string, lastSeq: number): GraphPort {
    const key = `${id}:${lastSeq}`;
    const cached = this.evidenceGraphs.get(key);
    if (cached) {
      this.evidenceGraphs.delete(key);
      this.evidenceGraphs.set(key, cached);
      return cached;
    }
    const graph = this.deps.graphFromSnapshot(this.loadSnapshot(id));
    this.evidenceGraphs.set(key, graph);
    for (const stale of [...this.evidenceGraphs.keys()].slice(0, Math.max(0, this.evidenceGraphs.size - EVIDENCE_CACHE_ENTRIES))) {
      this.evidenceGraphs.delete(stale);
    }
    return graph;
  }

  private loadSnapshot(id: string): GraphSnapshot {
    const json = this.deps.repos.investigations.getSnapshotJson(id);
    if (json) {
      try {
        const parsed = GraphSnapshotSchema.safeParse(JSON.parse(json));
        if (parsed.success) return parsed.data;
      } catch {
        // fall through to the event log
      }
    }
    return snapshotFromEvents(this.readEvents(id));
  }

  private toRecord(row: InvestigationSummaryRow, runtime?: Runtime): InvestigationRecord {
    return {
      id: row.id,
      seed: row.seed,
      seedType: SeedTypeSchema.parse(row.seedType),
      status: InvestigationStatusSchema.parse(row.status),
      config: InvestigationConfigSchema.parse(JSON.parse(row.configJson)),
      createdAt: row.createdAt,
      finishedAt: row.finishedAt,
      nodeCount: row.nodeCount,
      edgeCount: row.edgeCount,
      lastSeq: runtime ? runtime.log.lastSeq : row.lastSeq,
    };
  }

  private requireRecord(id: string): InvestigationRecord {
    const row = this.deps.repos.investigations.get(id);
    if (!row) throw notFound();
    return this.toRecord(row, this.runtimes.get(id));
  }
}

function rawSeedOf(input: unknown): string {
  if (typeof input !== "object" || input === null || !("seed" in input)) return "";
  return typeof input.seed === "string" ? input.seed : "";
}

function emptyHistory(): LookupHistory {
  return { completed: new Set(), failed: new Map(), lastWave: 0 };
}

// ---- process-wide singleton (survives Next.js hot reloads) ----

const SERVICE_KEY = Symbol.for("apodead.osint.service");
type GlobalWithService = typeof globalThis & { [SERVICE_KEY]?: InvestigationService };

export function getService(): InvestigationService {
  const g = globalThis as GlobalWithService;
  g[SERVICE_KEY] ??= createInvestigationService(createDefaultServiceDeps());
  return g[SERVICE_KEY];
}

export function resetServiceForTests(): void {
  delete (globalThis as GlobalWithService)[SERVICE_KEY];
}
