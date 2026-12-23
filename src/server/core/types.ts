// @part F0 — FOUNDATION CONTRACT (frozen). Shared by every module: change deliberately and update all users.
import { z } from "zod";

export const NODE_TYPES = [
  "domain", "subdomain", "ip", "netblock", "asn", "certificate",
  "nameserver", "mailserver", "organization", "technology", "repository", "url",
] as const;
export const EDGE_TYPES = [
  "subdomain_of", "resolves_to", "cname_to", "issued_for", "announced_by", "within_netblock",
  "registered_by", "uses_nameserver", "mail_for", "runs_technology", "references",
] as const;
export const SEED_TYPES = ["domain", "ip", "cidr", "asn", "organization"] as const;

export const NodeTypeSchema = z.enum(NODE_TYPES);
export const EdgeTypeSchema = z.enum(EDGE_TYPES);
export const SeedTypeSchema = z.enum(SEED_TYPES);
export type NodeType = z.infer<typeof NodeTypeSchema>;
export type EdgeType = z.infer<typeof EdgeTypeSchema>;
export type SeedType = z.infer<typeof SeedTypeSchema>;

/** Normalized reference to an entity. `value` is canonical (see normalizeValue). */
export const EntityRefSchema = z.object({ type: NodeTypeSchema, value: z.string().min(1).max(2048) });
export type EntityRef = z.infer<typeof EntityRefSchema>;

/** Entity as emitted by a provider (not yet merged). */
export const EntitySchema = EntityRefSchema.extend({
  label: z.string().max(256).optional(),
  attrs: z.record(z.string(), z.unknown()).default({}),
  /** The provider's own confidence in this observation, 0-1. */
  confidence: z.number().min(0).max(1).default(0.7),
});
export type Entity = z.infer<typeof EntitySchema>;

export const ProviderEdgeSchema = z.object({
  type: EdgeTypeSchema,
  from: EntityRefSchema,
  to: EntityRefSchema,
  attrs: z.record(z.string(), z.unknown()).default({}),
  confidence: z.number().min(0).max(1).default(0.7),
});
export type ProviderEdge = z.infer<typeof ProviderEdgeSchema>;

/** Evidence points at nodes/edges via their keys (see nodeKey/edgeKey). */
export const EvidenceSchema = z.object({
  about: z.array(z.string()).min(1),
  source: z.string(), // provider id
  observedAt: z.string().datetime(),
  snippet: z.string().max(4000), // short raw excerpt, never secrets
  apiUrl: z.string().max(2048).optional(), // public API URL queried (no keys!)
});
export type Evidence = z.infer<typeof EvidenceSchema>;

export const ProviderOutputSchema = z.object({
  entities: z.array(EntitySchema).default([]),
  edges: z.array(ProviderEdgeSchema).default([]),
  evidence: z.array(EvidenceSchema).default([]),
});
export type ProviderOutput = z.input<typeof ProviderOutputSchema>;

// ---- merged graph ----
export const GraphNodeSchema = z.object({
  id: z.string(), // stable hash of nodeKey
  key: z.string(), // nodeKey
  type: NodeTypeSchema,
  value: z.string(),
  label: z.string(),
  firstSeen: z.string().datetime(),
  lastSeen: z.string().datetime(),
  sources: z.array(z.string()),
  confidence: z.number().min(0).max(1),
  attrs: z.record(z.string(), z.unknown()),
  /** e.g. "shared-infra", "cdn", "wildcard", "dangling", "pinned", "hidden" */
  tags: z.array(z.string()),
  depth: z.number().int().min(0),
  evidenceCount: z.number().int().min(0),
});
export type GraphNode = z.infer<typeof GraphNodeSchema>;

export const GraphEdgeSchema = z.object({
  id: z.string(),
  key: z.string(),
  type: EdgeTypeSchema,
  source: z.string(), // GraphNode.id
  target: z.string(), // GraphNode.id
  firstSeen: z.string().datetime(),
  lastSeen: z.string().datetime(),
  sources: z.array(z.string()),
  confidence: z.number().min(0).max(1),
  attrs: z.record(z.string(), z.unknown()),
});
export type GraphEdge = z.infer<typeof GraphEdgeSchema>;

// ---- investigation ----
export const SCOPE_BASES = ["own_asset", "employer", "bug_bounty", "signed_engagement"] as const;
export const ScopeConfirmationSchema = z.object({
  basis: z.enum(SCOPE_BASES),
  statement: z.string().min(10).max(1000), // free-text reference to the authorization
  confirmed: z.literal(true),
});
export type ScopeConfirmation = z.infer<typeof ScopeConfirmationSchema>;

export const InvestigationConfigSchema = z.object({
  maxDepth: z.number().int().min(1).max(6).default(3),
  maxNodes: z.number().int().min(10).max(20000).default(1500),
  perWaveBudget: z.number().int().min(5).max(5000).default(200),
  providers: z.array(z.string()).optional(), // undefined = all available
  demo: z.boolean().default(false),
});
export type InvestigationConfig = z.infer<typeof InvestigationConfigSchema>;

export const CreateInvestigationSchema = z.object({
  seed: z.string().min(1).max(253),
  scope: ScopeConfirmationSchema,
  config: InvestigationConfigSchema.partial().optional(),
});
export type CreateInvestigationInput = z.infer<typeof CreateInvestigationSchema>;

export const InvestigationStatusSchema = z.enum(["pending", "running", "finished", "failed", "cancelled"]);
export type InvestigationStatus = z.infer<typeof InvestigationStatusSchema>;

// ---- events (SSE + persistence + timeline replay) ----
export const ProviderStatusSchema = z.enum(["queued", "running", "rate_limited", "failed", "done", "skipped"]);
export type ProviderStatus = z.infer<typeof ProviderStatusSchema>;

/**
 * @fix U-11 | author: fixer-01 (contract extension authorized by the lead; optional and backward compatible)
 * Per-tool state of a provider that wraps several tools (the local-tools provider): shown as an expandable list on the
 * provider card. Carried by the OPTIONAL `tools` field of `provider.progress`; events persisted before it existed stay valid.
 */
export const ToolStateSchema = z.enum(["waiting", "running", "done", "failed", "skipped"]);
export const ToolStatusSchema = z.object({
  id: z.string().min(1).max(40),
  label: z.string().max(60).optional(),
  state: ToolStateSchema,
  found: z.number().int().min(0).optional(),
  durationMs: z.number().int().min(0).optional(),
  /** Share (0..1) of the hostnames this tool returned that the graph already knew. */
  duplicateRatio: z.number().min(0).max(1).optional(),
  /** True when nearly everything the tool returned was already known (a redundant tool). */
  redundant: z.boolean().optional(),
  /** Why the tool was skipped or failed (no secrets: engine-redacted). */
  reason: z.string().max(300).optional(),
  /** @fix U-12 | author: fixer-01 When a running tool started and its time budget, for the elapsed-time bar. */
  startedAt: z.string().datetime().optional(),
  budgetMs: z.number().int().min(0).optional(),
});
export type ToolStatus = z.infer<typeof ToolStatusSchema>;
/** `ctx.log` message a provider uses to report a ToolStatus; the engine turns it into provider.progress.tools. */
export const TOOL_STATUS_LOG = "tool-status";

const base = { investigationId: z.string(), seq: z.number().int().min(0), ts: z.string().datetime() };
export const InvestigationEventSchema = z.discriminatedUnion("type", [
  z.object({ ...base, type: z.literal("investigation.started"), seed: z.string(), seedType: SeedTypeSchema, config: InvestigationConfigSchema }),
  z.object({ ...base, type: z.literal("wave.started"), wave: z.number().int(), frontier: z.number().int() }),
  z.object({ ...base, type: z.literal("provider.started"), provider: z.string(), wave: z.number().int(), entity: EntityRefSchema }),
  z.object({ ...base, type: z.literal("provider.progress"), provider: z.string(), done: z.number().int(), total: z.number().int(), found: z.number().int(), tools: z.array(ToolStatusSchema).max(12).optional() }),
  z.object({ ...base, type: z.literal("provider.finished"), provider: z.string(), entity: EntityRefSchema, found: z.number().int(), fromCache: z.boolean() }),
  z.object({ ...base, type: z.literal("provider.failed"), provider: z.string(), entity: EntityRefSchema.optional(), error: z.string().max(500), retryable: z.boolean(), status: ProviderStatusSchema }),
  z.object({ ...base, type: z.literal("node.added"), node: GraphNodeSchema, parentId: z.string().nullable() }),
  z.object({ ...base, type: z.literal("node.updated"), node: GraphNodeSchema }),
  z.object({ ...base, type: z.literal("edge.added"), edge: GraphEdgeSchema }),
  z.object({ ...base, type: z.literal("edge.updated"), edge: GraphEdgeSchema }),
  z.object({ ...base, type: z.literal("wave.finished"), wave: z.number().int(), nodes: z.number().int(), edges: z.number().int() }),
  z.object({ ...base, type: z.literal("investigation.finished"), status: InvestigationStatusSchema, nodes: z.number().int(), edges: z.number().int(), reason: z.string().optional() }),
]);
export type InvestigationEvent = z.infer<typeof InvestigationEventSchema>;
export type InvestigationEventType = InvestigationEvent["type"];

// ---- helpers (pure; hashing lives in server/graph/ids.ts by W05) ----
export const nodeKey = (r: EntityRef) => `${r.type}:${normalizeValue(r.type, r.value)}`;
export const edgeKey = (type: EdgeType, from: EntityRef, to: EntityRef) => `${type}|${nodeKey(from)}|${nodeKey(to)}`;

/** Canonical form so the same asset from different providers merges. */
export function normalizeValue(type: NodeType, value: string): string {
  let v = value.trim();
  switch (type) {
    case "domain":
    case "subdomain":
    case "nameserver":
    case "mailserver":
      v = v.toLowerCase().replace(/\.$/, "").replace(/^\*\./, "");
      break;
    case "ip":
    case "netblock":
      v = v.toLowerCase();
      break;
    case "asn": {
      const m = /^(?:as)?(\d{1,10})$/i.exec(v);
      v = m ? `AS${m[1]}` : v.toUpperCase();
      break;
    }
    case "certificate": {
      // Pure fingerprints (hex, optionally colon/space separated) collapse to bare lowercase hex;
      // identifiers such as "crtsh:123" are kept verbatim (lowercased).
      const lower = v.toLowerCase();
      v = /^[a-f0-9]{2}([:\s]?[a-f0-9]{2})+$/.test(lower) ? lower.replace(/[:\s]/g, "") : lower;
      break;
    }
    case "url":
      v = v.replace(/#.*$/, "");
      break;
    default:
      break;
  }
  return v;
}

// ---- snapshot + investigation record (shared by API, export, diff, client) ----
export const EvidenceRecordSchema = EvidenceSchema.extend({ id: z.string() });
export type EvidenceRecord = z.infer<typeof EvidenceRecordSchema>;

export const GraphSnapshotSchema = z.object({
  nodes: z.array(GraphNodeSchema),
  edges: z.array(GraphEdgeSchema),
  evidence: z.array(EvidenceRecordSchema),
});
export type GraphSnapshot = z.infer<typeof GraphSnapshotSchema>;

export const InvestigationRecordSchema = z.object({
  id: z.string(),
  seed: z.string(),
  seedType: SeedTypeSchema,
  status: InvestigationStatusSchema,
  config: InvestigationConfigSchema,
  createdAt: z.string().datetime(),
  finishedAt: z.string().datetime().nullable(),
  nodeCount: z.number().int(),
  edgeCount: z.number().int(),
  lastSeq: z.number().int(),
});
export type InvestigationRecord = z.infer<typeof InvestigationRecordSchema>;

export const ApiErrorSchema = z.object({ error: z.object({ code: z.string(), message: z.string() }) });
export type ApiError = z.infer<typeof ApiErrorSchema>;
