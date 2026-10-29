// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
import { z } from "zod";
import {
  ApiErrorSchema,
  EvidenceRecordSchema,
  GraphSnapshotSchema,
  InvestigationRecordSchema,
  type CreateInvestigationInput,
  type EvidenceRecord,
  type GraphSnapshot,
  type InvestigationRecord,
} from "@/server/core/types";

/** Thrown for every failed call: transport errors (status 0), API errors, and malformed responses. */
export class ApiClientError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
    /** Seconds from the Retry-After header (429 only), when present. */
    readonly retryAfterSec?: number,
  ) {
    super(message);
    this.name = "ApiClientError";
  }
}

// ---- response schemas not covered by the shared contract ----
const HttpUrlSchema = z
  .string()
  .max(2048)
  .refine((u) => /^https:\/\//i.test(u), { message: "must be an https URL" });

export const ProviderInfoSchema = z.object({
  id: z.string(),
  label: z.string(),
  attribution: z.object({ name: z.string(), url: HttpUrlSchema }),
  status: z.enum(["available", "needs_key", "disabled"]),
  keyConfigured: z.boolean(),
  rateLimit: z.object({ requests: z.number(), perMs: z.number(), burst: z.number().optional() }),
  ttlMs: z.number(),
});
export type ProviderInfo = z.infer<typeof ProviderInfoSchema>;

export const HealthSchema = z.object({ ok: z.literal(true), demo: z.boolean(), version: z.string() });
export type Health = z.infer<typeof HealthSchema>;

const ListSchema = z.object({ items: z.array(InvestigationRecordSchema) });
const ProvidersSchema = z.object({ items: z.array(ProviderInfoSchema) });
const EvidenceListSchema = z.object({ items: z.array(EvidenceRecordSchema) });
const DetailSchema = z.object({ investigation: InvestigationRecordSchema, snapshot: GraphSnapshotSchema });

export interface InvestigationDetail {
  investigation: InvestigationRecord;
  snapshot: GraphSnapshot;
}

// ---- transport ----
/** No call may hang the UI forever (a stalled server would leave "Starting..." on screen indefinitely). */
export const REQUEST_TIMEOUT_MS = 15_000;
/** The whole-graph snapshot can be several MB on a slow link, so it gets a longer budget. */
export const SNAPSHOT_TIMEOUT_MS = 60_000;

interface RequestSignal {
  signal: AbortSignal;
  /** Releases the fallback timer and listeners once the request (headers and body) is done. */
  dispose(): void;
}

function timeoutSignal(timeoutMs: number, native: boolean): RequestSignal {
  if (native && typeof AbortSignal.timeout === "function") {
    return { signal: AbortSignal.timeout(timeoutMs), dispose: () => undefined }; // the platform owns that timer
  }
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException("The operation timed out.", "TimeoutError")),
    timeoutMs,
  );
  return { signal: controller.signal, dispose: () => clearTimeout(timer) };
}

/**
 * Like combineSignals, but the caller can dispose it: without native AbortSignal.timeout the fallback
 * timer would otherwise keep running (15 s or 60 s) after a fast request has long finished, and listeners
 * would pile up on a long-lived caller signal.
 */
export function createRequestSignal(
  signal: AbortSignal | undefined,
  timeoutMs: number = REQUEST_TIMEOUT_MS,
  native = true,
): RequestSignal {
  const timeout = timeoutSignal(timeoutMs, native);
  if (!signal) return timeout;
  if (native && typeof AbortSignal.any === "function") {
    return { signal: AbortSignal.any([signal, timeout.signal]), dispose: timeout.dispose };
  }
  const combined = new AbortController();
  const listeners: [AbortSignal, () => void][] = [];
  for (const source of [signal, timeout.signal]) {
    if (source.aborted) {
      combined.abort(source.reason);
      break;
    }
    const forward = () => combined.abort(source.reason);
    source.addEventListener("abort", forward, { once: true });
    listeners.push([source, forward]);
  }
  return {
    signal: combined.signal,
    dispose() {
      timeout.dispose();
      for (const [source, forward] of listeners) source.removeEventListener("abort", forward);
    },
  };
}

/**
 * Aborts when the caller aborts OR after `timeoutMs`, whichever comes first. Uses AbortSignal.any / AbortSignal.timeout
 * where available and a small AbortController fallback for older browsers (`native: false` forces the fallback in tests).
 * Prefer createRequestSignal when the lifetime is known, so the fallback timer can be released.
 */
export function combineSignals(
  signal: AbortSignal | undefined,
  timeoutMs: number = REQUEST_TIMEOUT_MS,
  native = true,
): AbortSignal {
  return createRequestSignal(signal, timeoutMs, native).signal;
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
}

function parseRetryAfter(header: string | null): number | undefined {
  if (!header) return undefined;
  const n = Number(header);
  return Number.isFinite(n) && n >= 0 ? Math.ceil(n) : undefined;
}

interface Sent {
  res: Response;
  /** Call when the body has been consumed (or abandoned). */
  dispose(): void;
}

async function send(path: string, opts: RequestOptions): Promise<Sent> {
  // Relative same-origin URLs only: the browser never talks to anything but this app.
  if (!path.startsWith("/api/")) throw new ApiClientError("Invalid API path", 0, "invalid_path");
  const headers: Record<string, string> = { Accept: "application/json" };
  const request = createRequestSignal(opts.signal, opts.timeoutMs);
  const init: RequestInit = {
    method: opts.method ?? "GET",
    headers,
    signal: request.signal,
    credentials: "same-origin",
  };
  // The CSRF guard in the middleware answers 415 to any mutating request with a body that is not application/json.
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch (cause) {
    request.dispose();
    if (cause instanceof DOMException && cause.name === "TimeoutError") {
      throw new ApiClientError("The server took too long to respond. Try again.", 0, "timeout");
    }
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiClientError("Network error. Check your connection and try again.", 0, "network_error");
  }
  if (res.ok) return { res, dispose: request.dispose };

  try {
    throw await failureOf(res);
  } finally {
    request.dispose();
  }
}

async function failureOf(res: Response): Promise<ApiClientError> {
  const retryAfterSec = parseRetryAfter(res.headers.get("Retry-After"));
  let parsed: z.infer<typeof ApiErrorSchema> | null = null;
  try {
    const result = ApiErrorSchema.safeParse(await res.json());
    parsed = result.success ? result.data : null;
  } catch {
    parsed = null;
  }
  if (parsed) return new ApiClientError(parsed.error.message, res.status, parsed.error.code, retryAfterSec);
  return new ApiClientError(`Request failed (${res.status})`, res.status, `http_${res.status}`, retryAfterSec);
}

async function requestJson<S extends z.ZodType>(path: string, schema: S, opts: RequestOptions = {}): Promise<z.infer<S>> {
  const { res, dispose } = await send(path, opts);
  let payload: unknown;
  try {
    payload = await res.json();
  } catch {
    throw new ApiClientError("The server returned an unreadable response.", res.status, "invalid_response");
  } finally {
    dispose();
  }
  const result = schema.safeParse(payload);
  if (!result.success) throw new ApiClientError("The server returned an unexpected response.", res.status, "invalid_response");
  return result.data;
}

async function requestAccepted(path: string, opts: RequestOptions): Promise<void> {
  const { res, dispose } = await send(path, opts);
  try {
    // Body is irrelevant for 202 responses; drain it so the connection can be reused.
    await res.arrayBuffer().catch(() => undefined);
  } finally {
    dispose();
  }
}

const seg = encodeURIComponent;

// ---- public API ----
export function createInvestigation(input: CreateInvestigationInput, signal?: AbortSignal): Promise<InvestigationRecord> {
  return requestJson("/api/investigations", InvestigationRecordSchema, { method: "POST", body: input, signal });
}

export function getInvestigation(id: string, signal?: AbortSignal): Promise<InvestigationDetail> {
  return requestJson(`/api/investigations/${seg(id)}`, DetailSchema, { signal, timeoutMs: SNAPSHOT_TIMEOUT_MS });
}

/** Evidence of a single node (a few KB), as opposed to the whole snapshot. Server: GET /api/investigations/[id]/nodes/[nodeId]/evidence. */
export async function getNodeEvidence(investigationId: string, nodeId: string, signal?: AbortSignal): Promise<EvidenceRecord[]> {
  const path = `/api/investigations/${seg(investigationId)}/nodes/${seg(nodeId)}/evidence`;
  return (await requestJson(path, EvidenceListSchema, { signal })).items;
}

export async function listInvestigations(signal?: AbortSignal): Promise<InvestigationRecord[]> {
  return (await requestJson("/api/investigations", ListSchema, { signal })).items;
}

export async function getProviders(signal?: AbortSignal): Promise<ProviderInfo[]> {
  return (await requestJson("/api/providers", ProvidersSchema, { signal })).items;
}

export function getHealth(signal?: AbortSignal): Promise<Health> {
  return requestJson("/api/health", HealthSchema, { signal });
}

/**
 * @fix U-12 | author: fixer-01
 * Body of the 202 answer: whether a run started and, if not, why. A body from an older server ({accepted:true}) means
 * "started", so the client keeps working against it.
 */
export const ExpandResultSchema = z.object({
  started: z.boolean().default(true),
  providers: z.array(z.string()).default([]),
  reason: z.string().optional(),
});
export type ExpandResult = z.infer<typeof ExpandResultSchema>;

export function expandNode(investigationId: string, nodeId: string, signal?: AbortSignal): Promise<ExpandResult> {
  return requestJson(`/api/investigations/${seg(investigationId)}/expand`, ExpandResultSchema, { method: "POST", body: { nodeId }, signal });
}

export function retryProvider(investigationId: string, providerId: string, signal?: AbortSignal): Promise<void> {
  return requestAccepted(`/api/investigations/${seg(investigationId)}/providers/${seg(providerId)}/retry`, {
    method: "POST",
    signal,
  });
}

export function cancelInvestigation(investigationId: string, signal?: AbortSignal): Promise<void> {
  return requestAccepted(`/api/investigations/${seg(investigationId)}/cancel`, { method: "POST", signal });
}

/** Shared TanStack Query keys so every island invalidates and reads the same cache entries. */
export const queryKeys = {
  investigations: ["investigations"] as const,
  providers: ["providers"] as const,
  health: ["health"] as const,
};
