// @part I2 frontend integration | author: integrator-02
import { vi } from "vitest";
import type { GraphEdge, GraphNode, EvidenceRecord } from "@/server/core/types";
import { useGraphStore } from "@/lib/stores/graph-store";
import { makeRecord } from "./fixtures";

export type RouteHandler = (url: URL, init?: RequestInit) => Response | Promise<Response>;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

/** An SSE response that stays open (the connection a live investigation keeps) until the test ends. */
export function openEventStream(): Response {
  return new Response(new ReadableStream<Uint8Array>({ start: () => undefined }), {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  });
}

export interface ApiStub {
  /** Every request seen, "METHOD path?query". */
  calls: string[];
  /** Requests whose path matches `pattern`. */
  matching(pattern: RegExp): string[];
}

/** Replaces global fetch with a router. Unknown paths answer 404 with an ApiError body. */
export function stubApi(routes: Record<string, RouteHandler>): ApiStub {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input), "http://localhost");
      calls.push(`${init?.method ?? "GET"} ${url.pathname}${url.search}`);
      const handler = routes[url.pathname];
      if (handler) return handler(url, init);
      return json({ error: { code: "not_found", message: `No route ${url.pathname}` } }, 404);
    }),
  );
  return { calls, matching: (pattern) => calls.filter((c) => pattern.test(c)) };
}

export interface LoadOptions {
  nodes: GraphNode[];
  edges?: GraphEdge[];
  evidence?: EvidenceRecord[];
  routes?: Record<string, RouteHandler>;
  lastSeq?: number;
}

/**
 * Drives the real `load()` path (snapshot GET, then an SSE connection that stays open) so module-level session
 * state such as the active investigation id is set the way it is in the app.
 */
export async function loadInvestigation(options: LoadOptions): Promise<ApiStub> {
  const id = "inv_1";
  const api = stubApi({
    [`/api/investigations/${id}`]: () =>
      json({
        investigation: makeRecord({ id, lastSeq: options.lastSeq ?? 0 }),
        snapshot: { nodes: options.nodes, edges: options.edges ?? [], evidence: options.evidence ?? [] },
      }),
    [`/api/investigations/${id}/events`]: () => openEventStream(),
    ...options.routes,
  });
  await useGraphStore.getState().load(id);
  return api;
}
