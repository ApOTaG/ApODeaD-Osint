// @part W02 Providers A: DoH, crt.sh, Certspotter, RDAP | author: writer-02
// Offline test helpers for the W02 providers: an in-memory HttpClient stub and output invariants.
import { expect, vi, type Mock } from "vitest";
import type { HttpClient, HttpError, HttpRequestOptions, HttpResponse } from "../../core/http";
import { isBlockedIp, parseIPv4, parseIPv6 } from "../../core/ssrf";
import { edgeKey, nodeKey, ProviderOutputSchema, type EntityRef, type EdgeType, type NodeType } from "../../core/types";
import type { Provider, ProviderContext } from "../types";

/** True for RFC 5737 / RFC 3849 documentation addresses (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32). */
export function isDocumentationIp(ip: string): boolean {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return [0xc0000200, 0xc6336400, 0xcb007100].some((base) => v4 >= base && v4 < base + 256);
  const v6 = parseIPv6(ip);
  return v6 !== null && v6[0] === 0x2001 && v6[1] === 0x0db8;
}

/**
 * Test-only address policy: the real policy with documentation ranges lifted, so fixtures can use
 * reserved example addresses. Private, mapped, 6to4, NAT64 etc. stay blocked.
 */
export const docRangePolicy = { isBlockedIp: (ip: string): boolean => isBlockedIp(ip) && !isDocumentationIp(ip) };

export const NOW = new Date("2026-10-26T12:00:00.000Z");

export interface StubReply {
  status?: number;
  /** JSON-serializable body. */
  body?: unknown;
  /** Raw text body; wins over `body`. */
  text?: string;
  /** Simulates a transport failure. */
  throws?: HttpError;
}

export interface RecordedCall {
  url: string;
  opts?: HttpRequestOptions;
}

export interface HttpStub {
  http: HttpClient;
  calls: RecordedCall[];
  routes: Map<string, StubReply>;
}

function toResponse(reply: StubReply): HttpResponse {
  const text = reply.text ?? JSON.stringify(reply.body ?? null);
  return {
    status: reply.status ?? 200,
    headers: {},
    text: () => Promise.resolve(text),
    json: () => {
      try {
        return Promise.resolve(JSON.parse(text) as unknown);
      } catch (err) {
        return Promise.reject(err);
      }
    },
  };
}

/** In-memory HttpClient keyed by exact URL. Unknown URLs fail loudly so no test can touch the network. */
export function stubHttp(initial: Record<string, StubReply> = {}): HttpStub {
  const routes = new Map<string, StubReply>(Object.entries(initial));
  const calls: RecordedCall[] = [];
  const http: HttpClient = {
    get(url, opts) {
      calls.push({ url, opts });
      const reply = routes.get(url);
      if (!reply) return Promise.reject(new Error(`stub: unexpected request ${url}`));
      if (reply.throws) return Promise.reject(reply.throws);
      return Promise.resolve(toResponse(reply));
    },
  };
  return { http, calls, routes };
}

export function makeCtx(http: HttpClient, extra: { apiKey?: string; signal?: AbortSignal } = {}): ProviderContext & { log: Mock<ProviderContext["log"]> } {
  return {
    http,
    signal: extra.signal ?? new AbortController().signal,
    now: () => new Date(NOW),
    apiKey: extra.apiKey,
    log: vi.fn<ProviderContext["log"]>(),
  };
}

export type Collected = ReturnType<typeof ProviderOutputSchema.parse>;

/** Runs a provider to completion, schema-validating every yielded chunk, and merges the chunks. */
export async function collect(provider: Provider, entity: EntityRef, ctx: ProviderContext): Promise<Collected> {
  const merged: Collected = { entities: [], edges: [], evidence: [] };
  for await (const chunk of provider.run(entity, ctx)) {
    const parsed = ProviderOutputSchema.parse(chunk);
    merged.entities.push(...parsed.entities);
    merged.edges.push(...parsed.edges);
    merged.evidence.push(...parsed.evidence);
  }
  return merged;
}

/** Invariants every provider output must satisfy: evidence coverage, provenance, no secrets, cap. */
export function assertOutputInvariants(out: Collected, providerId: string, secrets: string[] = []): void {
  const covered = new Set(out.evidence.flatMap((e) => e.about));
  for (const e of out.entities) expect(covered.has(nodeKey(e)), `no evidence for node ${nodeKey(e)}`).toBe(true);
  for (const e of out.edges) expect(covered.has(edgeKey(e.type, e.from, e.to)), `no evidence for edge ${e.type} ${nodeKey(e.from)} ${nodeKey(e.to)}`).toBe(true);
  for (const ev of out.evidence) {
    expect(ev.source).toBe(providerId);
    expect(ev.observedAt).toBe(NOW.toISOString());
    expect(ev.snippet.length).toBeGreaterThan(0);
  }
  const blob = JSON.stringify(out);
  for (const secret of secrets) expect(blob).not.toContain(secret);
  expect(new Set(out.entities.map((e) => nodeKey(e))).size).toBeLessThanOrEqual(500);
}

export function findEntities(out: Collected, type: NodeType, value?: string) {
  return out.entities.filter((e) => e.type === type && (value === undefined || e.value === value));
}

export function findEdges(out: Collected, type: EdgeType, fromValue?: string, toValue?: string) {
  return out.edges.filter((e) => e.type === type && (fromValue === undefined || e.from.value === fromValue) && (toValue === undefined || e.to.value === toValue));
}
