// @part W06 Engine, queue, DB, API, SSE | author: writer-06 | integrated: I1
import { createHash } from "node:crypto";
import { z } from "zod";
import { getEnv } from "@/server/core/env";
import { getService } from "@/server/engine/service";
import { AppError, toApiError } from "@/server/core/errors";
import { ANONYMOUS_KEY, CLIENT_ID_HEADER, getClientIp, isValidClientId, parseHops } from "@/server/security/clientRateLimit";
import { checkCrossSite, isJsonContentType } from "@/server/security/csrf";

/** Opaque ids only; anything else is rejected before it reaches the service. One pattern for every route. */
export { IdSchema } from "@/server/core/ids";

export const MAX_BODY_BYTES = 64 * 1024;

export interface RouteClient {
  id: string;
  ip: string;
  /** @fix U-1 | author: fixer-01 Owner digest of the verified session cookie, null for an unverified (anonymous) client. */
  owner: string | null;
}

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
} as const;

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

export function accepted(): Response {
  return json({ accepted: true }, 202);
}

/** Every failure leaves through here so the body is always an ApiError and never leaks internals. */
export function errorResponse(error: unknown): Response {
  const { status, body } = toApiError(error);
  return json(body, status);
}

function describe(error: z.ZodError): string {
  const parts = error.issues.slice(0, 3).map((issue) => {
    const path = issue.path.map(String).join(".");
    return path ? `${path}: ${issue.message}` : issue.message;
  });
  return `Invalid request: ${parts.join("; ")}`;
}

export function parseWith<S extends z.ZodType>(schema: S, value: unknown): z.infer<S> {
  const result = schema.safeParse(value);
  if (!result.success) throw new AppError("invalid_request", describe(result.error), 400);
  return result.data;
}

/**
 * Cross-site request guard for every state-changing route (defence in depth: the middleware applies the same
 * policy, but a route must not depend on it). Browsers always send Sec-Fetch-Site or Origin on a cross-site
 * POST, so web pages on other origins are refused while curl-style clients pass.
 */
export function assertSameOrigin(request: Request): void {
  const rejection = checkCrossSite({ method: request.method, headers: request.headers, trustedProxy: getEnv().trustedProxy });
  if (rejection) throw new AppError(rejection.body.error.code, rejection.body.error.message, rejection.status);
}

/** Reads the body with a hard byte limit, so chunked uploads cannot be buffered without bound. */
export async function readBodyText(request: Request, limit = MAX_BODY_BYTES): Promise<string> {
  const tooLarge = () => new AppError("payload_too_large", "Request body is too large.", 413);
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > limit) throw tooLarge();
  if (!request.body) return "";

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new AppError("invalid_json", "Request body must be UTF-8 text.", 400);
  }
}

/** Same-origin + JSON content type + size-capped body, validated with `schema`. */
export async function readJson<S extends z.ZodType>(request: Request, schema: S): Promise<z.infer<S>> {
  assertSameOrigin(request);
  if (!isJsonContentType(request.headers.get("content-type"))) {
    throw new AppError("unsupported_media_type", "Content-Type must be application/json.", 415);
  }
  const text = await readBodyText(request);
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new AppError("invalid_json", "Request body must be valid JSON.", 400);
  }
  return parseWith(schema, payload);
}

/**
 * Identity recorded in the audit log, derived with the same rules as the rate limiter (W10): the address is
 * only known behind a trusted proxy (the Nth `x-forwarded-for` entry from the right, strictly parsed); without
 * one it is recorded as "unknown" because the header is client-controlled. The id is a digest of the
 * limiter's client key: the verified address, else the client id the MIDDLEWARE verified (signed cookie) and forwarded
 * in an internal header it strips from incoming requests, else the shared anonymous identity. The raw cookie is never
 * trusted here, so the stream cap, the create budget and the audit "who" cannot be chosen by the caller (@fix F1-2).
 */
export function clientFromRequest(request: Request): RouteClient {
  const env = getEnv();
  const ip = getClientIp(request.headers, { trustedProxy: env.trustedProxy, hops: parseHops(process.env.TRUSTED_PROXY_HOPS) });
  const verified = request.headers.get(CLIENT_ID_HEADER) ?? undefined;
  const key = ip !== "unknown" ? `ip:${ip}` : isValidClientId(verified) ? `cid:${verified}` : ANONYMOUS_KEY;
  return { id: createHash("sha256").update(key).digest("hex").slice(0, 16), ip, owner: ownerFromHeaders(request.headers) };
}

/**
 * @fix U-1 | author: fixer-01
 * Who owns what a request creates: a digest of the session-cookie id the MIDDLEWARE verified (internal header, never the
 * raw cookie, and never the IP: users behind one NAT or proxy must not share a history). Null for anonymous callers.
 */
export function ownerFromHeaders(headers: Pick<Headers, "get">): string | null {
  const verified = headers.get(CLIENT_ID_HEADER) ?? undefined;
  return isValidClientId(verified) ? createHash("sha256").update(`owner:${verified}`).digest("hex").slice(0, 32) : null;
}

/**
 * @fix U-1 | author: fixer-01
 * What the caller may list: undefined = everything (PUBLIC_HISTORY=1), a digest = that owner's investigations, null =
 * nothing (anonymous callers never see anyone's history).
 */
export function listScope(headers: Pick<Headers, "get">): string | null | undefined {
  return getEnv().publicHistory ? undefined : ownerFromHeaders(headers);
}

/**
 * @fix U-1 | author: fixer-01
 * Every by-id route calls this first. An investigation that belongs to someone else, to nobody (created before owners
 * existed) or that does not exist all answer 404, so the existence of other people's investigations is not revealed.
 */
export async function assertOwned(id: string, headers: Pick<Headers, "get">): Promise<void> {
  if (getEnv().publicHistory) return;
  const owner = await getService().ownerOf(id);
  const viewer = ownerFromHeaders(headers);
  if (owner === undefined || owner === null || viewer === null || owner !== viewer) {
    throw new AppError("not_found", "Investigation not found.", 404);
  }
}
