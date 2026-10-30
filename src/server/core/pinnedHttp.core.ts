// @part A2 Net primitives and findings types | author: writer-A2
/**
 * pinnedHttp.core - IMPLEMENTATION of pinnedHttp (import `./pinnedHttp`, not this file; see the RA-m11 note below).
 * pinnedHttp - the one place that fetches a host a user typed (ownership verification, "HTTP file" method).
 * Design decision 6 in .team/ACTIVE-MODE-DESIGN.md (section B6). Uses `node:https` because `fetch` cannot pin.
 *
 * What the caller can choose: a hostname (never a URL), the expected token, an owner id for budgets and, for the origin
 * proof, an IP to connect to. What the caller cannot choose: scheme (https), port (443), method (GET), path
 * (`/.well-known/apodead-verify.txt`), request headers. Guarantees:
 *  - the TCP connection goes to ONE pre-validated public unicast address (the node `lookup` hook returns only that
 *    address, so a hostile DNS server answering differently on a second lookup changes nothing), and the socket's
 *    actual remote address is asserted equal to the pin after connect and again when the response arrives;
 *  - SNI and Host are the hostname; the certificate must validate for it (`rejectUnauthorized`);
 *  - no redirects are followed (3xx is a plain "not found"), the header block is capped (8 KiB), the body is capped
 *    (1 KiB, aborted at the cap) and the whole operation has a 5 s deadline;
 *  - nothing from the response leaves this module except a boolean and a coarse code.
 *
 * Resolution is injected (`deps.resolve`, implemented by `active/net/resolve.ts`): this module re-validates whatever it
 * returns against the SSRF policy (`isBlockedIp`) and the optional own-address predicate, so a weak resolver cannot
 * @fix RA-m11, RA-m12 | author: writer-A2
 * This file holds everything, including the test hooks (`createTransport` options `port`/`ca`, a custom transport). Production
 * code imports the facade `./pinnedHttp`, which fixes the transport (port 443, system trust store) and makes the rate-limit
 * hook mandatory. `./pinnedHttp.testing` re-exports the hooks for tests; `pinnedHttp.guard.test.ts` fails if any other file
 * imports this file or the testing module.
 *
 * widen what is reachable. Rate limiting is a hook (`deps.rateLimit`); in-flight limits are enforced here.
 */
import { request as httpsRequest, type RequestOptions } from "node:https";
import type { LookupAddress } from "node:dns";
import { domainToASCII } from "node:url";
import { INTERNAL_TLDS } from "./seed";
import { isPublicSuffix } from "./publicSuffix";
import { isBlockedIp, parseIPv4, parseIPv6 } from "./ssrf";

export const VERIFY_PATH = "/.well-known/apodead-verify.txt";

export const PINNED_LIMITS = {
  port: 443,
  deadlineMs: 5_000,
  maxHeaderBytes: 8 * 1024,
  maxBodyBytes: 1024,
  maxConcurrent: 4,
} as const;

export const DEFAULT_PINNED_USER_AGENT = "ApODeaD-Osint-Verify/0.1 (ownership check)";

/** Coarse result codes. `ok` is the only success; none of them carries target-controlled text. */
export type PinnedCode =
  | "ok"
  | "not_found"
  | "token_mismatch"
  | "dns_unresolved"
  | "blocked_address"
  | "tls_error"
  | "timeout"
  | "rate_limited"
  | "invalid_host"
  | "network_error";

export interface PinnedResult {
  ok: boolean;
  code: PinnedCode;
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** Whitespace, control characters and URL syntax: a hostname must be exactly a hostname. */
const FORBIDDEN_IN_HOST = /[\u0000- \u007f-\u009f\\/@:?#[\]%*,;'"<>|^`{}]/;

/**
 * Normalizes user input to the exact LDH ASCII hostname that will be dialled: lowercase, IDNA (punycode), one trailing
 * dot dropped, 4..253 chars, at least two labels, no IP literal (numeric TLD), no internal TLD, not a public suffix.
 * Returns null for anything else. Case, IDN spelling and a trailing dot map to the same string, so budgets keyed on it
 * cannot be bypassed by respelling.
 */
export function normalizeVerifyHostname(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length > 300 || FORBIDDEN_IN_HOST.test(trimmed)) return null;
  const ascii = domainToASCII(trimmed.toLowerCase().replace(/\.$/, ""));
  if (ascii.length < 4 || ascii.length > 253) return null;
  const labels = ascii.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL_RE.test(l))) return null;
  const tld = labels[labels.length - 1] as string;
  if (/^\d+$/.test(tld) || parseIPv4(ascii) !== null) return null;
  if (INTERNAL_TLDS.has(tld) || isPublicSuffix(ascii)) return null;
  return ascii;
}

/**
 * Identity of an IP literal for comparisons: IPv4 and IPv4-mapped IPv6 (`::ffff:1.2.3.4`) are the same address, IPv6
 * is compared by its eight groups, zone ids are ignored. Null for anything that is not a strict literal.
 */
export function ipIdentityKey(ip: string): string | null {
  if (typeof ip !== "string") return null;
  const text = ip.trim().replace(/%.*$/, "");
  const v4 = parseIPv4(text);
  if (v4 !== null) return `4:${v4}`;
  const g = parseIPv6(text);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `4:${(g[6] as number) * 65536 + (g[7] as number)}`;
  return `6:${g.join(":")}`;
}

export function sameIpAddress(a: string, b: string): boolean {
  const ka = ipIdentityKey(a);
  return ka !== null && ka === ipIdentityKey(b);
}

function constantTimeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a, "utf8");
  const y = Buffer.from(b, "utf8");
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

/** The trimmed body, or any single trimmed line of it, equals the expected value. */
export function bodyMatches(body: string, expected: string): boolean {
  if (constantTimeEqual(body.trim(), expected)) return true;
  let hit = false;
  for (const line of body.split(/\r?\n/)) hit = constantTimeEqual(line.trim(), expected) || hit;
  return hit;
}

// ---------------------------------------------------------------------------
// Transport (injectable)
// ---------------------------------------------------------------------------

export type PinnedFailureCode = "tls_error" | "timeout" | "blocked_address" | "network_error";

export class PinnedTransportError extends Error {
  constructor(readonly code: PinnedFailureCode) {
    super(`pinned transport failed: ${code}`);
    this.name = "PinnedTransportError";
  }
}

export interface PinnedTransportRequest {
  /** SNI and Host header. */
  hostname: string;
  /** The only address the socket may connect to. */
  ip: string;
  path: string;
  userAgent: string;
  maxHeaderBytes: number;
  maxBodyBytes: number;
  signal: AbortSignal;
}

export interface PinnedTransportResponse {
  status: number;
  /** Only read for status 200, at most `maxBodyBytes`. */
  body: string;
  bodyTruncated: boolean;
}

export interface PinnedTransport {
  get(req: PinnedTransportRequest): Promise<PinnedTransportResponse>;
}

type SocketLike = { remoteAddress?: string | undefined } | null | undefined;

/** match: the remote address equals the pin; mismatch: it is known and different; unknown: not available (yet). */
function remoteState(socket: SocketLike, pin: string): "match" | "mismatch" | "unknown" {
  const remote = socket?.remoteAddress;
  if (typeof remote !== "string" || remote === "") return "unknown";
  return sameIpAddress(remote, pin) ? "match" : "mismatch";
}

const TLS_CODE_RE = /^(?:CERT_|ERR_TLS_|ERR_SSL_|ERR_OSSL|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT|UNABLE_TO_|HOSTNAME_MISMATCH|EPROTO)/;

function classifyError(error: unknown): PinnedFailureCode {
  if (error instanceof PinnedTransportError) return error.code;
  const code = typeof error === "object" && error !== null && "code" in error ? String((error as { code: unknown }).code) : "";
  if (TLS_CODE_RE.test(code)) return "tls_error";
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT") return "timeout";
  return "network_error";
}

export interface TransportOptions {
  /** Replaces `https.request` (tests). */
  requestImpl?: typeof httpsRequest;
  /** Test hook only: the production port is fixed at 443. */
  port?: number;
  /** Test hook only: extra trusted CA certificate(s). */
  ca?: string | Buffer;
}

/** `lookup` that ignores the name and always answers with the pin (handles both the `all` and the single-result form). */
function pinnedLookup(ip: string, family: 4 | 6) {
  return (_hostname: string, options: { all?: boolean }, callback: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void): void => {
    if (options.all) callback(null, [{ address: ip, family }]);
    else callback(null, ip, family);
  };
}

export function createTransport(opts: TransportOptions = {}): PinnedTransport {
  const requestImpl = opts.requestImpl ?? httpsRequest;
  const port = opts.port ?? PINNED_LIMITS.port;
  return {
    get(req) {
      return new Promise<PinnedTransportResponse>((resolve, reject) => {
        let settled = false;
        let request: ReturnType<typeof httpsRequest> | undefined;
        const finish = (fn: () => void): void => {
          if (settled) return;
          settled = true;
          req.signal.removeEventListener("abort", onAbort);
          fn();
        };
        const fail = (e: unknown): void => finish(() => reject(new PinnedTransportError(classifyError(e))));
        function onAbort(): void {
          finish(() => reject(new PinnedTransportError("timeout")));
          request?.destroy();
        }
        if (req.signal.aborted) return reject(new PinnedTransportError("timeout"));
        req.signal.addEventListener("abort", onAbort, { once: true });

        const v4 = parseIPv4(req.ip) !== null;
        const options: RequestOptions = {
          host: req.hostname,
          servername: req.hostname,
          port,
          method: "GET",
          path: req.path,
          agent: false,
          rejectUnauthorized: true,
          ...(opts.ca ? { ca: opts.ca } : {}),
          family: v4 ? 4 : 6,
          lookup: pinnedLookup(req.ip, v4 ? 4 : 6),
          maxHeaderSize: req.maxHeaderBytes,
          headers: { Host: req.hostname, "User-Agent": req.userAgent, Accept: "text/plain", Connection: "close" },
        };

        try {
          request = requestImpl(options, (res) => {
            // Final assertion: the bytes we are about to read came from the pinned address.
            if (remoteState(res.socket, req.ip) !== "match") {
              res.destroy();
              return fail(new PinnedTransportError("blocked_address"));
            }
            const status = res.statusCode ?? 0;
            if (status !== 200) {
              // 3xx included: redirects are never followed and their bodies never read.
              res.destroy();
              return finish(() => resolve({ status, body: "", bodyTruncated: false }));
            }
            const chunks: Buffer[] = [];
            let total = 0;
            res.on("data", (chunk: Buffer | string) => {
              if (settled) return;
              const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
              const room = req.maxBodyBytes - total;
              if (buf.length > room) {
                chunks.push(buf.subarray(0, Math.max(0, room)));
                res.destroy();
                finish(() => resolve({ status, body: Buffer.concat(chunks).toString("utf8"), bodyTruncated: true }));
                return;
              }
              chunks.push(buf);
              total += buf.length;
            });
            res.on("end", () => finish(() => resolve({ status, body: Buffer.concat(chunks).toString("utf8"), bodyTruncated: false })));
            res.on("error", fail);
            res.on("close", () => fail(new PinnedTransportError("network_error")));
          });
          request.on("socket", (socket) => {
            const check = (): void => {
              if (remoteState(socket, req.ip) === "mismatch") {
                fail(new PinnedTransportError("blocked_address"));
                request?.destroy();
              }
            };
            socket.once("connect", check);
            socket.once("secureConnect", check);
          });
          request.on("error", fail);
          request.end();
        } catch (e) {
          fail(e);
        }
      });
    },
  };
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

export type PinnedResolveResult = { ok: true; addresses: readonly string[] } | { ok: false; code: "dns_unresolved" | "blocked_address" };

export interface PinnedRateKey {
  ownerId: string;
  /** Normalized hostname (see `normalizeVerifyHostname`). */
  hostname: string;
}

export interface PinnedDeps {
  /** Resolves a normalized hostname to its public addresses (see active/net/resolve.ts). Must not be given a URL. */
  resolve: (hostname: string, signal: AbortSignal) => Promise<PinnedResolveResult>;
  /** Extra forbidden-address predicate (the app's own interfaces/hosts); can only narrow the SSRF policy. */
  isOwnAddress?: (ip: string) => boolean;
  /** REQUIRED per-owner/value budget hook (design A10: 10/h/owner); return false to refuse with `rate_limited`. */
  rateLimit: (key: PinnedRateKey) => boolean | Promise<boolean>;
  userAgent?: string;
  /** Total deadline in ms; values above 5000 are clamped. */
  deadlineMs?: number;
  /** Global concurrent checks (default 4, never above 4). */
  maxConcurrent?: number;
}

export interface PinnedCheckRequest {
  ownerId: string;
  hostname: string;
  /** Exact line the file must contain, e.g. `apodead-verify=<token>`. */
  expected: string;
  /** Origin proof only: connect to this IP instead of resolving the name (SNI/Host stay the hostname). */
  pinTo?: string;
}

export interface PinnedHttp {
  checkHostFile(req: PinnedCheckRequest): Promise<PinnedResult>;
}

const FAIL = (code: Exclude<PinnedCode, "ok">): PinnedResult => ({ ok: false, code });

/** Rejects with an AbortError as soon as `signal` aborts; the underlying promise is left to settle unobserved. */
function raceAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  promise.catch(() => undefined);
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(new DOMException("aborted", "AbortError"));
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

/** Builds the checker around an explicit transport. Production uses `createPinnedHttp` in `./pinnedHttp`. */
export function buildPinnedHttp(deps: PinnedDeps, transport: PinnedTransport): PinnedHttp {
  if (typeof deps.rateLimit !== "function") throw new TypeError("pinnedHttp requires a rateLimit hook");
  const userAgent = (deps.userAgent ?? DEFAULT_PINNED_USER_AGENT).replace(/[^\x20-\x7e]/g, "").slice(0, 200) || DEFAULT_PINNED_USER_AGENT;
  const deadlineMs = Math.min(PINNED_LIMITS.deadlineMs, Math.max(1, Math.floor(deps.deadlineMs ?? PINNED_LIMITS.deadlineMs)));
  const maxConcurrent = Math.min(PINNED_LIMITS.maxConcurrent, Math.max(1, Math.floor(deps.maxConcurrent ?? PINNED_LIMITS.maxConcurrent)));
  const inFlight = new Set<string>();
  const forbidden = (ip: string): boolean => isBlockedIp(ip) || (deps.isOwnAddress?.(ip) ?? false);

  async function run(req: PinnedCheckRequest, hostname: string, signal: AbortSignal): Promise<PinnedResult> {
    let ip: string;
    if (req.pinTo !== undefined) {
      if (ipIdentityKey(req.pinTo) === null || forbidden(req.pinTo)) return FAIL("blocked_address");
      ip = req.pinTo.trim();
    } else {
      let resolved: PinnedResolveResult;
      try {
        resolved = await raceAbort(deps.resolve(hostname, signal), signal);
      } catch (e) {
        if (signal.aborted) throw e;
        return FAIL("dns_unresolved");
      }
      if (!resolved.ok) return FAIL(resolved.code);
      if (resolved.addresses.length === 0) return FAIL("dns_unresolved");
      // A mixed answer (public + private) is an attack signature, not a fallback: refuse the lot.
      if (resolved.addresses.some((a) => ipIdentityKey(a) === null || forbidden(a))) return FAIL("blocked_address");
      ip = resolved.addresses[0] as string;
    }

    const res = await raceAbort(
      transport.get({
        hostname,
        ip,
        path: VERIFY_PATH,
        userAgent,
        maxHeaderBytes: PINNED_LIMITS.maxHeaderBytes,
        maxBodyBytes: PINNED_LIMITS.maxBodyBytes,
        signal,
      }),
      signal,
    );
    if (res.status !== 200) return FAIL("not_found");
    if (res.bodyTruncated) return FAIL("token_mismatch");
    return bodyMatches(res.body, req.expected) ? { ok: true, code: "ok" } : FAIL("token_mismatch");
  }

  return {
    async checkHostFile(req) {
      if (typeof req.expected !== "string" || req.expected.length === 0 || req.expected.length > 256 || /[\r\n\0]/.test(req.expected)) {
        throw new TypeError("expected must be a non-empty single-line string of at most 256 characters");
      }
      if (typeof req.ownerId !== "string" || req.ownerId.length === 0) throw new TypeError("ownerId is required");
      const hostname = normalizeVerifyHostname(req.hostname);
      if (!hostname) return FAIL("invalid_host");

      const flightKey = `${req.ownerId}|${hostname}`;
      if (inFlight.has(flightKey) || inFlight.size >= maxConcurrent) return FAIL("rate_limited");
      inFlight.add(flightKey);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), deadlineMs);
      try {
        if (!(await raceAbort(Promise.resolve(deps.rateLimit({ ownerId: req.ownerId, hostname })), controller.signal))) {
          return FAIL("rate_limited");
        }
        return await run(req, hostname, controller.signal);
      } catch (e) {
        if (controller.signal.aborted) return FAIL("timeout");
        if (e instanceof PinnedTransportError) return FAIL(e.code);
        return FAIL("network_error");
      } finally {
        clearTimeout(timer);
        inFlight.delete(flightKey);
      }
    },
  };
}
