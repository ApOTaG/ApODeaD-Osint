// @part F0 — FOUNDATION CONTRACT (frozen). Implementation: W01 (safeFetch.ts).
/** The ONLY way provider code may reach the network. Implemented by W01 `createSafeHttp`. */
export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  text(): Promise<string>;
  json(): Promise<unknown>;
}
export interface HttpRequestOptions {
  headers?: Record<string, string>;
  timeoutMs?: number; // default 10_000
  maxBytes?: number; // default 5 MiB
  signal?: AbortSignal;
}
export interface HttpClient {
  /** GET only. Rejects with HttpError: non-allowlisted host, non-https, private/link-local IPs, off-allowlist redirects. */
  get(url: string, opts?: HttpRequestOptions): Promise<HttpResponse>;
}
export class HttpError extends Error {
  constructor(
    message: string,
    readonly kind: "blocked" | "timeout" | "status" | "network" | "too_large" | "rate_limited" | "circuit_open",
    readonly status?: number,
    readonly retryable = false,
  ) {
    super(message);
    this.name = "HttpError";
  }
}
