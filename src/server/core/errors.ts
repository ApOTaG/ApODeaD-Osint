// @part W01 Security core + HTTP resilience | author: writer-01
import type { ApiError } from "./types";
import { HttpError } from "./http";
import { redact } from "./redact";

/**
 * An error whose `message` is safe to show to API clients. Anything that is not an AppError is treated as
 * internal and is never echoed (see toApiError).
 */
export class AppError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status = 500, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "AppError";
    this.code = code;
    this.status = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
  }
}

export interface MappedApiError {
  status: number;
  body: ApiError;
}

const apiError = (status: number, code: string, message: string): MappedApiError => ({
  status,
  body: { error: { code, message } },
});

const MAX_MESSAGE = 300;

function fromHttpError(e: HttpError): MappedApiError {
  switch (e.kind) {
    case "timeout":
      return apiError(504, "upstream_timeout", "A data source timed out.");
    case "rate_limited":
      return apiError(503, "upstream_rate_limited", "A data source is rate limiting requests. Try again later.");
    case "circuit_open":
      return apiError(503, "upstream_unavailable", "A data source is temporarily unavailable.");
    case "blocked":
      return apiError(502, "upstream_blocked", "A request to a data source was blocked by the safety policy.");
    default:
      return apiError(502, "upstream_error", "A data source request failed.");
  }
}

/**
 * Maps any thrown value to an HTTP status + ApiError body. Only AppError messages reach the client; unknown errors
 * (including ZodErrors from internal parsing of DB rows or upstream payloads) become a generic 500 with no stack,
 * message, schema path or cause. Request validation must be converted to an AppError(…, 400) by the route layer.
 */
export function toApiError(e: unknown): MappedApiError {
  if (e instanceof AppError) return apiError(e.status, e.code, redact(e.message).slice(0, MAX_MESSAGE));
  if (e instanceof HttpError) return fromHttpError(e);
  return apiError(500, "internal_error", "Internal server error.");
}
