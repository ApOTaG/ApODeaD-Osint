// @part W08 Graph view | author: writer-08 | integrated: I2
import { InvestigationEventSchema, type InvestigationEvent } from "@/server/core/types";
import { FetchEventSource } from "./fetchEventSource";

export type SseStatus = "connecting" | "live" | "closed" | "error";

/** Minimal slice of the EventSource interface that the client relies on (lets tests inject a fake). */
export interface EventSourceLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent<string>) => void) | null;
  onerror: ((ev: Event) => void) | null;
  /** Fired for every received chunk, including heartbeat comments. Optional: native EventSource lacks it. */
  onactivity?: (() => void) | null;
  /** HTTP status of a failed response (0/undefined when unknown). Native EventSource does not expose it. */
  readonly status?: number;
  /** Server-requested pause (Retry-After) after a failed response, in ms. */
  readonly retryAfterMs?: number;
  close(): void;
}
export type EventSourceFactory = (url: string) => EventSourceLike;

export interface SseBackoff {
  baseMs: number;
  maxMs: number;
  /** Consecutive failed attempts before the client gives up and reports "error". */
  maxAttempts: number;
}

export interface SseClientOptions {
  /** Endpoint without the `after` parameter, e.g. `/api/investigations/abc/events`. */
  url: string;
  /** Deliver only events whose seq is greater than this value. */
  after: number;
  onEvent: (event: InvestigationEvent) => void;
  onStatus: (status: SseStatus) => void;
  /** Called for frames that fail JSON parsing or schema validation. They are dropped. */
  onInvalid?: (reason: string) => void;
  createEventSource?: EventSourceFactory;
  backoff?: Partial<SseBackoff>;
  random?: () => number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
  /**
   * The highest seq the investigation is known to have (the snapshot lastSeq). A finished event only ends
   * the stream when its seq reaches this value; an earlier finished event belongs to an earlier run and
   * more events are expected. Defaults to 0 (any finished event may be the last one).
   */
  terminalSeq?: number;
  /**
   * Reconnect (quietly, from lastSeq) after this much transport silence. Any received bytes re-arm the
   * timer, including the server heartbeat comments, so a quiet but healthy stream is never torn down; this
   * only catches half-open connections. With a transport that cannot report activity (native EventSource)
   * it measures silence in events instead. 0 disables it.
   */
  stallMs?: number;
  /**
   * HTTP errors without a usable status (native EventSource gives up with readyState CLOSED and no status)
   * before the stream ever opened are fatal after this many tries. With a known status the decision is
   * immediate: 401/403/404/410 and other non-retryable 4xx fail after ONE request, 408/425/429/5xx retry
   * with backoff (honouring Retry-After) like any other transient failure.
   */
  maxClosedBeforeOpen?: number;
}

export interface SseClient {
  close(): void;
  /** Highest seq delivered so far (or the initial `after`). */
  lastSeq(): number;
}

const EVENT_SOURCE_CLOSED = 2;
const DEFAULT_STALL_MS = 45000;
const DEFAULT_MAX_CLOSED_BEFORE_OPEN = 3;
const DEFAULT_BACKOFF: SseBackoff = { baseMs: 500, maxMs: 15000, maxAttempts: 8 };

/**
 * fetch streaming where available: it exposes transport activity (so the stall watchdog sees the server
 * heartbeat comments) and HTTP status. Native EventSource is the fallback for runtimes without streams.
 */
const defaultFactory: EventSourceFactory = (url) => {
  if (typeof fetch === "function" && typeof ReadableStream !== "undefined") return new FetchEventSource(url);
  if (typeof EventSource === "undefined") throw new Error("EventSource is not available in this environment");
  return new EventSource(url) as unknown as EventSourceLike;
};

export type HttpFailureClass = "fatal" | "retry" | "unknown";

/**
 * How to treat a failed response: client errors other than 408/425/429 will not heal by retrying
 * (wrong id, no access), while timeouts, rate limits and server errors are transient.
 */
export function classifyHttpStatus(status: number | undefined): HttpFailureClass {
  if (status === undefined || status < 400) return "unknown";
  if (status === 408 || status === 425 || status === 429 || status >= 500) return "retry";
  return "fatal";
}

/** Delay before reconnect attempt `attempt` (1-based): exponential with full jitter, capped. */
export function backoffDelay(attempt: number, cfg: SseBackoff, random: () => number): number {
  const ceiling = Math.min(cfg.maxMs, cfg.baseMs * 2 ** Math.max(0, attempt - 1));
  return Math.round(ceiling / 2 + (random() * ceiling) / 2);
}

export function buildEventsUrl(url: string, after: number): string {
  return `${url}${url.includes("?") ? "&" : "?"}after=${after}`;
}

/**
 * SSE subscription with validated events, dedupe by seq and reconnect that resumes from the last
 * delivered seq. We own reconnection (instead of the browser's) so every retry carries `after=<lastSeq>`.
 *
 * `investigation.finished` is not terminal by itself: an investigation can have several runs, so a replay
 * may contain many finished events. The server ends the stream by closing it once the latest event is a
 * finished one with no active run. EventSource reports every close as an error, so a close is treated as
 * clean (status "closed", no reconnect) only when the last delivered event was `investigation.finished`
 * and its seq reached `terminalSeq`; any other close is abnormal and is retried with backoff.
 */
export function createSseClient(opts: SseClientOptions): SseClient {
  const factory = opts.createEventSource ?? defaultFactory;
  const backoff: SseBackoff = { ...DEFAULT_BACKOFF, ...opts.backoff };
  const random = opts.random ?? Math.random;
  const setTimer = opts.setTimer ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
  const clearTimer = opts.clearTimer ?? ((h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>));

  let last = opts.after;
  let attempts = 0;
  let lastWasFinished = false;
  let ended = false;
  let disposed = false;
  let source: EventSourceLike | null = null;
  let timer: unknown = null;
  let stallTimer: unknown = null;
  let everOpened = false;
  let closedBeforeOpen = 0;
  const terminalSeq = opts.terminalSeq ?? 0;
  const stallMs = opts.stallMs ?? DEFAULT_STALL_MS;
  const maxClosedBeforeOpen = opts.maxClosedBeforeOpen ?? DEFAULT_MAX_CLOSED_BEFORE_OPEN;

  const clearStall = () => {
    if (stallTimer !== null) clearTimer(stallTimer);
    stallTimer = null;
  };
  const armStall = () => {
    if (stallMs <= 0) return;
    clearStall();
    stallTimer = setTimer(() => {
      stallTimer = null;
      if (disposed || ended) return;
      teardownSource();
      connect(true);
    }, stallMs);
  };

  const teardownSource = () => {
    clearStall();
    if (!source) return;
    source.onopen = null;
    source.onmessage = null;
    source.onerror = null;
    source.onactivity = null;
    source.close();
    source = null;
  };

  const scheduleReconnect = (minDelayMs = 0) => {
    teardownSource();
    attempts += 1;
    if (attempts > backoff.maxAttempts) {
      opts.onStatus("error");
      return;
    }
    opts.onStatus("connecting");
    timer = setTimer(
      () => {
        timer = null;
        connect();
      },
      Math.max(minDelayMs, backoffDelay(attempts, backoff, random)),
    );
  };

  const handleMessage = (ev: MessageEvent<string>) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(ev.data);
    } catch {
      opts.onInvalid?.("malformed JSON frame");
      return;
    }
    const result = InvestigationEventSchema.safeParse(parsed);
    if (!result.success) {
      opts.onInvalid?.("event failed schema validation");
      return;
    }
    const event = result.data;
    if (event.seq <= last) return; // duplicate after a reconnect
    last = event.seq;
    attempts = 0; // the connection is demonstrably useful
    armStall();
    lastWasFinished = event.type === "investigation.finished";
    opts.onEvent(event);
  };

  const connect = (quiet = false) => {
    if (disposed || ended) return;
    if (!quiet) opts.onStatus("connecting");
    let es: EventSourceLike;
    try {
      es = factory(buildEventsUrl(opts.url, last));
    } catch {
      scheduleReconnect();
      return;
    }
    source = es;
    es.onopen = () => {
      everOpened = true;
      closedBeforeOpen = 0;
      armStall();
      opts.onStatus("live");
    };
    es.onmessage = handleMessage;
    es.onactivity = () => armStall();
    es.onerror = () => {
      if (disposed || ended) return;
      if (lastWasFinished && last >= terminalSeq) {
        // The server closed the stream after delivering a finished event: the run is complete.
        ended = true;
        teardownSource();
        opts.onStatus("closed");
        return;
      }
      const failure = classifyHttpStatus(es.status);
      const fatal = () => {
        ended = true;
        teardownSource();
        opts.onStatus("error");
      };
      if (failure === "fatal") {
        // 401/403/404/410 and friends: asking again cannot help, fail after the first request.
        fatal();
        return;
      }
      if (failure === "unknown" && !everOpened && es.readyState === EVENT_SOURCE_CLOSED) {
        // The transport gave up before the stream ever opened but would not say why (native EventSource).
        closedBeforeOpen += 1;
        if (closedBeforeOpen >= maxClosedBeforeOpen) {
          fatal();
          return;
        }
      }
      // Transient (network blip, server close, 429/5xx, a non-stream 200): retry ourselves from lastSeq,
      // not sooner than the server asked.
      scheduleReconnect(failure === "retry" ? (es.retryAfterMs ?? 0) : 0);
    };
  };

  connect();

  return {
    close() {
      disposed = true;
      if (timer !== null) clearTimer(timer);
      timer = null;
      teardownSource();
      opts.onStatus("closed");
    },
    lastSeq: () => last,
  };
}
