// @part W08 Graph view | author: writer-08 | integrated: I2
import type { EventSourceLike } from "./client";

export interface SseFrame {
  event: string;
  data: string;
  id: string | null;
}

export interface SseParserOptions {
  /** Upper bound (UTF-16 units) for an unterminated line plus the data of the event being assembled. */
  maxBufferChars?: number;
  /** Called once when the bound is exceeded; the parser then drops its state and ignores further input. */
  onOverflow?: () => void;
}

/** 1 MB: far above any real event (a wave of nodes is a few KB) yet small enough to bound memory. */
export const DEFAULT_MAX_BUFFER_CHARS = 1_000_000;

/**
 * Incremental parser for the text/event-stream wire format. Feed it decoded text in arbitrary chunks;
 * it calls onFrame for every complete event that carries data (`event` is the `event:` field, or
 * "message" when absent). Comment lines (": heartbeat") and events without data are consumed silently.
 * Handles LF, CRLF and CR line endings split across chunks. Memory is bounded by `maxBufferChars`.
 */
export function createSseParser(
  onFrame: (frame: SseFrame) => void,
  options: SseParserOptions = {},
): { push(text: string): void } {
  const maxBufferChars = options.maxBufferChars ?? DEFAULT_MAX_BUFFER_CHARS;
  let buffer = "";
  let event = "";
  let id: string | null = null;
  let data: string[] = [];
  let dataChars = 0;
  let skipLeadingLf = false;
  let overflowed = false;

  const dispatch = () => {
    if (data.length > 0) onFrame({ event: event || "message", data: data.join("\n"), id });
    event = "";
    data = [];
    dataChars = 0;
  };

  const handleLine = (line: string) => {
    if (line === "") {
      dispatch();
      return;
    }
    if (line.startsWith(":")) return;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "data") {
      data.push(value);
      dataChars += value.length + 1;
    } else if (field === "event") event = value;
    else if (field === "id" && !value.includes("\0")) id = value;
  };

  return {
    push(text) {
      if (overflowed) return;
      let chunk = text;
      if (skipLeadingLf && chunk.startsWith("\n")) chunk = chunk.slice(1);
      skipLeadingLf = false;
      buffer += chunk;
      let start = 0;
      for (let i = 0; i < buffer.length; i++) {
        const ch = buffer[i];
        if (ch !== "\n" && ch !== "\r") continue;
        handleLine(buffer.slice(start, i));
        if (ch === "\r") {
          if (buffer[i + 1] === "\n") i += 1;
          else if (i + 1 >= buffer.length) skipLeadingLf = true;
        }
        start = i + 1;
      }
      buffer = buffer.slice(start);
      if (buffer.length + dataChars > maxBufferChars) {
        overflowed = true;
        buffer = "";
        data = [];
        dataChars = 0;
        options.onOverflow?.();
      }
    },
  };
}

export interface FetchEventSourceOptions {
  fetchImpl?: typeof fetch;
  maxBufferChars?: number;
}

const CONNECTING = 0;
const OPEN = 1;
const CLOSED = 2;
/** A server asking for a longer pause than this is treated as asking for this much. */
const MAX_RETRY_AFTER_MS = 60_000;

const EVENT_STREAM_TYPE = /^\s*text\/event-stream\s*(;|$)/i;

/** Retry-After as milliseconds (delta-seconds or HTTP date), capped; undefined when absent or unusable. */
export function parseRetryAfter(value: string | null, now: number = Date.now()): number | undefined {
  if (value === null) return undefined;
  const trimmed = value.trim();
  if (trimmed === "") return undefined;
  let ms: number;
  if (/^\d+$/.test(trimmed)) ms = Number(trimmed) * 1000;
  else {
    const at = Date.parse(trimmed);
    if (Number.isNaN(at)) return undefined;
    ms = at - now;
  }
  return Math.min(MAX_RETRY_AFTER_MS, Math.max(0, ms));
}

/**
 * EventSource look-alike on top of fetch streaming. Unlike the native class it reports transport
 * activity (`onactivity` fires for every received chunk, including `: heartbeat` comments, which
 * EventSource never surfaces) and it distinguishes HTTP errors (readyState CLOSED, `status` set) from
 * network failures, server closes and non-stream answers (readyState CONNECTING). A 2xx answer is only a
 * stream when its Content-Type is text/event-stream: a login page or proxy error page served with 200 is
 * a (retryable) failure, never a live connection. Only unnamed (`message`) events reach `onmessage`, as
 * with the native class. It never reconnects by itself.
 */
export class FetchEventSource implements EventSourceLike {
  readyState: number = CONNECTING;
  /** HTTP status of the last response (0 before one arrived). */
  status = 0;
  /** Parsed Retry-After of a failed response, when the server sent one. */
  retryAfterMs: number | undefined = undefined;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onactivity: (() => void) | null = null;

  private readonly controller = new AbortController();

  constructor(
    private readonly url: string,
    private readonly options: FetchEventSourceOptions = {},
  ) {
    void this.run(options.fetchImpl ?? fetch);
  }

  close(): void {
    this.readyState = CLOSED;
    this.controller.abort();
  }

  private fail(): void {
    if (this.readyState === CLOSED && this.controller.signal.aborted) return; // closed by us
    this.onerror?.(new Event("error"));
  }

  private discard(response: Response): void {
    void response.body?.cancel().catch(() => undefined);
  }

  private async run(fetchImpl: typeof fetch): Promise<void> {
    let response: Response;
    try {
      response = await fetchImpl(this.url, {
        headers: { Accept: "text/event-stream" },
        credentials: "same-origin",
        cache: "no-store",
        signal: this.controller.signal,
      });
    } catch {
      this.fail();
      return;
    }
    if (this.controller.signal.aborted) return;
    this.status = response.status;
    if (!response.ok) {
      this.retryAfterMs = parseRetryAfter(response.headers.get("retry-after"));
      this.discard(response);
      this.readyState = CLOSED;
      this.fail();
      return;
    }
    if (!response.body || !EVENT_STREAM_TYPE.test(response.headers.get("content-type") ?? "")) {
      this.discard(response);
      this.readyState = CONNECTING;
      this.fail();
      return;
    }
    this.readyState = OPEN;
    this.onopen?.(new Event("open"));

    const decoder = new TextDecoder();
    const reader = response.body.getReader();
    let overflowed = false;
    const parser = createSseParser(
      (frame) => {
        if (frame.event !== "message") return; // named events are not for onmessage
        this.onmessage?.({ data: frame.data, lastEventId: frame.id ?? "" } as MessageEvent<string>);
      },
      {
        maxBufferChars: this.options.maxBufferChars,
        onOverflow: () => {
          overflowed = true;
          void reader.cancel().catch(() => undefined);
        },
      },
    );
    try {
      while (!overflowed) {
        const { done, value } = await reader.read();
        if (done) break;
        this.onactivity?.();
        parser.push(decoder.decode(value, { stream: true }));
      }
    } catch {
      // network failure or abort: handled below
    }
    if (this.controller.signal.aborted) return;
    this.readyState = CONNECTING; // the server closed the stream, the link dropped or it sent junk: caller decides
    this.fail();
  }
}
