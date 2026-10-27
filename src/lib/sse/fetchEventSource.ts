// @part W08 Graph view | author: writer-08
import type { EventSourceLike } from "./client";

export interface SseFrame {
  event: string;
  data: string;
  id: string | null;
}

/**
 * Incremental parser for the text/event-stream wire format. Feed it decoded text in arbitrary chunks;
 * it calls onFrame for every complete event that carries data. Comment lines (": heartbeat") and events
 * without data are consumed silently. Handles LF, CRLF and CR line endings split across chunks.
 */
export function createSseParser(onFrame: (frame: SseFrame) => void): { push(text: string): void } {
  let buffer = "";
  let event = "";
  let id: string | null = null;
  let data: string[] = [];
  let skipLeadingLf = false;

  const dispatch = () => {
    if (data.length > 0) onFrame({ event: event || "message", data: data.join("\n"), id });
    event = "";
    data = [];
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
    if (field === "data") data.push(value);
    else if (field === "event") event = value;
    else if (field === "id" && !value.includes("\0")) id = value;
  };

  return {
    push(text) {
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
    },
  };
}

export interface FetchEventSourceOptions {
  fetchImpl?: typeof fetch;
}

const CONNECTING = 0;
const OPEN = 1;
const CLOSED = 2;

/**
 * EventSource look-alike on top of fetch streaming. Unlike the native class it reports transport
 * activity (`onactivity` fires for every received chunk, including `: heartbeat` comments, which
 * EventSource never surfaces) and it distinguishes HTTP errors (readyState CLOSED, `status` set) from
 * network failures and server closes (readyState CONNECTING). It never reconnects by itself.
 */
export class FetchEventSource implements EventSourceLike {
  readyState: number = CONNECTING;
  status = 0;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onactivity: (() => void) | null = null;

  private readonly controller = new AbortController();

  constructor(
    private readonly url: string,
    options: FetchEventSourceOptions = {},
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
    if (!response.ok || !response.body) {
      this.readyState = response.ok ? CONNECTING : CLOSED;
      this.fail();
      return;
    }
    this.readyState = OPEN;
    this.onopen?.(new Event("open"));

    const decoder = new TextDecoder();
    const parser = createSseParser((frame) => {
      this.onmessage?.({ data: frame.data, lastEventId: frame.id ?? "" } as MessageEvent<string>);
    });
    const reader = response.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        this.onactivity?.();
        parser.push(decoder.decode(value, { stream: true }));
      }
    } catch {
      // network failure or abort: handled below
    }
    if (this.controller.signal.aborted) return;
    this.readyState = CONNECTING; // the server closed the stream (or the link dropped): caller decides
    this.fail();
  }
}
