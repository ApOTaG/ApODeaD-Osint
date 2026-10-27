// @part W08 Graph view | author: writer-08 | integrated: I2
import { describe, expect, it, vi } from "vitest";
import { FetchEventSource, createSseParser, parseRetryAfter, type SseFrame } from "./fetchEventSource";

function parse(chunks: string[]): SseFrame[] {
  const frames: SseFrame[] = [];
  const parser = createSseParser((f) => frames.push(f));
  for (const c of chunks) parser.push(c);
  return frames;
}

describe("createSseParser", () => {
  it("parses data frames with ids and ignores comments and data-less events", () => {
    const frames = parse([": heartbeat\n\n", 'id: 4\ndata: {"a":1}\n\n', "event: ping\n\n", "data: x\n\n"]);
    expect(frames).toEqual([
      { event: "message", data: '{"a":1}', id: "4" },
      { event: "message", data: "x", id: "4" },
    ]);
  });

  it("joins multi-line data and honours event names", () => {
    expect(parse(["event: custom\ndata: a\ndata: b\n\n"])).toEqual([
      { event: "custom", data: "a\nb", id: null },
    ]);
  });

  it("handles frames split across arbitrary chunk boundaries", () => {
    const wire = "id: 1\ndata: hello world\n\nid: 2\ndata: second\n\n";
    for (let cut = 1; cut < wire.length; cut++) {
      const frames = parse([wire.slice(0, cut), wire.slice(cut)]);
      expect(frames.map((f) => f.data)).toEqual(["hello world", "second"]);
    }
  });

  it("handles CRLF and CR line endings, also when split between chunks", () => {
    expect(parse(["data: a\r\n\r\ndata: b\r\r"]).map((f) => f.data)).toEqual(["a", "b"]);
    expect(parse(["data: a\r", "\n\r", "\ndata: b\n\n"]).map((f) => f.data)).toEqual(["a", "b"]);
  });

  it("strips exactly one leading space of the value and tolerates fields without a colon", () => {
    expect(parse(["data:  two spaces\n\n"])[0]?.data).toBe(" two spaces");
    expect(parse(["data\n\n"])[0]?.data).toBe("");
  });

  it("does not dispatch an incomplete trailing event", () => {
    expect(parse(["data: unfinished"])).toEqual([]);
  });

  it("resets the event name after each dispatch and keeps the last id", () => {
    const frames = parse(["id: 7\nevent: named\ndata: a\n\ndata: b\n\n"]);
    expect(frames).toEqual([
      { event: "named", data: "a", id: "7" },
      { event: "message", data: "b", id: "7" },
    ]);
  });

  it("caps an unterminated line: overflow is reported once and later input is ignored", () => {
    const frames: SseFrame[] = [];
    const onOverflow = vi.fn();
    const parser = createSseParser((f) => frames.push(f), { maxBufferChars: 64, onOverflow });
    parser.push("data: " + "x".repeat(40));
    expect(onOverflow).not.toHaveBeenCalled();
    parser.push("y".repeat(40));
    expect(onOverflow).toHaveBeenCalledTimes(1);
    parser.push("\n\ndata: ok\n\n");
    expect(frames).toEqual([]);
    expect(onOverflow).toHaveBeenCalledTimes(1);
  });

  it("caps the data of the event being assembled, not only the line buffer", () => {
    const onOverflow = vi.fn();
    const parser = createSseParser(() => undefined, { maxBufferChars: 100, onOverflow });
    for (let i = 0; i < 10; i++) parser.push("data: " + "z".repeat(20) + "\n");
    expect(onOverflow).toHaveBeenCalledTimes(1);
  });

  it("does not trip on long streams made of many small events", () => {
    const onOverflow = vi.fn();
    const frames: SseFrame[] = [];
    const parser = createSseParser((f) => frames.push(f), { maxBufferChars: 200, onOverflow });
    for (let i = 0; i < 500; i++) parser.push("data: " + "q".repeat(50) + "\n\n");
    expect(onOverflow).not.toHaveBeenCalled();
    expect(frames).toHaveLength(500);
  });
});

describe("parseRetryAfter", () => {
  it("reads delta-seconds and HTTP dates, caps at 60 s and rejects junk", () => {
    expect(parseRetryAfter("3")).toBe(3000);
    expect(parseRetryAfter("9999")).toBe(60000);
    expect(parseRetryAfter(null)).toBeUndefined();
    expect(parseRetryAfter("soon")).toBeUndefined();
    expect(parseRetryAfter("  ")).toBeUndefined();
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(parseRetryAfter("Thu, 01 Jan 2026 00:00:10 GMT", now)).toBe(10000);
    expect(parseRetryAfter("Wed, 31 Dec 2025 23:00:00 GMT", now)).toBe(0);
  });
});

function streamOf(chunks: string[], hold = false): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const c of chunks) controller.enqueue(enc.encode(c));
      if (!hold) controller.close();
    },
  });
}

const flush = () => new Promise((r) => setTimeout(r, 0));
const sseResponse = (chunks: string[], hold = false) =>
  new Response(streamOf(chunks, hold), { status: 200, headers: { "Content-Type": "text/event-stream" } });

describe("FetchEventSource", () => {
  it("opens, reports activity for every chunk (heartbeats included), delivers frames, then reports the server close", async () => {
    const fetchImpl = vi.fn(async () => sseResponse([": heartbeat\n\n", "id: 1\ndata: one\n\n"]));
    const es = new FetchEventSource("/events?after=0", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const log: string[] = [];
    es.onopen = () => log.push("open");
    es.onactivity = () => log.push("activity");
    es.onmessage = (e) => log.push(`message:${e.data}`);
    es.onerror = () => log.push("error");
    await flush();
    await flush();
    expect(fetchImpl).toHaveBeenCalledWith(
      "/events?after=0",
      expect.objectContaining({ headers: { Accept: "text/event-stream" }, credentials: "same-origin" }),
    );
    expect(log).toEqual(["open", "activity", "activity", "message:one", "error"]);
    expect(es.readyState).toBe(0); // a server close is not an HTTP error
  });

  it("flags HTTP errors as CLOSED with the status and the Retry-After pause", async () => {
    const fetchImpl = vi.fn(async () => new Response("nope", { status: 429, headers: { "Retry-After": "7" } }));
    const es = new FetchEventSource("/events", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const onerror = vi.fn();
    es.onerror = onerror;
    await flush();
    expect(onerror).toHaveBeenCalledTimes(1);
    expect(es.readyState).toBe(2);
    expect(es.status).toBe(429);
    expect(es.retryAfterMs).toBe(7000);
  });

  it("does not treat a 200 that is not an event stream as live (HTML login or proxy page)", async () => {
    const fetchImpl = vi.fn(
      async () => new Response("<html></html>", { status: 200, headers: { "Content-Type": "text/html" } }),
    );
    const es = new FetchEventSource("/events", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const log: string[] = [];
    es.onopen = () => log.push("open");
    es.onmessage = () => log.push("message");
    es.onerror = () => log.push("error");
    await flush();
    expect(log).toEqual(["error"]);
    expect(es.readyState).toBe(0); // retryable, not an HTTP error
    expect(es.status).toBe(200);
  });

  it("rejects a 200 without a Content-Type and accepts parameters and case differences", async () => {
    const bare = vi.fn(async () => new Response(streamOf(["data: a\n\n"]), { status: 200 }));
    const esBare = new FetchEventSource("/events", { fetchImpl: bare as unknown as typeof fetch });
    const bareOpen = vi.fn();
    esBare.onopen = bareOpen;
    await flush();
    expect(bareOpen).not.toHaveBeenCalled();

    const ok = vi.fn(
      async () =>
        new Response(streamOf(["data: a\n\n"]), {
          status: 200,
          headers: { "Content-Type": "Text/Event-Stream; charset=utf-8" },
        }),
    );
    const es = new FetchEventSource("/events", { fetchImpl: ok as unknown as typeof fetch });
    const open = vi.fn();
    es.onopen = open;
    await flush();
    expect(open).toHaveBeenCalledTimes(1);
  });

  it("delivers only unnamed events to onmessage", async () => {
    const fetchImpl = vi.fn(async () => sseResponse(["event: ping\ndata: ignored\n\n", "id: 2\ndata: kept\n\n"]));
    const es = new FetchEventSource("/events", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const seen: string[] = [];
    es.onmessage = (e) => seen.push(e.data);
    await flush();
    await flush();
    expect(seen).toEqual(["kept"]);
  });

  it("gives up on a stream that sends megabytes without a newline (retryable error, no message)", async () => {
    const fetchImpl = vi.fn(async () => sseResponse(["data: " + "a".repeat(5000)], true));
    const es = new FetchEventSource("/events", {
      fetchImpl: fetchImpl as unknown as typeof fetch,
      maxBufferChars: 1000,
    });
    const onmessage = vi.fn();
    const onerror = vi.fn();
    es.onmessage = onmessage;
    es.onerror = onerror;
    await flush();
    await flush();
    expect(onmessage).not.toHaveBeenCalled();
    expect(onerror).toHaveBeenCalledTimes(1);
    expect(es.readyState).toBe(0);
  });

  it("treats a network failure as retryable (CONNECTING)", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new TypeError("network down");
    });
    const es = new FetchEventSource("/events", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const onerror = vi.fn();
    es.onerror = onerror;
    await flush();
    expect(onerror).toHaveBeenCalledTimes(1);
    expect(es.readyState).toBe(0);
  });

  it("close() aborts the request and stays silent", async () => {
    let signal: AbortSignal | undefined;
    const fetchImpl = vi.fn(async (_url: string, init?: RequestInit) => {
      signal = init?.signal ?? undefined;
      return sseResponse(["data: a\n\n"], true);
    });
    const es = new FetchEventSource("/events", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const onerror = vi.fn();
    es.onerror = onerror;
    await flush();
    es.close();
    await flush();
    expect(signal?.aborted).toBe(true);
    expect(onerror).not.toHaveBeenCalled();
    expect(es.readyState).toBe(2);
  });
});
