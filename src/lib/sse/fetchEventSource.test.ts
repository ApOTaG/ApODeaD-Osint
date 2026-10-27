// @part W08 Graph view | author: writer-08
import { describe, expect, it, vi } from "vitest";
import { FetchEventSource, createSseParser, type SseFrame } from "./fetchEventSource";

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

describe("FetchEventSource", () => {
  it("opens, reports activity for every chunk (heartbeats included), delivers frames, then reports the server close", async () => {
    const fetchImpl = vi.fn(
      async () => new Response(streamOf([": heartbeat\n\n", "id: 1\ndata: one\n\n"]), { status: 200 }),
    );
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

  it("flags HTTP errors as CLOSED with the status", async () => {
    const fetchImpl = vi.fn(async () => new Response("nope", { status: 404 }));
    const es = new FetchEventSource("/events", { fetchImpl: fetchImpl as unknown as typeof fetch });
    const onerror = vi.fn();
    es.onerror = onerror;
    await flush();
    expect(onerror).toHaveBeenCalledTimes(1);
    expect(es.readyState).toBe(2);
    expect(es.status).toBe(404);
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
      return new Response(streamOf(["data: a\n\n"], true), { status: 200 });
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
