// @part W08 Graph view | author: writer-08 | integrated: I2
import { describe, expect, it, vi } from "vitest";
import {
  backoffDelay,
  buildEventsUrl,
  classifyHttpStatus,
  createSseClient,
  type EventSourceLike,
  type SseStatus,
} from "./client";

class FakeEventSource implements EventSourceLike {
  static instances: FakeEventSource[] = [];
  readyState = 0;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent<string>) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onactivity: (() => void) | null = null;
  status = 0;
  retryAfterMs: number | undefined = undefined;
  closed = false;
  constructor(readonly url: string) {
    FakeEventSource.instances.push(this);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  open() {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }
  send(data: string) {
    this.onmessage?.({ data } as MessageEvent<string>);
  }
  fail() {
    this.onerror?.(new Event("error"));
  }
}

const ts = "2026-01-01T00:00:00.000Z";
const wave = (seq: number) =>
  JSON.stringify({ investigationId: "i1", seq, ts, type: "wave.started", wave: 1, frontier: 3 });
const finished = (seq: number) =>
  JSON.stringify({
    investigationId: "i1",
    seq,
    ts,
    type: "investigation.finished",
    status: "finished",
    nodes: 1,
    edges: 0,
  });

function setup(extra: Partial<Parameters<typeof createSseClient>[0]> = {}) {
  FakeEventSource.instances = [];
  const timers: { fn: () => void; ms: number; id: number }[] = [];
  let nextId = 1;
  const events: number[] = [];
  const statuses: SseStatus[] = [];
  const invalid: string[] = [];
  const client = createSseClient({
    url: "/api/investigations/i1/events",
    after: 0,
    onEvent: (e) => events.push(e.seq),
    onStatus: (s) => statuses.push(s),
    onInvalid: (r) => invalid.push(r),
    createEventSource: (url) => new FakeEventSource(url),
    random: () => 0,
    setTimer: (fn, ms) => {
      const id = nextId++;
      timers.push({ fn, ms, id });
      return id;
    },
    clearTimer: (h) => {
      const i = timers.findIndex((t) => t.id === h);
      if (i >= 0) timers.splice(i, 1);
    },
    ...extra,
  });
  const es = () => FakeEventSource.instances[FakeEventSource.instances.length - 1] as FakeEventSource;
  return { client, timers, events, statuses, invalid, es };
}

describe("buildEventsUrl / backoffDelay", () => {
  it("appends the after parameter", () => {
    expect(buildEventsUrl("/x/events", 5)).toBe("/x/events?after=5");
    expect(buildEventsUrl("/x/events?a=1", 5)).toBe("/x/events?a=1&after=5");
  });
  it("grows exponentially and caps", () => {
    const cfg = { baseMs: 100, maxMs: 1000, maxAttempts: 5 };
    expect(backoffDelay(1, cfg, () => 1)).toBe(100);
    expect(backoffDelay(2, cfg, () => 1)).toBe(200);
    expect(backoffDelay(10, cfg, () => 1)).toBe(1000);
    expect(backoffDelay(10, cfg, () => 0)).toBe(500);
  });
});

describe("createSseClient", () => {
  it("connects with after=<seq>, reports live and delivers validated events", () => {
    const t = setup({ after: 3 });
    expect(t.es().url).toBe("/api/investigations/i1/events?after=3");
    t.es().open();
    t.es().send(wave(4));
    expect(t.statuses).toEqual(["connecting", "live"]);
    expect(t.events).toEqual([4]);
    expect(t.client.lastSeq()).toBe(4);
  });

  it("drops malformed and schema-invalid frames without failing", () => {
    const t = setup();
    t.es().open();
    t.es().send("{not json");
    t.es().send(JSON.stringify({ type: "wave.started", seq: 1 }));
    t.es().send(JSON.stringify({ investigationId: "i1", seq: 1, ts, type: "unknown.type" }));
    t.es().send(wave(1));
    expect(t.invalid).toHaveLength(3);
    expect(t.events).toEqual([1]);
  });

  it("ignores duplicate and out-of-order seq values", () => {
    const t = setup();
    t.es().open();
    t.es().send(wave(2));
    t.es().send(wave(2));
    t.es().send(wave(1));
    t.es().send(wave(3));
    expect(t.events).toEqual([2, 3]);
  });

  it("reconnects with backoff resuming from the last delivered seq", () => {
    const t = setup();
    t.es().open();
    t.es().send(wave(7));
    const first = t.es();
    first.fail();
    expect(first.closed).toBe(true);
    expect(t.timers).toHaveLength(1);
    expect(t.statuses.at(-1)).toBe("connecting");
    t.timers[0]?.fn();
    expect(FakeEventSource.instances).toHaveLength(2);
    expect(t.es().url).toBe("/api/investigations/i1/events?after=7");
    t.es().open();
    expect(t.statuses.at(-1)).toBe("live");
    t.es().send(wave(7));
    t.es().send(wave(8));
    expect(t.events).toEqual([7, 8]);
  });

  it("resets the attempt counter once events flow again", () => {
    const t = setup({ backoff: { baseMs: 100, maxMs: 10000, maxAttempts: 3 } });
    for (let i = 1; i <= 6; i++) {
      t.es().open();
      t.es().send(wave(i));
      t.es().fail();
      t.timers.shift()?.fn();
    }
    expect(t.statuses).not.toContain("error");
  });

  it("does not reset the counter for connections that open but deliver nothing", () => {
    const t = setup({ backoff: { baseMs: 100, maxMs: 10000, maxAttempts: 2 } });
    for (let i = 0; i < 3; i++) {
      t.es().open();
      t.es().fail();
      t.timers.shift()?.fn();
    }
    t.es().open();
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("error");
  });

  it("gives up with status error after maxAttempts consecutive failures", () => {
    const t = setup({ backoff: { baseMs: 100, maxMs: 1000, maxAttempts: 2 } });
    t.es().fail();
    t.timers.shift()?.fn();
    t.es().fail();
    t.timers.shift()?.fn();
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("error");
    expect(t.timers).toHaveLength(0);
  });

  it("retries when the EventSource constructor throws", () => {
    let calls = 0;
    const t = setup({
      createEventSource: (url) => {
        calls += 1;
        if (calls === 1) throw new Error("boom");
        return new FakeEventSource(url);
      },
    });
    expect(t.timers).toHaveLength(1);
    t.timers[0]?.fn();
    expect(calls).toBe(2);
  });

  it("delivers every event of a replay that contains several finished events", () => {
    const t = setup();
    t.es().open();
    for (const frame of [wave(1), finished(2), wave(3), wave(4), finished(5)]) t.es().send(frame);
    expect(t.events).toEqual([1, 2, 3, 4, 5]);
    expect(t.statuses.at(-1)).toBe("live");
    expect(t.es().closed).toBe(false);
  });

  it("treats a server close right after a finished event as clean: closed, no reconnect", () => {
    const t = setup();
    t.es().open();
    t.es().send(wave(1));
    t.es().send(finished(2));
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("closed");
    expect(t.es().closed).toBe(true);
    expect(t.timers).toHaveLength(0);
    expect(FakeEventSource.instances).toHaveLength(1);
  });

  it("treats a close after a non-finished event as abnormal and reconnects with backoff", () => {
    const t = setup({ backoff: { baseMs: 100, maxMs: 1000, maxAttempts: 5 } });
    t.es().open();
    t.es().send(finished(2));
    t.es().send(wave(3));
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("connecting");
    expect(t.timers).toHaveLength(1);
    expect(t.timers[0]?.ms).toBe(50); // random()=0 -> half of the 100ms ceiling
    t.timers[0]?.fn();
    expect(t.es().url).toBe("/api/investigations/i1/events?after=3");
  });

  it("close() cancels a pending reconnect and closes the source", () => {
    const onStatus = vi.fn();
    const t = setup({ onStatus });
    t.es().open();
    t.es().fail();
    expect(t.timers).toHaveLength(1);
    t.client.close();
    expect(t.timers).toHaveLength(0);
    expect(onStatus).toHaveBeenLastCalledWith("closed");
  });

  it("treats HTTP-style failures (CLOSED before ever opening) as fatal after a few tries", () => {
    const t = setup({ maxClosedBeforeOpen: 2 });
    t.es().readyState = 2;
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("connecting");
    t.timers.shift()?.fn();
    t.es().readyState = 2;
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("error");
    expect(t.timers).toHaveLength(0);
    expect(FakeEventSource.instances).toHaveLength(2);
  });

  describe("HTTP status handling", () => {
    it("classifies statuses", () => {
      expect([404, 403, 401, 410, 400].map((s) => classifyHttpStatus(s))).toEqual(Array(5).fill("fatal"));
      expect([408, 425, 429, 500, 502, 503].map((s) => classifyHttpStatus(s))).toEqual(Array(6).fill("retry"));
      expect([undefined, 0, 200].map((s) => classifyHttpStatus(s))).toEqual(Array(3).fill("unknown"));
    });

    it.each([404, 403, 401, 410])("%i on the first connect fails fast after ONE request", (status) => {
      const t = setup();
      t.es().readyState = 2;
      t.es().status = status;
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("error");
      expect(t.timers).toHaveLength(0);
      expect(FakeEventSource.instances).toHaveLength(1);
    });

    it("also fails fast on a 404 after the stream had been open (the investigation is gone)", () => {
      const t = setup();
      t.es().open();
      t.es().send(wave(1));
      t.es().fail(); // server closed, readyState still not an HTTP error
      t.timers.shift()?.fn();
      t.es().readyState = 2;
      t.es().status = 404;
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("error");
      expect(FakeEventSource.instances).toHaveLength(2);
    });

    it.each([429, 503, 408, 502])(
      "%i on the first connect retries with backoff and is not permanent after maxClosedBeforeOpen tries",
      (status) => {
        const t = setup({ maxClosedBeforeOpen: 3 });
        for (let i = 0; i < 6; i++) {
          t.es().readyState = 2;
          t.es().status = status;
          t.es().fail();
          expect(t.statuses.at(-1)).toBe("connecting");
          t.timers.shift()?.fn();
        }
        expect(FakeEventSource.instances).toHaveLength(7);
        t.es().open();
        t.es().send(wave(1));
        expect(t.statuses.at(-1)).toBe("live");
        expect(t.events).toEqual([1]);
      },
    );

    it("honours Retry-After as the minimum reconnect delay", () => {
      const t = setup();
      t.es().readyState = 2;
      t.es().status = 429;
      t.es().retryAfterMs = 12000;
      t.es().fail();
      expect(t.timers).toHaveLength(1);
      expect(t.timers[0]?.ms).toBe(12000);
    });

    it("still ends in error once maxAttempts consecutive transient failures are used up", () => {
      const t = setup({ backoff: { maxAttempts: 3 } });
      for (let i = 0; i < 3; i++) {
        t.es().readyState = 2;
        t.es().status = 503;
        t.es().fail();
        t.timers.shift()?.fn();
      }
      t.es().readyState = 2;
      t.es().status = 503;
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("error");
    });

    it("retries a 200 that was not an event stream (CONNECTING, status 200) up to maxAttempts", () => {
      const t = setup({ backoff: { maxAttempts: 2 }, maxClosedBeforeOpen: 1 });
      for (let i = 0; i < 2; i++) {
        t.es().status = 200;
        t.es().fail();
        expect(t.statuses.at(-1)).toBe("connecting");
        t.timers.shift()?.fn();
      }
      t.es().status = 200;
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("error");
    });
  });

  it("does not treat a CLOSED error after the stream opened as fatal", () => {
    const t = setup({ maxClosedBeforeOpen: 1 });
    t.es().open();
    t.es().readyState = 2;
    t.es().fail();
    expect(t.statuses.at(-1)).toBe("connecting");
    expect(t.timers).toHaveLength(1);
  });

  it("reconnects quietly from lastSeq after a stall and re-arms on every event", () => {
    const t = setup({ stallMs: 1000 });
    t.es().open();
    t.es().send(wave(3));
    const stall = t.timers.find((x) => x.ms === 1000);
    expect(t.timers.filter((x) => x.ms === 1000)).toHaveLength(1); // re-armed, not stacked
    const before = t.statuses.length;
    stall?.fn();
    expect(FakeEventSource.instances).toHaveLength(2);
    expect(t.es().url).toBe("/api/investigations/i1/events?after=3");
    expect(t.statuses).toHaveLength(before); // no flicker through "connecting"
  });

  it("disables the watchdog with stallMs=0", () => {
    const t = setup({ stallMs: 0 });
    t.es().open();
    t.es().send(wave(1));
    expect(t.timers).toHaveLength(0);
  });

  describe("terminalSeq (snapshot lastSeq = 40)", () => {
    it("does not treat a finished event below the snapshot lastSeq as terminal: a close reconnects from there", () => {
      const t = setup({ terminalSeq: 40 });
      t.es().open();
      t.es().send(wave(19));
      t.es().send(finished(20));
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("connecting");
      expect(t.timers).toHaveLength(1);
      t.timers[0]?.fn();
      expect(t.es().url).toBe("/api/investigations/i1/events?after=20");
      t.es().open();
      t.es().send(wave(21));
      t.es().send(finished(40));
      expect(t.events).toEqual([19, 20, 21, 40]);
    });

    it("treats a finished event at the snapshot lastSeq as terminal: a clean close does not reconnect", () => {
      const t = setup({ terminalSeq: 40 });
      t.es().open();
      t.es().send(wave(39));
      t.es().send(finished(40));
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("closed");
      expect(t.timers).toHaveLength(0);
      expect(FakeEventSource.instances).toHaveLength(1);
    });

    it("also treats a finished event beyond the snapshot lastSeq (a newer run) as terminal", () => {
      const t = setup({ terminalSeq: 40 });
      t.es().open();
      t.es().send(finished(55));
      t.es().fail();
      expect(t.statuses.at(-1)).toBe("closed");
      expect(t.timers).toHaveLength(0);
    });
  });

  it("re-arms the stall watchdog on any received bytes, such as heartbeat comments", () => {
    const t = setup({ stallMs: 1000 });
    t.es().open();
    const first = t.timers.find((x) => x.ms === 1000);
    t.es().onactivity?.(); // ": heartbeat" arrived, no parsed event
    t.es().onactivity?.();
    const armed = t.timers.filter((x) => x.ms === 1000);
    expect(armed).toHaveLength(1);
    expect(armed[0]).not.toBe(first); // the earlier timer was cancelled and replaced
    expect(FakeEventSource.instances).toHaveLength(1);
    armed[0]?.fn(); // genuine silence: now it reconnects
    expect(FakeEventSource.instances).toHaveLength(2);
  });

  it("clears the activity hook when the source is torn down", () => {
    const t = setup();
    const es = t.es();
    es.open();
    es.fail();
    expect(es.onactivity).toBeNull();
  });
});
