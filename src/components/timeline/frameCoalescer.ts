// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09

export interface CoalescerClock {
  request(cb: () => void): number;
  cancel(id: number): void;
}

export interface FrameCoalescer<T> {
  /** Remember `value`; the latest one is committed on the next frame. */
  schedule(value: T): void;
  /** Drop anything pending (a stale drag value must not overwrite a later explicit action). */
  cancel(): void;
}

/** Collapses bursts of updates (pointer moves) into one commit per animation frame. */
export function createFrameCoalescer<T>(commit: (value: T) => void, clock: CoalescerClock): FrameCoalescer<T> {
  let pending: { value: T } | null = null;
  let id = 0;
  return {
    schedule(value) {
      pending = { value };
      if (id !== 0) return;
      id = clock.request(() => {
        id = 0;
        const next = pending;
        pending = null;
        if (next) commit(next.value);
      });
    },
    cancel() {
      if (id !== 0) clock.cancel(id);
      id = 0;
      pending = null;
    },
  };
}

export const browserCoalescerClock: CoalescerClock = {
  request: (cb) => requestAnimationFrame(() => cb()),
  cancel: (id) => cancelAnimationFrame(id),
};
