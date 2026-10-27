// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { tickValue } from "./format";

/** Minimal frame clock so the animation can run against a fake clock in tests. */
export interface FrameScheduler {
  now(): number;
  request(cb: (now: number) => void): number;
  cancel(id: number): void;
}

export const browserScheduler: FrameScheduler = {
  now: () => performance.now(),
  request: (cb) => requestAnimationFrame(cb),
  cancel: (id) => cancelAnimationFrame(id),
};

export interface TickOptions {
  from: number;
  to: number;
  durationMs: number;
  scheduler: FrameScheduler;
  onValue: (value: number) => void;
}

/** Eases an integer from `from` to `to`; returns a cancel function. Always ends exactly on `to`. */
export function runTick({ from, to, durationMs, scheduler, onValue }: TickOptions): () => void {
  if (from === to || durationMs <= 0) {
    onValue(to);
    return () => undefined;
  }
  const start = scheduler.now();
  let id = 0;
  let stopped = false;
  const step = (now: number) => {
    if (stopped) return;
    const t = Math.min(1, (now - start) / durationMs);
    onValue(tickValue(from, to, t));
    if (t < 1) id = scheduler.request(step);
  };
  id = scheduler.request(step);
  return () => {
    stopped = true;
    scheduler.cancel(id);
  };
}
