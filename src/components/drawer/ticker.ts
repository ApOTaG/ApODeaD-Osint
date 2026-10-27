// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { useSyncExternalStore } from "react";

const MINUTE_MS = 60_000;
const POLL_MS = 15_000;

/** Start of the minute containing `now`; the snapshot changes at most once per minute. */
export function minuteBucket(now: number): number {
  return Math.floor(now / MINUTE_MS) * MINUTE_MS;
}

export interface TickerDeps {
  setInterval(cb: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
  now(): number;
}

/** One shared interval for all subscribers; it only runs while somebody is subscribed. */
export function createMinuteTicker(deps: TickerDeps) {
  const subscribers = new Set<() => void>();
  let handle: unknown;
  return {
    subscribe(callback: () => void): () => void {
      subscribers.add(callback);
      if (subscribers.size === 1) handle = deps.setInterval(() => subscribers.forEach((cb) => cb()), POLL_MS);
      return () => {
        subscribers.delete(callback);
        if (subscribers.size === 0 && handle !== undefined) {
          deps.clearInterval(handle);
          handle = undefined;
        }
      };
    },
    getSnapshot: (): number => minuteBucket(deps.now()),
  };
}

const shared = createMinuteTicker({
  setInterval: (cb, ms) => setInterval(cb, ms),
  clearInterval: (h) => clearInterval(h as ReturnType<typeof setInterval>),
  now: () => Date.now(),
});

/** Current time rounded to the minute; re-renders subscribers so relative times never go stale. */
export function useNow(): number {
  return useSyncExternalStore(shared.subscribe, shared.getSnapshot, shared.getSnapshot);
}
