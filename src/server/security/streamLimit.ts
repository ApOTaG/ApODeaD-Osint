// @part Q1 fixes | author: fixer-01
/**
 * @fix Q1-4 | author: fixer-01
 * Caps concurrent SSE streams per client and for the whole process. A stream costs one rate-limit token when it
 * opens but then lives for minutes, so without a cap a client could hold thousands of sockets open. Counters are
 * per process (the same scope as the rate limiter). Node runtime only; the client id is the audit digest, never a raw
 * identifier.
 */
export const MAX_STREAMS_PER_CLIENT = 20;
export const MAX_STREAMS_TOTAL = 200;

export interface StreamLimiter {
  /** A release function, or null when the client or the process is at its cap. Releasing twice is harmless. */
  acquire(clientId: string): (() => void) | null;
  readonly active: number;
}

export function createStreamLimiter(perClient: number = MAX_STREAMS_PER_CLIENT, total: number = MAX_STREAMS_TOTAL): StreamLimiter {
  const perId = new Map<string, number>();
  let active = 0;
  return {
    get active() {
      return active;
    },
    acquire(clientId) {
      const own = perId.get(clientId) ?? 0;
      if (own >= perClient || active >= total) return null;
      perId.set(clientId, own + 1);
      active += 1;
      let released = false;
      return () => {
        if (released) return;
        released = true;
        active -= 1;
        const left = (perId.get(clientId) ?? 1) - 1;
        if (left <= 0) perId.delete(clientId);
        else perId.set(clientId, left);
      };
    },
  };
}

let shared: StreamLimiter | undefined;

/** Process-wide limiter used by the events route. */
export function getStreamLimiter(): StreamLimiter {
  shared ??= createStreamLimiter();
  return shared;
}

/** Tests only. */
export function resetStreamLimiterForTests(): void {
  shared = undefined;
}
