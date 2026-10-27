// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09

/**
 * Tiny channel through which another component (the command palette) asks the drawer to take
 * keyboard focus after an explicit user action. A request that finds no open drawer stays valid for
 * a short time so it still applies when the selected node's drawer opens a moment later.
 */
export const FOCUS_REQUEST_TTL_MS = 1000;

let requestedAt: number | null = null;
const listeners = new Set<() => void>();

export function requestDrawerFocus(now: number = Date.now()): void {
  requestedAt = now;
  for (const listener of [...listeners]) listener();
}

/** Returns true (once) if a fresh request is pending. */
export function consumeDrawerFocusRequest(now: number = Date.now()): boolean {
  const at = requestedAt;
  requestedAt = null;
  return at !== null && now - at <= FOCUS_REQUEST_TTL_MS;
}

export function subscribeDrawerFocusRequests(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
