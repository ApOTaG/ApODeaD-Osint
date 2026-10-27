// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import type { ReplaySpeed, TimelineIndex } from "./replayMath";
import { playTimeAtSeq, seqAtPlayTime } from "./replayMath";

/** Frame clock abstraction so the loop can be driven by a fake clock in tests. */
export interface FrameClock {
  now(): number;
  request(cb: (now: number) => void): number;
  cancel(id: number): void;
}

export const browserFrameClock: FrameClock = {
  now: () => performance.now(),
  request: (cb) => requestAnimationFrame(cb),
  cancel: (id) => cancelAnimationFrame(id),
};

/** A frame after a long pause (hidden tab) must not fast-forward the whole replay. */
export const MAX_FRAME_DELTA_MS = 100;

export interface PlayerState {
  /** Playback clock in ms at 1x. */
  clock: number;
  /** Last cursor value published, to avoid redundant store writes. */
  lastSeq: number | null;
}

export interface PlaybackStart {
  state: PlayerState;
  /** Cursor to publish immediately (set when replay starts from the live edge), else null. */
  initialCursor: number | null;
}

/** Starting from live restarts at the first event; otherwise playback resumes at the cursor. */
export function startPlayback(idx: TimelineIndex, cursor: number | null): PlaybackStart {
  if (cursor === null) {
    const first = idx.length > 0 ? (idx.seqs[0] ?? 0) : null;
    return { state: { clock: 0, lastSeq: first }, initialCursor: first };
  }
  return { state: { clock: playTimeAtSeq(idx, cursor), lastSeq: cursor }, initialCursor: null };
}

export interface PlaybackStep {
  state: PlayerState;
  /** New cursor to publish; `undefined` = unchanged, `null` = back to live. */
  cursor: number | null | undefined;
  finished: boolean;
}

export function advancePlayback(state: PlayerState, deltaMs: number, speed: ReplaySpeed, idx: TimelineIndex): PlaybackStep {
  const delta = Math.min(MAX_FRAME_DELTA_MS, Math.max(0, deltaMs));
  const clock = state.clock + delta * speed;
  const endClock = idx.length > 0 ? (idx.playT[idx.length - 1] ?? 0) : 0;
  if (idx.length === 0 || clock >= endClock) return { state: { clock, lastSeq: null }, cursor: null, finished: true };
  const seq = seqAtPlayTime(idx, clock);
  if (seq === state.lastSeq) return { state: { clock, lastSeq: seq }, cursor: undefined, finished: false };
  return { state: { clock, lastSeq: seq }, cursor: seq, finished: false };
}

export interface PlaybackLoopDeps {
  getIndex: () => TimelineIndex;
  getCursor: () => number | null;
  getSpeed: () => ReplaySpeed;
  setCursor: (cursor: number | null) => void;
  onFinished: () => void;
  clock: FrameClock;
}

/** Runs replay on the frame clock until the end of the log (then returns to live) or until stopped. */
export function startPlaybackLoop(deps: PlaybackLoopDeps): () => void {
  const begin = startPlayback(deps.getIndex(), deps.getCursor());
  let state = begin.state;
  if (begin.initialCursor !== null) deps.setCursor(begin.initialCursor);
  let last = deps.clock.now();
  let stopped = false;
  let id = 0;
  const tick = (now: number) => {
    if (stopped) return;
    const step = advancePlayback(state, now - last, deps.getSpeed(), deps.getIndex());
    last = now;
    state = step.state;
    if (step.cursor !== undefined) deps.setCursor(step.cursor);
    if (step.finished) {
      stopped = true;
      deps.onFinished();
      return;
    }
    id = deps.clock.request(tick);
  };
  id = deps.clock.request(tick);
  return () => {
    stopped = true;
    deps.clock.cancel(id);
  };
}
