// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import type { InvestigationEvent } from "@/server/core/types";

/** Replay speeds offered by the timeline. */
export const REPLAY_SPEEDS = [1, 4, 16] as const;
export type ReplaySpeed = (typeof REPLAY_SPEEDS)[number];

/** Real gaps between events are compressed into this range (ms at 1x) for playback. */
export const MIN_STEP_MS = 30;
export const MAX_STEP_MS = 600;

export interface WaveMarker {
  seq: number;
  wave: number;
  kind: "start" | "end";
}

/**
 * Append-only prefix index over the event log. All arrays are parallel and indexed by event position;
 * `length` bounds every query so older wrappers stay valid after the arrays grow.
 */
export interface TimelineIndex {
  length: number;
  /** Number of entries of `waves` that belong to the first `length` events. */
  waveCount: number;
  investigationId: string | null;
  seqs: number[];
  tsMs: number[];
  /** Number of `node.added` events up to and including position i. */
  nodeCount: number[];
  /** Number of `edge.added` events up to and including position i. */
  edgeCount: number[];
  /** Playback clock (ms at 1x) at which position i is reached. */
  playT: number[];
  waves: WaveMarker[];
}

export function emptyIndex(): TimelineIndex {
  return { length: 0, waveCount: 0, investigationId: null, seqs: [], tsMs: [], nodeCount: [], edgeCount: [], playT: [], waves: [] };
}

function parseTs(ts: string, fallback: number): number {
  const t = Date.parse(ts);
  return Number.isNaN(t) ? fallback : t;
}

/** Appends `events[from..]` to the (mutable) arrays of `idx` and returns a wrapper with the new length. */
function appendEvents(idx: TimelineIndex, events: readonly InvestigationEvent[], from: number): TimelineIndex {
  let nodes = from > 0 ? (idx.nodeCount[from - 1] ?? 0) : 0;
  let edges = from > 0 ? (idx.edgeCount[from - 1] ?? 0) : 0;
  let prevTs = from > 0 ? (idx.tsMs[from - 1] ?? 0) : 0;
  let play = from > 0 ? (idx.playT[from - 1] ?? 0) : 0;
  for (let i = from; i < events.length; i++) {
    const e = events[i];
    if (!e) continue;
    const ts = parseTs(e.ts, prevTs);
    if (i > 0) play += Math.min(MAX_STEP_MS, Math.max(MIN_STEP_MS, ts - prevTs));
    if (e.type === "node.added") nodes++;
    else if (e.type === "edge.added") edges++;
    else if (e.type === "wave.started") idx.waves.push({ seq: e.seq, wave: e.wave, kind: "start" });
    else if (e.type === "wave.finished") idx.waves.push({ seq: e.seq, wave: e.wave, kind: "end" });
    idx.seqs[i] = e.seq;
    idx.tsMs[i] = ts;
    idx.nodeCount[i] = nodes;
    idx.edgeCount[i] = edges;
    idx.playT[i] = play;
    prevTs = ts;
  }
  return { ...idx, length: events.length, waveCount: idx.waves.length };
}

export function buildIndex(events: readonly InvestigationEvent[]): TimelineIndex {
  const base = emptyIndex();
  base.investigationId = events[0]?.investigationId ?? null;
  return appendEvents(base, events, 0);
}

/**
 * Creates a memoizing indexer (one per Timeline instance). It is keyed by event-log identity and length;
 * when the log only grew (same investigation, same prefix) only the new tail is indexed, so live
 * streaming stays O(new events).
 */
export function createIndexCache(): (events: readonly InvestigationEvent[]) => TimelineIndex {
  let cached: TimelineIndex | null = null;
  let cachedSource: readonly InvestigationEvent[] | null = null;
  return (events) => {
    if (cached && cachedSource === events && cached.length === events.length) return cached;
    const prev = cached;
    const first = events[0];
    const canExtend =
      prev !== null &&
      prev.length > 0 &&
      prev.length <= events.length &&
      first !== undefined &&
      first.investigationId === prev.investigationId &&
      events[prev.length - 1]?.seq === prev.seqs[prev.length - 1] &&
      parseTs(events[prev.length - 1]?.ts ?? "", -1) === prev.tsMs[prev.length - 1];
    cached = canExtend && prev ? appendEvents(prev, events, prev.length) : buildIndex(events);
    cachedSource = events;
    return cached;
  };
}

export function maxSeq(idx: TimelineIndex): number {
  return idx.length > 0 ? (idx.seqs[idx.length - 1] ?? 0) : 0;
}

/** Last position whose seq is <= `seq`, or -1 (binary search). */
export function positionAtSeq(idx: TimelineIndex, seq: number): number {
  let lo = 0;
  let hi = idx.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if ((idx.seqs[mid] ?? 0) <= seq) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return found;
}

export interface CursorSummary {
  nodes: number;
  edges: number;
  /** Epoch ms of the last event at or before the cursor, or null before the first event. */
  tsMs: number | null;
  /** Milliseconds since the first event. */
  offsetMs: number;
}

export function summaryAtSeq(idx: TimelineIndex, seq: number): CursorSummary {
  const pos = positionAtSeq(idx, seq);
  if (pos < 0) return { nodes: 0, edges: 0, tsMs: null, offsetMs: 0 };
  const tsMs = idx.tsMs[pos] ?? 0;
  return {
    nodes: idx.nodeCount[pos] ?? 0,
    edges: idx.edgeCount[pos] ?? 0,
    tsMs,
    offsetMs: Math.max(0, tsMs - (idx.tsMs[0] ?? tsMs)),
  };
}

/** The wave that was most recently started at or before `seq`, or null. */
export function waveAtSeq(idx: TimelineIndex, seq: number): number | null {
  let lo = 0;
  let hi = idx.waveCount - 1;
  let found: number | null = null;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const w = idx.waves[mid];
    if (w && w.seq <= seq) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  for (let i = found ?? -1; i >= 0; i--) {
    const w = idx.waves[i];
    if (w?.kind === "start") return w.wave;
  }
  return null;
}

export function playTimeAtSeq(idx: TimelineIndex, seq: number): number {
  const pos = positionAtSeq(idx, seq);
  return pos < 0 ? 0 : (idx.playT[pos] ?? 0);
}

/** The seq reached once the playback clock (ms at 1x) is at `playMs`. */
export function seqAtPlayTime(idx: TimelineIndex, playMs: number): number {
  let lo = 0;
  let hi = idx.length - 1;
  let found = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if ((idx.playT[mid] ?? 0) <= playMs) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return idx.seqs[found] ?? 0;
}

export function clampSeq(seq: number, max: number): number {
  if (!Number.isFinite(seq)) return 0;
  return Math.min(Math.max(0, Math.round(seq)), Math.max(0, max));
}

/** Page step in events for PageUp/PageDown: ~10% of the log, at least 10. */
export function pageStep(eventCount: number): number {
  return Math.max(10, Math.round(eventCount / 10));
}

/** Largest event seq at or before `seq` (the first event when `seq` precedes the log). */
export function snapSeq(idx: TimelineIndex, seq: number): number {
  if (idx.length === 0) return 0;
  return idx.seqs[Math.max(0, positionAtSeq(idx, seq))] ?? 0;
}

function seqAtPosition(idx: TimelineIndex, position: number): number {
  const clamped = Math.min(Math.max(0, position), idx.length - 1);
  return idx.seqs[clamped] ?? 0;
}

/**
 * Maps a slider key to the next seq, or null when the key is not handled. Keys move by event position,
 * so non-contiguous seqs never produce a step that lands on the same state.
 */
export function seqForKey(key: string, idx: TimelineIndex, current: number): number | null {
  if (idx.length === 0) return null;
  const pos = Math.max(0, positionAtSeq(idx, current));
  switch (key) {
    case "ArrowRight":
    case "ArrowUp":
      return seqAtPosition(idx, pos + 1);
    case "ArrowLeft":
    case "ArrowDown":
      return seqAtPosition(idx, pos - 1);
    case "PageUp":
      return seqAtPosition(idx, pos + pageStep(idx.length));
    case "PageDown":
      return seqAtPosition(idx, pos - pageStep(idx.length));
    case "Home":
      return seqAtPosition(idx, 0);
    case "End":
      return seqAtPosition(idx, idx.length - 1);
    default:
      return null;
  }
}

/** Pointer position on the track to the nearest preceding event seq. */
export function seqFromPointer(clientX: number, left: number, width: number, idx: TimelineIndex): number {
  if (width <= 0 || idx.length === 0) return 0;
  const fraction = Math.min(1, Math.max(0, (clientX - left) / width));
  return snapSeq(idx, fraction * maxSeq(idx));
}

export function seqFraction(seq: number, max: number): number {
  if (max <= 0) return 0;
  return Math.min(1, Math.max(0, seq / max));
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** "12:03:11 UTC" */
export function formatClock(tsMs: number): string {
  const d = new Date(tsMs);
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
}

/** "+1:05.3" elapsed since the first event. */
export function formatOffset(ms: number): string {
  const total = Math.max(0, ms);
  const minutes = Math.floor(total / 60000);
  const seconds = (total % 60000) / 1000;
  return `+${minutes}:${seconds.toFixed(1).padStart(4, "0")}`;
}

export function sliderValueText(args: { live: boolean; seq: number; max: number; summary: CursorSummary; wave: number | null }): string {
  const { live, seq, max, summary, wave } = args;
  const head = live ? "Live" : `Event ${seq} of ${max}`;
  const parts = [head];
  if (wave !== null) parts.push(`wave ${wave}`);
  if (summary.tsMs !== null) parts.push(formatClock(summary.tsMs));
  parts.push(`${summary.nodes} nodes`, `${summary.edges} edges`);
  return parts.join(", ");
}

export type ConnectionState = "idle" | "connecting" | "live" | "closed" | "error";

/** Short status text for the non-live connection states. */
export function connectionLabel(state: ConnectionState): string {
  switch (state) {
    case "live":
      return "Receiving events";
    case "connecting":
      return "Connecting";
    case "closed":
      return "Run complete"; // @fix U-12 | author: fixer-01 not an alarm
    case "error":
      return "Disconnected";
    case "idle":
      return "Idle";
  }
}
