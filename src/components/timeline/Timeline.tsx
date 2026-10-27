// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, PointerEvent as ReactPointerEvent } from "react";
import { m, useReducedMotion } from "framer-motion";
import { Pause, Play } from "lucide-react";
import { useGraphStore } from "@/lib/stores/graph-store";
import { cn } from "@/lib/utils";
import { browserCoalescerClock, createFrameCoalescer } from "./frameCoalescer";
import {
  REPLAY_SPEEDS, clampSeq, connectionLabel, createIndexCache, formatClock, formatOffset, maxSeq, seqForKey, seqFraction,
  seqFromPointer, sliderValueText, summaryAtSeq, waveAtSeq,
} from "./replayMath";
import type { ReplaySpeed } from "./replayMath";
import { browserFrameClock, startPlaybackLoop } from "./replayPlayer";

function LiveDot({ pulsing }: { pulsing: boolean }) {
  const reduced = useReducedMotion();
  return (
    <span className="relative flex h-2.5 w-2.5 items-center justify-center" aria-hidden>
      {pulsing && !reduced ? (
        <m.span
          className="absolute inset-0 rounded-full bg-primary"
          animate={{ scale: [1, 2.2], opacity: [0.7, 0] }}
          transition={{ duration: 1.4, repeat: Infinity, ease: "easeOut" }}
        />
      ) : null}
      <span className={cn("relative h-2 w-2 rounded-full", pulsing ? "bg-primary-hover" : "bg-faint")} />
    </span>
  );
}

export function Timeline() {
  const events = useGraphStore((s) => s.events);
  const cursor = useGraphStore((s) => s.replayCursor);
  const connection = useGraphStore((s) => s.connection);
  const setReplayCursor = useGraphStore((s) => s.setReplayCursor);

  const [getIndex] = useState(createIndexCache);
  const index = useMemo(() => getIndex(events), [getIndex, events]);
  const waves = useMemo(() => index.waves.slice(0, index.waveCount), [index]);
  const max = maxSeq(index);
  const live = cursor === null;
  const value = live ? max : clampSeq(cursor, max);
  const summary = useMemo(() => summaryAtSeq(index, value), [index, value]);
  const wave = useMemo(() => waveAtSeq(index, value), [index, value]);
  const empty = index.length === 0;

  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<ReplaySpeed>(1);
  const indexRef = useRef(index);
  const speedRef = useRef(speed);
  useEffect(() => {
    indexRef.current = index;
    speedRef.current = speed;
  }, [index, speed]);

  const coalescer = useMemo(() => createFrameCoalescer<number | null>(setReplayCursor, browserCoalescerClock), [setReplayCursor]);
  useEffect(() => () => coalescer.cancel(), [coalescer]);

  /** Reaching the end of the log means "live" (null), anything earlier pins the cursor. */
  const commitSeq = useCallback(
    (seq: number) => coalescer.schedule(seq >= maxSeq(indexRef.current) ? null : seq),
    [coalescer],
  );

  // Replay: the loop owns the clock; this effect only starts and stops it.
  useEffect(() => {
    if (!playing) return;
    coalescer.cancel();
    return startPlaybackLoop({
      getIndex: () => indexRef.current,
      getCursor: () => useGraphStore.getState().replayCursor,
      getSpeed: () => speedRef.current,
      setCursor: setReplayCursor,
      onFinished: () => setPlaying(false),
      clock: browserFrameClock,
    });
  }, [playing, setReplayCursor, coalescer]);

  const trackRef = useRef<HTMLDivElement | null>(null);
  const sliderRef = useRef<HTMLDivElement | null>(null);
  const dragging = useRef(false);

  const seekFromPointer = useCallback(
    (clientX: number) => {
      const rect = trackRef.current?.getBoundingClientRect();
      if (!rect) return;
      commitSeq(seqFromPointer(clientX, rect.left, rect.width, indexRef.current));
    },
    [commitSeq],
  );

  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (empty || e.button !== 0) return;
    setPlaying(false);
    dragging.current = true;
    e.currentTarget.setPointerCapture(e.pointerId);
    sliderRef.current?.focus();
    seekFromPointer(e.clientX);
  };
  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (dragging.current) seekFromPointer(e.clientX);
  };
  const endDrag = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    dragging.current = false;
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
  };
  const onKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (empty || e.altKey || e.ctrlKey || e.metaKey) return;
    const next = seqForKey(e.key, index, value);
    if (next === null) return;
    e.preventDefault();
    setPlaying(false);
    commitSeq(next);
  };

  const goLive = () => {
    setPlaying(false);
    coalescer.cancel();
    setReplayCursor(null);
  };

  const fraction = seqFraction(value, max);
  const pulsing = live && connection === "live";
  const valueText = sliderValueText({ live, seq: value, max, summary, wave });

  return (
    <section
      aria-label="Replay timeline"
      className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border bg-surface px-3 py-1.5"
    >
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => setPlaying((p) => !p)}
          disabled={empty}
          aria-label={playing ? "Pause replay" : "Play replay"}
          className="flex h-10 w-10 items-center justify-center rounded-md border border-border-strong bg-surface-2 text-fg transition-colors hover:bg-surface-3 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {playing ? <Pause size={16} aria-hidden /> : <Play size={16} aria-hidden />}
        </button>
        <div role="group" aria-label="Replay speed" className="flex overflow-hidden rounded-md border border-border-strong">
          {REPLAY_SPEEDS.map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={speed === s}
              onClick={() => setSpeed(s)}
              className={cn(
                "h-10 min-w-10 px-2.5 text-xs font-semibold tabular-nums transition-colors",
                speed === s ? "bg-primary text-primary-fg" : "bg-surface-2 text-muted hover:bg-surface-3 hover:text-fg",
              )}
            >
              {s}x
            </button>
          ))}
        </div>
      </div>

      <div className="order-last min-w-0 basis-full md:order-none md:basis-0 md:flex-1">
        <div
          ref={sliderRef}
          role="slider"
          tabIndex={empty ? -1 : 0}
          aria-label="Replay position"
          aria-orientation="horizontal"
          aria-valuemin={0}
          aria-valuemax={max}
          aria-valuenow={value}
          aria-valuetext={valueText}
          aria-disabled={empty}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
          onKeyDown={onKeyDown}
          className={cn("relative h-10 touch-none select-none px-2", empty ? "cursor-not-allowed opacity-60" : "cursor-pointer")}
        >
          <div ref={trackRef} className="relative h-full">
            <div className="absolute inset-x-0 top-1/2 -mt-[3px] h-1.5 rounded-full bg-surface-3" />
            <div
              className="absolute left-0 top-1/2 -mt-[3px] h-1.5 w-full origin-left rounded-full bg-primary"
              style={{ transform: `scaleX(${fraction})` }}
            />
            {waves.map((w) => (
              <span
                key={`${w.kind}-${w.wave}-${w.seq}`}
                aria-hidden
                className={cn(
                  "pointer-events-none absolute top-1/2 w-0.5 -translate-x-1/2 -translate-y-1/2 rounded-full",
                  w.kind === "start" ? "h-4 bg-fg" : "h-2.5 bg-muted",
                )}
                style={{ left: `${seqFraction(w.seq, max) * 100}%` }}
              />
            ))}
            <span
              aria-hidden
              className="pointer-events-none absolute top-1/2 h-4 w-4 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-fg bg-primary-hover shadow-[0_0_10px_var(--glow)]"
              style={{ left: `${fraction * 100}%` }}
            />
          </div>
        </div>
      </div>

      <div className="flex min-w-[15rem] flex-col text-xs leading-4 tabular-nums">
        <span className="text-fg">
          {summary.tsMs !== null ? formatClock(summary.tsMs) : "No events yet"}
          {summary.tsMs !== null ? <span className="ml-2 text-muted">{formatOffset(summary.offsetMs)}</span> : null}
        </span>
        <span className="text-muted">
          {summary.nodes} nodes, {summary.edges} edges{wave !== null ? `, wave ${wave}` : ""}
          {live && connection !== "live" ? <span className="ml-2">{connectionLabel(connection)}</span> : null}
        </span>
      </div>

      <button
        type="button"
        onClick={goLive}
        aria-pressed={live}
        title="Return to the live view"
        className={cn(
          "inline-flex h-10 items-center gap-2 rounded-md border px-3 text-sm font-semibold transition-colors",
          live
            ? "border-primary bg-primary-soft text-fg"
            : "border-border-strong bg-surface-2 text-muted hover:bg-surface-3 hover:text-fg",
        )}
      >
        <LiveDot pulsing={pulsing} />
        Live
      </button>
    </section>
  );
}
