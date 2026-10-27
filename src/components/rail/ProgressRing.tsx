// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
"use client";

import { memo } from "react";
import { m, useReducedMotion } from "framer-motion";
import { Check, CircleMinus, Clock, Hourglass, TriangleAlert } from "lucide-react";
import type { ProviderStatus } from "@/server/core/types";
import { STATUS_META, ringProgress } from "./format";

const SIZE = 44;
const STROKE = 4;
const RADIUS = (SIZE - STROKE) / 2;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
const SWEEP = 0.28;

const RING_COLOR: Record<ProviderStatus, string> = {
  queued: "var(--fg-faint)",
  running: "var(--primary-hover)",
  rate_limited: "var(--warn)",
  failed: "var(--danger)",
  done: "var(--ok)",
  skipped: "var(--fg-faint)",
};

function CenterGlyph({ status, percent }: { status: ProviderStatus; percent: number | null }) {
  const color = { color: `var(${STATUS_META[status].colorVar})` };
  switch (status) {
    case "done":
      return <Check size={16} strokeWidth={3} aria-hidden style={color} />;
    case "failed":
      return <TriangleAlert size={16} aria-hidden style={color} />;
    case "rate_limited":
      return <Hourglass size={15} aria-hidden style={color} />;
    case "skipped":
      return <CircleMinus size={16} aria-hidden style={color} />;
    case "queued":
      return <Clock size={15} aria-hidden style={color} />;
    case "running":
      return percent === null ? null : (
        <span className="text-xs font-semibold tabular-nums text-fg">{percent}</span>
      );
  }
}

interface ProgressRingProps {
  label: string;
  status: ProviderStatus;
  done: number;
  total: number;
}

/** Circular progress: determinate arc, or a sweeping arc while running with an unknown total. */
export const ProgressRing = memo(function ProgressRing({ label, status, done, total }: ProgressRingProps) {
  const reduced = useReducedMotion();
  const { fraction, indeterminate } = ringProgress({ status, done, total });
  const color = RING_COLOR[status];
  const percent = indeterminate ? null : Math.round(fraction * 100);
  const sweeping = indeterminate && !reduced;
  const max = Math.max(total, 1);

  return (
    <div
      className="relative shrink-0"
      style={{ width: SIZE, height: SIZE }}
      role="progressbar"
      aria-label={`${label} progress`}
      {...(indeterminate
        ? { "aria-valuetext": "In progress" }
        : {
            "aria-valuemin": 0,
            "aria-valuemax": max,
            "aria-valuenow": status === "done" ? max : Math.min(done, max),
            "aria-valuetext": `${percent ?? 0}%`,
          })}
    >
      <m.svg
        width={SIZE}
        height={SIZE}
        viewBox={`0 0 ${SIZE} ${SIZE}`}
        aria-hidden
        animate={sweeping ? { rotate: 360 } : { rotate: 0 }}
        transition={sweeping ? { repeat: Infinity, duration: 1.1, ease: "linear" } : { duration: 0 }}
      >
        <circle cx={SIZE / 2} cy={SIZE / 2} r={RADIUS} fill="none" stroke="var(--surface-3)" strokeWidth={STROKE} />
        <g transform={`rotate(-90 ${SIZE / 2} ${SIZE / 2})`}>
          <circle
            cx={SIZE / 2}
            cy={SIZE / 2}
            r={RADIUS}
            fill="none"
            stroke={color}
            strokeWidth={STROKE}
            strokeLinecap="round"
            strokeDasharray={indeterminate ? `${CIRCUMFERENCE * SWEEP} ${CIRCUMFERENCE}` : CIRCUMFERENCE}
            strokeDashoffset={indeterminate ? 0 : CIRCUMFERENCE * (1 - fraction)}
            style={{ transition: "stroke-dashoffset var(--dur) var(--ease-out), stroke var(--dur) var(--ease-out)" }}
          />
        </g>
      </m.svg>
      <span className="absolute inset-0 flex items-center justify-center" aria-hidden>
        <CenterGlyph status={status} percent={percent} />
      </span>
    </div>
  );
});
