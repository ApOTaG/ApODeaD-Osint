// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
"use client";

import { memo } from "react";
import { confidenceLevel, confidencePercent } from "./format";

const LEVEL_COLOR = { low: "var(--warn)", medium: "var(--info)", high: "var(--ok)" } as const;

/** Accessible 0-100% meter; the level is also spelled out so color is never the only cue. */
export const ConfidenceMeter = memo(function ConfidenceMeter({ value }: { value: number }) {
  const percent = confidencePercent(value);
  const level = confidenceLevel(value);
  return (
    <div className="flex items-center gap-3">
      <div
        role="meter"
        aria-label="Confidence"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        aria-valuetext={`${percent}% (${level})`}
        className="relative h-2 flex-1 overflow-hidden rounded-full bg-surface-3"
      >
        <div
          className="absolute inset-y-0 left-0 w-full origin-left rounded-full"
          style={{
            transform: `scaleX(${percent / 100})`,
            backgroundColor: LEVEL_COLOR[level],
            transition: "transform var(--dur) var(--ease-out)",
          }}
        />
      </div>
      <span className="min-w-[7ch] text-right text-xs font-semibold tabular-nums text-fg">
        {percent}% <span className="font-normal text-muted">{level}</span>
      </span>
    </div>
  );
});
