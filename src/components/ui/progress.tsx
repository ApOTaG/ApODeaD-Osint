// @part Q1 fixes | author: fixer-01
import { cn } from "@/lib/utils";

export interface ProgressBarProps {
  /** Current value; ignored when `indeterminate`. */
  value?: number;
  /** Total; the bar is determinate only when this is a positive number. */
  max?: number;
  /** Accessible name (required: a progress bar without a name is announced as an anonymous "progress bar"). */
  label: string;
  /** Spoken text instead of the bare number, e.g. "5 of 8 lookups". */
  valueText?: string;
  className?: string;
  /** Visual weight: thin (default 4px) or regular (6px). */
  size?: "thin" | "regular";
}

/**
 * @fix U-12 | author: fixer-01
 * Determinate bar when `max` is known, otherwise an indeterminate shimmer (animated only when the user has not asked for
 * reduced motion; see `.progress-shimmer` in app.css). Dark-red tokens only; ARIA progressbar semantics with values.
 */
export function ProgressBar({ value = 0, max, label, valueText, className, size = "thin" }: ProgressBarProps) {
  const determinate = typeof max === "number" && max > 0;
  const ratio = determinate ? Math.min(1, Math.max(0, value / (max as number))) : 0;
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={determinate ? max : undefined}
      aria-valuenow={determinate ? Math.min(value, max as number) : undefined}
      aria-valuetext={valueText}
      data-determinate={determinate ? "true" : "false"}
      className={cn("w-full overflow-hidden rounded-full bg-surface-3", size === "thin" ? "h-1" : "h-1.5", className)}
    >
      {determinate ? (
        <div className="h-full rounded-full bg-primary" style={{ width: `${Math.round(ratio * 1000) / 10}%` }} />
      ) : (
        <div className="progress-shimmer h-full w-full rounded-full bg-primary-soft" />
      )}
    </div>
  );
}
