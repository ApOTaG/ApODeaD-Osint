// @part W07 Design system, landing, scope gate, shell | author: writer-07
import * as React from "react";
import { cn } from "@/lib/utils";

export interface LogoProps {
  /** Glyph edge length in px. */
  size?: number;
  /** Render the ApODeaD / OSINT lockup next to the glyph. */
  wordmark?: boolean;
  /** Animate the radar sweep and pupil pulse (off by default so pages that do not need it stay still; reduced motion also disables it). */
  animated?: boolean;
  className?: string;
}

/**
 * Radar-eye glyph: a broken scan ring, an open eye lens with a pulsing pupil, a rotating sweep wedge and
 * three tick "teeth" under the lid (a skull cue). Pure SVG, one colour (currentColor) plus the primary accent.
 */
export function LogoGlyph({ size = 32, animated = false, className }: Pick<LogoProps, "size" | "animated" | "className">) {
  return (
    <svg
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      focusable="false"
      aria-hidden="true"
      className={cn("logo-glyph shrink-0 text-primary-hover", className)}
    >
      <circle cx="16" cy="16" r="14.5" stroke="var(--primary)" strokeWidth="1.5" pathLength="100" strokeDasharray="34 4 24 4 28 4" strokeLinecap="round" />
      <g className={animated ? "logo-sweep" : undefined}>
        <path d="M16 16V3a13 13 0 0 1 8.4 3.1Z" fill="currentColor" opacity="0.28" />
      </g>
      <path d="M5 16c5-6.5 17-6.5 22 0-5 6.5-17 6.5-22 0Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
      <circle cx="16" cy="16" r="3.3" fill="var(--primary)" className={animated ? "logo-pupil" : undefined} />
      <path d="M12.5 24.5v3M16 25.2v3.2M19.5 24.5v3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function Logo({ size = 32, wordmark = true, animated = false, className }: LogoProps) {
  if (!wordmark) {
    return (
      <span role="img" aria-label="ApODeaD Osint" className={cn("logo-wrap", className)}>
        <LogoGlyph size={size} animated={animated} />
      </span>
    );
  }
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <span className="logo-wrap">
        <LogoGlyph size={size} animated={animated} />
      </span>
      <span className="flex flex-col gap-1">
        <span className="wordmark text-[1.35rem] text-fg">
          Ap<span className="text-primary-hover">O</span>DeaD
        </span>
        <span className="font-mono text-[0.62rem] font-medium uppercase tracking-[0.42em] text-muted">Osint</span>
      </span>
    </span>
  );
}
