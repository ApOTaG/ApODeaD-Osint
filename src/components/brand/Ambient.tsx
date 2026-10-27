// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";

/**
 * Decorative radar backdrop: a masked grid, three expanding ping rings and one slow conic sweep.
 * Pure CSS, transform/opacity only (compositor-friendly). It is mounted only by the landing, 404 and error pages
 * (never on the graph route, which owns the GPU), pauses while the tab is hidden, and is removed under
 * prefers-reduced-motion (see styles/app.css).
 */
export function Ambient() {
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    const sync = () => ref.current?.setAttribute("data-paused", String(document.hidden));
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => document.removeEventListener("visibilitychange", sync);
  }, []);
  return (
    <div ref={ref} className="ambient" aria-hidden="true">
      <div className="ambient__grid" />
      <div className="ambient__sweep" />
      <div className="ambient__ring" />
      <div className="ambient__ring ambient__ring--2" />
      <div className="ambient__ring ambient__ring--3" />
    </div>
  );
}
