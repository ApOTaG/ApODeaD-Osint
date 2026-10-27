// @part W08 Graph view | author: writer-08
"use client";
import { useCallback, useEffect, useRef } from "react";
import { minimapToGraph } from "./cameraMath";
import { graphController } from "./controller";

const WIDTH = 168;
const HEIGHT = 112;
const PAD = 6;
const MIN_INTERVAL_MS = 100;

export function Minimap() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const dragging = useRef(false);

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const dpr = window.devicePixelRatio || 1;
    if (canvas.width !== WIDTH * dpr) {
      canvas.width = WIDTH * dpr;
      canvas.height = HEIGHT * dpr;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, WIDTH, HEIGHT);
    const data = graphController.getMinimapData();
    if (!data) return;
    const w = WIDTH - 2 * PAD;
    const h = HEIGHT - 2 * PAD;
    // Points arrive grouped by colour: one fill style per group instead of one per node.
    for (const group of data.groups) {
      ctx.fillStyle = group.color;
      for (let i = group.start; i < group.end; i++) {
        ctx.fillRect(
          PAD + (data.points[i * 2] as number) * w - 1,
          PAD + (data.points[i * 2 + 1] as number) * h - 1,
          2,
          2,
        );
      }
    }
    const v = data.viewport;
    const x = PAD + Math.min(v.x1, v.x2) * w;
    const y = PAD + Math.min(v.y1, v.y2) * h;
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = data.stroke;
    ctx.fillStyle = data.fill;
    ctx.beginPath();
    ctx.rect(x, y, Math.abs(v.x2 - v.x1) * w, Math.abs(v.y2 - v.y1) * h);
    ctx.fill();
    ctx.stroke();
  }, []);

  useEffect(() => {
    let last = 0;
    draw();
    const off = graphController.subscribeRender(() => {
      const now = performance.now();
      if (now - last < MIN_INTERVAL_MS) return;
      last = now;
      draw();
    });
    return off;
  }, [draw]);

  const pan = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const bounds = graphController.getBounds();
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!bounds || !rect) return;
    const nx = (e.clientX - rect.left - PAD) / (rect.width - 2 * PAD);
    const ny = (e.clientY - rect.top - PAD) / (rect.height - 2 * PAD);
    graphController.userInteracted();
    graphController.panToGraphPoint(minimapToGraph(nx, ny, bounds));
  };

  return (
    <div className="pointer-events-auto absolute bottom-3 right-3 z-10 hidden overflow-hidden rounded-lg border border-border bg-surface/90 shadow-lg backdrop-blur md:block">
      <canvas
        ref={canvasRef}
        aria-hidden="true"
        style={{ width: WIDTH, height: HEIGHT, touchAction: "none", cursor: "crosshair" }}
        onPointerDown={(e) => {
          dragging.current = true;
          e.currentTarget.setPointerCapture(e.pointerId);
          pan(e);
        }}
        onPointerMove={(e) => {
          if (dragging.current) pan(e);
        }}
        onPointerUp={(e) => {
          dragging.current = false;
          e.currentTarget.releasePointerCapture(e.pointerId);
        }}
        onPointerCancel={() => {
          dragging.current = false;
        }}
      />
    </div>
  );
}
