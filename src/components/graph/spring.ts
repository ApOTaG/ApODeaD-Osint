// @part W08 Graph view | author: writer-08

export interface Spring2D {
  x: number;
  y: number;
  vx: number;
  vy: number;
}

export const SPRING_STIFFNESS = 120;
export const SPRING_DAMPING = 17;
const REST_DISTANCE = 0.02;
const REST_SPEED = 0.05;

/**
 * One semi-implicit Euler step of a damped spring pulling `s` toward (tx, ty). Mutates `s`.
 * dt is clamped so a long frame (tab in background) cannot destabilise the integration.
 * Returns true while the spring is still moving.
 */
export function stepSpring(s: Spring2D, tx: number, ty: number, dtSeconds: number): boolean {
  const dt = Math.min(Math.max(dtSeconds, 0), 1 / 20);
  const ax = SPRING_STIFFNESS * (tx - s.x) - SPRING_DAMPING * s.vx;
  const ay = SPRING_STIFFNESS * (ty - s.y) - SPRING_DAMPING * s.vy;
  s.vx += ax * dt;
  s.vy += ay * dt;
  s.x += s.vx * dt;
  s.y += s.vy * dt;
  const dist = Math.hypot(tx - s.x, ty - s.y);
  const speed = Math.hypot(s.vx, s.vy);
  if (dist < REST_DISTANCE && speed < REST_SPEED) {
    s.x = tx;
    s.y = ty;
    s.vx = 0;
    s.vy = 0;
    return false;
  }
  return true;
}

/** Eased 0..1 progress (ease-out cubic) for fades; `elapsedMs` since start. */
export function easeOutCubic(elapsedMs: number, durationMs: number): number {
  if (durationMs <= 0) return 1;
  const t = Math.min(1, Math.max(0, elapsedMs / durationMs));
  return 1 - Math.pow(1 - t, 3);
}
