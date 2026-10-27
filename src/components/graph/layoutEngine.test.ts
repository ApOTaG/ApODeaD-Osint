// @part W08 Graph view | author: writer-08
import { describe, expect, it } from "vitest";
import { BARNES_HUT_THRESHOLD, LayoutEngine, layoutSettings, type LayoutSyncMessage } from "./layoutEngine";
import { hash01 } from "./builder";

function ringMessage(
  n: number,
  mode: LayoutSyncMessage["mode"] = "converge",
  fixedIdx: number[] = [],
): Pick<LayoutSyncMessage, "positions" | "fixed" | "edges" | "mode"> {
  const positions = new Float32Array(n * 2);
  const fixed = new Uint8Array(n);
  const edges = new Uint32Array(n * 2);
  for (let i = 0; i < n; i++) {
    positions[i * 2] = (hash01(`x${i}`) - 0.5) * 40;
    positions[i * 2 + 1] = (hash01(`y${i}`) - 0.5) * 40;
    edges[i * 2] = i;
    edges[i * 2 + 1] = (i + 1) % n;
  }
  for (const f of fixedIdx) fixed[f] = 1;
  return { positions, fixed, edges, mode };
}

const clock = () => performance.now();

describe("layoutSettings", () => {
  it("enables Barnes-Hut above the threshold only", () => {
    expect(layoutSettings(BARNES_HUT_THRESHOLD).barnesHutOptimize).toBe(false);
    expect(layoutSettings(BARNES_HUT_THRESHOLD + 1).barnesHutOptimize).toBe(true);
  });
});

describe("LayoutEngine", () => {
  it("converges a small ring to finite positions and reports settled", () => {
    const engine = new LayoutEngine();
    engine.load(ringMessage(24));
    expect(engine.nodeCount).toBe(24);
    let guard = 0;
    while (!engine.run(20, clock) && guard++ < 400) {
      /* keep iterating */
    }
    expect(engine.settled).toBe(true);
    const pos = engine.positions();
    expect(pos).toHaveLength(48);
    expect([...pos].every(Number.isFinite)).toBe(true);
    // a ring has real extent: the layout must spread it out rather than collapse it
    const xs = [...pos].filter((_, i) => i % 2 === 0);
    expect(Math.max(...xs) - Math.min(...xs)).toBeGreaterThan(5);
  });

  it("never moves fixed (pinned) nodes", () => {
    const engine = new LayoutEngine();
    const msg = ringMessage(12, "converge", [0, 5]);
    const x0 = msg.positions[0];
    const y5 = msg.positions[11];
    engine.load(msg);
    for (let i = 0; i < 40; i++) engine.run(5, clock);
    const pos = engine.positions();
    expect(pos[0]).toBe(x0);
    expect(pos[11]).toBe(y5);
  });

  it("is settled immediately for fewer than two nodes and wakes on reload", () => {
    const engine = new LayoutEngine();
    engine.load(ringMessage(1));
    expect(engine.settled).toBe(true);
    engine.load(ringMessage(10));
    expect(engine.settled).toBe(false);
    expect(engine.iterationCount).toBe(0);
  });

  it("stops at the iteration cap even if movement never calms", () => {
    const engine = new LayoutEngine();
    engine.load(ringMessage(40, "converge"));
    let guard = 0;
    while (!engine.run(50, clock) && guard++ < 1000) {
      /* run to the cap */
    }
    expect(engine.settled).toBe(true);
    expect(engine.iterationCount).toBeLessThanOrEqual(700 + 3);
  });

  it("handles graphs above the Barnes-Hut threshold", () => {
    const engine = new LayoutEngine();
    engine.load(ringMessage(BARNES_HUT_THRESHOLD + 100, "live"));
    engine.run(30, clock);
    expect([...engine.positions()].every(Number.isFinite)).toBe(true);
  });
});
