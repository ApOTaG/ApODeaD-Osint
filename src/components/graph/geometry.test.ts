// @part W08 Graph view | author: writer-08
import { describe, expect, it, vi } from "vitest";
import { centroid, convexHull, inflateHull, smoothClosedPathD, traceSmoothClosedPath } from "./geometry";
import { computeHullGroups } from "./hulls";
import { FALLBACK_PALETTE, parseHex, withAlpha } from "./palette";
import { SPRING_STIFFNESS, easeOutCubic, stepSpring, type Spring2D } from "./spring";
import {
  FIT_TARGET,
  computeFollowTarget,
  isInsideViewport,
  labelThresholdForRatio,
  minimapToGraph,
} from "./cameraMath";

describe("convexHull", () => {
  it("drops interior and collinear points", () => {
    const hull = convexHull([
      { x: 0, y: 0 },
      { x: 10, y: 0 },
      { x: 10, y: 10 },
      { x: 0, y: 10 },
      { x: 5, y: 5 },
      { x: 5, y: 0 },
      { x: 2, y: 3 },
    ]);
    expect(hull).toHaveLength(4);
    expect(hull.map((p) => `${p.x},${p.y}`).sort()).toEqual(["0,0", "0,10", "10,0", "10,10"]);
  });
  it("handles tiny and non-finite input", () => {
    expect(convexHull([])).toEqual([]);
    expect(convexHull([{ x: 1, y: 1 }])).toHaveLength(1);
    expect(
      convexHull([
        { x: NaN, y: 1 },
        { x: 1, y: 1 },
      ]),
    ).toHaveLength(1);
    expect(
      convexHull([
        { x: 0, y: 0 },
        { x: 1, y: 1 },
        { x: 2, y: 2 },
      ]),
    ).toHaveLength(2);
  });
});

describe("inflateHull / path", () => {
  it("moves vertices away from the centroid", () => {
    const hull = [
      { x: -1, y: -1 },
      { x: 1, y: -1 },
      { x: 1, y: 1 },
      { x: -1, y: 1 },
    ];
    const big = inflateHull(hull, 2);
    for (let i = 0; i < 4; i++) {
      expect(Math.hypot((big[i] as { x: number }).x, (big[i] as { y: number }).y)).toBeGreaterThan(
        Math.SQRT2,
      );
    }
    expect(centroid(big)).toEqual({ x: 0, y: 0 });
  });
  it("turns degenerate hulls into rings", () => {
    expect(inflateHull([{ x: 3, y: 3 }], 5)).toHaveLength(12);
    expect(inflateHull([], 5)).toEqual([]);
  });
  it("traces a closed curve only for polygons", () => {
    const ctx = { beginPath: vi.fn(), moveTo: vi.fn(), quadraticCurveTo: vi.fn(), closePath: vi.fn() };
    traceSmoothClosedPath(ctx, [
      { x: 0, y: 0 },
      { x: 1, y: 0 },
    ]);
    expect(ctx.beginPath).not.toHaveBeenCalled();
    traceSmoothClosedPath(ctx, [
      { x: 0, y: 0 },
      { x: 4, y: 0 },
      { x: 2, y: 3 },
    ]);
    expect(ctx.quadraticCurveTo).toHaveBeenCalledTimes(3);
    expect(ctx.closePath).toHaveBeenCalledOnce();
  });
});

describe("smoothClosedPathD", () => {
  it("emits a closed quadratic path for polygons only", () => {
    expect(
      smoothClosedPathD([
        { x: 0, y: 0 },
        { x: 1, y: 1 },
      ]),
    ).toBe("");
    const d = smoothClosedPathD([
      { x: 0, y: 0 },
      { x: 4, y: 0 },
      { x: 2, y: 3 },
    ]);
    expect(d.startsWith("M")).toBe(true);
    expect(d.endsWith("Z")).toBe(true);
    expect(d.match(/Q/g)).toHaveLength(3);
    expect(d).not.toContain("NaN");
  });
});

describe("computeHullGroups", () => {
  it("skips small groups and hidden members", () => {
    const pos: Record<string, { x: number; y: number }> = {
      a: { x: 0, y: 0 },
      b: { x: 10, y: 0 },
      c: { x: 5, y: 8 },
      d: { x: 30, y: 30 },
      e: { x: 31, y: 30 },
    };
    const groups = { asn1: ["a", "b", "c"], asn2: ["d", "e"], asn3: ["a", "ghost", "b"] };
    const hulls = computeHullGroups(groups, (id) => pos[id], 2);
    expect(hulls.map((h) => h.id)).toEqual(["asn1"]);
    expect(hulls[0]?.polygon.length ?? 0).toBeGreaterThanOrEqual(3);
  });
});

describe("palette helpers", () => {
  it("parses hex and applies alpha", () => {
    expect(parseHex("#ff0000")).toEqual([255, 0, 0]);
    expect(parseHex("#f00")).toEqual([255, 0, 0]);
    expect(parseHex("rgb(1,2,3)")).toBeNull();
    expect(withAlpha("#ff0000", 0.5)).toBe("rgba(255, 0, 0, 0.5)");
    expect(withAlpha("red", 0.5)).toBe("red");
    expect(withAlpha("#000000", 5)).toBe("rgba(0, 0, 0, 1)");
  });
  it("fallback palette covers every node type token", () => {
    expect(Object.keys(FALLBACK_PALETTE.nodes)).toHaveLength(12);
  });
});

describe("spring", () => {
  it("converges to the target without large overshoot", () => {
    const s: Spring2D = { x: 0, y: 0, vx: 0, vy: 0 };
    let maxX = 0;
    let frames = 0;
    while (stepSpring(s, 100, 50, 1 / 60) && frames < 600) {
      maxX = Math.max(maxX, s.x);
      frames++;
    }
    expect(frames).toBeLessThan(600);
    expect(s).toEqual({ x: 100, y: 50, vx: 0, vy: 0 });
    expect(maxX).toBeLessThan(112);
  });
  it("clamps huge frame times and has a positive stiffness", () => {
    const s: Spring2D = { x: 0, y: 0, vx: 0, vy: 0 };
    stepSpring(s, 10, 0, 100);
    expect(s.x).toBeLessThan(10);
    expect(SPRING_STIFFNESS).toBeGreaterThan(0);
  });
  it("easeOutCubic is monotonic and bounded", () => {
    expect(easeOutCubic(-10, 100)).toBe(0);
    expect(easeOutCubic(50, 100)).toBeGreaterThan(0.5);
    expect(easeOutCubic(500, 100)).toBe(1);
    expect(easeOutCubic(10, 0)).toBe(1);
  });
});

describe("camera math", () => {
  it("fits small graphs and follows the centroid of large ones", () => {
    expect(computeFollowTarget([{ x: 0.2, y: 0.2 }], 100)).toEqual(FIT_TARGET);
    expect(computeFollowTarget([], 5000)).toEqual(FIT_TARGET);
    const t = computeFollowTarget(
      [
        { x: 0.2, y: 0.2 },
        { x: 0.4, y: 0.6 },
      ],
      5000,
    );
    expect(t.x).toBeCloseTo(0.3);
    expect(t.y).toBeCloseTo(0.4);
    expect(t.ratio).toBeLessThan(1);
    expect(computeFollowTarget([{ x: 5, y: -5 }], 5000)).toMatchObject({ x: 0.9, y: 0.1 });
  });
  it("label threshold rises as the camera zooms out and is quantised", () => {
    expect(labelThresholdForRatio(0.1)).toBeLessThan(labelThresholdForRatio(1));
    expect(labelThresholdForRatio(1)).toBeLessThan(labelThresholdForRatio(4));
    expect(labelThresholdForRatio(100)).toBe(18);
    expect(labelThresholdForRatio(0.0001)).toBe(0);
    expect((labelThresholdForRatio(1.3) * 2) % 1).toBe(0);
  });
  it("detects points outside the viewport margin", () => {
    expect(isInsideViewport({ x: 50, y: 50 }, 800, 600, 20)).toBe(true);
    expect(isInsideViewport({ x: 5, y: 50 }, 800, 600, 20)).toBe(false);
    expect(isInsideViewport({ x: 790, y: 300 }, 800, 600, 20)).toBe(false);
    expect(isInsideViewport({ x: 400, y: 700 }, 800, 600, 0)).toBe(false);
  });
  it("maps minimap coordinates back to graph space with clamping", () => {
    const b = { minX: -100, minY: 50, width: 200, height: 100 };
    expect(minimapToGraph(0.5, 0.5, b)).toEqual({ x: 0, y: 100 });
    expect(minimapToGraph(-3, 9, b)).toEqual({ x: -100, y: 150 });
  });
});
