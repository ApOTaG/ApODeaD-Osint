// @part Q1 fixes | author: fixer-01
import { describe, expect, it } from "vitest";
import { MAX_NODE_PIXELS, clampNodeSize, labelHiddenByDefault, zoomToSizeRatio } from "./cameraMath";

// @fix U-2 | author: fixer-01
describe("node size limits", () => {
  it("caps zoom-in growth at 2x (Sigma multiplies sizes by 1 / zoomToSizeRatio)", () => {
    for (const ratio of [0.05, 0.02, 0.01, 0]) expect(1 / zoomToSizeRatio(ratio)).toBeLessThanOrEqual(2);
    expect(zoomToSizeRatio(1)).toBe(1);
    expect(zoomToSizeRatio(8)).toBeGreaterThan(1); // zoomed out: nodes shrink
  });

  it("never draws a node bigger than the ceiling, or smaller than a visible dot", () => {
    expect(clampNodeSize(500)).toBe(MAX_NODE_PIXELS);
    expect(clampNodeSize(18 * 1.35)).toBeLessThanOrEqual(MAX_NODE_PIXELS);
    expect(clampNodeSize(0)).toBeGreaterThan(0);
    expect(clampNodeSize(6)).toBe(6);
  });

  it("the worst case (hub, selected, zoomed fully in) stays well below a quarter of a small screen", () => {
    expect(clampNodeSize(18 * 1.35) / zoomToSizeRatio(0.05)).toBeLessThanOrEqual(48);
  });
});

describe("label defaults", () => {
  it("hides certificate labels by default and leaves other types to the label LOD", () => {
    expect(labelHiddenByDefault("certificate")).toBe(true);
    for (const type of ["domain", "subdomain", "ip", "asn", "organization", "technology"]) expect(labelHiddenByDefault(type)).toBe(false);
  });
});
