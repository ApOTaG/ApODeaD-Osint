// @vitest-environment jsdom
// @part Q1 fixes | author: fixer-01
import "@/test-utils/dom";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ProgressBar } from "./progress";

// @fix U-12 | author: fixer-01
describe("ProgressBar", () => {
  it("is a determinate ARIA progressbar when the total is known", () => {
    render(<ProgressBar label="Lookups" value={5} max={8} valueText="5 of 8 lookups" />);
    const bar = screen.getByRole("progressbar", { name: "Lookups" });
    expect(bar.getAttribute("aria-valuenow")).toBe("5");
    expect(bar.getAttribute("aria-valuemax")).toBe("8");
    expect(bar.getAttribute("aria-valuemin")).toBe("0");
    expect(bar.getAttribute("aria-valuetext")).toBe("5 of 8 lookups");
    expect(bar.getAttribute("data-determinate")).toBe("true");
    expect((bar.firstElementChild as HTMLElement).style.width).toBe("62.5%");
  });

  it("clamps the value and shows a shimmer (no aria-valuenow) when the total is unknown", () => {
    const { rerender } = render(<ProgressBar label="Work" value={99} max={10} />);
    expect(screen.getByRole("progressbar").getAttribute("aria-valuenow")).toBe("10");
    rerender(<ProgressBar label="Work" />);
    const bar = screen.getByRole("progressbar");
    expect(bar.getAttribute("aria-valuenow")).toBeNull();
    expect(bar.getAttribute("data-determinate")).toBe("false");
    expect(bar.querySelector(".progress-shimmer")).not.toBeNull();
  });
});
