// @vitest-environment jsdom
// @part Q1 fixes | author: fixer-01
import "@/test-utils/dom";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PeopleComingSoon } from "./PeopleComingSoon";

// @fix U-6 | author: fixer-01
describe("PeopleComingSoon", () => {
  it("explains the planned self-check and offers no inputs or actions", () => {
    const { container } = render(<PeopleComingSoon />);
    expect(screen.getByRole("heading", { name: "Coming soon: self-check" })).toBeTruthy();
    expect(container.textContent).toMatch(/identifiers you own/);
    expect(container.textContent).toMatch(/ownership/i);
    expect(container.querySelector("input, textarea, select, button, form, a")).toBeNull();
  });
});
